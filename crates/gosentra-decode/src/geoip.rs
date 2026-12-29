//! Where an address is, from local databases in MaxMind's format.
//!
//! The files are memory mapped, so they must be replaced by `mv` and never be
//! written to, see `deploy/geoip/README.md`.

use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::SystemTime;

use maxminddb::{MaxMindDbError, Mmap, Reader, geoip2};
use thiserror::Error;

/// What the databases say about an address. Each field may be unknown.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Geo {
    /// The ISO code.
    pub country: Option<String>,
    /// The English name.
    pub city: Option<String>,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
}

#[derive(Debug, Error)]
#[error("cannot load GeoIP database {path:?}")]
pub struct GeoIpError {
    path: PathBuf,
    #[source]
    source: MaxMindDbError,
}

/// The databases that are configured. Threads can share it, also while it
/// reloads them.
pub struct GeoIp {
    city: Option<Database>,
    asn: Option<Database>,
}

impl GeoIp {
    /// Opens a country or city database and an ASN database.
    pub fn open(city: Option<PathBuf>, asn: Option<PathBuf>) -> Result<GeoIp, GeoIpError> {
        Ok(GeoIp {
            city: city.map(Database::open).transpose()?,
            asn: asn.map(Database::open).transpose()?,
        })
    }

    /// What is not in the databases, or cannot be read from them, stays empty.
    pub fn lookup(&self, ip: IpAddr) -> Geo {
        let ip = ip.to_canonical();
        let mut geo = Geo::default();

        if let Some(database) = &self.city {
            let loaded = database.loaded();
            let record = loaded.reader.lookup(ip);
            if let Ok(Some(record)) = record.and_then(|found| found.decode::<geoip2::City>()) {
                geo.country = record.country.iso_code.map(str::to_owned);
                geo.city = record.city.names.english.map(str::to_owned);
                geo.lat = record.location.latitude;
                geo.lon = record.location.longitude;
            }
        }
        if let Some(database) = &self.asn {
            let loaded = database.loaded();
            let record = loaded.reader.lookup(ip);
            if let Ok(Some(record)) = record.and_then(|found| found.decode::<geoip2::Asn>()) {
                geo.asn = record.autonomous_system_number;
                geo.as_org = record.autonomous_system_organization.map(str::to_owned);
            }
        }
        geo
    }

    /// Loads the files that have changed and tells whether there were any.
    ///
    /// A file that cannot be loaded is an error and leaves its old database in
    /// use. The other file is loaded nevertheless, so it may have been reloaded
    /// although an error comes back. If both fail, the error is the one of the
    /// city database.
    pub fn reload_if_changed(&self) -> Result<bool, GeoIpError> {
        let [city, asn] = [&self.city, &self.asn].map(|database| {
            database
                .as_ref()
                .map_or(Ok(false), Database::reload_if_changed)
        });
        Ok(city? | asn?)
    }
}

/// Tells one version of a file from another.
#[derive(PartialEq)]
struct Stamp {
    modified: SystemTime,
    size: u64,
}

struct Loaded {
    stamp: Stamp,
    reader: Reader<Mmap>,
}

struct Database {
    path: PathBuf,
    /// Replaced as a whole, so that a lookup keeps the one it started with.
    loaded: RwLock<Arc<Loaded>>,
}

impl Database {
    fn open(path: PathBuf) -> Result<Database, GeoIpError> {
        let loaded = stamp(&path).and_then(|stamp| load(&path, stamp));
        match loaded {
            Ok(loaded) => Ok(Database {
                path,
                loaded: RwLock::new(Arc::new(loaded)),
            }),
            Err(source) => Err(GeoIpError { path, source }),
        }
    }

    fn loaded(&self) -> Arc<Loaded> {
        // The lock only guards the pointer, which no panic can leave half set.
        let loaded = self.loaded.read().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&loaded)
    }

    fn reload_if_changed(&self) -> Result<bool, GeoIpError> {
        let error = |source| GeoIpError {
            path: self.path.clone(),
            source,
        };
        let stamp = stamp(&self.path).map_err(error)?;
        if stamp == self.loaded().stamp {
            return Ok(false);
        }
        let loaded = Arc::new(load(&self.path, stamp).map_err(error)?);
        *self.loaded.write().unwrap_or_else(PoisonError::into_inner) = loaded;
        Ok(true)
    }
}

fn stamp(path: &Path) -> Result<Stamp, MaxMindDbError> {
    let metadata = fs::metadata(path)?;
    Ok(Stamp {
        modified: metadata.modified()?,
        size: metadata.len(),
    })
}

/// Takes the stamp from before, so that a file replaced meanwhile is loaded
/// again the next time.
fn load(path: &Path, stamp: Stamp) -> Result<Loaded, MaxMindDbError> {
    Ok(Loaded {
        stamp,
        reader: map(path)?,
    })
}

fn map(path: &Path) -> Result<Reader<Mmap>, MaxMindDbError> {
    // SAFETY: the file must not be written to or truncated while it is mapped.
    // Operators are told to replace it by `mv`, never to overwrite it, which
    // leaves the mapped file untouched.
    unsafe { Reader::open_mmap(path) }
}
