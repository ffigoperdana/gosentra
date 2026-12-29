//! Lookups in MaxMind's test databases, see `fixtures/mmdb/README.md`.

use std::fs::{self, File};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use gosentra_decode::{Geo, GeoIp};
use tempfile::TempDir;

const CITY: &str = "GeoIP2-City-Test.mmdb";
const ASN: &str = "GeoLite2-ASN-Test.mmdb";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mmdb")
        .join(name)
}

fn databases() -> GeoIp {
    GeoIp::open(Some(fixture(CITY)), Some(fixture(ASN))).unwrap()
}

fn ip(address: &str) -> IpAddr {
    address.parse().unwrap()
}

/// Puts a file in place as an operator must: `mv`, never a write into it.
fn replace(path: &Path, content: &[u8]) {
    let new = path.with_extension("new");
    fs::write(&new, content).unwrap();
    fs::rename(new, path).unwrap();
}

/// A copy of a fixture that a test may replace.
fn copy(dir: &TempDir, name: &str, fixture_name: &str) -> PathBuf {
    let path = dir.path().join(name);
    replace(&path, &fs::read(fixture(fixture_name)).unwrap());
    path
}

#[test]
fn finds_country_city_and_position() {
    let geo = databases().lookup(ip("81.2.69.142"));
    assert_eq!(geo.country.as_deref(), Some("GB"));
    assert_eq!(geo.city.as_deref(), Some("London"));
    assert!(geo.lat.is_some_and(|lat| (51.0..52.0).contains(&lat)));
    assert!(geo.lon.is_some_and(|lon| (-1.0..1.0).contains(&lon)));
}

#[test]
fn finds_the_autonomous_system() {
    let geo = databases().lookup(ip("1.0.0.1"));
    assert_eq!(geo.asn, Some(15169));
    assert_eq!(geo.as_org.as_deref(), Some("Google Inc."));
}

#[test]
fn unknown_address_is_empty() {
    let geoip = databases();
    assert_eq!(geoip.lookup(ip("192.0.2.1")), Geo::default());
    assert_eq!(geoip.lookup(ip("2001:db8::1")), Geo::default());
}

#[test]
fn mapped_ipv4_is_looked_up_as_ipv4() {
    let geoip = databases();
    assert_eq!(
        geoip.lookup(ip("::ffff:81.2.69.142")),
        geoip.lookup(ip("81.2.69.142"))
    );
}

#[test]
fn without_databases_lookup_is_empty() {
    let geoip = GeoIp::open(None, None).unwrap();
    assert_eq!(geoip.lookup(ip("81.2.69.142")), Geo::default());
    assert!(!geoip.reload_if_changed().unwrap());
}

#[test]
fn a_database_without_city_fields_leaves_them_empty() {
    // The records of the ASN database hold none of the fields of a city.
    let geoip = GeoIp::open(Some(fixture(ASN)), None).unwrap();
    assert_eq!(geoip.lookup(ip("1.0.0.1")), Geo::default());
}

#[test]
fn ipv6_address_in_an_ipv4_database_is_empty() {
    let dir = tempfile::tempdir().unwrap();
    let mut database = fs::read(fixture(CITY)).unwrap();
    // The metadata key, then the control byte of a one byte uint16.
    let key = b"ip_version\xa1";
    let version = database
        .windows(key.len())
        .rposition(|window| window == key)
        .unwrap()
        + key.len();
    assert_eq!(database[version], 6);
    database[version] = 4;
    let path = dir.path().join("v4.mmdb");
    replace(&path, &database);

    let geoip = GeoIp::open(Some(path), None).unwrap();
    assert_eq!(geoip.lookup(ip("2001:db8::1")), Geo::default());
}

#[test]
fn corrupt_records_are_empty() {
    let dir = tempfile::tempdir().unwrap();
    let mut database = fs::read(fixture(CITY)).unwrap();
    // The data section lies between sixteen zero bytes and the metadata.
    let data = database.windows(16).position(|w| w == [0; 16]).unwrap() + 16;
    let metadata = database
        .windows(14)
        .rposition(|w| w == b"\xab\xcd\xefMaxMind.com")
        .unwrap();
    database[data..metadata].fill(0xff);
    let path = dir.path().join("corrupt.mmdb");
    replace(&path, &database);

    let geoip = GeoIp::open(Some(path), None).unwrap();
    assert_eq!(geoip.lookup(ip("81.2.69.142")), Geo::default());
}

#[test]
fn open_refuses_a_missing_or_broken_file() {
    let dir = tempfile::tempdir().unwrap();
    let broken = dir.path().join("broken.mmdb");
    replace(&broken, b"not a database");
    for path in [broken, dir.path().join("missing.mmdb")] {
        for (city, asn) in [(Some(path.clone()), None), (None, Some(path.clone()))] {
            let error = GeoIp::open(city, asn).err().unwrap();
            assert!(error.to_string().contains(".mmdb"), "{error}");
        }
    }
}

#[test]
fn reloads_a_replaced_file() {
    let dir = tempfile::tempdir().unwrap();
    // Starting with the wrong database shows when the right one is read.
    let path = copy(&dir, "asn.mmdb", CITY);
    let geoip = GeoIp::open(None, Some(path.clone())).unwrap();
    assert_eq!(geoip.lookup(ip("1.0.0.1")).asn, None);
    assert!(!geoip.reload_if_changed().unwrap());

    copy(&dir, "asn.mmdb", ASN);
    assert!(geoip.reload_if_changed().unwrap());
    assert_eq!(geoip.lookup(ip("1.0.0.1")).asn, Some(15169));
    assert!(!geoip.reload_if_changed().unwrap());
}

#[test]
fn reloads_a_file_of_the_same_size_with_another_time() {
    let dir = tempfile::tempdir().unwrap();
    let path = copy(&dir, "city.mmdb", CITY);
    let geoip = GeoIp::open(Some(path.clone()), None).unwrap();
    let modified = fs::metadata(&path).unwrap().modified().unwrap();

    let mut database = fs::read(&path).unwrap();
    for start in 0..database.len() - 5 {
        if database[start..].starts_with(b"London") {
            database[start..start + 6].copy_from_slice(b"Londum");
        }
    }
    replace(&path, &database);
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(modified + Duration::from_secs(1))
        .unwrap();

    assert!(geoip.reload_if_changed().unwrap());
    assert_eq!(
        geoip.lookup(ip("81.2.69.142")).city.as_deref(),
        Some("Londum")
    );
}

#[test]
fn broken_replacement_keeps_the_old_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = copy(&dir, "city.mmdb", CITY);
    let geoip = GeoIp::open(Some(path.clone()), None).unwrap();
    let london = |geoip: &GeoIp| geoip.lookup(ip("81.2.69.142")).city;

    replace(&path, b"not a database");
    // It stays different from what is loaded, so it is tried again.
    for _ in 0..2 {
        assert!(geoip.reload_if_changed().is_err());
        assert_eq!(london(&geoip).as_deref(), Some("London"));
    }

    fs::remove_file(&path).unwrap();
    assert!(geoip.reload_if_changed().is_err());
    assert_eq!(london(&geoip).as_deref(), Some("London"));

    copy(&dir, "city.mmdb", ASN);
    assert!(geoip.reload_if_changed().unwrap());
    assert_eq!(london(&geoip), None);
}

#[test]
fn each_database_is_reloaded_on_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let city = copy(&dir, "city.mmdb", CITY);
    let asn = copy(&dir, "asn.mmdb", CITY);
    let geoip = GeoIp::open(Some(city.clone()), Some(asn)).unwrap();

    replace(&city, b"not a database");
    copy(&dir, "asn.mmdb", ASN);
    let error = geoip.reload_if_changed().unwrap_err();
    assert!(error.to_string().contains("city.mmdb"), "{error}");
    assert_eq!(geoip.lookup(ip("1.0.0.1")).asn, Some(15169));
    assert_eq!(
        geoip.lookup(ip("81.2.69.142")).city.as_deref(),
        Some("London")
    );
}

#[test]
fn lookups_go_on_while_a_file_is_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let path = copy(&dir, "city.mmdb", CITY);
    let geoip = GeoIp::open(Some(path), None).unwrap();

    thread::scope(|scope| {
        let readers: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    for _ in 0..1000 {
                        let city = geoip.lookup(ip("81.2.69.142")).city;
                        assert!(matches!(city.as_deref(), Some("London") | None));
                    }
                })
            })
            .collect();
        for fixture_name in [ASN, CITY, ASN] {
            copy(&dir, "city.mmdb", fixture_name);
            assert!(geoip.reload_if_changed().unwrap());
        }
        for reader in readers {
            reader.join().unwrap();
        }
    });
}
