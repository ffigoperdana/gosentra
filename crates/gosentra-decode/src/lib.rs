//! Turns log lines into structured fields. Apart from reading the GeoIP
//! databases this is pure computation.

mod bunkerweb;
mod client_ip;
mod event;
mod geoip;
mod http;
mod json;
mod laravel;
mod nginx_error;
mod source;
mod syslog;

use std::str::FromStr;

use thiserror::Error;

pub use client_ip::{ClientIp, TrustedProxies};
pub use event::{Decoded, Event};
pub use geoip::{Geo, GeoIp, GeoIpError};
pub use source::SourceMap;

/// How to read the lines of a log file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoder {
    NginxAccess,
    NginxError,
    BunkerwebAccess,
    BunkerwebError,
    Laravel,
    Auth,
    Syslog,
    Json,
    Raw,
}

impl Decoder {
    /// Reads one line, without its line ending.
    pub fn decode(self, line: &str) -> Decoded {
        let (mut source, kind) = self.labels();
        let fields = match self {
            Self::NginxAccess => access(line, http::decode),
            Self::BunkerwebAccess => access(line, bunkerweb::decode),
            Self::Json => json::decode(line),
            Self::NginxError | Self::BunkerwebError => nginx_error::decode(line),
            Self::Laravel => laravel::decode(line),
            Self::Auth | Self::Syslog => syslog::decode(line),
            Self::Raw => Some(Event::default()),
        };
        // The journal holds the logins too.
        if self == Self::Syslog && fields.as_ref().is_some_and(syslog::is_auth) {
            source = "auth";
        }
        Decoded {
            parsed: fields.is_some(),
            event: Event {
                source,
                kind,
                ..fields.unwrap_or_default()
            },
        }
    }

    /// The name that selects this decoder in the configuration.
    pub fn name(self) -> &'static str {
        match self {
            Self::NginxAccess => "nginx-access",
            Self::NginxError => "nginx-error",
            Self::BunkerwebAccess => "bunkerweb-access",
            Self::BunkerwebError => "bunkerweb-error",
            Self::Laravel => "laravel",
            Self::Auth => "auth",
            Self::Syslog => "syslog",
            Self::Json => "json",
            Self::Raw => "raw",
        }
    }

    /// `Event::source` and `Event::kind`.
    fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::NginxAccess => ("nginx", "access"),
            Self::NginxError => ("nginx", "error"),
            Self::BunkerwebAccess => ("bunkerweb", "access"),
            Self::BunkerwebError => ("bunkerweb", "error"),
            Self::Laravel => ("laravel", "app"),
            Self::Auth => ("auth", "syslog"),
            Self::Syslog => ("raw", "syslog"),
            Self::Json => ("json", "log"),
            Self::Raw => ("raw", "log"),
        }
    }
}

/// Reads an access log that holds either JSON or lines for `decode_text`.
fn access(line: &str, decode_text: fn(&str) -> Option<Event>) -> Option<Event> {
    // BunkerWeb's text lines start with the requested host, which older nginx
    // versions let a client start with a brace.
    if line.starts_with('{')
        && let Some(event) = json::decode(line)
    {
        return Some(Event {
            message: None,
            ..event
        });
    }
    decode_text(line)
}

/// The text is not the name of a decoder.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("unknown decoder {0:?}")]
pub struct UnknownDecoder(String);

impl FromStr for Decoder {
    type Err = UnknownDecoder;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Ok(match name {
            "nginx-access" => Self::NginxAccess,
            "nginx-error" => Self::NginxError,
            "bunkerweb-access" => Self::BunkerwebAccess,
            "bunkerweb-error" => Self::BunkerwebError,
            "laravel" => Self::Laravel,
            "auth" => Self::Auth,
            "syslog" => Self::Syslog,
            "json" => Self::Json,
            "raw" => Self::Raw,
            _ => return Err(UnknownDecoder(name.to_owned())),
        })
    }
}

#[cfg(test)]
mod tests {
    use time::UtcOffset;
    use time::macros::datetime;

    use super::*;

    /// A line for every decoder that reads times, with this one.
    fn lines_at(rfc3339: &str, time_local: &str) -> [(Decoder, String); 7] {
        let access = format!(r#"203.0.113.7 - - [{time_local}] "GET / HTTP/1.1" 200 5 "-" "-""#);
        let json = format!(r#"{{"time":"{rfc3339}","status":200}}"#);
        let syslog = format!("{rfc3339} web01 kernel: x");
        [
            (Decoder::NginxAccess, access.clone()),
            (Decoder::NginxAccess, json.clone()),
            (Decoder::BunkerwebAccess, access),
            (Decoder::Json, json),
            (Decoder::Laravel, format!("[{rfc3339}] local.INFO: x")),
            (Decoder::Auth, syslog.clone()),
            (Decoder::Syslog, syslog),
        ]
    }

    #[test]
    fn times_are_in_utc() {
        for (decoder, line) in lines_at("2026-12-29T10:00:00+07:00", "29/Dec/2026:10:00:00 +0700") {
            let time = decoder.decode(&line).event.time.unwrap();
            assert_eq!(time, datetime!(2026-12-29 03:00 UTC), "{line}");
            assert_eq!(time.offset(), UtcOffset::UTC, "{line}");
        }
    }

    /// Converting them later would panic.
    #[test]
    fn times_that_do_not_exist_in_utc_stay_empty() {
        for (decoder, line) in lines_at("9999-12-31T23:59:59-23:59", "31/Dec/9999:23:59:59 -2359") {
            let decoded = decoder.decode(&line);
            assert!(decoded.parsed, "{line}");
            assert_eq!(decoded.event.time, None, "{line}");
        }
    }

    const ALL: [(&str, Decoder, &str, &str); 9] = [
        ("nginx-access", Decoder::NginxAccess, "nginx", "access"),
        ("nginx-error", Decoder::NginxError, "nginx", "error"),
        (
            "bunkerweb-access",
            Decoder::BunkerwebAccess,
            "bunkerweb",
            "access",
        ),
        (
            "bunkerweb-error",
            Decoder::BunkerwebError,
            "bunkerweb",
            "error",
        ),
        ("laravel", Decoder::Laravel, "laravel", "app"),
        ("auth", Decoder::Auth, "auth", "syslog"),
        ("syslog", Decoder::Syslog, "raw", "syslog"),
        ("json", Decoder::Json, "json", "log"),
        ("raw", Decoder::Raw, "raw", "log"),
    ];

    #[test]
    fn names_select_decoders() {
        for (name, decoder, _, _) in ALL {
            assert_eq!(name.parse(), Ok(decoder));
            assert_eq!(decoder.name(), name);
        }
        for name in ["", "nginx", "Raw", " raw"] {
            assert_eq!(
                name.parse::<Decoder>(),
                Err(UnknownDecoder(name.to_owned()))
            );
        }
    }

    #[test]
    fn unreadable_lines_keep_source_and_kind() {
        for (name, decoder, source, kind) in ALL {
            let expected = Decoded {
                event: Event {
                    source,
                    kind,
                    ..Event::default()
                },
                // There is nothing to read in a raw line.
                parsed: decoder == Decoder::Raw,
            };
            assert_eq!(decoder.decode("hello world"), expected, "{name}");
            assert_eq!(decoder.decode(""), expected, "{name}");
        }
    }
}
