//! JSON log lines: one object per line, with the names that loggers commonly use.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;
use std::net::IpAddr;

use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::Value;
use serde_json::value::RawValue;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::{Event, event, http};

// The names of each field, the preferred one first.
const TIME: &[&str] = &["time", "timestamp", "@timestamp", "datetime"];
const PEER_IP: &[&str] = &["remote_addr", "client_ip", "src_ip", "ip"];
const FORWARDED_FOR: &[&str] = &["x_forwarded_for", "http_x_forwarded_for"];
const CF_CONNECTING_IP: &[&str] = &["cf_connecting_ip", "http_cf_connecting_ip"];
const METHOD: &[&str] = &["method", "request_method"];
const URL: &[&str] = &["url", "uri", "request_uri", "path"];
const STATUS_CODE: &[&str] = &["status", "status_code"];
const BYTES: &[&str] = &["bytes", "body_bytes_sent", "size"];
const REFERER: &[&str] = &["referer", "http_referer"];
const USER_AGENT: &[&str] = &["user_agent", "http_user_agent"];
const HOST: &[&str] = &["host", "http_host"];
const USER: &[&str] = &["user", "remote_user"];
const LEVEL: &[&str] = &["level", "severity", "level_name"];
const MESSAGE: &[&str] = &["message", "msg"];

/// All names that are read; the values of others are skipped.
const KNOWN: [&[&str]; 14] = [
    TIME,
    PEER_IP,
    FORWARDED_FOR,
    CF_CONNECTING_IP,
    METHOD,
    URL,
    STATUS_CODE,
    BYTES,
    REFERER,
    USER_AGENT,
    HOST,
    USER,
    LEVEL,
    MESSAGE,
];

/// Reads the fields by their known names.
///
/// The first name that holds text decides: if that is not a valid address or
/// time, the field stays empty instead of taking its value from another name.
pub(crate) fn decode(line: &str) -> Option<Event> {
    let object: Object = serde_json::from_str(line).ok()?;
    let text = |names| object.first(names, as_text);
    let owned = |names| text(names).map(str::to_owned);
    let number = |names| object.first(names, as_number);

    Some(Event {
        time: text(TIME)
            .and_then(|time| OffsetDateTime::parse(time, &Rfc3339).ok())
            .and_then(event::in_utc),
        peer_ip: text(PEER_IP).and_then(|ip| ip.parse().ok()),
        forwarded_for: text(FORWARDED_FOR).and_then(http::trailing_addresses),
        cf_connecting_ip: owned(CF_CONNECTING_IP).filter(|ip| ip.parse::<IpAddr>().is_ok()),
        method: owned(METHOD),
        url: owned(URL),
        status_code: number(STATUS_CODE).and_then(http::status_code),
        bytes: number(BYTES),
        referer: owned(REFERER),
        user_agent: owned(USER_AGENT),
        host: owned(HOST),
        user: owned(USER),
        level: owned(LEVEL),
        message: owned(MESSAGE),
        ..Event::default()
    })
}

/// The values of the known names in a JSON object. A name has `None` if its
/// value is unreadable, or if it appears again with another value, because
/// nothing tells which one is true.
struct Object(BTreeMap<&'static str, Option<Value>>);

impl Object {
    /// The value of the first of `names` that `read` can use. There is none if
    /// any of the names has `None`.
    fn first<'a, T>(&'a self, names: &[&str], read: impl Fn(&'a Value) -> Option<T>) -> Option<T> {
        let mut found = None;
        for value in names.iter().filter_map(|name| self.0.get(*name)) {
            let value = value.as_ref()?;
            found = found.or_else(|| read(value));
        }
        found
    }
}

impl<'de> Deserialize<'de> for Object {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(ObjectVisitor)
    }
}

struct ObjectVisitor;

impl<'de> Visitor<'de> for ObjectVisitor {
    type Value = Object;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Object, A::Error> {
        let mut values = BTreeMap::new();
        while let Some(name) = map.next_key::<String>()? {
            let Some(name) = known_name(&name) else {
                map.next_value::<IgnoredAny>()?;
                continue;
            };
            let value = readable(map.next_value()?);
            match values.entry(name) {
                Entry::Vacant(entry) => {
                    entry.insert(value);
                }
                Entry::Occupied(mut entry) => {
                    if *entry.get() != value {
                        entry.insert(None);
                    }
                }
            }
        }
        Ok(Object(values))
    }
}

/// Reads a value on its own, so that one that serde_json cannot represent, such
/// as half a surrogate pair, does not cost the whole line.
fn readable(raw: &RawValue) -> Option<Value> {
    serde_json::from_str(raw.get()).ok()
}

fn known_name(name: &str) -> Option<&'static str> {
    KNOWN
        .into_iter()
        .flatten()
        .copied()
        .find(|known| *known == name)
}

/// Text that says something: loggers write `-` or nothing for a missing value.
fn as_text(value: &Value) -> Option<&str> {
    value.as_str().filter(|text| !matches!(*text, "" | "-"))
}

/// A number, or text that holds one.
fn as_number(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(http::number))
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use crate::{Decoded, Decoder, Event};

    /// Decodes a line that must be a JSON object.
    fn decode(line: &str) -> Event {
        let decoded = Decoder::Json.decode(line);
        assert!(decoded.parsed, "{line}");
        decoded.event
    }

    #[test]
    fn access_logs_in_json_keep_their_source() {
        let line = r#"{"time":"2026-12-29T10:00:00+07:00","remote_addr":"192.0.2.10","x_forwarded_for":"198.51.100.9, 192.0.2.1","cf_connecting_ip":"198.51.100.9","host":"app.example.internal","user":"ops","method":"GET","url":"/?q=\"x\"","status":"404","bytes":"153","referer":"https://app.example.internal/","user_agent":"curl/8","request_time":"0.003"}"#;
        let expected = Event {
            source: "nginx",
            kind: "access",
            time: Some(datetime!(2026-12-29 03:00 UTC)),
            peer_ip: Some([192, 0, 2, 10].into()),
            forwarded_for: Some("198.51.100.9, 192.0.2.1".to_owned()),
            cf_connecting_ip: Some("198.51.100.9".to_owned()),
            method: Some("GET".to_owned()),
            url: Some("/?q=\"x\"".to_owned()),
            status_code: Some(404),
            bytes: Some(153),
            referer: Some("https://app.example.internal/".to_owned()),
            user_agent: Some("curl/8".to_owned()),
            host: Some("app.example.internal".to_owned()),
            user: Some("ops".to_owned()),
            ..Event::default()
        };
        let decoded = Decoder::NginxAccess.decode(line);
        assert!(decoded.parsed);
        assert_eq!(decoded.event, expected);

        let decoded = Decoder::BunkerwebAccess.decode(line);
        assert!(decoded.parsed);
        assert_eq!(
            decoded.event,
            Event {
                source: "bunkerweb",
                ..expected.clone()
            }
        );

        assert_eq!(
            decode(line),
            Event {
                source: "json",
                kind: "log",
                ..expected
            }
        );
    }

    #[test]
    fn numbers_may_be_text() {
        for (line, status_code, bytes) in [
            (r#"{"status":404,"bytes":153}"#, Some(404), Some(153)),
            (r#"{"status":"404","bytes":"153"}"#, Some(404), Some(153)),
            (r#"{"status":"000","bytes":""}"#, None, None),
            (r#"{"status":4040,"bytes":-1}"#, None, None),
            (r#"{"status":"4040","bytes":"+1"}"#, None, None),
            (r#"{"status":99,"bytes":1.5}"#, None, None),
            (r#"{"status":70000,"bytes":null}"#, None, None),
            (r#"{"status":true,"bytes":[1]}"#, None, None),
        ] {
            let event = decode(line);
            assert_eq!(
                (event.status_code, event.bytes),
                (status_code, bytes),
                "{line}"
            );
        }
    }

    #[test]
    fn earlier_names_win() {
        let event = decode(
            r#"{"ip":"192.0.2.4","src_ip":"192.0.2.3","client_ip":"192.0.2.2","remote_addr":"192.0.2.1",
                "http_x_forwarded_for":"192.0.2.6","x_forwarded_for":"192.0.2.5",
                "http_cf_connecting_ip":"192.0.2.8","cf_connecting_ip":"192.0.2.7",
                "request_method":"PUT","method":"GET",
                "path":"/4","request_uri":"/3","uri":"/2","url":"/1",
                "status_code":500,"status":200,"size":3,"body_bytes_sent":2,"bytes":1,
                "http_host":"b.example.internal","host":"a.example.internal",
                "remote_user":"b","user":"a","http_referer":"b","referer":"a",
                "http_user_agent":"b","user_agent":"a",
                "level_name":"c","severity":"b","level":"a","msg":"b","message":"a",
                "datetime":"2026-12-04T00:00:00Z","@timestamp":"2026-12-03T00:00:00Z",
                "timestamp":"2026-12-02T00:00:00Z","time":"2026-12-01T00:00:00Z"}"#,
        );
        let text = |text: &str| Some(text.to_owned());
        assert_eq!(
            event,
            Event {
                source: "json",
                kind: "log",
                time: Some(datetime!(2026-12-01 00:00 UTC)),
                peer_ip: Some([192, 0, 2, 1].into()),
                forwarded_for: text("192.0.2.5"),
                cf_connecting_ip: text("192.0.2.7"),
                method: text("GET"),
                url: text("/1"),
                status_code: Some(200),
                bytes: Some(1),
                referer: text("a"),
                user_agent: text("a"),
                host: text("a.example.internal"),
                user: text("a"),
                program: None,
                level: text("a"),
                message: text("a"),
            }
        );
    }

    #[test]
    fn later_names_are_read_too() {
        for (name, value) in [
            ("client_ip", "192.0.2.1"),
            ("src_ip", "192.0.2.1"),
            ("ip", "192.0.2.1"),
        ] {
            let event = decode(&format!(r#"{{"{name}":"{value}"}}"#));
            assert_eq!(event.peer_ip, Some([192, 0, 2, 1].into()), "{name}");
        }
        for name in ["timestamp", "@timestamp", "datetime"] {
            let event = decode(&format!(r#"{{"{name}":"2026-12-29T03:00:00.5Z"}}"#));
            assert_eq!(event.time, Some(datetime!(2026-12-29 03:00:00.5 UTC)));
        }
        let event = decode(
            r#"{"http_x_forwarded_for":"192.0.2.5","http_cf_connecting_ip":"192.0.2.7",
                "request_method":"PUT","path":"/4","status_code":500,"size":3,"http_host":"b",
                "remote_user":"c","http_referer":"d","http_user_agent":"e","level_name":"f","msg":"g"}"#,
        );
        let text = |text: &str| Some(text.to_owned());
        assert_eq!(
            event,
            Event {
                source: "json",
                kind: "log",
                forwarded_for: text("192.0.2.5"),
                cf_connecting_ip: text("192.0.2.7"),
                method: text("PUT"),
                url: text("/4"),
                status_code: Some(500),
                bytes: Some(3),
                host: text("b"),
                user: text("c"),
                referer: text("d"),
                user_agent: text("e"),
                level: text("f"),
                message: text("g"),
                ..Event::default()
            }
        );
        assert_eq!(decode(r#"{"uri":"/2"}"#).url.as_deref(), Some("/2"));
        assert_eq!(decode(r#"{"request_uri":"/3"}"#).url.as_deref(), Some("/3"));
        assert_eq!(decode(r#"{"body_bytes_sent":2}"#).bytes, Some(2));
        assert_eq!(decode(r#"{"severity":"b"}"#).level.as_deref(), Some("b"));
    }

    #[test]
    fn skips_names_without_a_usable_value() {
        // Laravel's JSON logs number the level and name it separately.
        let event = decode(r#"{"level":400,"level_name":"ERROR","message":"boom"}"#);
        assert_eq!(event.level.as_deref(), Some("ERROR"));

        let event = decode(
            r#"{"status":"success","status_code":200,"time":0.005,"timestamp":"2026-12-29T03:00:00Z",
                "remote_addr":"","client_ip":"-","ip":"192.0.2.1","host":null,"http_host":"a"}"#,
        );
        assert_eq!(event.status_code, Some(200));
        assert_eq!(event.time, Some(datetime!(2026-12-29 03:00 UTC)));
        assert_eq!(event.peer_ip, Some([192, 0, 2, 1].into()));
        assert_eq!(event.host.as_deref(), Some("a"));
    }

    #[test]
    fn addresses_that_do_not_parse_stay_empty() {
        for value in ["unix:", "unknown", "192.0.2.1:80", "192.0.2.1 ", "192.0.2"] {
            let event = decode(&format!(
                r#"{{"remote_addr":"{value}","ip":"192.0.2.66","x_forwarded_for":"192.0.2.1, {value}x","cf_connecting_ip":"{value}"}}"#
            ));
            assert_eq!(event.peer_ip, None, "{value}");
            assert_eq!(event.forwarded_for, None, "{value}");
            assert_eq!(event.cf_connecting_ip, None, "{value}");
        }
        // A client that sends the header twice.
        let event = decode(r#"{"cf_connecting_ip":"192.0.2.1, 192.0.2.2"}"#);
        assert_eq!(event.cf_connecting_ip, None);
    }

    #[test]
    fn forwarded_for_keeps_the_addresses_at_the_right_end() {
        for (logged, kept) in [
            ("x, 203.0.113.7", Some("203.0.113.7")),
            (
                "203.0.113.9, x, 198.51.100.2,192.0.2.1",
                Some("198.51.100.2, 192.0.2.1"),
            ),
            ("192.0.2.1, x", None),
        ] {
            let event = decode(&format!(r#"{{"x_forwarded_for":"{logged}"}}"#));
            assert_eq!(event.forwarded_for.as_deref(), kept, "{logged}");
        }
    }

    #[test]
    fn names_with_two_values_leave_the_field_empty() {
        let line = r#"{"remote_addr":"203.0.113.7","status":404,"time":"2026-12-29T03:00:00Z","url":"/x",
            "remote_addr":"192.0.2.66","status":200,"time":"2020-01-01T00:00:00Z"}"#;
        for decoder in [
            Decoder::Json,
            Decoder::NginxAccess,
            Decoder::BunkerwebAccess,
        ] {
            let Decoded { event, parsed } = decoder.decode(line);
            assert!(parsed);
            assert_eq!(
                (event.peer_ip, event.status_code, event.time),
                (None, None, None)
            );
            assert_eq!(event.url.as_deref(), Some("/x"));
        }
    }

    #[test]
    fn nothing_settles_which_of_two_addresses_is_meant() {
        let peers = [
            r#"{"remote_addr":"203.0.113.7","remote\u005faddr":"192.0.2.66"}"#,
            r#"{"remote_addr":"","remote_addr":"192.0.2.66"}"#,
            r#"{"remote_addr":"192.0.2.66","remote_addr":"203.0.113.7","remote_addr":"192.0.2.66"}"#,
            // Another name for the same field does not settle it.
            r#"{"remote_addr":"203.0.113.7","remote_addr":"","ip":"192.0.2.66"}"#,
            r#"{"remote_addr":"203.0.113.7","ip":"192.0.2.1","ip":"192.0.2.66"}"#,
        ]
        .map(|line| decode(line).peer_ip);
        assert_eq!(peers, [None; 5]);
    }

    #[test]
    fn names_repeated_with_the_same_value_are_read() {
        let event = decode(r#"{"status":404,"ip":"192.0.2.1","status":404,"ip":"192.0.2.1"}"#);
        assert_eq!(event.status_code, Some(404));
        assert_eq!(event.peer_ip, Some([192, 0, 2, 1].into()));
    }

    /// Values that are valid JSON, but that serde_json cannot represent.
    fn unreadable_values() -> [String; 3] {
        let nested = "[".repeat(10_000) + &"]".repeat(10_000);
        [r#""/\ud800""#.to_owned(), "1e999".to_owned(), nested]
    }

    #[test]
    fn odd_values_of_unknown_names_do_not_matter() {
        let read = unreadable_values().map(|value| {
            let line = format!(r#"{{"status":404,"x":{value},"url":"/x"}}"#);
            let event = Decoder::Json.decode(&line).event;
            (event.status_code, event.url)
        });
        assert_eq!(read, [(); 3].map(|()| (Some(404), Some("/x".to_owned()))));
    }

    #[test]
    fn unreadable_values_empty_only_their_field() {
        let read = |status: &str, remote_addr: &str, url: &str| {
            let Decoded { event, parsed } = Decoder::Json.decode(&format!(
                r#"{{"time":"2026-12-29T03:00:00Z","status":{status},"remote_addr":{remote_addr},"url":{url}}}"#
            ));
            (
                parsed && event.time == Some(datetime!(2026-12-29 03:00 UTC)),
                event.status_code,
                event.peer_ip,
                event.url,
            )
        };
        let (ip, path) = (r#""203.0.113.7""#, r#""/x""#);
        let read = unreadable_values().map(|value| {
            [
                read("404", ip, &value),
                read(&value, ip, path),
                read("404", &value, path),
            ]
        });

        let (peer, url) = (Some([203, 0, 113, 7].into()), Some("/x".to_owned()));
        let expected = [
            (true, Some(404), peer, None),
            (true, None, peer, url.clone()),
            (true, Some(404), None, url),
        ];
        assert_eq!(read, [(); 3].map(|()| expected.clone()));
    }

    #[test]
    fn nothing_replaces_an_unreadable_value() {
        for value in unreadable_values() {
            for line in [
                format!(r#"{{"url":{value},"url":{value}}}"#),
                format!(r#"{{"url":{value},"url":"/x"}}"#),
                format!(r#"{{"url":"/x","url":{value}}}"#),
                format!(r#"{{"url":{value},"path":"/x"}}"#),
            ] {
                assert_eq!(decode(&line).url, None);
            }
        }
    }

    #[test]
    fn invalid_json_is_not_read() {
        for line in [
            r#"{"status":404,"url":"\q"}"#,
            r#"{"status":404,"url":NaN}"#,
            r#"{"status":404,"url":}"#,
            "{\"status\":404,\"url\":\"\u{1}\"}",
            r#"{"status":404,"\ud800":1}"#,
        ] {
            assert!(!Decoder::Json.decode(line).parsed, "{line}");
        }
    }

    #[test]
    fn objects_never_pass_for_an_address() {
        // With the feature `raw_value`, which axum enables as well, serde_json
        // reads an object with this key as a `Value` of the text in it.
        let line = r#"{"remote_addr":{"$serde_json::private::RawValue":"\"192.0.2.66\""}}"#;
        assert_eq!(Decoder::Json.decode(line).event.peer_ip, None);
    }

    #[test]
    fn time_needs_a_zone() {
        for time in ["2026-12-29T10:00:00", "2026-12-29 10:00:00", "10:00"] {
            assert_eq!(decode(&format!(r#"{{"time":"{time}"}}"#)).time, None);
        }
    }

    #[test]
    fn only_objects_are_read() {
        for line in [
            "",
            "{",
            "404",
            r#""text""#,
            "null",
            r#"[{"status":404}]"#,
            r#"{"status":404} x"#,
            r#"{"status":404,"url":"/cut"#,
            &r#"{"a":"#.repeat(20_000),
        ] {
            for decoder in [
                Decoder::Json,
                Decoder::NginxAccess,
                Decoder::BunkerwebAccess,
            ] {
                let decoded = decoder.decode(line);
                assert!(!decoded.parsed);
                assert_eq!(decoded.event.status_code, None);
            }
        }
    }

    #[test]
    fn access_logs_have_no_message() {
        let line = r#"{"msg":"x","status":200}"#;
        assert_eq!(decode(line).message.as_deref(), Some("x"));
        let event = Decoder::NginxAccess.decode(line).event;
        assert_eq!((event.message, event.status_code), (None, Some(200)));
    }
}
