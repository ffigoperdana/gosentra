//! JSON log lines: one object per line, with the names that loggers commonly use.

use std::net::IpAddr;

use serde_json::{Map, Value};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::{Event, http};

/// Reads the fields by their known names, the preferred name first.
///
/// The first name that holds text decides: if that is not a valid address or
/// time, the field stays empty instead of taking its value from another name.
pub(crate) fn decode(line: &str) -> Option<Event> {
    let object: Map<String, Value> = serde_json::from_str(line).ok()?;
    let text = |names: &[&str]| first(&object, names, as_text);
    let owned = |names: &[&str]| text(names).map(str::to_owned);
    let number = |names: &[&str]| first(&object, names, as_number);

    Some(Event {
        time: text(&["time", "timestamp", "@timestamp", "datetime"])
            .and_then(|time| OffsetDateTime::parse(time, &Rfc3339).ok()),
        peer_ip: text(&["remote_addr", "client_ip", "src_ip", "ip"]).and_then(|ip| ip.parse().ok()),
        forwarded_for: text(&["x_forwarded_for", "http_x_forwarded_for"])
            .and_then(http::address_list),
        cf_connecting_ip: owned(&["cf_connecting_ip", "http_cf_connecting_ip"])
            .filter(|ip| ip.parse::<IpAddr>().is_ok()),
        method: owned(&["method", "request_method"]),
        url: owned(&["url", "uri", "request_uri", "path"]),
        status_code: number(&["status", "status_code"]).and_then(http::status_code),
        bytes: number(&["bytes", "body_bytes_sent", "size"]),
        referer: owned(&["referer", "http_referer"]),
        user_agent: owned(&["user_agent", "http_user_agent"]),
        host: owned(&["host", "http_host"]),
        user: owned(&["user", "remote_user"]),
        level: owned(&["level", "severity", "level_name"]),
        message: owned(&["message", "msg"]),
        ..Event::default()
    })
}

/// The value of the first of `names` that `read` can use.
fn first<'a, T>(
    object: &'a Map<String, Value>,
    names: &[&str],
    read: impl Fn(&'a Value) -> Option<T>,
) -> Option<T> {
    names
        .iter()
        .find_map(|name| object.get(*name).and_then(&read))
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

    use crate::{Decoder, Event};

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
