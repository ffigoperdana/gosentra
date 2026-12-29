//! One log line as VictoriaLogs stores it.
//!
//! VictoriaLogs answers 200 but discards a row that is not JSON, that is longer
//! than 262,144 bytes or whose time is outside its retention. Such a row would be
//! lost without being counted, so none is ever built here, whatever the line and
//! its fields hold.

use gosentra_decode::{ClientIp, Event, Geo};
use serde_json::{Map, Value};
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;
use time::{Duration, OffsetDateTime, UtcOffset};

/// How far the time in a line may be from when the line came in. Lines are late
/// if their agent was offline, and VictoriaLogs keeps 8 days or more.
const MAX_AGE: Duration = Duration::days(7);
const MAX_AHEAD: Duration = Duration::minutes(5);
/// From this difference on, a row holds both times.
const LATE: Duration = Duration::minutes(1);

/// RFC 3339 in UTC, with milliseconds.
const TIME: &[BorrowedFormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z");

/// The largest row, which leaves a margin to the limit of VictoriaLogs.
const MAX_ROW: usize = 250_000;

/// How many bytes of text are kept.
#[derive(Clone, Copy)]
struct TextLimits {
    message: usize,
    /// For each other field.
    field: usize,
}

const NORMAL: TextLimits = TextLimits {
    message: 32 << 10,
    field: 4 << 10,
};
/// For a row that gets too large nevertheless, because a control character takes
/// six bytes in JSON. No row within these limits comes near [`MAX_ROW`].
const TIGHT: TextLimits = TextLimits {
    message: 4 << 10,
    field: 512,
};

/// When the event happened: what the line says, or else when it came in. A time
/// that is too far off comes from a wrong clock or was made up.
pub fn event_time(logged: Option<OffsetDateTime>, received_at: OffsetDateTime) -> OffsetDateTime {
    logged
        .filter(|&logged| logged >= received_at - MAX_AGE && logged <= received_at + MAX_AHEAD)
        .unwrap_or(received_at)
}

/// Builds the row for the line `text`, a JSON object without a line ending.
/// `event` is what has been read from the line.
#[expect(clippy::too_many_arguments, reason = "each is one part of the row")]
pub fn build_row(
    agent_id: &str,
    agent_name: &str,
    location: &str,
    text: &str,
    received_at: OffsetDateTime,
    event: &Event,
    client: Option<ClientIp>,
    geo: &Geo,
) -> Vec<u8> {
    let time = event_time(event.time, received_at);
    let src_ip = client.map(|client| client.ip.to_canonical());
    let peer_ip = event.peer_ip.map(|peer| peer.to_canonical());
    let is_late = (received_at - time).abs() > LATE;
    let build = |limits: TextLimits| {
        let mut row = Fields::default();
        let mut field = |name, text: Option<&str>| row.text(name, text, limits.field);
        field("agent_id", Some(agent_id));
        field("agent_name", Some(agent_name));
        field("source", Some(event.source));
        field("type", Some(event.kind));
        field("location", Some(location));
        field("method", event.method.as_deref());
        field("url", event.url.as_deref());
        field("referer", event.referer.as_deref());
        field("user_agent", event.user_agent.as_deref());
        field("host", event.host.as_deref());
        field("user", event.user.as_deref());
        field("program", event.program.as_deref());
        field("level", event.level.as_deref());
        field("geo.country", geo.country.as_deref());
        field("geo.city", geo.city.as_deref());
        field("geo.as_org", geo.as_org.as_deref());
        row.text("_msg", Some(text), limits.message);

        row.value("_time", Some(rfc3339(time)));
        row.value("received_at", is_late.then(|| rfc3339(received_at)));
        row.value("src_ip", src_ip.map(|ip| ip.to_string()));
        let peer_ip = peer_ip.filter(|_| peer_ip != src_ip);
        row.value("peer_ip", peer_ip.map(|ip| ip.to_string()));
        row.value("status_code", event.status_code);
        row.value("bytes", event.bytes);
        row.value("geo.asn", geo.asn);
        row.value("geo.lat", geo.lat.filter(|degrees| degrees.is_finite()));
        row.value("geo.lon", geo.lon.filter(|degrees| degrees.is_finite()));
        row.value("truncated", row.truncated.then_some(true));
        Value::Object(row.fields).to_string().into_bytes()
    };
    let row = build(NORMAL);
    if row.len() <= MAX_ROW {
        row
    } else {
        build(TIGHT)
    }
}

/// The fields of a row. Those without a value are left out.
#[derive(Default)]
struct Fields {
    fields: Map<String, Value>,
    /// Whether any text was longer than its limit.
    truncated: bool,
}

impl Fields {
    fn text(&mut self, name: &str, text: Option<&str>, limit: usize) {
        let Some(text) = text.filter(|text| !text.is_empty()) else {
            return;
        };
        let kept = &text[..text.floor_char_boundary(limit)];
        self.truncated |= kept.len() < text.len();
        self.value(name, Some(kept));
    }

    fn value(&mut self, name: &str, value: Option<impl Into<Value>>) {
        if let Some(value) = value {
            self.fields.insert(name.to_owned(), value.into());
        }
    }
}

fn rfc3339(time: OffsetDateTime) -> String {
    let time = time.to_offset(UtcOffset::UTC);
    time.format(TIME).expect("a time has all of these parts")
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use gosentra_decode::Decoder;
    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;
    use serde_json::json;
    use time::format_description::well_known::Rfc3339;
    use time::macros::datetime;

    use super::*;

    const RECEIVED_AT: OffsetDateTime = datetime!(2026-12-30 03:00:01.250 UTC);

    /// The row for a line of `web01` with these fields and nothing else.
    fn row(text: &str, event: &Event) -> Value {
        let row = build_row(
            "001",
            "web01",
            "/var/log/a.log",
            text,
            RECEIVED_AT,
            event,
            None,
            &Geo::default(),
        );
        serde_json::from_slice(&row).unwrap()
    }

    fn event() -> Event {
        Decoder::Raw.decode("").event
    }

    #[test]
    fn event_time_uses_plausible_log_time() {
        let now = RECEIVED_AT;
        for plausible in [
            now - Duration::days(6),
            now - Duration::days(7),
            now,
            now + Duration::minutes(4),
            now + Duration::minutes(5),
        ] {
            assert_eq!(event_time(Some(plausible), now), plausible);
        }
        for implausible in [
            Some(now - Duration::days(8)),
            Some(now - Duration::days(7) - Duration::SECOND),
            Some(now + Duration::minutes(6)),
            Some(now + Duration::minutes(5) + Duration::SECOND),
            Some(datetime!(0001-01-01 00:00 UTC)),
            Some(datetime!(9999-12-31 23:59:59 UTC)),
            None,
        ] {
            assert_eq!(event_time(implausible, now), now, "{implausible:?}");
        }
    }

    #[test]
    fn row_has_expected_fields() {
        let line = "192.0.2.10 - alice [30/Dec/2026:10:00:00 +0700] \
                    \"GET /x?a=1 HTTP/1.1\" 404 153 \"https://www.example.internal/\" \"curl/8\"";
        let decoded = Decoder::NginxAccess.decode(line);
        assert!(decoded.parsed);
        let event = Event {
            // What this log format does not hold.
            host: Some("app.example.internal".to_owned()),
            program: Some("nginx".to_owned()),
            level: Some("info".to_owned()),
            ..decoded.event
        };
        let client = ClientIp {
            ip: [203, 0, 113, 7].into(),
            is_proxy: false,
        };
        let geo = Geo {
            country: Some("GB".to_owned()),
            city: Some("London".to_owned()),
            asn: Some(64_500),
            as_org: Some("Example".to_owned()),
            lat: Some(51.5),
            lon: Some(-0.25),
        };
        let row = build_row(
            "001",
            "web01",
            "/var/log/nginx/access.log",
            line,
            RECEIVED_AT,
            &event,
            Some(client),
            &geo,
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&row).unwrap(),
            json!({
                "_time": "2026-12-30T03:00:00.000Z",
                "_msg": line,
                "agent_id": "001",
                "agent_name": "web01",
                "source": "nginx",
                "type": "access",
                "location": "/var/log/nginx/access.log",
                "src_ip": "203.0.113.7",
                "peer_ip": "192.0.2.10",
                "method": "GET",
                "url": "/x?a=1",
                "status_code": 404,
                "bytes": 153,
                "referer": "https://www.example.internal/",
                "user_agent": "curl/8",
                "host": "app.example.internal",
                "user": "alice",
                "program": "nginx",
                "level": "info",
                "geo.country": "GB",
                "geo.city": "London",
                "geo.asn": 64_500,
                "geo.as_org": "Example",
                "geo.lat": 51.5,
                "geo.lon": -0.25,
            })
        );
    }

    #[test]
    fn row_leaves_out_what_is_not_known() {
        let event = Event {
            user: Some(String::new()),
            ..event()
        };
        assert_eq!(
            row("hello", &event),
            json!({
                "_time": "2026-12-30T03:00:01.250Z",
                "_msg": "hello",
                "agent_id": "001",
                "agent_name": "web01",
                "source": "raw",
                "type": "log",
                "location": "/var/log/a.log",
            })
        );
    }

    /// The decoders shorten the message, which is why the line is stored.
    #[test]
    fn the_whole_line_is_the_message() {
        let line = "[2026-12-30T03:00:00+00:00] production.ERROR: boom\n[stacktrace]\n#0 /srv/a";
        let decoded = Decoder::Laravel.decode(line);
        assert_eq!(decoded.event.message.as_deref(), Some("boom"));
        assert_eq!(row(line, &decoded.event)["_msg"], line);
    }

    #[test]
    fn peer_is_only_stored_if_it_is_not_the_source() {
        for (peer, stored) in [
            ("203.0.113.7", None),
            ("::ffff:203.0.113.7", None),
            ("::ffff:192.0.2.10", Some("192.0.2.10")),
        ] {
            let event = Event {
                peer_ip: Some(peer.parse().unwrap()),
                ..event()
            };
            let client = ClientIp {
                ip: [203, 0, 113, 7].into(),
                is_proxy: false,
            };
            let geo = Geo::default();
            let row = build_row("1", "a", "", "x", RECEIVED_AT, &event, Some(client), &geo);
            let row: Value = serde_json::from_slice(&row).unwrap();
            assert_eq!(row["src_ip"], "203.0.113.7");
            assert_eq!(row.get("peer_ip").and_then(Value::as_str), stored);
        }
    }

    #[test]
    fn late_line_keeps_both_times() {
        let at = |time| Event {
            time: Some(time),
            ..event()
        };
        let late = row("x", &at(RECEIVED_AT - Duration::hours(2)));
        assert_eq!(late["_time"], "2026-12-30T01:00:01.250Z");
        assert_eq!(late["received_at"], "2026-12-30T03:00:01.250Z");
        let ahead = row("x", &at(RECEIVED_AT + Duration::minutes(2)));
        assert_eq!(ahead["received_at"], "2026-12-30T03:00:01.250Z");

        for almost_now in [
            RECEIVED_AT - Duration::minutes(1),
            RECEIVED_AT + Duration::minutes(1),
            // Replaced, so both are the same.
            RECEIVED_AT - Duration::days(30),
        ] {
            assert_eq!(row("x", &at(almost_now)).get("received_at"), None);
        }
    }

    #[test]
    fn long_text_is_cut_between_characters() {
        // Two bytes each, after a single one.
        let text = format!("a{}", "é".repeat(40_000));
        let event = Event {
            url: Some(text.clone()),
            method: Some("GET".to_owned()),
            ..event()
        };
        let cut = row(&text, &event);
        assert_eq!(cut["_msg"], text[..32_767]);
        assert_eq!(cut["url"], text[..4095]);
        assert_eq!(cut["method"], "GET");
        assert_eq!(cut["truncated"], true);

        let whole = "b".repeat(32_768);
        assert_eq!(row(&whole, &self::event()).get("truncated"), None);
    }

    #[test]
    fn row_never_exceeds_the_line_limit() {
        let flood = "\0".repeat(65_408);
        let long = "\u{1}".repeat(60_000);
        let event = Event {
            url: Some(long.clone()),
            user_agent: Some(long.clone()),
            referer: Some(long.clone()),
            host: Some(long.clone()),
            user: Some(long.clone()),
            method: Some(long.clone()),
            program: Some(long.clone()),
            level: Some(long),
            ..event()
        };
        let row = row(&flood, &event);
        assert!(row.to_string().len() < 262_144);
        assert_eq!(row["_msg"], flood[..4096]);
        assert_eq!(row["url"].as_str().unwrap().len(), 512);
        assert_eq!(row["truncated"], true);
    }

    /// Any text, a flood of one character, or bytes that are not UTF-8.
    fn text() -> impl Strategy<Value = String> {
        let costly =
            prop::sample::select(vec!['\0', '\n', '\u{1f}', '"', '\\', '\u{7f}', '\u{2028}']);
        prop_oneof![
            any::<String>(),
            (prop_oneof![costly, any::<char>()], 0..70_000usize)
                .prop_map(|(c, bytes)| c.to_string().repeat(bytes / c.len_utf8())),
            vec(any::<u8>(), 0..5000).prop_map(|b| String::from_utf8_lossy(&b).into_owned()),
        ]
    }

    fn event_with(
        time: Option<OffsetDateTime>,
        peer: Option<IpAddr>,
    ) -> impl Strategy<Value = Event> {
        vec(option::of(text()), 8).prop_map(move |mut texts| {
            let mut next = || texts.pop().flatten();
            Event {
                time,
                peer_ip: peer,
                method: next(),
                url: next(),
                referer: next(),
                user_agent: next(),
                host: next(),
                user: next(),
                program: next(),
                level: next(),
                ..event()
            }
        })
    }

    /// Any time that exists, or one around `RECEIVED_AT`.
    fn time() -> impl Strategy<Value = OffsetDateTime> {
        let far = -377_705_116_800..=253_402_300_799_i64;
        let near = -9 * 86_400..=86_400_i64;
        prop_oneof![
            far.prop_map(|seconds| OffsetDateTime::from_unix_timestamp(seconds).unwrap()),
            near.prop_map(|seconds| RECEIVED_AT + Duration::seconds(seconds)),
        ]
    }

    fn events() -> impl Strategy<Value = Event> {
        (option::of(time()), any::<Option<IpAddr>>())
            .prop_flat_map(|(time, peer)| event_with(time, peer))
    }

    proptest! {
        #[test]
        fn victorialogs_never_discards_a_row(
            line in text(),
            location in text(),
            event in events(),
            client in option::of((any::<IpAddr>(), any::<bool>())),
            geo_text in vec(option::of(text()), 3),
            degrees in vec(option::of(any::<f64>()), 2),
        ) {
            prop_assume!(!line.is_empty());
            let client = client.map(|(ip, is_proxy)| ClientIp { ip, is_proxy });
            let geo = Geo {
                country: geo_text[0].clone(),
                city: geo_text[1].clone(),
                as_org: geo_text[2].clone(),
                asn: Some(u32::MAX),
                lat: degrees[0],
                lon: degrees[1],
            };
            let name = "a".repeat(128);
            let row = build_row("001", &name, &location, &line, RECEIVED_AT, &event, client, &geo);

            prop_assert!(row.len() < 262_144, "{} bytes", row.len());
            prop_assert!(!row.contains(&b'\n'));
            let fields: Map<String, Value> = serde_json::from_slice(&row).unwrap();
            let time = OffsetDateTime::parse(fields["_time"].as_str().unwrap(), &Rfc3339).unwrap();
            prop_assert!(time >= RECEIVED_AT - Duration::days(7));
            prop_assert!(time <= RECEIVED_AT + Duration::minutes(5));
            for (name, value) in &fields {
                prop_assert!(!value.is_null() && value != "", "{name} is {value}");
            }
            for name in ["_msg", "agent_name", "source", "type"] {
                prop_assert!(fields.contains_key(name), "no {name}");
            }
            let is_cut = fields["_msg"] != line.as_str();
            prop_assert!(!is_cut || fields.contains_key("truncated"));
        }
    }
}
