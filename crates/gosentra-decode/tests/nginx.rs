//! Lines that nginx 1.30.9 wrote for real requests, in its own formats, in
//! BunkerWeb's and in ours. They show that formats and decoders fit.

use gosentra_decode::{Decoder, Event};
use serde_json::{Map, Value};
use time::macros::datetime;

const LOG_FORMAT: &str = include_str!("../../../deploy/nginx/gosentra-log-format.conf");

/// An ordinary request, logged with `deploy/nginx/gosentra-log-format.conf`.
const GOSENTRA: &str = r#"{"time":"2026-12-29T18:26:50+00:00","remote_addr":"203.0.113.7","x_forwarded_for":"198.51.100.9, 192.0.2.1","cf_connecting_ip":"198.51.100.9","host":"app.example.internal","user":"ops","method":"GET","url":"/wp-login.php?q=\"x\"","status":"404","bytes":"5","referer":"https://app.example.internal/","user_agent":"curl/8","request_time":"0.000"}"#;

fn decode(decoder: Decoder, line: &str) -> Event {
    let decoded = decoder.decode(line);
    assert!(decoded.parsed, "{line}");
    decoded.event
}

#[test]
fn every_format_yields_what_it_holds_of_the_same_request() {
    let text = |text: &str| Some(text.to_owned());
    let gosentra = Event {
        source: "nginx",
        kind: "access",
        time: Some(datetime!(2026-12-29 18:26:50 UTC)),
        peer_ip: Some([203, 0, 113, 7].into()),
        forwarded_for: text("198.51.100.9, 192.0.2.1"),
        cf_connecting_ip: text("198.51.100.9"),
        method: text("GET"),
        url: text("/wp-login.php?q=\"x\""),
        status_code: Some(404),
        bytes: Some(5),
        referer: text("https://app.example.internal/"),
        user_agent: text("curl/8"),
        host: text("app.example.internal"),
        user: text("ops"),
        ..Event::default()
    };
    let main = Event {
        cf_connecting_ip: None,
        host: None,
        ..gosentra.clone()
    };
    let combined = Event {
        forwarded_for: None,
        ..main.clone()
    };
    let bunkerweb = Event {
        source: "bunkerweb",
        host: gosentra.host.clone(),
        ..combined.clone()
    };

    for (decoder, line, expected) in [
        (Decoder::NginxAccess, GOSENTRA, gosentra),
        (
            Decoder::NginxAccess,
            r#"203.0.113.7 - ops [29/Dec/2026:18:26:50 +0000] "GET /wp-login.php?q=\x22x\x22 HTTP/1.1" 404 5 "https://app.example.internal/" "curl/8" "198.51.100.9, 192.0.2.1""#,
            main,
        ),
        (
            Decoder::NginxAccess,
            r#"203.0.113.7 - ops [29/Dec/2026:18:26:50 +0000] "GET /wp-login.php?q=\x22x\x22 HTTP/1.1" 404 5 "https://app.example.internal/" "curl/8""#,
            combined,
        ),
        (
            Decoder::BunkerwebAccess,
            r#"app.example.internal 203.0.113.7 - 8cc7c6d52363b04613536e16117b29ef ops [29/Dec/2026:18:26:50 +0000] "GET /wp-login.php?q=\x22x\x22 HTTP/1.1" 404 5 "https://app.example.internal/" "curl/8""#,
            bunkerweb,
        ),
    ] {
        assert_eq!(decode(decoder, line), expected);
    }
}

/// The client asked for an address, and sent
/// `x [01/Jan/2020:00:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "-"` as its user
/// name, referer and user agent. nginx ends the user name at the first colon.
#[test]
fn a_request_that_imitates_a_log_line_does_not_pass_for_one() {
    for (decoder, line) in [
        (
            Decoder::NginxAccess,
            r#"2001:db8::7 - x [01/Jan/2020 [29/Dec/2026:18:26:50 +0000] "GET / HTTP/1.1" 404 5 "x [01/Jan/2020:00:00:00 +0000] \x22GET / HTTP/1.1\x22 200 5 \x22-\x22 \x22-\x22" "x [01/Jan/2020:00:00:00 +0000] \x22GET / HTTP/1.1\x22 200 5 \x22-\x22 \x22-\x22" "unknown""#,
        ),
        (
            Decoder::BunkerwebAccess,
            r#"192.0.2.66 2001:db8::7 - 8e104118ad50f00b0441cff5064109cb x [01/Jan/2020 [29/Dec/2026:18:26:50 +0000] "GET / HTTP/1.1" 404 5 "x [01/Jan/2020:00:00:00 +0000] \x22GET / HTTP/1.1\x22 200 5 \x22-\x22 \x22-\x22" "x [01/Jan/2020:00:00:00 +0000] \x22GET / HTTP/1.1\x22 200 5 \x22-\x22 \x22-\x22""#,
        ),
        (
            Decoder::NginxAccess,
            r#"{"time":"2026-12-29T18:26:50+00:00","remote_addr":"2001:db8::7","x_forwarded_for":"unknown","cf_connecting_ip":"","host":"192.0.2.66","user":"x [01/Jan/2020","method":"GET","url":"/","status":"404","bytes":"5","referer":"x [01/Jan/2020:00:00:00 +0000] \"GET / HTTP/1.1\" 200 5 \"-\" \"-\"","user_agent":"x [01/Jan/2020:00:00:00 +0000] \"GET / HTTP/1.1\" 200 5 \"-\" \"-\"","request_time":"0.000"}"#,
        ),
    ] {
        let event = decode(decoder, line);
        assert_eq!(event.time, Some(datetime!(2026-12-29 18:26:50 UTC)));
        assert_eq!(event.peer_ip, Some("2001:db8::7".parse().unwrap()));
        assert_eq!(event.forwarded_for, None);
        assert_eq!((event.status_code, event.bytes), (Some(404), Some(5)));
        assert_eq!(event.user.as_deref(), Some("x [01/Jan/2020"));
        assert_eq!(
            event.user_agent.as_deref(),
            Some(r#"x [01/Jan/2020:00:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "-""#)
        );
    }
}

/// nginx serves a request line without a protocol as HTTP/0.9.
#[test]
fn a_request_without_protocol_shows_its_url() {
    for (decoder, line) in [
        (
            Decoder::NginxAccess,
            r#"203.0.113.7 - - [29/Dec/2026:18:30:54 +0000] "GET /x" 404 5 "-" "-""#,
        ),
        (
            Decoder::BunkerwebAccess,
            r#"_ 203.0.113.7 - b89363b0fe3cf7d8b3a571620fbd6f6c - [29/Dec/2026:18:30:54 +0000] "GET /x" 404 5 "-" "-""#,
        ),
    ] {
        let event = decode(decoder, line);
        assert_eq!(event.method.as_deref(), Some("GET"));
        assert_eq!(event.url.as_deref(), Some("/x"));
        assert_eq!(event.peer_ip, Some([203, 0, 113, 7].into()));
        assert_eq!((event.status_code, event.bytes), (Some(404), Some(5)));
    }
}

/// nginx served all of these, and logged the URL without the spaces as
/// `$request_uri`.
#[test]
fn a_request_with_extra_spaces_shows_its_url() {
    for (line, url) in [
        (
            r#"203.0.113.7 - - [29/Dec/2026:18:30:54 +0000] "GET  /before HTTP/1.1" 404 5 "-" "-""#,
            "/before",
        ),
        (
            r#"203.0.113.7 - - [29/Dec/2026:18:30:54 +0000] "GET /between  HTTP/1.1" 404 5 "-" "-""#,
            "/between",
        ),
        (
            r#"203.0.113.7 - - [29/Dec/2026:18:30:54 +0000] "GET /after HTTP/1.1 " 404 5 "-" "-""#,
            "/after",
        ),
        (
            r#"203.0.113.7 - - [29/Dec/2026:18:30:54 +0000] "GET /trailing " 404 5 "-" "-""#,
            "/trailing",
        ),
    ] {
        let event = decode(Decoder::NginxAccess, line);
        assert_eq!(event.method.as_deref(), Some("GET"));
        assert_eq!(event.url.as_deref(), Some(url));
        assert_eq!((event.status_code, event.bytes), (Some(404), Some(5)));
    }
}

/// Fails if the file changes without a new line from nginx above.
#[test]
fn the_log_format_file_has_the_fields_of_the_line() {
    let template: String = LOG_FORMAT
        .lines()
        .map(|line| line.trim().trim_end_matches(';'))
        .filter_map(|line| line.strip_prefix('\'')?.strip_suffix('\''))
        .collect();
    let names = |json: &str| -> Vec<String> {
        let object: Map<String, Value> = serde_json::from_str(json).unwrap();
        object.keys().cloned().collect()
    };
    assert_eq!(names(&template), names(GOSENTRA));
}
