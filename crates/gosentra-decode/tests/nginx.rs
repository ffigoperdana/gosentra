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

#[test]
fn error_lines_yield_what_they_hold() {
    let text = |text: &str| Some(text.to_owned());
    let expected = Event {
        source: "nginx",
        kind: "error",
        peer_ip: Some([203, 0, 113, 7].into()),
        method: text("GET"),
        url: text("/x"),
        host: text("app.example.internal"),
        level: text("error"),
        message: text(r#"open() "/srv/x" failed (2: No such file or directory)"#),
        ..Event::default()
    };
    for (line, expected) in [
        (
            r#"2026/12/29 18:58:12 [error] 12#12: *1 open() "/srv/x" failed (2: No such file or directory), client: 203.0.113.7, server: app.example.internal, request: "GET /x HTTP/1.1", host: "app.example.internal""#,
            expected.clone(),
        ),
        (
            r#"2026/12/29 19:00:36 [error] 23#23: *12 open() "/srv/x" failed (2: No such file or directory), client: 2001:db8::7, server: app.example.internal, request: "GET /x HTTP/1.1", host: "app.example.internal""#,
            Event {
                peer_ip: "2001:db8::7".parse().ok(),
                ..expected.clone()
            },
        ),
        (
            r#"2026/12/29 18:58:14 [error] 29#29: *18 connect() failed (111: Connection refused) while connecting to upstream, client: 203.0.113.7, server: app.example.internal, request: "GET /up/x HTTP/1.1", upstream: "http://127.0.0.1:9/up/x", host: "app.example.internal""#,
            Event {
                url: text("/up/x"),
                message: text(
                    "connect() failed (111: Connection refused) while connecting to upstream",
                ),
                ..expected.clone()
            },
        ),
        (
            r#"2026/12/29 18:58:14 [error] 30#30: *20 open() "/srv/old" failed (2: No such file or directory), client: 203.0.113.7, server: app.example.internal, request: "GET /old""#,
            Event {
                url: text("/old"),
                host: None,
                message: text(r#"open() "/srv/old" failed (2: No such file or directory)"#),
                ..expected
            },
        ),
    ] {
        assert_eq!(decode(Decoder::NginxError, line), expected);
    }
}

#[test]
fn every_form_of_an_error_line_names_the_client() {
    for line in [
        r#"2026/12/29 19:22:42 [error] 13#13: *5 connect() failed (111: Connection refused) while connecting to upstream, client: 203.0.113.7, server: app.example.internal, request: "GET /private/x HTTP/1.1", subrequest: "/auth", upstream: "http://127.0.0.1:9/auth", host: "app.example.internal", referrer: "https://a/""#,
        r#"2026/12/29 19:22:43 [error] 13#13: *8 limiting requests, excess: 1.000 by zone "one", client: 203.0.113.7, server: app.example.internal, request: "GET /slow HTTP/1.1", host: "app.example.internal""#,
        r#"2026/12/29 19:22:43 [error] 13#13: *9 open() "/srv/x" failed (2: No such file or directory), client: 203.0.113.7, server: , request: "GET /x HTTP/1.1", host: "app.example.internal""#,
        "2026/12/29 19:22:45 [info] 13#13: *15 SSL_do_handshake() failed (SSL: error:0A0000F4:SSL routines::unexpected message) while SSL handshaking, client: 203.0.113.7, server: 0.0.0.0:83",
        r#"2026/12/29 19:22:45 [error] 13#13: *16 connect() failed (111: Connection refused) while connecting to upstream, client: 203.0.113.7, server: 0.0.0.0:84, upstream: "127.0.0.1:9", bytes from/to client:0/0, bytes from/to upstream:0/0"#,
    ] {
        let event = decode(Decoder::NginxError, line);
        assert_eq!(event.peer_ip, Some([203, 0, 113, 7].into()), "{line}");
        assert!(!event.message.unwrap().contains(", client: "));
    }
}

/// PHP failed on `/login?u=a,%20client:%20192.0.2.66,%20server:%20x`. The client
/// that nginx added follows the stack trace, on a line without a time.
#[test]
fn an_error_of_an_application_does_not_name_the_client() {
    let line = r#"2026/12/29 19:16:06 [error] 15#15: *1 FastCGI sent in stderr: "PHP message: PHP Fatal error:  Uncaught Exception: no such user a, client: 192.0.2.66, server: x in /srv/app/a.php:3"#;
    assert_no_client(&decode(Decoder::NginxError, line));

    let last = r#"  thrown in /srv/app/a.php on line 3" while reading response header from upstream, client: 203.0.113.7, server: app.example.internal, request: "GET /login?u=a,%20client:%20192.0.2.66,%20server:%20x HTTP/1.1", upstream: "fastcgi://127.0.0.1:9001", host: "app.example.internal""#;
    assert!(!Decoder::NginxError.decode(last).parsed);
}

/// The client asked for `/a%2C%20client%3A%20192.0.2.1%2C%20server%3A%20x`, or
/// sent the same text as its referer.
#[test]
fn an_error_line_with_two_clients_names_neither() {
    for line in [
        r#"2026/12/29 18:58:12 [error] 13#13: *2 open() "/srv/a, client: 192.0.2.1, server: x" failed (2: No such file or directory), client: 203.0.113.7, server: app.example.internal, request: "GET /a%2C%20client%3A%20192.0.2.1%2C%20server%3A%20x HTTP/1.1", host: "app.example.internal""#,
        r#"2026/12/29 18:58:14 [error] 28#28: *17 open() "/srv/x" failed (2: No such file or directory), client: 203.0.113.7, server: app.example.internal, request: "GET /x HTTP/1.1", host: "app.example.internal", referrer: "x, client: 192.0.2.66, server: x""#,
    ] {
        assert_no_client(&decode(Decoder::NginxError, line));
    }
}

/// nginx ends a line after 2,047 bytes, here because of a long path. The client
/// of the first line is 203.0.113.77, that of the second one 203.0.113.7.
#[test]
fn an_error_line_that_nginx_cut_names_no_client() {
    let short = format!(
        r#"2026/12/29 19:03:35 [error] 11#11: *1 open() "/srv/{}... (36: File name too long), client: 203.0.113.7"#,
        "a".repeat(1_947)
    );
    let forged = format!(
        r#"2026/12/29 19:03:35 [error] 10#10: *2 "/srv/, client: 192.0.2.1, server: x, request: "/{}a... (2: No such file or directory), client: 203.0"#,
        "a/".repeat(955)
    );
    for line in [short, forged] {
        assert_eq!(line.len(), 2_047);
        assert_no_client(&decode(Decoder::NginxError, &line));
    }
}

/// The client added an encoded newline to its path. nginx writes it as it is,
/// so an agent sends two lines, and nothing sets the first one apart from a
/// line that nginx wrote on its own.
#[test]
fn a_newline_in_the_path_forges_the_client() {
    let line =
        r#"2026/12/29 19:00:36 [error] 24#24: *13 open() "/srv/x, client: 192.0.2.66, server: x"#;
    let event = decode(Decoder::NginxError, line);
    assert_eq!(event.peer_ip, Some([192, 0, 2, 66].into()));

    let rest = r#"" failed (2: No such file or directory), client: 203.0.113.7, server: app.example.internal, request: "GET /x,%20client:%20192.0.2.66,%20server:%20x%0a HTTP/1.1", host: "app.example.internal""#;
    assert!(!Decoder::NginxError.decode(rest).parsed);
}

fn assert_no_client(event: &Event) {
    assert_eq!(event.peer_ip, None);
    assert_eq!(
        (&event.method, &event.url, &event.host),
        (&None, &None, &None)
    );
    assert_eq!(event.level.as_deref(), Some("error"));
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
