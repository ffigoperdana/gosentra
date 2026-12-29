//! The error log of nginx, which is also that of BunkerWeb.
//!
//! nginx escapes nothing here: the path is the decoded one, and the request,
//! host and referrer are what the client sent. A client that adds a newline to
//! its path (`%0a`) therefore writes whole lines of its own, with any address.
//! One line does not show that, so nothing may be blocked because of lines from
//! this log alone.
//!
//! A newline in the output of an application, such as a fatal error of PHP, has
//! the same effect: nginx adds the real client after the last line, so the first
//! one can hold a client that somebody sent. It is only recognized if it does not
//! end the way nginx ends its lines.

use time::PrimitiveDateTime;
use time::format_description::StaticFormatDescription;
use time::macros::format_description;

use crate::{Event, http};

const TIME: StaticFormatDescription =
    format_description!("[year]/[month]/[day] [hour]:[minute]:[second]");

/// nginx cuts lines at 2,048 bytes. A long path can push the real client out of
/// the line that way, or turn its address into another one.
const MAYBE_CUT: usize = 2_000;

const CLIENT: &str = ", client: ";
const REQUEST: &str = r#", request: ""#;
const HOST: &str = r#", host: ""#;

/// What can follow the server, the last one first. All end with a quote.
const FIELDS: [&str; 5] = [
    r#", referrer: ""#,
    HOST,
    r#", upstream: ""#,
    r#", subrequest: ""#,
    REQUEST,
];

/// Reads `time [level] pid#tid: *connection message, client: address, server:
/// name, request: "...", host: "..."`, of which only the message is always there.
pub(crate) fn decode(line: &str) -> Option<Event> {
    let (time, rest) = line.split_once(" [")?;
    // It names no zone.
    PrimitiveDateTime::parse(time, TIME).ok()?;
    let (level, rest) = rest.split_once("] ")?;
    if level.is_empty() || !level.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    let (process, text) = rest.split_once(": ")?;
    let (pid, tid) = process.split_once('#')?;
    http::number(pid)?;
    http::number(tid)?;

    let text = after_connection(text).unwrap_or(text);
    let is_whole = line.len() < MAYBE_CUT;
    let (message, event) = is_whole
        .then(|| split_client(text))
        .flatten()
        .unwrap_or((text, Event::default()));
    Some(Event {
        level: Some(level.to_owned()),
        message: Some(message.to_owned()),
        ..event
    })
}

/// The text after `*5 `.
fn after_connection(text: &str) -> Option<&str> {
    let (connection, text) = text.strip_prefix('*')?.split_once(' ')?;
    http::number(connection)?;
    Some(text)
}

/// Splits the message from what nginx adds, and reads that. There is nothing to
/// split if it does not look like nginx up to the end of the line.
fn split_client(text: &str) -> Option<(&str, Event)> {
    let (message, rest) = text.split_once(CLIENT)?;
    // With a second client, nothing tells which one nginx wrote.
    if rest.contains(CLIENT) {
        return None;
    }
    let (client, rest) = rest.split_once(", server: ")?;
    let (server, fields) = rest.split_at(rest.find(", ").unwrap_or(rest.len()));
    let fields = without_byte_counts(fields);
    let is_field = |name: &&str| {
        fields
            .strip_prefix(name)
            .is_some_and(|value| value.ends_with('"'))
    };
    if server.contains(' ') || !(fields.is_empty() || FIELDS.iter().any(is_field)) {
        return None;
    }

    let mut event = Event::default();
    // Connections through a unix socket have no address.
    if client != "unix:" {
        event.peer_ip = Some(client.parse().ok()?);
    }
    let (request, host) = request_and_host(fields).unwrap_or_default();
    if let Some((method, url)) = http::method_and_url(request) {
        event.method = Some(method.to_owned());
        event.url = Some(url.to_owned());
    }
    event.host = (!host.is_empty()).then(|| host.to_owned());
    Some((message, event))
}

/// Drops what the module that proxies other protocols adds: `, bytes from/to
/// client:0/0, bytes from/to upstream:0/0`.
fn without_byte_counts(fields: &str) -> &str {
    let split = || {
        let (fields, counts) = fields.rsplit_once(", bytes from/to client:")?;
        let (client, upstream) = counts.split_once(", bytes from/to upstream:")?;
        for count in [client, upstream] {
            let (from, to) = count.split_once('/')?;
            http::number(from)?;
            http::number(to)?;
        }
        Some(fields)
    };
    split().unwrap_or(fields)
}

/// The values of `, request: "..."` and `, host: "..."`, empty if they are not
/// there. A name that is there twice, or not in its place, was sent by the
/// client. Then nothing tells where the values end.
fn request_and_host(mut fields: &str) -> Option<(&str, &str)> {
    let (mut request, mut host) = ("", "");
    for name in FIELDS {
        let Some((before, value)) = fields.split_once(name) else {
            continue;
        };
        let value = value.strip_suffix('"')?;
        if FIELDS.iter().any(|name| value.contains(name)) {
            return None;
        }
        match name {
            REQUEST => request = value,
            HOST => host = value,
            _ => {}
        }
        fields = before;
    }
    fields.is_empty().then_some((request, host))
}

#[cfg(test)]
mod tests {
    use crate::{Decoder, Event};

    /// Decodes a line that must have the format's shape.
    fn decode(line: &str) -> Event {
        let decoded = Decoder::NginxError.decode(line);
        assert!(decoded.parsed, "{line}");
        decoded.event
    }

    /// A line of the client 203.0.113.7 that ends with `rest`.
    fn with_rest(rest: &str) -> String {
        format!(
            "2026/12/29 10:00:00 [error] 12#12: *5 boom, client: 203.0.113.7, server: app.example.internal{rest}"
        )
    }

    /// Method, URL and host.
    fn request(event: &Event) -> [Option<&str>; 3] {
        [&event.method, &event.url, &event.host].map(|field| field.as_deref())
    }

    #[test]
    fn reads_lines_about_a_request() {
        let line = r#"2026/12/29 10:00:00 [error] 12#12: *5 open() "/srv/x" failed (2: No such file or directory), client: 203.0.113.7, server: app.example.internal, request: "GET /x HTTP/1.1", host: "app.example.internal""#;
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
        assert_eq!(decode(line), expected);

        let decoded = Decoder::BunkerwebError.decode(line);
        assert!(decoded.parsed);
        assert_eq!(
            decoded.event,
            Event {
                source: "bunkerweb",
                ..expected
            }
        );
    }

    #[test]
    fn reads_lines_without_a_client() {
        for (line, level, message) in [
            (
                "2026/12/29 10:00:00 [notice] 1#1: signal process started",
                "notice",
                "signal process started",
            ),
            (
                "2026/12/29 10:00:00 [info] 9#9: *1 client 203.0.113.7 closed keepalive connection",
                "info",
                "client 203.0.113.7 closed keepalive connection",
            ),
        ] {
            assert_eq!(
                decode(line),
                Event {
                    source: "nginx",
                    kind: "error",
                    level: Some(level.to_owned()),
                    message: Some(message.to_owned()),
                    ..Event::default()
                }
            );
        }
    }

    #[test]
    fn a_second_client_hides_both() {
        let forged = ", client: 192.0.2.1, server: x";
        for text in [
            format!(
                r#"open() "/srv/a{forged}" failed (2: No such file or directory), client: 203.0.113.7, server: a, request: "GET /a HTTP/1.1", host: "a""#
            ),
            format!(
                r#"boom, client: 203.0.113.7, server: a, request: "GET /a HTTP/1.1", host: "a", referrer: "{forged}""#
            ),
            format!(
                r#"boom, client: 203.0.113.7, server: a, request: "GET /a HTTP/1.1", host: "a{forged}""#
            ),
            format!(r#"boom, client: 203.0.113.7, server: a, request: "{forged}""#),
        ] {
            assert_eq!(
                decode(&format!("2026/12/29 10:00:00 [error] 12#12: *5 {text}")),
                Event {
                    source: "nginx",
                    kind: "error",
                    level: Some("error".to_owned()),
                    // Where nginx's own text ends is not certain either.
                    message: Some(text),
                    ..Event::default()
                }
            );
        }
    }

    #[test]
    fn a_line_that_may_have_been_cut_has_no_client() {
        let line = with_rest(r#", request: "GET /x HTTP/1.1", host: "a""#);
        let of_length = |length: usize| line.replace("boom", &"b".repeat(length + 4 - line.len()));

        let event = decode(&of_length(1_999));
        assert_eq!(event.peer_ip, Some([203, 0, 113, 7].into()));
        assert_eq!(request(&event), [Some("GET"), Some("/x"), Some("a")]);

        let event = decode(&of_length(2_000));
        assert_eq!(event.peer_ip, None);
        assert_eq!(request(&event), [None; 3]);
        assert_eq!(event.level.as_deref(), Some("error"));
        assert!(event.message.unwrap().ends_with(r#"host: "a""#));
    }

    #[test]
    fn an_address_without_an_end_may_be_another_one() {
        let start = "2026/12/29 10:00:00 [error] 12#12: *5 boom, client: ";
        for rest in ["203.0.113.7", "203.0.113.7,", "unix:, server: a", ""] {
            assert_eq!(decode(&format!("{start}{rest}")).peer_ip, None, "{rest}");
        }
        let event = decode(&format!("{start}2001:db8::7, server: a"));
        assert_eq!(event.peer_ip, Some("2001:db8::7".parse().unwrap()));
    }

    #[test]
    fn reads_the_fields_around_the_request() {
        let get = [Some("GET"), Some("/x"), None];
        let get_from = |host| [Some("GET"), Some("/x"), Some(host)];
        for (rest, expected) in [
            ("", [None; 3]),
            (r#", request: "GET /x HTTP/1.1""#, get),
            (r#", request: "GET /x""#, get),
            (r#", request: "GET /x HTTP/1.1", host: """#, get),
            (
                r#", request: "GET /x HTTP/1.1", upstream: "http://192.0.2.9:80/x", host: "a""#,
                get_from("a"),
            ),
            (
                r#", request: "GET /x HTTP/1.1", subrequest: "/auth", upstream: "http://192.0.2.9:80/y", host: "a", referrer: "https://b/""#,
                get_from("a"),
            ),
            (
                r#", request: "GET /x HTTP/1.1", referrer: "https://b/""#,
                get,
            ),
            // Not a request line, but the host is still what the client sent.
            (
                ", request: \"\u{16}\u{3}\u{1}\", host: \"a\"",
                [None, None, Some("a")],
            ),
            // From the module that proxies other protocols.
            (
                r#", upstream: "192.0.2.9:80", bytes from/to client:0/0, bytes from/to upstream:12/345"#,
                [None; 3],
            ),
            (
                ", bytes from/to client:0/0, bytes from/to upstream:12/345",
                [None; 3],
            ),
        ] {
            let event = decode(&with_rest(rest));
            assert_eq!(request(&event), expected, "{rest}");
            assert_eq!(event.peer_ip, Some([203, 0, 113, 7].into()));
            assert_eq!(event.message.as_deref(), Some("boom"));
        }
    }

    /// The text of an application can hold a client and end at a newline, before
    /// nginx gets to write the real one.
    #[test]
    fn a_line_that_does_not_end_like_one_of_nginx_has_no_client() {
        for rest in [
            "server: x in /srv/app/a.php:3",
            "server: x, in /srv/app/a.php:3",
            "server:x",
            "server",
            "x, server: x",
            r#"request: "GET /x HTTP/1.1""#,
            r#"server: x, request: "GET /x HTTP/1.1" in /srv/app/a.php:3"#,
            r#"server: x, request: "GET /x HTTP/1.1", in /srv/app/a.php:3"#,
            r#"server: x, request: GET /x HTTP/1.1"#,
            r#"server: x, other: "y""#,
            r#"server: x, request: "GET /x HTTP/1.1", host: "app.exa"#,
            r#"server: x, request: "GET /x"#,
            r#"server: x, request: ""#,
            "server: x, bytes from/to client:1/2",
            "server: x, bytes from/to client:1/2, bytes from/to upstream:3",
            "server: x, bytes from/to client:1/2, bytes from/to upstream:3/4 in /srv/app/a.php:3",
        ] {
            let text = format!("boom, client: 192.0.2.66, {rest}");
            assert_eq!(
                decode(&format!("2026/12/29 10:00:00 [error] 12#12: *5 {text}")),
                Event {
                    source: "nginx",
                    kind: "error",
                    level: Some("error".to_owned()),
                    message: Some(text),
                    ..Event::default()
                }
            );
        }
    }

    #[test]
    fn the_server_can_be_empty() {
        let start = "2026/12/29 10:00:00 [error] 12#12: *5 boom, client: 203.0.113.7, server: ";
        for (rest, url) in [("", None), (r#", request: "GET /x HTTP/1.1""#, Some("/x"))] {
            let event = decode(&format!("{start}{rest}"));
            assert_eq!(event.peer_ip, Some([203, 0, 113, 7].into()));
            assert_eq!(event.url.as_deref(), url);
        }
    }

    #[test]
    fn nothing_is_escaped() {
        let event = decode(&with_rest(
            r#", request: "GET /q"r\x41 HTTP/1.1", host: "a"b\x41""#,
        ));
        assert_eq!(
            request(&event),
            [Some("GET"), Some(r#"/q"r\x41"#), Some(r#"a"b\x41"#)]
        );
    }

    #[test]
    fn a_client_that_adds_fields_hides_its_request() {
        for rest in [
            // In the referrer, the host, and a URL with spaces.
            r#", request: "GET /x HTTP/1.1", host: "a", referrer: "b", host: "c""#,
            r#", request: "GET /x HTTP/1.1", referrer: "b", host: "c""#,
            r#", request: "GET /x HTTP/1.1", host: "a", referrer: "b", referrer: "c""#,
            r#", request: "GET /x HTTP/1.1", host: "a", host: "c""#,
            r#", request: "GET /x HTTP/1.1", host: "a", upstream: "c""#,
            r#", request: "GET /x", host: "c HTTP/1.1", host: "a""#,
            r#", request: "GET /x", upstream: "c HTTP/1.1", upstream: "http://192.0.2.9:80/", host: "a""#,
        ] {
            let event = decode(&with_rest(rest));
            assert_eq!(request(&event), [None; 3], "{rest}");
            assert_eq!(event.peer_ip, Some([203, 0, 113, 7].into()));
        }
    }

    #[test]
    fn rejects_lines_of_another_shape() {
        for line in [
            "",
            "hello world",
            // What follows a newline in a path.
            r#"" failed (2: No such file or directory), client: 203.0.113.7, server: a"#,
            "nginx: [emerg] unknown directive",
            "2026/12/29 10:00:00",
            "2026/12/29 10:00:00 12#12: x",
            "2026/13/29 10:00:00 [error] 12#12: x",
            "2026/12/29 25:00:00 [error] 12#12: x",
            "26/12/29 10:00:00 [error] 12#12: x",
            "x 2026/12/29 10:00:00 [error] 12#12: x",
            "2026/12/29 10:00:00 [] 12#12: x",
            "2026/12/29 10:00:00 [a b] 12#12: x",
            "2026/12/29 10:00:00 [error] x",
            "2026/12/29 10:00:00 [error] 12: x",
            "2026/12/29 10:00:00 [error] 12#: x",
            "2026/12/29 10:00:00 [error] a#12: x",
        ] {
            for decoder in [Decoder::NginxError, Decoder::BunkerwebError] {
                assert!(!decoder.decode(line).parsed, "{line}");
            }
        }
    }
}
