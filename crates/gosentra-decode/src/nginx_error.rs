//! The error log of nginx, which is also that of BunkerWeb.
//!
//! nginx escapes nothing here: the path is the decoded one, and the request,
//! host and referrer are what the client sent. A client that adds a newline to
//! its path (`%0a`) therefore writes whole lines of its own, with any address.
//! One line does not show that, so nothing may be blocked because of lines from
//! this log alone.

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

const HOST: &str = r#"", host: ""#;

/// What can follow the request, the last one first.
const AFTER_REQUEST: [&str; 4] = [
    r#"", referrer: ""#,
    HOST,
    r#"", upstream: ""#,
    r#"", subrequest: ""#,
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
    let mut event = Event {
        level: Some(level.to_owned()),
        ..Event::default()
    };
    let message = match text.split_once(CLIENT) {
        // With a second client, nothing tells which one nginx wrote.
        Some((message, context)) if !context.contains(CLIENT) && line.len() < MAYBE_CUT => {
            read_context(context, &mut event);
            message
        }
        _ => text,
    };
    event.message = Some(message.to_owned());
    Some(event)
}

/// The text after `*5 `.
fn after_connection(text: &str) -> Option<&str> {
    let (connection, text) = text.strip_prefix('*')?.split_once(' ')?;
    http::number(connection)?;
    Some(text)
}

/// Reads what follows `, client: `, up to the first part that is incomplete.
fn read_context(context: &str, event: &mut Event) -> Option<()> {
    let (client, rest) = context.split_once(", ")?;
    event.peer_ip = client.parse().ok();
    let (_, rest) = rest.split_once(r#", request: ""#)?;
    let (request, host) = request_and_host(rest.strip_suffix('"')?)?;
    if let Some((method, url)) = http::method_and_url(request) {
        event.method = Some(method.to_owned());
        event.url = Some(url.to_owned());
    }
    event.host = host.filter(|host| !host.is_empty()).map(str::to_owned);
    Some(())
}

/// Splits `GET / HTTP/1.1", host: "app.example.internal", referrer: "...`. A
/// name that is there twice, or not in its place, was sent by the client.
fn request_and_host(mut fields: &str) -> Option<(&str, Option<&str>)> {
    let mut host = None;
    for name in AFTER_REQUEST {
        if let Some((before, value)) = fields.split_once(name) {
            if AFTER_REQUEST.iter().any(|name| value.contains(name)) {
                return None;
            }
            if name == HOST {
                host = Some(value);
            }
            fields = before;
        }
    }
    Some((fields, host))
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
            // Cut short, by whatever carried the line to us.
            (r#", request: "GET /x HTTP/1.1", host: "app.exa"#, [None; 3]),
            (r#", request: "GET /x"#, [None; 3]),
        ] {
            let event = decode(&with_rest(rest));
            assert_eq!(request(&event), expected, "{rest}");
            assert_eq!(event.peer_ip, Some([203, 0, 113, 7].into()));
            assert_eq!(event.message.as_deref(), Some("boom"));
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
