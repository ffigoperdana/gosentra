//! Access logs in nginx's `combined` format and its `main` variant.
//!
//! Clients choose the user name, request, referer and user agent. nginx writes
//! `"`, `\` and bytes outside 32-126 in them as `\xXX`, so the first quote of
//! a line always opens the request and the next one closes it.

use std::net::IpAddr;

use time::OffsetDateTime;
use time::format_description::StaticFormatDescription;
use time::macros::format_description;

use crate::{Event, event};

const TIME_LOCAL: StaticFormatDescription = format_description!(
    "[day]/[month repr:short]/[year]:[hour]:[minute]:[second] [offset_hour sign:mandatory][offset_minute]"
);

/// Reads `$remote_addr - $remote_user [$time_local] "$request" ...`.
pub(crate) fn decode(line: &str) -> Option<Event> {
    let (client, event) = split_client(line)?;
    let (peer_ip, user) = peer_and_user(client)?;
    Some(Event {
        peer_ip,
        user: text(user),
        ..event
    })
}

/// Reads everything from ` [$time_local]` on and returns what precedes it.
///
/// An agent cuts lines that are too long, and a client can make them so. The
/// fields after the status may therefore be missing.
pub(crate) fn split_client(line: &str) -> Option<(&str, Event)> {
    let (start, rest) = line.split_once('"')?;
    // The user name may hold brackets too, but the time is the last to do so.
    let (client, time) = start.strip_suffix("] ")?.rsplit_once(" [")?;
    let time = OffsetDateTime::parse(time, TIME_LOCAL).ok()?;
    let (request, rest) = until_quote(rest)?;
    let rest = rest.strip_prefix(' ')?;
    let (status, rest) = rest.split_once(' ').unwrap_or((rest, ""));
    let status = number(status).filter(|_| status.len() == 3)?;

    let mut event = Event {
        time: event::in_utc(time),
        status_code: status_code(status),
        ..Event::default()
    };
    if let Some((method, url)) = method_and_url(request) {
        event.method = Some(method.to_owned());
        event.url = Some(unescape(url));
    }
    read_tail(rest, &mut event);
    Some((client, event))
}

/// Splits `$remote_addr - $remote_user`.
pub(crate) fn peer_and_user(client: &str) -> Option<(Option<IpAddr>, &str)> {
    let (peer, rest) = client.split_once(' ')?;
    Some((peer.parse().ok(), rest.strip_prefix("- ")?))
}

/// The text of a variable, for which nginx logs `-` if it has no value.
pub(crate) fn text(raw: &str) -> Option<String> {
    (!matches!(raw, "" | "-")).then(|| unescape(raw))
}

/// The addresses that end an `X-Forwarded-For` header, separated by `, `.
///
/// Every proxy appends the address it saw, so the client only controls the
/// start. Whatever it put there must not cost us the rest.
pub(crate) fn trailing_addresses(header: &str) -> Option<String> {
    let mut addresses: Vec<&str> = header
        .rsplit(',')
        .map(|part| part.trim_matches(' '))
        .take_while(|part| part.parse::<IpAddr>().is_ok())
        .collect();
    addresses.reverse();
    (!addresses.is_empty()).then(|| addresses.join(", "))
}

/// Reads digits. Unlike `parse` alone it refuses a sign.
pub(crate) fn number(text: &str) -> Option<u64> {
    text.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| text.parse().ok())?
}

/// nginx logs a status below 100 if it sent no response.
pub(crate) fn status_code(number: u64) -> Option<u16> {
    u16::try_from(number)
        .ok()
        .filter(|code| (100..=999).contains(code))
}

/// Reads `$body_bytes_sent "$http_referer" "$http_user_agent"` and an optional
/// `"$http_x_forwarded_for"`, up to the first one that is incomplete.
fn read_tail(tail: &str, event: &mut Event) -> Option<()> {
    let (bytes, rest) = tail.split_once(' ')?;
    event.bytes = Some(number(bytes)?);
    let (referer, rest) = until_quote(rest.strip_prefix('"')?)?;
    event.referer = text(referer);
    let (user_agent, rest) = until_quote(rest.strip_prefix(" \"")?)?;
    event.user_agent = text(user_agent);
    let (forwarded_for, _) = until_quote(rest.strip_prefix(" \"")?)?;
    event.forwarded_for = trailing_addresses(forwarded_for);
    Some(())
}

/// Splits at the quote that closes a field.
fn until_quote(text: &str) -> Option<(&str, &str)> {
    // After a backslash it is part of the text, by the rules of another server.
    text.split_once('"')
        .filter(|(field, _)| !field.ends_with('\\'))
}

/// Reads a request line as leniently as nginx serves it, so that extra spaces
/// do not hide the URL. Older versions also serve URLs with spaces inside.
pub(crate) fn method_and_url(request: &str) -> Option<(&str, &str)> {
    let (method, rest) = request.trim_matches(' ').split_once(' ')?;
    // What nginx itself accepts, or an odd method would hide the URL.
    let is_method = |b| matches!(b, b'A'..=b'Z' | b'-' | b'_');
    if !method.bytes().all(is_method) {
        return None;
    }

    let rest = rest.trim_start_matches(' ');
    let (url, last) = rest.rsplit_once(' ').unwrap_or(("", rest));
    let (url, well_formed) = if last.starts_with("HTTP/") {
        (url.trim_end_matches(' '), !url.is_empty())
    } else {
        // HTTP/0.9 has no protocol, and nginx still serves it.
        (rest, url.is_empty() && rest.starts_with('/'))
    };
    well_formed.then_some((method, url))
}

/// Turns each `\xXX` back into its byte.
fn unescape(raw: &str) -> String {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((before, after)) = rest.split_once(r"\x") {
        bytes.extend_from_slice(before.as_bytes());
        if let Some(byte) = hex_byte(after) {
            bytes.push(byte);
            rest = &after[2..];
        } else {
            bytes.extend_from_slice(br"\x");
            rest = after;
        }
    }
    bytes.extend_from_slice(rest.as_bytes());
    String::from_utf8_lossy(&bytes).into_owned()
}

fn hex_byte(text: &str) -> Option<u8> {
    let digits = text.get(..2)?;
    digits
        .bytes()
        .all(|b| b.is_ascii_hexdigit())
        .then(|| u8::from_str_radix(digits, 16).ok())?
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use crate::{Decoder, Event};

    /// Decodes a line that must have the format's shape.
    fn decode(line: &str) -> Event {
        let decoded = Decoder::NginxAccess.decode(line);
        assert!(decoded.parsed, "{line}");
        decoded.event
    }

    /// A line whose request, status and size are `rest`.
    fn with_request(rest: &str) -> String {
        format!(r#"203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] {rest} "-" "-""#)
    }

    #[test]
    fn reads_combined_lines() {
        let line = r#"203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] "GET /wp-login.php?a=1 HTTP/1.1" 404 153 "-" "curl/8""#;
        assert_eq!(
            decode(line),
            Event {
                source: "nginx",
                kind: "access",
                time: Some(datetime!(2026-12-29 03:00 UTC)),
                peer_ip: Some([203, 0, 113, 7].into()),
                method: Some("GET".to_owned()),
                url: Some("/wp-login.php?a=1".to_owned()),
                status_code: Some(404),
                bytes: Some(153),
                user_agent: Some("curl/8".to_owned()),
                ..Event::default()
            }
        );
    }

    #[test]
    fn reads_referer_and_ipv6_peer() {
        let event = decode(
            r#"2001:db8::7 - - [29/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1" 200 1 "https://app.example.internal/a b" "-""#,
        );
        assert_eq!(event.peer_ip, Some("2001:db8::7".parse().unwrap()));
        assert_eq!(
            event.referer.as_deref(),
            Some("https://app.example.internal/a b")
        );
        assert_eq!(event.user_agent, None);
    }

    #[test]
    fn forwarded_for_keeps_the_addresses_at_the_right_end() {
        let line = |forwarded_for: &str| {
            format!(
                r#"192.0.2.10 - - [29/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1" 200 5 "-" "curl/8" "{forwarded_for}""#
            )
        };
        for (logged, kept) in [
            ("198.51.100.9", Some("198.51.100.9")),
            ("198.51.100.9, 192.0.2.1", Some("198.51.100.9, 192.0.2.1")),
            (
                "198.51.100.9,2001:db8::7  , 192.0.2.1",
                Some("198.51.100.9, 2001:db8::7, 192.0.2.1"),
            ),
            // The client sent the start, a proxy added what it saw.
            ("x, 203.0.113.7", Some("203.0.113.7")),
            (", 203.0.113.7", Some("203.0.113.7")),
            (r"\x22, 203.0.113.7", Some("203.0.113.7")),
            (
                "203.0.113.9, x, 198.51.100.2, 192.0.2.1",
                Some("198.51.100.2, 192.0.2.1"),
            ),
            ("198.51.100.9:443, 192.0.2.1", Some("192.0.2.1")),
            ("-", None),
            ("", None),
            ("unknown", None),
            ("198.51.100.9, unknown", None),
            ("198.51.100.9,", None),
            ("198.51.100.9 192.0.2.1", None),
            ("198.51.100.9:443", None),
            (r"198.51.100.9\x22", None),
        ] {
            assert_eq!(
                decode(&line(logged)).forwarded_for.as_deref(),
                kept,
                "{logged}"
            );
        }
        // Only the field right after the user agent has that meaning.
        let line = with_request(r#""GET / HTTP/1.1" 200 5"#) + r#" 0.003 "198.51.100.9""#;
        assert_eq!(decode(&line).forwarded_for, None);
    }

    #[test]
    fn malformed_requests_keep_the_other_fields() {
        for request in [
            r"\x16\x03\x01\x02",
            "",
            "-",
            "GET",
            "GET ",
            "GET x",
            "get /x",
            r"\x16\x03 /x",
            "get / HTTP/1.1",
            "GET / HTTP/1.1 x",
            "GET HTTP/1.1",
            "GET  HTTP/1.1",
            " / HTTP/1.1",
            "HELLO THERE WORLD",
        ] {
            let event = decode(&with_request(&format!(r#""{request}" 400 157"#)));
            assert_eq!((event.method, event.url), (None, None), "{request}");
            assert_eq!(event.status_code, Some(400));
            assert_eq!(event.bytes, Some(157));
            assert_eq!(event.peer_ip, Some([203, 0, 113, 7].into()));
        }
    }

    #[test]
    fn reads_http_0_9_requests() {
        let event = decode(&with_request(r#""GET /x" 404 5"#));
        assert_eq!(event.method.as_deref(), Some("GET"));
        assert_eq!(event.url.as_deref(), Some("/x"));
        assert_eq!(event.status_code, Some(404));
    }

    #[test]
    fn extra_spaces_do_not_hide_the_url() {
        for (request, url) in [
            ("GET  /x HTTP/1.1", "/x"),
            ("GET /x  HTTP/1.1", "/x"),
            ("GET /x HTTP/1.1 ", "/x"),
            ("  GET   /x   HTTP/1.1  ", "/x"),
            ("GET  /x ", "/x"),
            ("GET /a b HTTP/1.1", "/a b"),
            ("GET  /a  b  HTTP/1.1", "/a  b"),
        ] {
            let event = decode(&with_request(&format!(r#""{request}" 404 5"#)));
            assert_eq!(event.method.as_deref(), Some("GET"), "{request}");
            assert_eq!(event.url.as_deref(), Some(url), "{request}");
        }
    }

    #[test]
    fn reads_every_method_that_nginx_accepts() {
        for method in ["PROPFIND", "M-SEARCH", "A_B"] {
            let event = decode(&with_request(&format!(r#""{method} /x HTTP/1.1" 404 5"#)));
            assert_eq!(event.method.as_deref(), Some(method));
            assert_eq!(event.url.as_deref(), Some("/x"));
        }
    }

    #[test]
    fn undoes_nginx_escaping_once() {
        for (logged, url) in [
            (r"/?q=\x22x\x22", "/?q=\"x\""),
            (r"/\xC3\xA9", "/é"),
            (r"/\xFF", "/\u{fffd}"),
            (r"/\x00", "/\0"),
            // The client sent a backslash and `x22`, not a quote.
            (r"/\x5Cx22", r"/\x22"),
            // nginx never writes these.
            (r"/\xZZ\n\x2", r"/\xZZ\n\x2"),
            (r"/\x+f", r"/\x+f"),
            ("/é\\xé", "/é\\xé"),
        ] {
            let event = decode(&with_request(&format!(r#""GET {logged} HTTP/1.1" 200 5"#)));
            assert_eq!(event.url.as_deref(), Some(url));
        }
    }

    #[test]
    fn user_names_may_look_like_the_rest_of_the_line() {
        for (logged, user) in [
            ("a [b] c", "a [b] c"),
            ("ops - 192.0.2.66 - ", "ops - 192.0.2.66 - "),
            (
                r"192.0.2.66 - x [01/Jan/2020:00:00:00 +0000] \x22GET / HTTP/1.1\x22 200 5 \x22-\x22 \x22-\x22",
                r#"192.0.2.66 - x [01/Jan/2020:00:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "-""#,
            ),
            (
                "[01/Jan/2020:00:00:00 +0000]",
                "[01/Jan/2020:00:00:00 +0000]",
            ),
        ] {
            let event = decode(&format!(
                r#"203.0.113.7 - {logged} [29/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1" 401 0 "-" "-""#
            ));
            assert_eq!(event.user.as_deref(), Some(user));
            assert_eq!(event.peer_ip, Some([203, 0, 113, 7].into()));
            assert_eq!(event.time, Some(datetime!(2026-12-29 03:00 UTC)));
            assert_eq!(event.status_code, Some(401));
        }
    }

    #[test]
    fn quoted_fields_may_look_like_the_rest_of_the_line() {
        let forged = r"\x22 200 5 \x22-\x22 \x22-\x22 \x22192.0.2.66\x22";
        let event = decode(&format!(
            r#"203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] "GET /{forged} HTTP/1.1" 403 9 "{forged}" "{forged}""#
        ));
        assert_eq!(
            event.url.as_deref(),
            Some(r#"/" 200 5 "-" "-" "192.0.2.66""#)
        );
        assert_eq!((event.status_code, event.bytes), (Some(403), Some(9)));
        assert_eq!(event.forwarded_for, None);
        assert_eq!(
            event.user_agent.as_deref(),
            Some(r#"" 200 5 "-" "-" "192.0.2.66""#)
        );
        assert_eq!(event.referer, event.user_agent);
    }

    #[test]
    fn peer_that_is_not_an_address_stays_empty() {
        // What nginx logs for a connection through a unix socket.
        let event =
            decode(r#"unix: - - [29/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1" 200 5 "-" "-""#);
        assert_eq!(event.peer_ip, None);
        assert_eq!(event.status_code, Some(200));
    }

    #[test]
    fn unknown_status_stays_empty() {
        let event = decode(&with_request(r#""" 000 0"#));
        assert_eq!(event.status_code, None);
    }

    #[test]
    fn keeps_what_precedes_the_cut_in_a_line_that_is_too_long() {
        let start = r#"203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1" 200"#;
        for (rest, bytes, referer) in [
            ("", None, None),
            // It may have been cut from `153`.
            (" 15", None, None),
            (" 153 ", Some(153), None),
            (r#" 153 "https://a.exa"#, Some(153), None),
            (r#" 153 "https://a" "cur"#, Some(153), Some("https://a")),
        ] {
            let event = decode(&format!("{start}{rest}"));
            assert_eq!(event.peer_ip, Some([203, 0, 113, 7].into()));
            assert_eq!(event.status_code, Some(200));
            assert_eq!(event.bytes, bytes, "{rest}");
            assert_eq!(event.referer.as_deref(), referer, "{rest}");
            assert_eq!(event.user_agent, None);
        }

        let line = with_request(r#""GET / HTTP/1.1" 200 5"#) + r#" "198.51.100.9, 192.0.2.1"#;
        assert_eq!(decode(&line).forwarded_for, None);
    }

    #[test]
    fn reads_very_long_urls() {
        let url = "/".repeat(60_000);
        let event = decode(&with_request(&format!(r#""GET {url} HTTP/1.1" 414 0"#)));
        assert_eq!(event.url, Some(url));
        assert_eq!(event.status_code, Some(414));
    }

    #[test]
    fn rejects_lines_of_another_shape() {
        for line in [
            "",
            "\"",
            "hello world",
            // No time, an impossible time, a time without zone.
            r#"203.0.113.7 - - "GET / HTTP/1.1" 200 5 "-" "-""#,
            r#"203.0.113.7 - - [31/Feb/2026:10:00:00 +0700] "GET / HTTP/1.1" 200 5 "-" "-""#,
            r#"203.0.113.7 - - [29/Dec/2026:10:00:00] "GET / HTTP/1.1" 200 5 "-" "-""#,
            // Something before the address or between the time and the request.
            r#"app.example.internal 203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1" 200 5 "-" "-""#,
            r#"203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] x "GET / HTTP/1.1" 200 5 "-" "-""#,
            // No status, or one that is not three digits.
            r#"203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1""#,
            r#"203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1" 20"#,
            r#"203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1" 2000 5 "-" "-""#,
            r#"203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1" +20 5 "-" "-""#,
            r#"203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1"200 5 "-" "-""#,
            // The request was cut.
            r#"203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] "GET / HTTP"#,
            // A quote escaped by another server's rules does not end a field.
            r#"203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] "GET /\" 200 5 \"-\" \"-\" HTTP/1.1" 404 5 "-" "-""#,
        ] {
            let decoded = Decoder::NginxAccess.decode(line);
            assert!(!decoded.parsed, "{line}");
            assert_eq!(
                decoded.event,
                Event {
                    source: "nginx",
                    kind: "access",
                    ..Event::default()
                }
            );
        }
    }
}
