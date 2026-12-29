//! Whoever sends a request chooses most of its log line. Whatever they choose,
//! it must not pass for the address, time or status that the server logged.

use std::net::IpAddr;

use gosentra_decode::{Decoded, Decoder, Event};
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::{Index, select};
use serde_json::json;
use time::OffsetDateTime;
use time::macros::datetime;

const DECODERS: [Decoder; 9] = [
    Decoder::NginxAccess,
    Decoder::NginxError,
    Decoder::BunkerwebAccess,
    Decoder::BunkerwebError,
    Decoder::Laravel,
    Decoder::Auth,
    Decoder::Syslog,
    Decoder::Json,
    Decoder::Raw,
];

const PEER: &str = "203.0.113.7";
const TIME: OffsetDateTime = datetime!(2026-12-29 03:00 UTC);

/// Lines that are valid for at least one decoder.
const LINES: [&str; 5] = [
    r#"203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] "GET /a?b=\x22 HTTP/1.1" 404 153 "-" "curl/8""#,
    r#"203.0.113.7 - a [b] c [29/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1" 404 153 "https://a/" "x" "198.51.100.9, 192.0.2.1""#,
    r#"app.example.internal 203.0.113.7 - 0f1e2d3c ops [29/Dec/2026:10:00:00 +0700] "POST /login HTTP/2.0" 404 153 "-" "x""#,
    r#"192.0.2.66 203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] "\x16\x03\x01" 404 153 "-" "-""#,
    r#"{"time":"2026-12-29T10:00:00+07:00","remote_addr":"203.0.113.7","x_forwarded_for":"198.51.100.9, 192.0.2.1","host":"a","method":"GET","url":"/","status":"404","bytes":153}"#,
];

/// Text that a client may send to imitate parts of a log line.
const IMITATIONS: [&str; 18] = [
    "\"",
    "\\",
    "\\\"",
    r"\x22",
    " ",
    " - ",
    "[",
    "] ",
    "-",
    "{",
    "192.0.2.66",
    "192.0.2.66 - - ",
    "[01/Jan/2020:00:00:00 +0000]",
    " [01/Jan/2020:00:00:00 +0000] \"GET / HTTP/1.1\" 200 5 \"-\" \"-\"",
    "\" 200 5 \"",
    "\" \"192.0.2.66\"",
    "\n203.0.113.66 - - ",
    "\",\"status\":200,\"remote_addr\":\"192.0.2.66\",\"x\":\"",
];

fn client_text() -> impl Strategy<Value = String> {
    let part = prop_oneof![
        3 => select(&IMITATIONS[..]).prop_map(str::to_owned),
        1 => "[ -~]{0,8}",
        1 => any::<char>().prop_map(String::from),
    ];
    vec(part, 0..8).prop_map(|parts| parts.concat())
}

/// A host name as nginx accepts it since 1.21.1, which BunkerWeb has since 1.5:
/// without whitespace, control characters and slashes.
fn client_host() -> impl Strategy<Value = String> {
    client_text().prop_map(|text| {
        text.chars()
            .filter(|&c| c > ' ' && c != '\x7f' && c != '/')
            .collect()
    })
}

/// Escapes text the way nginx does in a log format without `escape=`.
fn nginx_escape(text: &str) -> String {
    let mut escaped = String::new();
    for byte in text.bytes() {
        match byte {
            b'"' | b'\\' | ..32 | 127.. => escaped += &format!("\\x{byte:02X}"),
            _ => escaped.push(byte.into()),
        }
    }
    escaped
}

/// The text a decoder should report, given that `-` stands for nothing.
fn reported(text: &str) -> Option<&str> {
    (!matches!(text, "" | "-")).then_some(text)
}

fn assert_server_fields(decoded: &Decoded, line: &str) {
    let Decoded { event, parsed } = decoded;
    assert!(parsed, "{line}");
    assert_eq!(event.peer_ip, PEER.parse().ok(), "{line}");
    assert_eq!(event.time, Some(TIME), "{line}");
    assert_eq!(event.status_code, Some(404), "{line}");
    assert_eq!(event.bytes, Some(153), "{line}");
}

fn is_address(text: &str) -> bool {
    text.parse::<IpAddr>().is_ok()
}

/// `reported` must be the addresses that end `header`, all of them.
fn assert_forwarded_for(reported: Option<&str>, header: &str) {
    let sent: Vec<&str> = header
        .split(',')
        .map(|part| part.trim_matches(' '))
        .collect();
    let kept: Vec<&str> = reported.map_or_else(Vec::new, |list| list.split(", ").collect());
    assert!(kept.iter().all(|part| is_address(part)), "{header}");
    assert!(sent.ends_with(&kept), "{header}");
    let dropped = &sent[..sent.len() - kept.len()];
    assert!(
        dropped.last().is_none_or(|part| !is_address(part)),
        "{header}"
    );
}

fn is_unparsed(event: &Event) -> bool {
    *event
        == Event {
            source: event.source,
            kind: event.kind,
            ..Event::default()
        }
}

fn mutate(line: &str, edits: &[(u8, Index, char)]) -> String {
    let mut chars: Vec<char> = line.chars().collect();
    for (action, index, c) in edits {
        let at = index.index(chars.len() + 1);
        match action {
            0 => chars.insert(at, *c),
            1 if at < chars.len() => {
                chars.remove(at);
            }
            _ if at < chars.len() => chars[at] = *c,
            _ => {}
        }
    }
    chars.into_iter().collect()
}

proptest! {
    #[test]
    fn decoders_never_panic(line in prop_oneof![any::<String>(), client_text()]) {
        for decoder in DECODERS {
            let decoded = decoder.decode(&line);
            prop_assert!(decoded.parsed || is_unparsed(&decoded.event));
        }
    }

    #[test]
    fn damaged_lines_never_panic_or_invent_values(
        line in select(&LINES[..]),
        edits in vec(
            (0u8..3, any::<Index>(), prop_oneof![
                select(&['"', '\\', '[', ']', ' ', '-', ',', ':', '{', '}', '0', '\0', 'é'][..]),
                any::<char>(),
            ]),
            1..6,
        ),
    ) {
        let line = mutate(line, &edits);
        for decoder in DECODERS {
            let Decoded { event, parsed } = decoder.decode(&line);
            prop_assert!(parsed || is_unparsed(&event));
            if let Some(ip) = event.peer_ip {
                prop_assert!(line.split([' ', '"']).any(|word| word.parse() == Ok(ip)));
            }
            if let Some(status) = event.status_code {
                prop_assert!(line.contains(&status.to_string()));
            }
            if let Some(addresses) = event.forwarded_for {
                prop_assert!(addresses.split(", ").all(|ip| line.contains(ip)));
                prop_assert!(addresses.split(", ").all(is_address));
            }
        }
    }

    #[test]
    fn combined_lines_cannot_be_forged(
        user in client_text(),
        request in client_text(),
        referer in client_text(),
        user_agent in client_text(),
        forwarded_for in proptest::option::of(client_text()),
    ) {
        let mut line = format!(
            r#"{PEER} - {} [29/Dec/2026:10:00:00 +0700] "{}" 404 153 "{}" "{}""#,
            nginx_escape(&user),
            nginx_escape(&request),
            nginx_escape(&referer),
            nginx_escape(&user_agent),
        );
        if let Some(text) = &forwarded_for {
            line += &format!(r#" "{}""#, nginx_escape(text));
        }
        for decoder in [Decoder::NginxAccess, Decoder::BunkerwebAccess] {
            let decoded = decoder.decode(&line);
            assert_server_fields(&decoded, &line);
            let event = decoded.event;
            prop_assert_eq!(event.user.as_deref(), reported(&user));
            prop_assert_eq!(event.referer.as_deref(), reported(&referer));
            prop_assert_eq!(event.user_agent.as_deref(), reported(&user_agent));
            assert_forwarded_for(
                event.forwarded_for.as_deref(),
                forwarded_for.as_deref().unwrap_or_default(),
            );
        }
    }

    /// Proxies append the address they saw to what the client sent.
    #[test]
    fn clients_cannot_erase_what_a_proxy_added(sent in client_text()) {
        let header = format!("{sent}, 198.51.100.2");
        let text = format!(
            r#"{PEER} - - [29/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1" 404 153 "-" "-" "{}""#,
            nginx_escape(&header),
        );
        let json = json!({ "x_forwarded_for": header }).to_string();
        for line in [text, json] {
            let list = Decoder::NginxAccess.decode(&line).event.forwarded_for.unwrap_or_default();
            prop_assert_eq!(list.split(", ").last(), Some("198.51.100.2"));
            assert_forwarded_for(Some(&list), &header);
        }
    }

    #[test]
    fn bunkerweb_lines_cannot_be_forged(
        host in client_host(),
        user in client_text(),
        request in client_text(),
        user_agent in client_text(),
    ) {
        let line = format!(
            r#"{} {PEER} - 0f1e2d3c {} [29/Dec/2026:10:00:00 +0700] "{}" 404 153 "-" "{}""#,
            nginx_escape(&host),
            nginx_escape(&user),
            nginx_escape(&request),
            nginx_escape(&user_agent),
        );
        let decoded = Decoder::BunkerwebAccess.decode(&line);
        assert_server_fields(&decoded, &line);
        let event = decoded.event;
        prop_assert_eq!(event.host.as_deref(), reported(&host));
        prop_assert_eq!(event.user.as_deref(), reported(&user));
        prop_assert_eq!(event.user_agent.as_deref(), reported(&user_agent));
        prop_assert_eq!(event.forwarded_for, None);
    }

    #[test]
    fn json_lines_cannot_be_forged(
        header in client_text(),
        user in client_text(),
        url in client_text(),
    ) {
        let line = json!({
            "time": "2026-12-29T10:00:00+07:00",
            "remote_addr": PEER,
            "x_forwarded_for": header,
            "cf_connecting_ip": header,
            "user": user,
            "url": url,
            "status": "404",
            "bytes": "153",
        })
        .to_string();
        for decoder in [Decoder::NginxAccess, Decoder::BunkerwebAccess, Decoder::Json] {
            let decoded = decoder.decode(&line);
            assert_server_fields(&decoded, &line);
            let event = decoded.event;
            prop_assert_eq!(event.user.as_deref(), reported(&user));
            prop_assert_eq!(event.url.as_deref(), reported(&url));
            assert_forwarded_for(event.forwarded_for.as_deref(), &header);
            let is_one_address = is_address(&header);
            prop_assert_eq!(event.cf_connecting_ip, is_one_address.then(|| header.clone()));
        }
    }
}

/// Agents cut lines that are too long. A number or address that lost its end
/// is another number or address.
#[test]
fn cut_lines_never_yield_other_values() {
    for line in LINES {
        let whole = DECODERS.map(|decoder| decoder.decode(line).event.status_code);
        assert!(whole.contains(&Some(404)), "{line}");

        for end in 0..line.len() {
            for decoder in [
                Decoder::NginxAccess,
                Decoder::BunkerwebAccess,
                Decoder::Json,
            ] {
                let event = decoder.decode(&line[..end]).event;
                let cut = &line[..end];
                assert!(
                    event.peer_ip.is_none() || event.peer_ip == PEER.parse().ok(),
                    "{cut}"
                );
                assert!(event.time.is_none_or(|time| time == TIME), "{cut}");
                assert!(event.status_code.is_none_or(|code| code == 404), "{cut}");
                assert!(event.bytes.is_none_or(|bytes| bytes == 153), "{cut}");
                assert_eq!(event.forwarded_for, None, "{cut}");
            }
        }
    }
}
