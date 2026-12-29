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

/// The same for decoders that report no status.
const LINES_WITHOUT_STATUS: [&str; 8] = [
    r#"2026/12/29 10:00:00 [error] 12#12: *5 open() "/srv/x" failed (2: No such file or directory), client: 203.0.113.7, server: a, request: "GET /x HTTP/1.1", upstream: "http://a/", host: "a", referrer: "https://a/""#,
    "[2026-12-29T10:00:00+07:00] production.ERROR: boom\n#0 a.php(1)",
    "2026-12-29T10:00:00+07:00 web01 sshd[99]: Failed password for invalid user a b from 203.0.113.7 port 4242 ssh2",
    "Dec 29 10:00:00 web01 sshd[99]: Accepted publickey for ops from 203.0.113.7 port 4242 ssh2: ED25519 SHA256:x",
    "Dec  9 10:00:00 web01 sshd-session[99]: Connection closed by invalid user a 203.0.113.7 port 4242 [preauth]",
    "Dec 29 10:00:00 web01 sshd[99]: Received disconnect from 203.0.113.7 port 4242:11: Bye Bye [preauth]",
    "Dec 29 10:00:00 web01 sshd[99]: message repeated 2 times: [ Failed password for ops from 203.0.113.7 port 4242 ssh2]",
    "Dec 29 10:00:00 web01 sudo:   ops : TTY=pts/0 ; COMMAND=/bin/ls",
];

/// Text that a client may send to imitate parts of a log line.
const IMITATIONS: [&str; 36] = [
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
    ", client: ",
    ", client: 192.0.2.66, server: x",
    ", request: \"GET /forged HTTP/1.1\"",
    "\", host: \"forged",
    "\", referrer: \"",
    "\n2020/01/01 00:00:00 [info] 1#1: *1 x, client: 192.0.2.66, server: x",
    "\n[2020-01-01T00:00:00+00:00] local.INFO: ",
    "\n2020-01-01T00:00:00Z web01 sshd[1]: Invalid user x from 192.0.2.66 port 1",
    " from ",
    " from 192.0.2.66 port 1",
    " 192.0.2.66 port 1",
    " ssh2",
    " ssh2: ",
    " [preauth]",
    "invalid user ",
    ":11: ",
    " ssh2]",
    "message repeated 2 times: [ ",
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
        line in select([&LINES[..], &LINES_WITHOUT_STATUS[..]].concat()),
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
                prop_assert!(line.split([' ', '"', ',']).any(|word| word.parse() == Ok(ip)));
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

    /// nginx escapes nothing in its error log. The path is the decoded one, but
    /// it refuses requests with whitespace in the URL or the host.
    #[test]
    fn nginx_error_lines_cannot_be_forged(
        path in client_text(),
        padding in prop_oneof![Just(0), 1_700..2_100usize],
        url in client_host(),
        host in proptest::option::of(client_host()),
        referer in proptest::option::of(client_text()),
    ) {
        let mut line = format!(
            r#"2026/12/29 10:00:00 [error] 12#12: *5 open() "/srv/{path}{}" failed (2: No such file or directory), client: {PEER}, server: a, request: "GET /{url} HTTP/1.1""#,
            "a".repeat(padding),
        );
        if let Some(host) = &host {
            line += &format!(r#", host: "{host}""#);
        }
        if let Some(referer) = &referer {
            line += &format!(r#", referrer: "{referer}""#);
        }
        // Where nginx ends a line, also in the middle of a character.
        let line = String::from_utf8_lossy(&line.as_bytes()[..line.len().min(2_047)]);

        for decoder in [Decoder::NginxError, Decoder::BunkerwebError] {
            let Decoded { event, parsed } = decoder.decode(&line);
            prop_assert!(parsed);
            prop_assert_eq!(event.level.as_deref(), Some("error"));
            prop_assert_eq!((event.time, event.status_code), (None, None));

            let is_clear = line.len() < 2_000 && line.matches(", client: ").count() == 1;
            prop_assert_eq!(event.peer_ip, PEER.parse().ok().filter(|_| is_clear));
            let sent = (Some(format!("/{url}")), host.clone().filter(|host| !host.is_empty()));
            let read = (event.url, event.host);
            if is_clear && !referer.as_ref().is_some_and(|text| text.contains('"')) {
                prop_assert_eq!(read, sent);
            } else {
                prop_assert!(read == (None, None) || read == sent, "{line}");
            }
        }
    }

    #[test]
    fn laravel_events_cannot_be_forged(text in client_text()) {
        let line = format!("[2026-12-29T10:00:00+07:00] production.ERROR: {text}");
        let Decoded { event, parsed } = Decoder::Laravel.decode(&line);
        prop_assert!(parsed);
        prop_assert_eq!(event.time, Some(TIME));
        prop_assert_eq!(event.level.as_deref(), Some("error"));
        prop_assert_eq!((event.peer_ip, event.status_code), (None, None));
        let message = event.message.unwrap_or_default();
        prop_assert!(text.starts_with(&message) && !message.contains('\n'));
    }

    #[test]
    fn sshd_lines_cannot_be_forged(user in client_text(), text in client_text()) {
        let is_clear = !user.contains(" ssh2:");
        // sshd does not always know the address.
        for peer in [PEER, "UNKNOWN"] {
            // Whether the client can hide its address by its choice of texts.
            for (message, is_clear) in [
                (format!("Failed password for invalid user {user} from {peer} port 4242"), is_clear),
                (format!("Failed password for invalid user {user} from {peer} port 4242 ssh2"), is_clear),
                (format!("Accepted publickey for {user} from {peer} port 4242 ssh2: ED25519 SHA256:x"), is_clear),
                (format!("Failed publickey for {user} from {peer} port 4242 ssh2: ED25519-CERT SHA256:x ID {text} (serial 0) CA ED25519 SHA256:y"), false),
                (format!("Failed publickey for {user} from {peer} port 4242 ssh2: ED25519-CERT SHA256:x ID {text}"), false),
                (format!("Failed password for invalid user {user} from {peer} port 4242 ssh2 [preauth]"), false),
                (format!("Invalid user {user} from {peer}"), true),
                (format!("Invalid user {user} from {peer} port 4242"), true),
                (format!("error: maximum authentication attempts exceeded for {user} from {peer} port 4242 ssh2 [preauth]"), true),
                (format!("Connection closed by invalid user {user} {peer} port 4242 [preauth]"), true),
                (format!("Connection reset by authenticating user {user} {peer} port 4242 [preauth]"), true),
                (format!("Disconnected from user {user} {peer} port 4242"), true),
                (format!("Received disconnect from {peer} port 4242:11: {text}"), true),
                (format!("Received disconnect from {peer} port 4242:11: {text} [preauth]"), true),
            ] {
                // How rsyslog writes the same message again.
                let repeated = format!("message repeated 2 times: [ {message}]");
                for message in [message, repeated] {
                    let line = format!("2026-12-29T10:00:00+07:00 web01 sshd[99]: {message}");
                    for decoder in [Decoder::Auth, Decoder::Syslog] {
                        let Decoded { event, parsed } = decoder.decode(&line);
                        prop_assert!(parsed);
                        prop_assert_eq!((event.time, event.status_code), (Some(TIME), None));
                        prop_assert_eq!(event.message.as_ref(), Some(&message));
                        prop_assert!(
                            event.peer_ip == peer.parse().ok() || (event.peer_ip.is_none() && !is_clear),
                            "{message}"
                        );
                    }
                }
            }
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

#[test]
fn cut_lines_without_status_never_yield_other_values() {
    for line in LINES_WITHOUT_STATUS {
        assert!(
            DECODERS
                .iter()
                .any(|decoder| *decoder != Decoder::Raw && decoder.decode(line).parsed)
        );

        for end in 0..line.len() {
            let cut = &line[..end];
            for decoder in DECODERS {
                let event = decoder.decode(cut).event;
                assert!(
                    event.peer_ip.is_none() || event.peer_ip == PEER.parse().ok(),
                    "{cut}"
                );
                assert!(event.time.is_none_or(|time| time == TIME), "{cut}");
                assert_eq!(event.status_code, None, "{cut}");
            }
        }
    }
}
