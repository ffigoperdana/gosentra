//! BunkerWeb access logs: nginx's `combined` format behind the requested host,
//! since 1.6 with a request id before the user.

use crate::{Event, http};

/// Reads `$host $remote_addr - $request_id $user [$time_local] "$request" ...`,
/// the same without the request id, and `combined`.
pub(crate) fn decode(line: &str) -> Option<Event> {
    let (client, event) = http::split_client(line)?;
    // The requested host can be an address as well, so the first word does not
    // tell the formats apart. Only in `combined` is a dash the second one.
    if let Some((peer_ip, user)) = http::peer_and_user(client) {
        return Some(Event {
            peer_ip,
            user: http::text(user),
            ..event
        });
    }

    // The address is the second word, because nginx refuses a host with spaces
    // since 1.21.1. This format is therefore only safe to read from BunkerWeb
    // 1.5 (nginx 1.24) on. In 1.4 (nginx 1.20) a client could forge the address.
    let (host, rest) = client.split_once(' ')?;
    let (peer_ip, user) = http::peer_and_user(rest)?;
    let user = user
        .split_once(' ')
        .map_or(user, |(_request_id, user)| user);
    Some(Event {
        peer_ip,
        host: http::text(host),
        user: http::text(user),
        ..event
    })
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use crate::{Decoder, Event};

    /// Decodes a line that must have the format's shape.
    fn decode(line: &str) -> Event {
        let decoded = Decoder::BunkerwebAccess.decode(line);
        assert!(decoded.parsed, "{line}");
        decoded.event
    }

    /// A line that starts with `head`.
    fn with_head(head: &str) -> String {
        format!(r#"{head} [29/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1" 200 5 "-" "x""#)
    }

    #[test]
    fn reads_bunkerweb_1_6_lines() {
        let line = r#"app.example.internal 203.0.113.7 - 0f1e2d3c - [29/Dec/2026:10:00:00 +0700] "POST /login HTTP/2.0" 403 0 "-" "x""#;
        assert_eq!(
            decode(line),
            Event {
                source: "bunkerweb",
                kind: "access",
                time: Some(datetime!(2026-12-29 03:00 UTC)),
                peer_ip: Some([203, 0, 113, 7].into()),
                method: Some("POST".to_owned()),
                url: Some("/login".to_owned()),
                status_code: Some(403),
                bytes: Some(0),
                user_agent: Some("x".to_owned()),
                host: Some("app.example.internal".to_owned()),
                ..Event::default()
            }
        );
    }

    #[test]
    fn reads_the_user_with_and_without_request_id() {
        for (head, user) in [
            ("app.example.internal 203.0.113.7 - -", None),
            ("app.example.internal 203.0.113.7 - ops", Some("ops")),
            ("app.example.internal 203.0.113.7 - 0f1e2d3c -", None),
            (
                "app.example.internal 203.0.113.7 - 0f1e2d3c ops",
                Some("ops"),
            ),
            (
                "app.example.internal 203.0.113.7 - 0f1e2d3c a [b] - 192.0.2.66 - c",
                Some("a [b] - 192.0.2.66 - c"),
            ),
        ] {
            let event = decode(&with_head(head));
            assert_eq!(event.user.as_deref(), user, "{head}");
            assert_eq!(event.host.as_deref(), Some("app.example.internal"));
            assert_eq!(event.peer_ip, Some([203, 0, 113, 7].into()));
            assert_eq!(event.status_code, Some(200));
        }
    }

    #[test]
    fn requested_address_is_not_the_peer() {
        // Scanners that ask for an address instead of a name.
        let event = decode(&with_head("192.0.2.66 203.0.113.7 - 0f1e2d3c -"));
        assert_eq!(event.host.as_deref(), Some("192.0.2.66"));
        assert_eq!(event.peer_ip, Some([203, 0, 113, 7].into()));
    }

    #[test]
    fn reads_combined_lines() {
        let event = decode(&with_head("203.0.113.7 - ops smith"));
        assert_eq!(event.source, "bunkerweb");
        assert_eq!(event.host, None);
        assert_eq!(event.user.as_deref(), Some("ops smith"));
        assert_eq!(event.peer_ip, Some([203, 0, 113, 7].into()));
    }

    #[test]
    fn reads_odd_hosts() {
        for (logged, host) in [
            ("_", Some("_")),
            ("", None),
            ("[2001:db8::7]:8443", Some("[2001:db8::7]:8443")),
            // The client decides whether a line starts like JSON.
            ("{}", Some("{}")),
            (r"{\x22ip\x22:1}", Some(r#"{"ip":1}"#)),
        ] {
            let event = decode(&with_head(&format!("{logged} 203.0.113.7 - 0f1e2d3c -")));
            assert_eq!(event.host.as_deref(), host);
            assert_eq!(event.peer_ip, Some([203, 0, 113, 7].into()));
        }
    }

    #[test]
    fn peer_that_is_not_an_address_stays_empty() {
        let event = decode(&with_head("192.0.2.66 unix: - 0f1e2d3c -"));
        assert_eq!(event.peer_ip, None);
        assert_eq!(event.host.as_deref(), Some("192.0.2.66"));
    }

    #[test]
    fn rejects_lines_of_another_shape() {
        for line in [
            "",
            "hello world",
            &with_head("app.example.internal"),
            &with_head("app.example.internal 203.0.113.7"),
            &with_head("app.example.internal 203.0.113.7 ops"),
            &with_head("app.example.internal x 203.0.113.7 - -"),
        ] {
            let decoded = Decoder::BunkerwebAccess.decode(line);
            assert!(!decoded.parsed, "{line}");
            assert_eq!(
                decoded.event,
                Event {
                    source: "bunkerweb",
                    kind: "access",
                    ..Event::default()
                }
            );
        }
    }
}
