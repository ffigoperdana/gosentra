//! Syslog lines, and what the login programs say in them.
//!
//! The user name in a message from sshd is what the client sent, spaces
//! included, and so are the reason of a disconnect and the name in a
//! certificate. They can imitate the rest of the message.
//!
//! rsyslog can replace repeated lines by one with their number, which stays in
//! the message only: how often such a line counts is up to the rules.

use std::net::IpAddr;

use time::format_description::StaticFormatDescription;
use time::format_description::well_known::Iso8601;
use time::macros::format_description;
use time::parsing::Parsed;
use time::{OffsetDateTime, PrimitiveDateTime};

use crate::{Event, event, http};

const OLD_TIME: StaticFormatDescription =
    format_description!("[month repr:short] [day padding:space] [hour]:[minute]:[second]");

/// The length of `Dec 29 10:00:00`.
const OLD_TIME_LEN: usize = 15;

/// The last address in a message from sshd only counts if it starts within this
/// many bytes.
///
/// sshd cuts messages at 500 characters, and a name can grow when it is escaped,
/// so a client can have the cut remove its real address and leave one of its
/// own. For that, the up to 200 bytes of its name must fill the 500 characters.
/// Only spaces can follow the false address, because they can get lost, and they
/// do not grow. So most of the characters stand before that address: it cannot
/// start before about the 380th.
const LAST_ADDRESS_WITHIN: usize = 256;

/// Reads `time host program[pid]: message`.
pub(crate) fn decode(line: &str) -> Option<Event> {
    let (time, rest) = split_time(line)?;
    // `Event::host` is the requested site, not the machine that logs.
    let (_host, rest) = rest.split_once(' ')?;
    let (tag, message) = rest.split_once(' ').unwrap_or((rest, ""));
    let program = program(tag)?;
    let (peer_ip, user) = match program {
        "sshd" | "sshd-session" => sshd(repeated(message).unwrap_or(message)).unzip(),
        "sudo" => (None, sudo_user(message)),
        _ => (None, None),
    };
    let text = |text: &str| (!text.is_empty()).then(|| text.to_owned());
    Some(Event {
        time,
        peer_ip,
        user: user.and_then(text),
        program: text(program),
        message: text(message),
        ..Event::default()
    })
}

/// Whether the line comes from a program that logs people in.
pub(crate) fn is_auth(event: &Event) -> bool {
    matches!(
        event.program.as_deref(),
        Some("sshd" | "sshd-session" | "sudo" | "su" | "login" | "systemd-logind")
    )
}

/// Splits off the time, which has a value only if it names its zone.
fn split_time(line: &str) -> Option<(Option<OffsetDateTime>, &str)> {
    if let Some((time, rest)) = line.split_at_checked(OLD_TIME_LEN)
        && Parsed::new()
            .parse_items(time.as_bytes(), OLD_TIME)
            .is_ok_and(<[u8]>::is_empty)
    {
        return Some((None, rest.strip_prefix(' ')?));
    }
    let (time, rest) = line.split_once(' ')?;
    let zoned = OffsetDateTime::parse(time, &Iso8601::DEFAULT).ok();
    if zoned.is_none() {
        PrimitiveDateTime::parse(time, &Iso8601::DEFAULT).ok()?;
    }
    Some((zoned.and_then(event::in_utc), rest))
}

/// The name in `program[pid]:` or `program:`.
fn program(tag: &str) -> Option<&str> {
    let tag = tag.strip_suffix(':')?;
    let name = tag
        .strip_suffix(']')
        .and_then(|tag| tag.rsplit_once('['))
        .map_or(tag, |(name, _pid)| name);
    (!name.is_empty()).then_some(name)
}

/// The text in rsyslog's `message repeated 2 times: [ ...]`.
fn repeated(message: &str) -> Option<&str> {
    let (times, rest) = after(message, &["message repeated "])?.split_once(" times: [ ")?;
    http::number(times)?;
    let text = rest.strip_suffix(']')?;
    Some(text.strip_suffix(' ').unwrap_or(text))
}

/// The address and user name in a message from sshd. Only messages of a known
/// shape have them, because an address in any other place can be made up.
///
/// Very old versions, without privilege separation, also log a method of any
/// length that the client chose, so their messages can still be forged.
fn sshd(message: &str) -> Option<(IpAddr, &str)> {
    let disconnect = [
        "Received disconnect from ",
        "error: Received disconnect from ",
    ];
    if let Some(rest) = after(message, &disconnect) {
        // The client chooses the end.
        let (peer, rest) = rest.split_once(" port ")?;
        let (port, _reason) = rest.split_once(':')?;
        return Some((address(peer, port)?, ""));
    }

    // In all others it chooses the text before the address, so the last one counts.
    let (start, peer, user) = login(message).or_else(|| closed(message))?;
    (start < LAST_ADDRESS_WITHIN).then_some((peer, user))
}

/// Where the last address starts, the address, and the user name, in a message
/// that has ` from ` before the address.
fn login(message: &str) -> Option<(usize, IpAddr, &str)> {
    let (before, rest) = message.rsplit_once(" from ")?;
    let start = message.len() - rest.len();
    if let Some(user) = after(before, &["Invalid user "]) {
        // Old versions do not log the port.
        let (peer, port) = rest.split_once(" port ").unwrap_or((rest, "0"));
        return Some((start, address(peer, port)?, user));
    }

    let (rest, end) = rest.split_once(" ssh2").unwrap_or((rest, ""));
    let too_many = ["error: maximum authentication attempts exceeded for "];
    let user = if let Some(user) = after(before, &too_many) {
        (end == " [preauth]").then_some(user)?
    } else {
        let (method, user) = after(before, &["Failed ", "Accepted "])?.split_once(" for ")?;
        let is_end = end.is_empty() || end.starts_with(": ");
        // `ssh2: ` can be followed by the name in a certificate, so an address
        // after it may be as false as one in the user name before it.
        if method.contains(' ') || !is_end || user.contains(" ssh2:") {
            return None;
        }
        user
    };
    let (peer, port) = rest.split_once(" port ")?;
    let user = after(user, &["invalid user "]).unwrap_or(user);
    Some((start, address(peer, port)?, user))
}

/// The same for messages that end in `[user ]address port number`.
fn closed(message: &str) -> Option<(usize, IpAddr, &str)> {
    let rest = message.strip_suffix(" [preauth]").unwrap_or(message);
    let (rest, port) = rest.rsplit_once(" port ")?;
    let (before, peer) = rest.rsplit_once(' ')?;
    let closed = [
        "Connection closed by",
        "Connection reset by",
        "Disconnected from",
    ];
    let mut user = after(before, &closed)?;
    if !user.is_empty() {
        user = user.strip_prefix(' ')?;
    }
    let known = ["invalid user ", "authenticating user ", "user "];
    let user = after(user, &known).unwrap_or(user);
    Some((before.len() + 1, address(peer, port)?, user))
}

/// The rest of a text that starts with one of `starts`.
fn after<'a>(text: &'a str, starts: &[&str]) -> Option<&'a str> {
    starts.iter().find_map(|start| text.strip_prefix(start))
}

fn address(ip: &str, port: &str) -> Option<IpAddr> {
    http::number(port)?;
    ip.parse().ok()
}

/// The user in `ops : TTY=pts/0 ; ...`, which sudo pads with spaces.
fn sudo_user(message: &str) -> Option<&str> {
    let (user, _) = message.trim_start_matches(' ').split_once(" : ")?;
    (!user.contains(' ')).then_some(user)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use time::macros::datetime;

    use crate::{Decoder, Event};

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7));

    /// Decodes a line that must have the format's shape.
    fn decode(line: &str) -> Event {
        let decoded = Decoder::Auth.decode(line);
        assert!(decoded.parsed, "{line}");
        decoded.event
    }

    /// Address and user name in a message from sshd.
    fn sshd(message: &str) -> (Option<IpAddr>, Option<String>) {
        let event = decode(&format!("Dec 29 10:00:00 web01 sshd[99]: {message}"));
        assert_eq!(event.program.as_deref(), Some("sshd"));
        assert_eq!(event.message.as_deref(), Some(message));
        (event.peer_ip, event.user)
    }

    #[test]
    fn reads_failed_logins() {
        let line = "Dec 29 10:00:00 web01 sshd[99]: Failed password for invalid user admin from 203.0.113.7 port 4242 ssh2";
        assert_eq!(
            decode(line),
            Event {
                source: "auth",
                kind: "syslog",
                peer_ip: Some(PEER),
                user: Some("admin".to_owned()),
                program: Some("sshd".to_owned()),
                message: Some(
                    "Failed password for invalid user admin from 203.0.113.7 port 4242 ssh2"
                        .to_owned()
                ),
                ..Event::default()
            }
        );
    }

    #[test]
    fn reads_logins_with_a_time_that_names_its_zone() {
        let line = "2026-12-29T10:00:00.5+07:00 web01 sshd-session[99]: Accepted publickey for ops from 203.0.113.7 port 1 ssh2";
        assert_eq!(
            decode(line),
            Event {
                source: "auth",
                kind: "syslog",
                time: Some(datetime!(2026-12-29 03:00:00.5 UTC)),
                peer_ip: Some(PEER),
                user: Some("ops".to_owned()),
                program: Some("sshd-session".to_owned()),
                message: Some("Accepted publickey for ops from 203.0.113.7 port 1 ssh2".to_owned()),
                ..Event::default()
            }
        );
    }

    #[test]
    fn the_decoder_syslog_recognizes_auth_programs() {
        for (program, source) in [
            ("sshd", "auth"),
            ("sshd-session", "auth"),
            ("sudo", "auth"),
            ("su", "auth"),
            ("login", "auth"),
            ("systemd-logind", "auth"),
            ("kernel", "raw"),
            ("CRON", "raw"),
            ("sshd2", "raw"),
            ("SSHD", "raw"),
        ] {
            let line = format!("Dec 29 10:00:00 web01 {program}[1]: usb 1-1");
            let expected = Event {
                source: "auth",
                kind: "syslog",
                program: Some(program.to_owned()),
                message: Some("usb 1-1".to_owned()),
                ..Event::default()
            };
            assert_eq!(decode(&line), expected);

            let decoded = Decoder::Syslog.decode(&line);
            assert!(decoded.parsed);
            assert_eq!(decoded.event, Event { source, ..expected });
        }

        let line =
            "Dec 29 10:00:00 web01 sshd[99]: Accepted password for ops from 203.0.113.7 port 1";
        assert_eq!(Decoder::Syslog.decode(line).event, decode(line));
        assert_eq!(decode(line).peer_ip, Some(PEER));
    }

    #[test]
    fn reads_every_header() {
        let utc = Some(datetime!(2026-12-29 03:00 UTC));
        for (header, time, program) in [
            ("Dec 29 10:00:00 web01 kernel:", None, "kernel"),
            ("Dec  9 10:00:00 web01 kernel:", None, "kernel"),
            // How the agent writes entries from journald.
            ("Dec 09 10:00:00 web01 kernel:", None, "kernel"),
            ("2026-12-29T03:00:00Z web01 cron[7]:", utc, "cron"),
            ("2026-12-29T10:00:00+07:00 web01 cron[7]:", utc, "cron"),
            ("2026-12-29T10:00:00+0700 web01 cron[7]:", utc, "cron"),
            ("2026-12-29T10:00:00 web01 cron[7]:", None, "cron"),
            (
                "Dec 29 10:00:00 2001:db8::1 postfix/smtpd[7]:",
                None,
                "postfix/smtpd",
            ),
            ("Dec 29 10:00:00 web01 (sd-pam)[7]:", None, "(sd-pam)"),
        ] {
            let event = decode(&format!("{header} a: b"));
            assert_eq!(event.time, time, "{header}");
            assert_eq!(event.program.as_deref(), Some(program));
            assert_eq!(event.message.as_deref(), Some("a: b"));
            assert_eq!(event.host, None);
            assert_eq!(decode(header).message, None);
        }
    }

    #[test]
    fn rejects_lines_of_another_shape() {
        for line in [
            "",
            "hello world",
            "Dec 29 10:00:00",
            "Dec 29 10:00:00 web01",
            "Dec 29 10:00:00 web01 last message repeated 2 times",
            "Dec 29 10:00:00 web01 -- MARK --",
            "Dec 29 10:00:00 web01 : x",
            "Dec 29 10:00:00 web01 [7]: x",
            "Dez 29 10:00:00 web01 kernel: x",
            "Dec 32 10:00:00 web01 kernel: x",
            "Dec 29 25:00:00 web01 kernel: x",
            "Dec 29 10:00 web01 kernel: x",
            "Dec 29 10:00:00web01 kernel: x",
            "2026-12-32T10:00:00Z web01 kernel: x",
            "2026-12-29 10:00:00 web01 kernel: x",
        ] {
            for decoder in [Decoder::Auth, Decoder::Syslog] {
                assert!(!decoder.decode(line).parsed, "{line}");
            }
        }
    }

    #[test]
    fn reads_sshd_messages_that_name_the_client() {
        for (message, user) in [
            (
                "Failed password for ops from 203.0.113.7 port 1 ssh2",
                "ops",
            ),
            ("Failed password for ops from 203.0.113.7 port 1", "ops"),
            (
                "Failed none for invalid user a b from 203.0.113.7 port 1 ssh2",
                "a b",
            ),
            (
                "Failed password for invalid user  from 203.0.113.7 port 1 ssh2",
                "",
            ),
            (
                "Failed publickey for ops from 203.0.113.7 port 1 ssh2: RSA SHA256:abc",
                "ops",
            ),
            (
                "Accepted keyboard-interactive/pam for ops from 203.0.113.7 port 1 ssh2",
                "ops",
            ),
            (
                "Accepted publickey for ops from 203.0.113.7 port 1 ssh2: ED25519 SHA256:abc",
                "ops",
            ),
            ("Invalid user admin from 203.0.113.7 port 1", "admin"),
            ("Invalid user admin from 203.0.113.7", "admin"),
            ("Invalid user  from 203.0.113.7 port 1", ""),
            (
                "error: maximum authentication attempts exceeded for ops from 203.0.113.7 port 1 ssh2 [preauth]",
                "ops",
            ),
            (
                "error: maximum authentication attempts exceeded for invalid user admin from 203.0.113.7 port 1 ssh2 [preauth]",
                "admin",
            ),
            ("Connection closed by 203.0.113.7 port 1", ""),
            ("Connection closed by 203.0.113.7 port 1 [preauth]", ""),
            (
                "Connection closed by invalid user admin 203.0.113.7 port 1 [preauth]",
                "admin",
            ),
            (
                "Connection closed by invalid user  203.0.113.7 port 1 [preauth]",
                "",
            ),
            ("Connection closed by ops 203.0.113.7 port 1", "ops"),
            ("Connection reset by 203.0.113.7 port 1 [preauth]", ""),
            (
                "Connection reset by authenticating user ops 203.0.113.7 port 1 [preauth]",
                "ops",
            ),
            ("Disconnected from 203.0.113.7 port 1", ""),
            (
                "Disconnected from authenticating user ops 203.0.113.7 port 1 [preauth]",
                "ops",
            ),
            (
                "Disconnected from invalid user a b 203.0.113.7 port 1 [preauth]",
                "a b",
            ),
            // Of a client that had logged in.
            ("Disconnected from user ops 203.0.113.7 port 1", "ops"),
            (
                "Received disconnect from 203.0.113.7 port 1:11: Bye Bye [preauth]",
                "",
            ),
            ("Received disconnect from 203.0.113.7 port 1:11: ", ""),
            (
                "error: Received disconnect from 203.0.113.7 port 1:3: com.jcraft.jsch.JSchException: Auth fail [preauth]",
                "",
            ),
        ] {
            let user = (!user.is_empty()).then(|| user.to_owned());
            assert_eq!(sshd(message), (Some(PEER), user), "{message}");
            // IPv6 addresses hold the separators of other parts.
            assert_eq!(
                sshd(&message.replace("203.0.113.7", "2001:db8::7")).0,
                "2001:db8::7".parse().ok(),
                "{message}"
            );
            // What sshd writes if it does not know the address.
            let unknown = message.replace("203.0.113.7", "UNKNOWN");
            assert_eq!(sshd(&unknown), (None, None), "{message}");
        }
    }

    /// The client is 203.0.113.7, everything else in these is its choice.
    #[test]
    fn user_names_that_imitate_the_end_do_not_replace_the_address() {
        for forged in [
            "x from 192.0.2.66",
            "x from 192.0.2.66 port 1",
            "x from 192.0.2.66 port 1 ssh2",
            "x from 192.0.2.66 port 1 ssh2 [preauth]",
            "x 192.0.2.66 port 1",
            "x 192.0.2.66 port 1 [preauth]",
            " from 192.0.2.66 port 1",
            "invalid user x from 192.0.2.66 port 1",
            "user x 192.0.2.66 port 1",
        ] {
            for message in [
                format!("Failed password for invalid user {forged} from 203.0.113.7 port 4242"),
                format!(
                    "Failed password for invalid user {forged} from 203.0.113.7 port 4242 ssh2"
                ),
                format!(
                    "Failed password for invalid user {forged} from 203.0.113.7 port 4242 ssh2: x"
                ),
                format!("Invalid user {forged} from 203.0.113.7"),
                format!("Invalid user {forged} from 203.0.113.7 port 4242"),
                format!(
                    "error: maximum authentication attempts exceeded for invalid user {forged} from 203.0.113.7 port 4242 ssh2 [preauth]"
                ),
                format!(
                    "Connection closed by invalid user {forged} 203.0.113.7 port 4242 [preauth]"
                ),
                format!("Connection reset by invalid user {forged} 203.0.113.7 port 4242"),
                format!("Disconnected from invalid user {forged} 203.0.113.7 port 4242 [preauth]"),
            ] {
                assert_eq!(
                    sshd(&message),
                    (Some(PEER), Some(forged.to_owned())),
                    "{message}"
                );
                // The forged address must not take the place of an unreadable one.
                let unknown = message.replace("203.0.113.7", "UNKNOWN");
                assert_eq!(sshd(&unknown), (None, None), "{unknown}");
            }
        }
    }

    /// Certificates carry a text that whoever made them chose. After `ssh2:` it
    /// looks the same as a user name before it.
    #[test]
    fn two_possible_ends_leave_the_address_empty() {
        for message in [
            "Failed password for invalid user x from 192.0.2.66 port 1 ssh2: y from 203.0.113.7 port 4242 ssh2",
            "Failed password for invalid user x from 192.0.2.66 port 1 ssh2: y from 203.0.113.7 port 4242 ssh2 [preauth]",
            "Failed password for invalid user x from 192.0.2.66 port 1 ssh2: y from UNKNOWN port 4242 ssh2",
            "Failed publickey for ops from 203.0.113.7 port 4242 ssh2: ED25519-CERT SHA256:abc ID x from 192.0.2.66 port 1 ssh2: y (serial 0) CA ED25519 SHA256:def",
            // The same, cut short on its way to us.
            "Failed publickey for ops from 203.0.113.7 port 4242 ssh2: ED25519-CERT SHA256:abc ID x from 192.0.2.66 port 1 ssh2",
            "Failed publickey for ops from 203.0.113.7 port 4242 ssh2: ED25519-CERT SHA256:abc ID x from 192.0.2.66 port 1",
            "Failed publickey for ops from 203.0.113.7 port 4242 ssh2: from 192.0.2.66 port 1",
        ] {
            assert_eq!(sshd(message), (None, None), "{message}");
        }
    }

    /// The real address, 203.0.113.7, is behind the place where sshd cuts.
    #[test]
    fn an_address_at_the_end_of_a_cut_message_does_not_count() {
        for start in [
            "Connection closed by",
            "Connection reset by",
            "Disconnected from",
        ] {
            let start = format!("{start} invalid user ");
            let forged = " 192.0.2.66 port 1";
            // Control characters of the name, as they are logged.
            let filler = r"\\001".repeat(89);
            let rest = 500 - start.len() - filler.len() - forged.len();
            for message in [
                format!("{start}{filler}{}{forged}", "a".repeat(rest)),
                // Spaces followed, which journald drops.
                format!("{start}{}{forged}", r"\\001".repeat(75)),
            ] {
                assert_eq!(sshd(&message), (None, None), "{message}");
                let repeated = format!("message repeated 2 times: [ {message}]");
                assert_eq!(sshd(&repeated), (None, None), "{repeated}");
            }
        }
    }

    #[test]
    fn the_last_address_counts_in_the_first_256_bytes() {
        for (start, before, after) in [
            (
                "Failed password for invalid user ",
                " from ",
                " port 1 ssh2",
            ),
            (
                "Accepted publickey for ",
                " from ",
                " port 1 ssh2: ED25519 SHA256:abc",
            ),
            ("Invalid user ", " from ", " port 1"),
            ("Invalid user ", " from ", ""),
            (
                "error: maximum authentication attempts exceeded for ",
                " from ",
                " port 1 ssh2 [preauth]",
            ),
            (
                "Connection closed by invalid user ",
                " ",
                " port 1 [preauth]",
            ),
            ("Connection reset by authenticating user ", " ", " port 1"),
            ("Disconnected from user ", " ", " port 1"),
        ] {
            for (position, peer) in [(255, Some(PEER)), (256, None)] {
                let name = "a".repeat(position - start.len() - before.len());
                let message = format!("{start}{name}{before}203.0.113.7{after}");
                assert_eq!(sshd(&message), (peer, peer.map(|_| name)), "{message}");
                let repeated = format!("message repeated 2 times: [ {message}]");
                assert_eq!(sshd(&repeated).0, peer, "{repeated}");
            }
        }
        // The first one is real wherever the message was cut.
        let message = format!(
            "Received disconnect from 203.0.113.7 port 1:11: {}",
            "a".repeat(452)
        );
        assert_eq!(sshd(&message).0, Some(PEER));
    }

    #[test]
    fn disconnect_messages_do_not_replace_the_address() {
        for forged in [
            "x from 192.0.2.66 port 1",
            "x from 192.0.2.66 port 1 [preauth]",
            "Received disconnect from 192.0.2.66 port 1:11: x",
            " 192.0.2.66 port 1",
        ] {
            for start in ["", "error: "] {
                let message =
                    format!("{start}Received disconnect from 203.0.113.7 port 4242:11: {forged}");
                assert_eq!(sshd(&message), (Some(PEER), None));
                let unknown = message.replace("203.0.113.7", "UNKNOWN");
                assert_eq!(sshd(&unknown), (None, None));
            }
        }
    }

    #[test]
    fn other_sshd_messages_name_nobody() {
        for message in [
            "Server listening on 0.0.0.0 port 22.",
            "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.7  user=ops",
            "Failed password for ops from 203.0.113.7 port 1 ssh2 x",
            "Failed password for ops from 203.0.113.7 port 1 ssh2:",
            "Failed password for ops from 203.0.113.7 port 1 ssh2 [preauth]",
            "Failed password for ops from 203.0.113.7 port 1x ssh2",
            "Failed password for ops from 203.0.113.7 port ssh2",
            "Failed password for ops from 203.0.113.7",
            "Failed a b for ops from 203.0.113.7 port 1 ssh2",
            "Failed password from 203.0.113.7 port 1 ssh2",
            "x Failed password for ops from 203.0.113.7 port 1 ssh2",
            "Invalid user admin from 203.0.113.7 port 1 [preauth]",
            "Invalid user admin from 203.0.113.7:1",
            "maximum authentication attempts exceeded for ops from 203.0.113.7 port 1 ssh2 [preauth]",
            "error: maximum authentication attempts exceeded for ops from 203.0.113.7 port 1 ssh2",
            "Connection closed by 203.0.113.7",
            "Connection closed by 203.0.113.7 port 1 x",
            "Connection from 192.0.2.66 port 1 on 203.0.113.7 port 22",
            "Received disconnect from 203.0.113.7: 11: x from 192.0.2.66 port 1:11: x",
            "Received disconnect from 203.0.113.7 port 1",
            "error: Received disconnect from 203.0.113.7: 3: x from 192.0.2.66 port 1:3: x",
            "Did not receive identification string from 203.0.113.7 port 1",
        ] {
            assert_eq!(sshd(message), (None, None), "{message}");
        }
    }

    #[test]
    fn reads_repeated_messages() {
        let message =
            "message repeated 2 times: [ Failed password for root from 203.0.113.7 port 4242 ssh2]";
        let line = format!("Dec 29 10:00:00 web01 sshd[99]: {message}");
        for decoder in [Decoder::Auth, Decoder::Syslog] {
            let decoded = decoder.decode(&line);
            assert!(decoded.parsed);
            assert_eq!(
                decoded.event,
                Event {
                    source: "auth",
                    kind: "syslog",
                    peer_ip: Some(PEER),
                    user: Some("root".to_owned()),
                    program: Some("sshd".to_owned()),
                    message: Some(message.to_owned()),
                    ..Event::default()
                }
            );
        }

        for (inner, user) in [
            ("Invalid user admin from 203.0.113.7 port 1 ", Some("admin")),
            (
                "Connection closed by invalid user admin 203.0.113.7 port 1 [preauth]",
                Some("admin"),
            ),
            (
                "Received disconnect from 203.0.113.7 port 1:11: Bye Bye [preauth]",
                None,
            ),
        ] {
            let user = user.map(str::to_owned);
            let message = format!("message repeated 10 times: [ {inner}]");
            assert_eq!(sshd(&message), (Some(PEER), user), "{message}");
        }
    }

    #[test]
    fn user_names_that_imitate_the_end_of_a_repeated_message_do_not_replace_the_address() {
        let forged = "x from 192.0.2.66 port 1 ssh2]";
        for message in [
            format!("Failed password for invalid user {forged} from 203.0.113.7 port 4242 ssh2"),
            format!("Invalid user {forged} from 203.0.113.7 port 4242"),
            format!("Connection closed by invalid user {forged} 203.0.113.7 port 4242 [preauth]"),
        ] {
            let real = (Some(PEER), Some(forged.to_owned()));
            assert_eq!(sshd(&message), real, "{message}");
            let repeated = format!("message repeated 2 times: [ {message}]");
            assert_eq!(sshd(&repeated), real, "{repeated}");
        }
    }

    #[test]
    fn other_repeated_messages_name_nobody() {
        let login = "Failed password for root from 203.0.113.7 port 4242 ssh2";
        for message in [
            "message repeated 2 times: [ Server listening on 203.0.113.7 port 22.]".to_owned(),
            "message repeated 2 times: [ ]".to_owned(),
            "message repeated 2 times: []".to_owned(),
            // rsyslog shortens the text, here in the name in a certificate.
            format!(
                "message repeated 2 times: [ {login}: ED25519-CERT SHA256:abc ID x from 192.0.2.66 port 1 ssh2]"
            ),
            // Not exactly the wrapper.
            format!("message repeated 2 times: [ {login}"),
            format!("message repeated 2 times: [ {login}] x"),
            format!("message repeated 2 times: [ {login}  ]"),
            format!("message repeated 2 times: [{login}]"),
            format!("message repeated  times: [ {login}]"),
            format!("message repeated two times: [ {login}]"),
            format!("x message repeated 2 times: [ {login}]"),
            format!("message repeated 2 times: [ message repeated 2 times: [ {login}]]"),
            format!("{login}]"),
        ] {
            assert_eq!(sshd(&message), (None, None), "{message}");
        }
    }

    #[test]
    fn only_sshd_names_the_client() {
        for program in ["sudo", "su", "login", "cron"] {
            let event = decode(&format!(
                "Dec 29 10:00:00 web01 {program}: Failed password for ops from 192.0.2.66 port 1 ssh2"
            ));
            assert_eq!((event.peer_ip, event.user), (None, None));
        }
    }

    #[test]
    fn reads_who_used_sudo() {
        let line = "Dec 29 10:00:00 web01 sudo:   ops : TTY=pts/0 ; PWD=/home/ops ; USER=root ; COMMAND=/bin/ls";
        assert_eq!(
            decode(line),
            Event {
                source: "auth",
                kind: "syslog",
                user: Some("ops".to_owned()),
                program: Some("sudo".to_owned()),
                message: Some(
                    "  ops : TTY=pts/0 ; PWD=/home/ops ; USER=root ; COMMAND=/bin/ls".to_owned()
                ),
                ..Event::default()
            }
        );
        for (message, user) in [
            (
                "ops : 3 incorrect password attempts ; TTY=pts/0",
                Some("ops"),
            ),
            ("ops : TTY=pts/0 ; COMMAND=/bin/echo root : x", Some("ops")),
            (
                "pam_unix(sudo:session): session opened for user root by ops(uid=1000)",
                None,
            ),
            ("unable to resolve host web01 : x", None),
            (" : x", None),
        ] {
            let event = decode(&format!("Dec 29 10:00:00 web01 sudo[7]: {message}"));
            assert_eq!(event.user.as_deref(), user, "{message}");
        }
    }
}
