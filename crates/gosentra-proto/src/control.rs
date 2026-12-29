//! Control messages (`#!-...`): parsing what agents send and building replies.

use serde_json::Value;

/// Reply to a startup or keepalive message. The trailing space is part of it.
pub const ACK: &str = "#!-agent ack ";

/// What an agent reports about itself in a keepalive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keepalive {
    pub uname: String,
    pub agent_version: Option<String>,
    pub config_md5: Option<String>,
    pub merged_sum: Option<String>,
    pub agent_ip: Option<String>,
}

/// A control message received from an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentControl {
    Startup { version: Option<String> },
    Shutdown,
    Keepalive(Keepalive),
    RequestResponse { counter: String, body: String },
}

/// Which `dbsync` answer to send when the manager is out of sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbsyncReply {
    ChecksumFail,
    NoData,
}

/// Parses a control message. Returns `None` if the payload is not one.
///
/// Text that is not valid UTF-8 is converted lossily.
pub fn parse_control(payload: &[u8]) -> Option<AgentControl> {
    let text = String::from_utf8_lossy(payload.strip_prefix(b"#!-")?);

    if let Some(rest) = strip_command(&text, "agent startup") {
        let version = serde_json::from_str::<Value>(rest)
            .ok()
            .and_then(|v| v.get("version")?.as_str().map(str::to_owned));
        return Some(AgentControl::Startup { version });
    }
    if strip_command(&text, "agent shutdown").is_some() {
        return Some(AgentControl::Shutdown);
    }
    // A bare `req` is still not a keepalive, which would be acknowledged.
    if let Some(rest) = text
        .strip_prefix("req ")
        .or_else(|| (text == "req").then_some(""))
    {
        let (counter, body) = rest.split_once(' ').unwrap_or((rest, ""));
        return Some(AgentControl::RequestResponse {
            counter: counter.to_owned(),
            body: body.to_owned(),
        });
    }
    Some(AgentControl::Keepalive(parse_keepalive(&text)))
}

/// Builds `#!-<component> dbsync <kind> {"begin","end","id"}`.
pub fn dbsync_reply(component: &str, kind: DbsyncReply, begin: &str, end: &str, id: i64) -> String {
    let kind = match kind {
        DbsyncReply::ChecksumFail => "checksum_fail",
        DbsyncReply::NoData => "no_data",
    };
    // `Value` escapes the strings and keeps the key order under our control.
    let (begin, end) = (Value::from(begin), Value::from(end));
    format!(r#"#!-{component} dbsync {kind} {{"begin":{begin},"end":{end},"id":{id}}}"#)
}

/// Strips `command` if it is followed by whitespace or ends the message.
fn strip_command<'a>(text: &'a str, command: &str) -> Option<&'a str> {
    let rest = text.strip_prefix(command)?;
    (rest.is_empty() || rest.starts_with(char::is_whitespace)).then_some(rest)
}

fn parse_keepalive(text: &str) -> Keepalive {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();

    let (uname, config_md5) = match first.rsplit_once(" / ") {
        Some((head, md5)) if is_md5_hex(md5) => (head, Some(md5.to_owned())),
        _ => (first, None),
    };
    let agent_version = uname
        .rsplit_once(" - Wazuh ")
        .and_then(|(_, tail)| tail.split(' ').next())
        .filter(|v| !v.is_empty())
        .map(str::to_owned);

    let mut merged_sum = None;
    let mut agent_ip = None;
    for line in lines {
        if let Some(value) = line.strip_prefix(r##"#"_agent_ip":"##) {
            let value = value.trim();
            agent_ip = (!value.is_empty()).then(|| value.to_owned());
        } else if line.ends_with(" merged.mg") && merged_sum.is_none() {
            merged_sum = line
                .split_whitespace()
                .next()
                .filter(|sum| is_md5_hex(sum))
                .map(str::to_owned);
        }
    }

    Keepalive {
        uname: uname.to_owned(),
        agent_version,
        config_md5,
        merged_sum,
        agent_ip,
    }
}

fn is_md5_hex(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KA: &[u8] = b"#!-Linux |web01 |6.1.0-18-amd64 |#1 SMP Debian 6.1.76-1 |x86_64 [Debian GNU/Linux|debian: 12 (bookworm)] - Wazuh v4.14.12 / ab73af41699f13fdd81903b5f23d8d00\n\"env\":\"prod\"\nfd756ba04d9c32c8848d4608bec41251 merged.mg\n#\"_agent_ip\":192.0.2.10\n";
    #[test]
    fn parses_startup_and_shutdown() {
        assert!(
            matches!(parse_control(br#"#!-agent startup {"version":"v4.14.12"}"#),
            Some(AgentControl::Startup { version: Some(v) }) if v == "v4.14.12")
        );
        assert!(matches!(
            parse_control(b"#!-agent startup "),
            Some(AgentControl::Startup { version: None })
        ));
        assert!(matches!(
            parse_control(b"#!-agent shutdown "),
            Some(AgentControl::Shutdown)
        ));
    }
    #[test]
    fn parses_keepalive() {
        let Some(AgentControl::Keepalive(k)) = parse_control(KA) else {
            panic!()
        };
        assert!(k.uname.starts_with("Linux |web01 "));
        assert_eq!(k.agent_version.as_deref(), Some("v4.14.12"));
        assert_eq!(
            k.config_md5.as_deref(),
            Some("ab73af41699f13fdd81903b5f23d8d00")
        );
        assert_eq!(
            k.merged_sum.as_deref(),
            Some("fd756ba04d9c32c8848d4608bec41251")
        );
        assert_eq!(k.agent_ip.as_deref(), Some("192.0.2.10"));
    }
    #[test]
    fn keepalive_without_shared_config_has_no_sum() {
        let Some(AgentControl::Keepalive(k)) =
            parse_control(b"#!-Linux |h |k |b |x86_64 - Wazuh v4.14.12\nx merged.mg\n")
        else {
            panic!()
        };
        assert!(k.merged_sum.is_none() && k.config_md5.is_none());
    }
    #[test]
    fn parses_request_response_and_ignores_events() {
        assert!(matches!(parse_control(b"#!-req 1a2b ok done"),
            Some(AgentControl::RequestResponse { counter, body }) if counter == "1a2b" && body == "ok done"));
        assert!(parse_control(b"1:/var/log/x:hi").is_none());
    }
    #[test]
    fn control_edge_cases() {
        let keepalive = |uname: &str| {
            Some(AgentControl::Keepalive(Keepalive {
                uname: uname.to_owned(),
                agent_version: None,
                config_md5: None,
                merged_sum: None,
                agent_ip: None,
            }))
        };
        assert_eq!(parse_control(b"#!-"), keepalive(""));
        assert_eq!(
            parse_control(b"#!-agent startupX"),
            keepalive("agent startupX")
        );
        for empty_request in [&b"#!-req"[..], b"#!-req "] {
            assert_eq!(
                parse_control(empty_request),
                Some(AgentControl::RequestResponse {
                    counter: String::new(),
                    body: String::new(),
                })
            );
        }
        assert_eq!(
            parse_control(b"#!-Linux |h - Wazuh v4.14.12 / ab73af41699f13fdd81903b5f23d8d00"),
            Some(AgentControl::Keepalive(Keepalive {
                uname: "Linux |h - Wazuh v4.14.12".to_owned(),
                agent_version: Some("v4.14.12".to_owned()),
                config_md5: Some("ab73af41699f13fdd81903b5f23d8d00".to_owned()),
                merged_sum: None,
                agent_ip: None,
            }))
        );
    }
    #[test]
    fn formats_dbsync_reply() {
        assert_eq!(
            dbsync_reply(
                "fim_file",
                DbsyncReply::NoData,
                "/etc/a",
                "/etc/z",
                1700000000
            ),
            r#"#!-fim_file dbsync no_data {"begin":"/etc/a","end":"/etc/z","id":1700000000}"#
        );
        assert!(
            dbsync_reply("fim_file", DbsyncReply::ChecksumFail, "a\"b", "z", 1)
                .contains(r#""begin":"a\"b""#)
        );
    }
}
