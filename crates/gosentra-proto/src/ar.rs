//! Active response messages sent to an agent's `execd`.

use std::net::IpAddr;

use serde_json::Value;

use crate::ProtoError;

/// Builds the `#!-execd` message that makes an agent run `command` against `srcip`.
///
/// `command` must be `[A-Za-z0-9_-]+`, optionally prefixed with `!`, because the
/// agent executes a program chosen by this name.
pub fn execd_message(
    origin_name: &str,
    command: &str,
    srcip: IpAddr,
) -> Result<String, ProtoError> {
    let name = command.strip_prefix('!').unwrap_or(command);
    let safe = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !safe {
        return Err(ProtoError::Malformed("active response command name"));
    }

    // `origin_name` is free text and needs JSON escaping; the others cannot.
    let origin_name = Value::from(origin_name);
    Ok(format!(
        r#"#!-execd {{"version":1,"origin":{{"name":{origin_name},"module":"wazuh-analysisd"}},"command":"{command}","parameters":{{"extra_args":[],"alert":{{"data":{{"srcip":"{srcip}"}}}}}}}}"#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_execd_message() {
        assert_eq!(
            execd_message("gosentra", "!firewall-drop", "203.0.113.7".parse().unwrap()).unwrap(),
            r#"#!-execd {"version":1,"origin":{"name":"gosentra","module":"wazuh-analysisd"},"command":"!firewall-drop","parameters":{"extra_args":[],"alert":{"data":{"srcip":"203.0.113.7"}}}}"#
        );
    }
    #[test]
    fn rejects_unsafe_command_names() {
        for bad in ["", "fire wall", "a;b", "../x", "$(id)"] {
            assert!(execd_message("gosentra", bad, "203.0.113.7".parse().unwrap()).is_err());
        }
    }
}
