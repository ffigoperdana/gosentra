//! Synchronization (rsync) messages for FIM and inventory data.

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::ProtoError;

/// A synchronization message from an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RsyncMsg {
    IntegrityCheckGlobal {
        component: String,
        id: i64,
        begin: String,
        end: String,
        checksum: String,
    },
    IntegrityCheckLeft {
        component: String,
        id: i64,
        begin: String,
        end: String,
        checksum: String,
        tail: Option<String>,
    },
    IntegrityCheckRight {
        component: String,
        id: i64,
        begin: String,
        end: String,
        checksum: String,
    },
    State {
        component: String,
        data: Value,
    },
    IntegrityClear {
        component: String,
        id: i64,
    },
}

#[derive(Deserialize)]
struct Wire {
    component: String,
    #[serde(rename = "type")]
    kind: String,
    data: Value,
}

#[derive(Deserialize)]
struct Range {
    id: i64,
    begin: String,
    end: String,
    checksum: String,
    tail: Option<String>,
}

#[derive(Deserialize)]
struct Clear {
    id: i64,
}

/// Parses the message part of an rsync event. The component of the result is
/// always safe to pass to [`crate::control::dbsync_reply`].
pub fn parse_rsync(message: &[u8]) -> Result<RsyncMsg, ProtoError> {
    let Wire {
        component,
        kind,
        data,
    } = serde_json::from_slice(message).map_err(|_| ProtoError::Malformed("rsync message"))?;
    if !is_component(&component) {
        return Err(ProtoError::Malformed("rsync component"));
    }

    Ok(match kind.as_str() {
        "integrity_check_global" => {
            let Range {
                id,
                begin,
                end,
                checksum,
                ..
            } = parse_data(data)?;
            RsyncMsg::IntegrityCheckGlobal {
                component,
                id,
                begin,
                end,
                checksum,
            }
        }
        "integrity_check_left" => {
            let Range {
                id,
                begin,
                end,
                checksum,
                tail,
            } = parse_data(data)?;
            RsyncMsg::IntegrityCheckLeft {
                component,
                id,
                begin,
                end,
                checksum,
                tail,
            }
        }
        "integrity_check_right" => {
            let Range {
                id,
                begin,
                end,
                checksum,
                ..
            } = parse_data(data)?;
            RsyncMsg::IntegrityCheckRight {
                component,
                id,
                begin,
                end,
                checksum,
            }
        }
        "state" => RsyncMsg::State { component, data },
        "integrity_clear" => {
            let Clear { id } = parse_data(data)?;
            RsyncMsg::IntegrityClear { component, id }
        }
        _ => return Err(ProtoError::Malformed("unknown rsync message type")),
    })
}

/// The component ends up in the header of a `dbsync` reply, so only
/// `[A-Za-z0-9_-]+` is allowed.
fn is_component(component: &str) -> bool {
    !component.is_empty()
        && component
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn parse_data<T: DeserializeOwned>(data: Value) -> Result<T, ProtoError> {
    serde_json::from_value(data).map_err(|_| ProtoError::Malformed("rsync data"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_message_types() {
        let g = parse_rsync(br#"{"component":"fim_file","type":"integrity_check_global","data":{"id":1700000000,"begin":"/etc/a","end":"/etc/z","checksum":"da39a3ee5e6b4b0d3255bfef95601890afd80709"}}"#).unwrap();
        assert!(
            matches!(g, RsyncMsg::IntegrityCheckGlobal { component, id: 1700000000, begin, .. } if component == "fim_file" && begin == "/etc/a")
        );
        let l = parse_rsync(br#"{"component":"fim_file","type":"integrity_check_left","data":{"id":1,"begin":"a","end":"m","tail":"n","checksum":"x"}}"#).unwrap();
        assert!(matches!(l, RsyncMsg::IntegrityCheckLeft { tail: Some(t), .. } if t == "n"));
        let s = parse_rsync(
            br#"{"component":"fim_file","type":"state","data":{"path":"/etc/a","timestamp":1}}"#,
        )
        .unwrap();
        assert!(matches!(s, RsyncMsg::State { data, .. } if data["path"] == "/etc/a"));
        assert!(matches!(
            parse_rsync(br#"{"component":"fim_file","type":"integrity_clear","data":{"id":9}}"#)
                .unwrap(),
            RsyncMsg::IntegrityClear { id: 9, .. }
        ));
    }
    #[test]
    fn rejects_unknown_type_and_bad_json() {
        assert!(parse_rsync(br#"{"component":"x","type":"nope","data":{}}"#).is_err());
        assert!(parse_rsync(b"not json").is_err());
    }
    #[test]
    fn rejects_component_unfit_for_a_reply_header() {
        let state = |component: &str| {
            let message = serde_json::json!({"component": component, "type": "state", "data": {}})
                .to_string();
            parse_rsync(message.as_bytes())
        };
        for ok in ["fim_file", "syscollector-packages", "A1"] {
            assert!(state(ok).is_ok(), "{ok:?}");
        }
        for bad in ["", "fim file", "a\nb", "a:b", "fim/file", "f\u{ef}m"] {
            assert!(
                matches!(state(bad), Err(ProtoError::Malformed("rsync component"))),
                "{bad:?}"
            );
        }
    }
}
