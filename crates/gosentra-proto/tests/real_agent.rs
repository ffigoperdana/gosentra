//! Messages recorded from a real Wazuh agent, see `fixtures/real-agent/README.md`.

use gosentra_proto::control::{AgentControl, parse_control};
use gosentra_proto::keys::AgentKey;
use gosentra_proto::secure::{decode, split_agent_id};

const CLIENT_KEYS: &str = include_str!("fixtures/real-agent/client.keys");
const STARTUP: &str = include_str!("fixtures/real-agent/startup.hex");
const KEEPALIVE: &str = include_str!("fixtures/real-agent/keepalive.hex");

fn decode_payload(message_hex: &str) -> Vec<u8> {
    let key = AgentKey::parse_client_keys_line(CLIENT_KEYS).unwrap();
    let message = hex::decode(message_hex.trim_end()).unwrap();
    let (id, body) = split_agent_id(&message).unwrap();
    assert_eq!(id, Some(key.id.as_str()));
    decode(body, &key.derived()).unwrap().payload
}

#[test]
fn decodes_real_startup_frame() {
    assert!(decode_payload(STARTUP).starts_with(b"#!-agent startup"));
}

#[test]
fn decodes_real_keepalive_frame() {
    let Some(AgentControl::Keepalive(info)) = parse_control(&decode_payload(KEEPALIVE)) else {
        panic!("not a keepalive");
    };
    assert!(info.agent_version.unwrap().starts_with("v4.14."));
    assert!(info.uname.starts_with("Linux |e2e-agent "));
}
