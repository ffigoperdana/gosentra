//! Enrollment (authd) request parsing and response formatting.

use std::fmt;

use crate::keys::{AgentKey, validate_agent_name};

/// A parsed enrollment request.
pub struct EnrollRequest {
    pub password: Option<String>,
    pub name: String,
    pub version: Option<String>,
    pub groups: Vec<String>,
    pub ip: Option<String>,
    pub key_hash: Option<String>,
}

impl fmt::Debug for EnrollRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollRequest")
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("name", &self.name)
            .field("version", &self.version)
            .field("groups", &self.groups)
            .field("ip", &self.ip)
            .field("key_hash", &self.key_hash)
            .finish()
    }
}

/// Why an enrollment was refused.
#[derive(Debug)]
pub enum EnrollError {
    InvalidRequest,
    InvalidName(String),
    InvalidPassword,
    DuplicateName(String),
    /// The detail is for server logs and is never sent to the client.
    Internal(String),
}

impl EnrollError {
    /// The reason sent back to the agent.
    pub fn reason(&self) -> String {
        match self {
            Self::InvalidRequest => "Invalid request for new agent".to_owned(),
            Self::InvalidName(name) => format!("Invalid agent name: {name}"),
            Self::InvalidPassword => "Invalid password".to_owned(),
            Self::DuplicateName(name) => format!("Duplicate agent name: {name}"),
            Self::Internal(_) => "Internal server error".to_owned(),
        }
    }
}

/// Parses `[OSSEC PASS: <pw> ]OSSEC A:'<name>'[ V:'..'][ G:'..'][ IP:'..'][ K:'..']`.
pub fn parse_enroll_request(line: &str) -> Result<EnrollRequest, EnrollError> {
    let mut rest = line.trim_end_matches(['\r', '\n']);

    let mut password = None;
    if let Some(after) = rest.strip_prefix("OSSEC PASS: ") {
        let (value, tail) = after.split_once(' ').ok_or(EnrollError::InvalidRequest)?;
        password = Some(value.to_owned());
        rest = tail;
    }

    rest = rest
        .strip_prefix("OSSEC")
        .ok_or(EnrollError::InvalidRequest)?;
    let name = take_field(&mut rest, " A:'")?.ok_or(EnrollError::InvalidRequest)?;
    let version = take_field(&mut rest, " V:'")?;
    let groups = take_field(&mut rest, " G:'")?;
    let ip = take_field(&mut rest, " IP:'")?;
    let key_hash = take_field(&mut rest, " K:'")?;
    if !rest.is_empty() {
        return Err(EnrollError::InvalidRequest);
    }
    if validate_agent_name(name).is_err() {
        return Err(EnrollError::InvalidName(name.to_owned()));
    }

    Ok(EnrollRequest {
        password,
        name: name.to_owned(),
        version: version.map(str::to_owned),
        groups: groups
            .into_iter()
            .flat_map(|list| list.split(','))
            .filter(|group| !group.is_empty())
            .map(str::to_owned)
            .collect(),
        ip: ip.map(str::to_owned),
        key_hash: key_hash.map(str::to_owned),
    })
}

/// Consumes `<prefix><value>'` from `rest` if `rest` starts with `prefix`.
fn take_field<'a>(rest: &mut &'a str, prefix: &str) -> Result<Option<&'a str>, EnrollError> {
    let Some(after) = rest.strip_prefix(prefix) else {
        return Ok(None);
    };
    let (value, tail) = after.split_once('\'').ok_or(EnrollError::InvalidRequest)?;
    *rest = tail;
    Ok(Some(value))
}

/// Formats the success response, without a trailing newline.
pub fn enroll_ok(key: &AgentKey) -> String {
    format!("OSSEC K:'{}'", key.to_client_keys_line())
}

/// Formats the failure response, without a trailing newline.
pub fn enroll_err(err: &EnrollError) -> String {
    format!("ERROR: {}. Unable to add agent", err.reason())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str =
        "001 web01 any 6dc6a55a3a1ea0cf02f4d44c2bbe2b0e1c5b2b6ad7b4d3a3a8f3f6b4b6a1c9d2";

    #[test]
    fn parses_full_request() {
        let r = parse_enroll_request(
            "OSSEC PASS: tok123 OSSEC A:'web01' V:'v4.14.12' G:'web,laravel' IP:'src'\n",
        )
        .unwrap();
        assert_eq!(r.password.as_deref(), Some("tok123"));
        assert_eq!(
            (r.name.as_str(), r.version.as_deref(), r.ip.as_deref()),
            ("web01", Some("v4.14.12"), Some("src"))
        );
        assert_eq!(r.groups, ["web", "laravel"]);
        assert!(r.key_hash.is_none());
    }

    #[test]
    fn parses_minimal_request() {
        let r = parse_enroll_request("OSSEC A:'web01'\n").unwrap();
        assert!(r.password.is_none() && r.groups.is_empty());
    }

    #[test]
    fn parses_key_hash() {
        let r = parse_enroll_request("OSSEC A:'web01' K:'abc123'\n").unwrap();
        assert_eq!(r.key_hash.as_deref(), Some("abc123"));
    }

    #[test]
    fn rejects_garbage_and_bad_names() {
        assert!(matches!(
            parse_enroll_request("HELLO\n"),
            Err(EnrollError::InvalidRequest)
        ));
        assert!(matches!(
            parse_enroll_request("OSSEC A:'bad name'\n"),
            Err(EnrollError::InvalidName(_))
        ));
    }

    #[test]
    fn rejects_malformed_fields() {
        for bad in [
            "OSSEC A:'web01\n",
            "OSSEC A:'web01' V:'v4\n",
            "OSSEC A:'web01' junk\n",
            "OSSEC A:'web01' G:'web' V:'v4.14.12'\n",
            "OSSEC PASS: tok123\n",
        ] {
            assert!(
                matches!(parse_enroll_request(bad), Err(EnrollError::InvalidRequest)),
                "{bad}"
            );
        }
    }

    #[test]
    fn formats_responses() {
        let k = AgentKey::parse_client_keys_line(LINE).unwrap();
        assert_eq!(enroll_ok(&k), format!("OSSEC K:'{LINE}'"));
        assert_eq!(
            enroll_err(&EnrollError::InvalidPassword),
            "ERROR: Invalid password. Unable to add agent"
        );
        assert_eq!(
            enroll_err(&EnrollError::InvalidName("bad name".into())),
            "ERROR: Invalid agent name: bad name. Unable to add agent"
        );
        assert_eq!(
            EnrollError::DuplicateName("web01".into()).reason(),
            "Duplicate agent name: web01"
        );
        assert_eq!(
            EnrollError::InvalidRequest.reason(),
            "Invalid request for new agent"
        );
    }

    #[test]
    fn internal_error_detail_is_not_sent_to_the_client() {
        assert_eq!(
            enroll_err(&EnrollError::Internal("/var/keys: denied".into())),
            "ERROR: Internal server error. Unable to add agent"
        );
    }

    #[test]
    fn debug_output_redacts_password() {
        let r = parse_enroll_request("OSSEC PASS: tok123 OSSEC A:'web01'\n").unwrap();
        let printed = format!("{r:?}");
        assert!(printed.contains("web01"));
        assert!(!printed.contains("tok123"));
    }
}
