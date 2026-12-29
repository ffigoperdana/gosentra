//! Event envelope: `<mq>:<location>:<message>`.

use std::borrow::Cow;

use crate::ProtoError;

/// A non-control message from an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventEnvelope<'a> {
    /// Queue identifier, e.g. `1` for logcollector.
    pub mq: char,
    pub location: String,
    /// The raw message bytes, which need not be UTF-8.
    pub message: &'a [u8],
}

impl EventEnvelope<'_> {
    /// The message as text, with invalid UTF-8 replaced.
    pub fn message_lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(self.message)
    }
}

/// Splits a payload at the first `:` of the location that is not escaped as `|:`.
pub fn parse_event(payload: &[u8]) -> Result<EventEnvelope<'_>, ProtoError> {
    let [mq, b':', rest @ ..] = payload else {
        return Err(ProtoError::Malformed("event without queue prefix"));
    };

    let mut previous = None;
    let end = rest
        .iter()
        .position(|&b| {
            let separator = b == b':' && previous != Some(b'|');
            previous = Some(b);
            separator
        })
        .ok_or(ProtoError::Malformed("event without location separator"))?;
    let (location, tail) = rest.split_at(end);

    Ok(EventEnvelope {
        mq: char::from(*mq),
        location: String::from_utf8_lossy(location).replace("|:", ":"),
        // `tail` starts with the separator.
        message: tail.get(1..).unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_log_event() {
        let e =
            parse_event(br#"1:/var/log/nginx/access.log:203.0.113.7 - - "GET / HTTP/1.1" 200 5"#)
                .unwrap();
        assert_eq!(
            (e.mq, e.location.as_str()),
            ('1', "/var/log/nginx/access.log")
        );
        assert_eq!(e.message, &br#"203.0.113.7 - - "GET / HTTP/1.1" 200 5"#[..]);
    }
    #[test]
    fn unescapes_colon_in_location_and_keeps_colons_in_message() {
        let e = parse_event(br"1:C|:\logs\a.log:b:c").unwrap();
        assert_eq!(
            (e.location.as_str(), e.message),
            (r"C:\logs\a.log", &b"b:c"[..])
        );
    }
    #[test]
    fn keeps_non_utf8_message_bytes() {
        let e = parse_event(&[b'1', b':', b'/', b'a', b':', 0x66, 0xff, 0x6f]).unwrap();
        assert_eq!(e.message, [0x66, 0xff, 0x6f]);
        assert_eq!(e.message_lossy(), "f\u{fffd}o");
    }
    #[test]
    fn rejects_missing_separator() {
        assert!(parse_event(b"1:/only-location").is_err());
        assert!(parse_event(b"").is_err());
    }
}
