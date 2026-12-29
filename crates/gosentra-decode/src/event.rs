//! What a decoder reads from one log line.

use std::net::IpAddr;

use time::{OffsetDateTime, UtcOffset};

/// The fields of one log line. What the line does not say, or says in a way
/// that can be read as more than one thing, stays empty.
///
/// Except for `source` and `kind`, the text may have been chosen by whoever
/// sent the request.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Event {
    pub source: &'static str,
    /// Stored as the field `type`.
    pub kind: &'static str,
    /// In UTC, and only set if the line names its time zone.
    pub time: Option<OffsetDateTime>,
    /// The address that connected, which can be a proxy.
    pub peer_ip: Option<IpAddr>,
    /// The addresses that end `X-Forwarded-For`, separated by `, `. Proxies
    /// append to this header, so the client may have made up the first ones.
    pub forwarded_for: Option<String>,
    pub cf_connecting_ip: Option<String>,
    pub method: Option<String>,
    pub url: Option<String>,
    pub status_code: Option<u16>,
    pub bytes: Option<u64>,
    pub referer: Option<String>,
    pub user_agent: Option<String>,
    pub host: Option<String>,
    pub user: Option<String>,
    pub program: Option<String>,
    pub level: Option<String>,
    /// Empty for access logs, whose raw line is the message.
    pub message: Option<String>,
}

/// The result of decoding one line.
#[derive(Debug, Clone, PartialEq)]
pub struct Decoded {
    pub event: Event,
    /// Whether the line has the shape of the decoder's format. If not, only
    /// `source` and `kind` are set.
    pub parsed: bool,
}

/// Converts the time of a line. There is none if it does not exist in UTC, as at
/// the end of the year 9999, for which `to_offset` would panic.
pub(crate) fn in_utc(time: OffsetDateTime) -> Option<OffsetDateTime> {
    time.checked_to_offset(UtcOffset::UTC)
}
