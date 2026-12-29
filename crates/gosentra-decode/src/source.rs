//! Which decoder reads which log.

use globset::{Glob, GlobSet, GlobSetBuilder};

use crate::Decoder;

/// Locations that are recognized without configuration. The first match counts.
const DEFAULTS: [(&str, Decoder); 11] = [
    ("*bunkerweb*access*", Decoder::BunkerwebAccess),
    ("*bunkerweb*error*", Decoder::BunkerwebError),
    ("*nginx*access*", Decoder::NginxAccess),
    ("*nginx*error*", Decoder::NginxError),
    ("*laravel*.log", Decoder::Laravel),
    ("*/auth.log", Decoder::Auth),
    ("*/secure", Decoder::Auth),
    ("journald", Decoder::Syslog),
    ("*/syslog", Decoder::Syslog),
    ("*/messages", Decoder::Syslog),
    ("*.json", Decoder::Json),
];

/// Finds the decoder for a location: the path of a log file, or what else an
/// agent calls the origin of a line, such as `journald`.
#[derive(Debug, Clone)]
pub struct SourceMap {
    patterns: GlobSet,
    /// One for each pattern.
    decoders: Vec<Decoder>,
}

impl SourceMap {
    /// Tries the `custom` patterns in their order, before the default ones.
    /// They are case-sensitive globs whose `*` also matches `/`.
    pub fn new(custom: &[(String, Decoder)]) -> Result<Self, globset::Error> {
        let mut patterns = GlobSetBuilder::new();
        let mut decoders = Vec::new();
        let custom = custom
            .iter()
            .map(|(pattern, decoder)| (pattern.as_str(), *decoder));
        for (pattern, decoder) in custom.chain(DEFAULTS) {
            patterns.add(Glob::new(pattern)?);
            decoders.push(decoder);
        }
        Ok(Self {
            patterns: patterns.build()?,
            decoders,
        })
    }

    /// `Decoder::Raw` if no pattern matches.
    pub fn decoder_for(&self, location: &str) -> Decoder {
        let first = self.patterns.matches(location).into_iter().min();
        first.map_or(Decoder::Raw, |index| self.decoders[index])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(custom: &[(&str, Decoder)]) -> Result<SourceMap, globset::Error> {
        let custom: Vec<_> = custom
            .iter()
            .map(|(pattern, decoder)| ((*pattern).to_owned(), *decoder))
            .collect();
        SourceMap::new(&custom)
    }

    #[test]
    fn source_map_defaults() {
        let map = with(&[]).unwrap();
        for (location, decoder) in [
            ("/var/log/nginx/app.access.log", Decoder::NginxAccess),
            ("/var/log/nginx/error.log.1", Decoder::NginxError),
            (
                "/srv/a/storage/logs/laravel-2026-12-29.log",
                Decoder::Laravel,
            ),
            ("/var/log/bunkerweb/access.log", Decoder::BunkerwebAccess),
            ("/var/log/bunkerweb/error.log", Decoder::BunkerwebError),
            ("/var/log/auth.log", Decoder::Auth),
            ("/var/log/secure", Decoder::Auth),
            ("journald", Decoder::Syslog),
            ("/var/log/syslog", Decoder::Syslog),
            ("/var/log/messages", Decoder::Syslog),
            ("/srv/a/app.json", Decoder::Json),
            ("last -n 20", Decoder::Raw),
            ("wazuh-agent", Decoder::Raw),
            ("/var/log/odoo/odoo.log", Decoder::Raw),
            ("/var/log/bunkerweb/modsec_audit.log", Decoder::Raw),
            ("", Decoder::Raw),
            // Only the whole location counts, in the case it is written.
            ("/var/log/auth.log.1", Decoder::Raw),
            ("/var/log/journald", Decoder::Raw),
            ("/var/log/NGINX/access.log", Decoder::Raw),
        ] {
            assert_eq!(map.decoder_for(location), decoder, "{location}");
        }
    }

    #[test]
    fn earlier_defaults_win() {
        let map = with(&[]).unwrap();
        for (location, decoder) in [
            (
                "/var/log/bunkerweb/nginx-access.log",
                Decoder::BunkerwebAccess,
            ),
            ("/var/log/nginx/access-error.log", Decoder::NginxAccess),
            ("/var/log/nginx/access.json", Decoder::NginxAccess),
            ("/var/log/nginx/laravel-error.log", Decoder::NginxError),
        ] {
            assert_eq!(map.decoder_for(location), decoder, "{location}");
        }
    }

    #[test]
    fn custom_patterns_win() {
        let map = with(&[
            ("/srv/app/*.log", Decoder::Laravel),
            ("/srv/app/raw/*", Decoder::Raw),
            ("/srv/*", Decoder::Json),
        ])
        .unwrap();
        for (location, decoder) in [
            ("/srv/app/a.log", Decoder::Laravel),
            ("/srv/app/nginx/access.log", Decoder::Laravel),
            // In their own order.
            ("/srv/app/raw/a.log", Decoder::Laravel),
            ("/srv/app/raw/nginx/access", Decoder::Raw),
            ("/srv/b/nginx/access.log", Decoder::Json),
            ("/Srv/app/a.log", Decoder::Raw),
            ("/var/log/nginx/access.log", Decoder::NginxAccess),
        ] {
            assert_eq!(map.decoder_for(location), decoder, "{location}");
        }
    }

    #[test]
    fn invalid_custom_patterns_are_errors() {
        let error = with(&[("/srv/*", Decoder::Json), ("/srv/[a", Decoder::Json)]).unwrap_err();
        assert_eq!(error.glob(), Some("/srv/[a"));
    }
}
