//! Laravel's application log, in the line format of Monolog.
//!
//! An agent sends a stack trace in the same event as the line it belongs to.
//! Messages are not escaped: one that holds a newline and `[2026-...` can make
//! the agent start another event, which looks as if Laravel wrote it.

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::{Event, event};

const LEVELS: [&str; 8] = [
    "DEBUG",
    "INFO",
    "NOTICE",
    "WARNING",
    "ERROR",
    "CRITICAL",
    "ALERT",
    "EMERGENCY",
];

/// Reads `[time] channel.LEVEL: message` from the first line.
pub(crate) fn decode(text: &str) -> Option<Event> {
    let line = text.lines().next()?;
    let (time, rest) = line.strip_prefix('[')?.split_once("] ")?;
    if time.is_empty() {
        return None;
    }
    let (origin, message) = rest.split_once(':')?;
    let (_channel, level) = origin.rsplit_once('.')?;
    if !LEVELS.contains(&level) {
        return None;
    }
    let message = message.strip_prefix(' ').unwrap_or(message);
    Some(Event {
        // By default there is no zone in it.
        time: OffsetDateTime::parse(time, &Rfc3339)
            .ok()
            .and_then(event::in_utc),
        level: Some(level.to_ascii_lowercase()),
        message: (!message.is_empty()).then(|| message.to_owned()),
        ..Event::default()
    })
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use crate::{Decoder, Event};

    /// Decodes an event that must have the format's shape.
    fn decode(event: &str) -> Event {
        let decoded = Decoder::Laravel.decode(event);
        assert!(decoded.parsed, "{event}");
        decoded.event
    }

    #[test]
    fn the_message_ends_before_the_stack_trace() {
        let event = "[2026-12-29 10:00:00] production.ERROR: SQLSTATE[HY000] boom {\"exception\":\"x\n[stacktrace]\n#0 a.php(1)\n\"}";
        assert_eq!(
            decode(event),
            Event {
                source: "laravel",
                kind: "app",
                level: Some("error".to_owned()),
                message: Some(r#"SQLSTATE[HY000] boom {"exception":"x"#.to_owned()),
                ..Event::default()
            }
        );
    }

    #[test]
    fn reads_the_time_if_it_names_a_zone() {
        for (logged, time) in [
            (
                "2026-12-29T10:00:00.123456+07:00",
                Some(datetime!(2026-12-29 03:00:00.123456 UTC)),
            ),
            (
                "2026-12-29T03:00:00Z",
                Some(datetime!(2026-12-29 03:00 UTC)),
            ),
            ("2026-12-29T10:00:00.123456", None),
            ("2026-12-29 10:00:00", None),
            // The format can be configured.
            ("29/12/2026 10:00", None),
        ] {
            let event = decode(&format!("[{logged}] local.INFO: hi"));
            assert_eq!(event.time, time, "{logged}");
            assert_eq!(event.level.as_deref(), Some("info"));
            assert_eq!(event.message.as_deref(), Some("hi"));
        }
    }

    #[test]
    fn reads_every_level_of_any_channel() {
        for level in [
            "DEBUG",
            "INFO",
            "NOTICE",
            "WARNING",
            "ERROR",
            "CRITICAL",
            "ALERT",
            "EMERGENCY",
        ] {
            for channel in ["production", "my-app.v2", "Staging 1"] {
                let event = decode(&format!("[2026-12-29 10:00:00] {channel}.{level}: a: b"));
                assert_eq!(event.level, Some(level.to_lowercase()));
                assert_eq!(event.message.as_deref(), Some("a: b"));
            }
        }
    }

    #[test]
    fn the_message_may_look_like_another_line() {
        let forged = "[2020-01-01T00:00:00+00:00] local.INFO: x";
        let event = decode(&format!(
            "[2026-12-29T10:00:00+07:00] local.ERROR: {forged}\n{forged}"
        ));
        assert_eq!(event.time, Some(datetime!(2026-12-29 03:00 UTC)));
        assert_eq!(event.level.as_deref(), Some("error"));
        assert_eq!(event.message.as_deref(), Some(forged));
    }

    #[test]
    fn the_message_may_be_missing() {
        for rest in ["", " ", "\nx", " \r\nx"] {
            let event = decode(&format!("[2026-12-29 10:00:00] local.ERROR:{rest}"));
            assert_eq!(event.level.as_deref(), Some("error"));
            assert_eq!(event.message, None, "{rest:?}");
        }
    }

    #[test]
    fn rejects_lines_of_another_shape() {
        for line in [
            "",
            "hello world",
            "#0 /app/a.php(1)",
            "[stacktrace]",
            "[previous exception] [object] (Exception(code: 0): x at /app/a.php:1)",
            "[2026-12-29 10:00:00]",
            "[2026-12-29 10:00:00] local.ERROR",
            "[2026-12-29 10:00:00] ERROR: x",
            "[2026-12-29 10:00:00] local.error: x",
            "[2026-12-29 10:00:00] local.OTHER: x",
            "[2026-12-29 10:00:00] x: local.ERROR: x",
            "[2026-12-29 10:00:00]\nlocal.ERROR: x",
            "[2026-12-29 10:00:00] local\n.ERROR: x",
            "[] local.ERROR: x",
            " [2026-12-29 10:00:00] local.ERROR: x",
        ] {
            assert!(!Decoder::Laravel.decode(line).parsed, "{line}");
        }
    }
}
