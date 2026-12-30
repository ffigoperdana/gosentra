//! The log lines, made up from their number.

use std::fmt::Write;
use std::net::Ipv4Addr;

use rand::rngs::StdRng;
use rand::seq::IndexedRandom;
use rand::{RngExt, SeedableRng};
use time::format_description::StaticFormatDescription;
use time::macros::format_description;
use time::{OffsetDateTime, UtcOffset};

/// Paths for which GoSentra knows the decoder.
const NGINX: &str = "/var/log/nginx/access.log";
const BUNKERWEB: &str = "/var/log/bunkerweb/access.log";
const LARAVEL: &str = "/srv/shop/storage/logs/laravel.log";

const ACCESS_TIME: StaticFormatDescription =
    format_description!("[day]/[month repr:short]/[year]:[hour]:[minute]:[second] +0000");
/// Without a zone, as by default.
const LARAVEL_TIME: StaticFormatDescription =
    format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");

/// The networks reserved for documentation.
const NETWORKS: [[u8; 3]; 3] = [[192, 0, 2], [198, 51, 100], [203, 0, 113]];
/// Method, path and status of ordinary requests and of scans.
const REQUESTS: [(&str, &str, u16); 12] = [
    ("GET", "", 200),
    ("GET", "products/running-shoes?colour=blue&page=2", 200),
    ("GET", "build/assets/app-4f2c1d.css", 304),
    ("GET", "api/v1/orders?status=open&sort=-created_at", 200),
    ("POST", "login", 302),
    ("POST", "cart/items", 201),
    ("GET", "checkout", 500),
    ("GET", "admin", 403),
    ("GET", "wp-login.php", 404),
    ("GET", ".env", 404),
    ("GET", ".git/config", 404),
    (
        "GET",
        "vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
        404,
    ),
];
const REFERERS: [&str; 3] = [
    "-",
    "https://shop.example.internal/",
    "https://shop.example.internal/products?page=1",
];
const USER_AGENTS: [&str; 4] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0",
    "curl/8.5.0",
    "-",
];

/// A line as the agent reads it from a log file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub location: &'static str,
    /// Has `/load-<number>/` in it, once.
    pub text: String,
}

/// The line with this number: 70% nginx, 20% BunkerWeb and 10% Laravel errors
/// with their stack trace.
pub fn line(number: u64, logged_at: OffsetDateTime) -> Line {
    let mut rng = StdRng::seed_from_u64(number);
    let logged_at = logged_at.to_offset(UtcOffset::UTC);
    let (location, text) = match digit_sum(number) % 10 {
        0 => (LARAVEL, laravel(number, logged_at, &mut rng)),
        1 | 2 => {
            let request_id: u128 = rng.random();
            let host = "shop.example.internal";
            let rest = access(number, logged_at, &format!("{request_id:032x} -"), &mut rng);
            (BUNKERWEB, format!("{host} {rest}"))
        }
        _ => (NGINX, access(number, logged_at, "-", &mut rng)),
    };
    Line { location, text }
}

/// Any ten numbers that differ in the last digit only have ten different sums in
/// a row, so the mix is exact. The last digit alone would give an agent that
/// sends every 50th line only one kind.
fn digit_sum(mut number: u64) -> u64 {
    let mut sum = 0;
    while number > 0 {
        sum += number % 10;
        number /= 10;
    }
    sum
}

/// nginx's `combined` format. `user` is what stands between the address and the
/// time, after the dash.
fn access(number: u64, logged_at: OffsetDateTime, user: &str, rng: &mut StdRng) -> String {
    let [a, b, c] = pick(&NETWORKS, rng);
    let client = Ipv4Addr::new(a, b, c, rng.random_range(1..=254));
    let time = format_time(logged_at, ACCESS_TIME);
    let (method, path, status) = pick(&REQUESTS, rng);
    let bytes = rng.random_range(0..40_000);
    let (referer, user_agent) = (pick(&REFERERS, rng), pick(&USER_AGENTS, rng));
    format!(
        "{client} - {user} [{time}] \"{method} /load-{number}/{path} HTTP/1.1\" \
         {status} {bytes} \"{referer}\" \"{user_agent}\""
    )
}

fn laravel(number: u64, logged_at: OffsetDateTime, rng: &mut StdRng) -> String {
    let time = format_time(logged_at, LARAVEL_TIME);
    let failure = format!("Payment of order /load-{number}/ failed");
    let mut text = format!(
        "[{time}] production.ERROR: {failure} {{\"userId\":{},\"exception\":\"[object] \
         (App\\\\Exceptions\\\\PaymentFailed(code: 0): The gateway did not answer at \
         /srv/shop/app/Services/Payment.php:42)\n[stacktrace]\n",
        rng.random_range(1..10_000)
    );
    let frames = rng.random_range(5..=25);
    for frame in 0..frames {
        let at = rng.random_range(10..900);
        writeln!(
            text,
            "#{frame} /srv/shop/vendor/laravel/framework/src/Illuminate/Pipeline/Pipeline.php({at}): \
             Illuminate\\\\Pipeline\\\\Pipeline->Illuminate\\\\Pipeline\\\\{{closure}}()"
        )
        .expect("writing to a string cannot fail");
    }
    text + &format!("#{frames} {{main}}\n\"}}")
}

fn pick<T: Copy>(choices: &[T], rng: &mut StdRng) -> T {
    *choices.choose(rng).expect("there are choices")
}

fn format_time(time: OffsetDateTime, format: StaticFormatDescription) -> String {
    time.format(format).expect("a time has all of these parts")
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::IpAddr;

    use gosentra_decode::SourceMap;
    use time::macros::datetime;

    use super::*;

    const LOGGED_AT: OffsetDateTime = datetime!(2026-12-30 03:00:01.250 UTC);

    fn count_kinds(numbers: impl Iterator<Item = u64>) -> HashMap<&'static str, u32> {
        let mut kinds = HashMap::new();
        for number in numbers {
            *kinds.entry(line(number, LOGGED_AT).location).or_default() += 1;
        }
        kinds
    }

    #[test]
    fn mix_is_deterministic() {
        for number in 1..=1000 {
            assert_eq!(line(number, LOGGED_AT), line(number, LOGGED_AT));
        }
        assert_ne!(line(1, LOGGED_AT).text, line(2, LOGGED_AT).text);
    }

    #[test]
    fn mix_has_the_same_shares_all_the_time() {
        for tens in [0, 1, 7, 30_000] {
            let kinds = count_kinds(tens * 10..tens * 10 + 10);
            let shares = HashMap::from([(NGINX, 7), (BUNKERWEB, 2), (LARAVEL, 1)]);
            assert_eq!(kinds, shares);
        }
    }

    /// With 50 agents, each one sends every 50th line.
    #[test]
    fn every_agent_sends_the_mix() {
        for agent in 1..=50 {
            let kinds = count_kinds((0..1000).map(|n| agent + 50 * n));
            for (kind, share) in [(NGINX, 700), (BUNKERWEB, 200), (LARAVEL, 100)] {
                assert!(
                    kinds[kind].abs_diff(share) <= 30,
                    "agent {agent}: {kinds:?}"
                );
            }
        }
    }

    #[test]
    fn decoders_read_every_line() {
        let sources = SourceMap::new(&[]).unwrap();
        for number in 1..=2000 {
            let Line { location, text } = line(number, LOGGED_AT);
            let mark = format!("/load-{number}/");
            assert_eq!(text.matches("/load-").count(), 1, "{text}");
            assert!(text.contains(&mark), "{text}");

            let decoded = sources.decoder_for(location).decode(&text);
            assert!(decoded.parsed, "{text}");
            let event = decoded.event;
            if location == LARAVEL {
                assert_eq!(event.source, "laravel");
                assert_eq!(event.level.as_deref(), Some("error"));
                assert!(event.message.unwrap().contains(&mark), "{text}");
                assert!(text.contains("\n[stacktrace]\n#0 "), "{text}");
                continue;
            }
            assert!(event.url.unwrap().starts_with(&mark), "{text}");
            assert_eq!(event.time, Some(datetime!(2026-12-30 03:00:01 UTC)));
            assert!(event.status_code.is_some() && event.bytes.is_some());
            assert_eq!(event.host.is_some(), location == BUNKERWEB);
            let Some(IpAddr::V4(client)) = event.peer_ip else {
                panic!("{text}");
            };
            assert!(client.is_documentation(), "{client}");
        }
    }
}
