//! The address of the client behind proxies.
//!
//! Operators block addresses by this result. A header therefore only counts if
//! a trusted proxy vouches for it.

use std::net::IpAddr;
use std::{iter, mem};

use ipnet::{IpNet, Ipv4Net};

use crate::Event;

// Cloudflare's published ranges, as of 2026-12-29, from
// https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6.
const CLOUDFLARE: [&str; 22] = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// The proxies whose word about a client counts: the operator's own and
/// Cloudflare's.
#[derive(Debug, Clone)]
pub struct TrustedProxies {
    own: Vec<IpNet>,
    cloudflare: [IpNet; CLOUDFLARE.len()],
}

/// The address to hold responsible for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIp {
    pub ip: IpAddr,
    /// The address is a trusted proxy, so the client behind it is unknown.
    pub is_proxy: bool,
}

impl TrustedProxies {
    /// `own` holds the addresses of single proxies, never networks that also
    /// hold clients. Cloudflare's ranges are trusted without being listed.
    pub fn new(own: Vec<IpNet>) -> TrustedProxies {
        TrustedProxies {
            own: own.into_iter().map(canonical).collect(),
            cloudflare: CLOUDFLARE.map(|range| range.parse().expect("the range is valid")),
        }
    }

    /// There is no address if the line does not say who connected.
    ///
    /// Only one Cloudflare hop is skipped. Cloudflare appends exactly what
    /// connected to it, so that is the client even if it is Cloudflare's own,
    /// such as a Worker, which may have made up all that precedes it.
    ///
    /// Cloudflare's headers are believed for every site, which is only right
    /// for sites behind Cloudflare. For a DNS-only site, someone with a Worker
    /// can name any address, so a later phase must take the site's mode into
    /// account before it offers a block.
    pub fn client_ip(&self, event: &Event) -> Option<ClientIp> {
        let peer = event.peer_ip?.to_canonical();
        // Anyone else can send whatever headers it likes.
        let ip = if self.is_trusted(peer) {
            self.behind(peer, event).unwrap_or(peer)
        } else {
            peer
        };
        Some(ClientIp {
            ip,
            is_proxy: self.is_trusted(ip),
        })
    }

    /// The client that the headers of a trusted proxy name.
    fn behind(&self, peer: IpAddr, event: &Event) -> Option<IpAddr> {
        // Cloudflare overwrites what a visitor sent, though a Worker can choose
        // it for destinations outside Cloudflare. Other proxies pass it on.
        if self.is_cloudflare(peer)
            && let Some(Ok(ip)) = event.cf_connecting_ip.as_deref().map(str::parse::<IpAddr>)
        {
            return Some(ip.to_canonical());
        }
        // Each proxy appends the address it saw, so only the right end can be
        // believed.
        let forwarded_for = event
            .forwarded_for
            .as_deref()?
            .rsplit(',')
            .map_while(|part| part.trim().parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical());
        let mut passed_cloudflare = false;
        iter::once(peer).chain(forwarded_for).find(|&ip| {
            // Asked first, so that listing Cloudflare's ranges as own proxies
            // does not skip every hop of theirs.
            if self.is_cloudflare(ip) {
                // The first one is skipped, any later one is the client.
                mem::replace(&mut passed_cloudflare, true)
            } else {
                !self.is_own(ip)
            }
        })
    }

    fn is_trusted(&self, ip: IpAddr) -> bool {
        self.is_cloudflare(ip) || self.is_own(ip)
    }

    fn is_own(&self, ip: IpAddr) -> bool {
        self.own.iter().any(|range| range.contains(&ip))
    }

    fn is_cloudflare(&self, ip: IpAddr) -> bool {
        self.cloudflare.iter().any(|range| range.contains(&ip))
    }
}

/// Addresses are compared as IPv4 if that is what they are, so a range of
/// IPv4-mapped addresses has to become one too.
fn canonical(range: IpNet) -> IpNet {
    if let IpNet::V6(mapped) = range
        && let Some(address) = mapped.addr().to_ipv4_mapped()
        && let Some(prefix) = mapped.prefix_len().checked_sub(96)
        && let Ok(range) = Ipv4Net::new(address, prefix)
    {
        return range.into();
    }
    range
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use proptest::prelude::*;

    use super::*;
    use crate::http;

    /// The first address of Cloudflare's first range.
    const CF: &str = "173.245.48.0";

    fn trusted() -> TrustedProxies {
        TrustedProxies::new(vec!["192.0.2.10/32".parse().unwrap()])
    }

    fn event(peer: &str, forwarded_for: Option<&str>, cf: Option<&str>) -> Event {
        Event {
            peer_ip: Some(peer.parse().unwrap()),
            forwarded_for: forwarded_for.map(str::to_owned),
            cf_connecting_ip: cf.map(str::to_owned),
            ..Event::default()
        }
    }

    fn client(ip: &str, is_proxy: bool) -> Option<ClientIp> {
        Some(ClientIp {
            ip: ip.parse().unwrap(),
            is_proxy,
        })
    }

    #[test]
    fn direct_peer_ignores_headers() {
        let event = event("203.0.113.7", Some("198.51.100.1"), Some("198.51.100.2"));
        assert_eq!(trusted().client_ip(&event), client("203.0.113.7", false));
    }

    #[test]
    fn walks_forwarded_for_from_the_right() {
        let forwarded_for = format!("10.9.9.9, 203.0.113.7, {CF}");
        let event = event("192.0.2.10", Some(&forwarded_for), None);
        assert_eq!(trusted().client_ip(&event), client("203.0.113.7", false));
    }

    #[test]
    fn cloudflare_header_only_counts_from_cloudflare() {
        let from_cloudflare = event(CF, Some("198.51.100.1"), Some("203.0.113.7"));
        assert_eq!(
            trusted().client_ip(&from_cloudflare),
            client("203.0.113.7", false)
        );
        let from_own_proxy = event("192.0.2.10", None, Some("203.0.113.7"));
        assert_eq!(
            trusted().client_ip(&from_own_proxy),
            client("192.0.2.10", true)
        );
    }

    #[test]
    fn cloudflare_header_that_names_cloudflare_is_a_proxy() {
        // What a request from a Cloudflare Worker carries.
        let event = event(CF, None, Some("2a06:98c0:3600::103"));
        assert_eq!(
            trusted().client_ip(&event),
            client("2a06:98c0:3600::103", true)
        );
    }

    #[test]
    fn proxy_without_headers_is_flagged() {
        for peer in ["192.0.2.10", CF, "2400:cb00::1"] {
            let event = event(peer, None, None);
            assert_eq!(trusted().client_ip(&event), client(peer, true));
        }
        // All of the chain is proxies.
        let event = event("192.0.2.10", Some(CF), None);
        assert_eq!(trusted().client_ip(&event), client("192.0.2.10", true));
    }

    #[test]
    fn addresses_next_to_the_ranges_are_not_proxies() {
        for peer in ["104.28.0.0", "192.0.2.11", "2a06:98c8::"] {
            let event = event(peer, Some("198.51.100.1"), Some("198.51.100.1"));
            assert_eq!(trusted().client_ip(&event), client(peer, false));
        }
    }

    /// A second address of Cloudflare, the one that Workers connect from.
    const CF2: &str = "2a06:98c0:3600::103";

    #[test]
    fn only_one_cloudflare_hop_is_skipped() {
        for client_address in [CF2, CF] {
            // Behind an own proxy, the edge is the end of the chain.
            let chain = format!("198.51.100.9, {client_address}, {CF}");
            let behind_own = event("192.0.2.10", Some(&chain), None);
            assert_eq!(
                trusted().client_ip(&behind_own),
                client(client_address, true)
            );
            // Own proxies do not count, wherever they stand.
            let chain = format!("198.51.100.9, {client_address}, 192.0.2.10, {CF}, 192.0.2.10");
            let behind_more = event("192.0.2.10", Some(&chain), None);
            assert_eq!(
                trusted().client_ip(&behind_more),
                client(client_address, true)
            );
        }
        // The edge connects itself.
        let chain = format!("198.51.100.9, {CF2}");
        let from_edge = event(CF, Some(&chain), None);
        assert_eq!(trusted().client_ip(&from_edge), client(CF2, true));
    }

    #[test]
    fn listing_cloudflare_as_own_proxy_keeps_the_one_hop_rule() {
        let own = ["192.0.2.10/32", "173.245.48.0/20", "2a06:98c0::/29"];
        let proxies = TrustedProxies::new(own.map(|net| net.parse().unwrap()).to_vec());
        let chain = format!("198.51.100.9, {CF2}, {CF}");
        let event = event("192.0.2.10", Some(&chain), None);
        assert_eq!(proxies.client_ip(&event), client(CF2, true));
    }

    #[test]
    fn the_address_that_cloudflare_appended_is_the_client() {
        let chain = format!("198.51.100.9, 203.0.113.7, {CF}");
        let with_forged = event("192.0.2.10", Some(&chain), None);
        assert_eq!(
            trusted().client_ip(&with_forged),
            client("203.0.113.7", false)
        );
        let chain = format!("198.51.100.9, {CF}");
        let ordinary = event("192.0.2.10", Some(&chain), None);
        assert_eq!(
            trusted().client_ip(&ordinary),
            client("198.51.100.9", false)
        );
    }

    #[test]
    fn mapped_ipv4_is_normalised() {
        let mapped_cf = format!("::ffff:{CF}");
        // In the peer, the chain and the operator's own ranges.
        for own in ["192.0.2.10/32", "::ffff:192.0.2.10/128"] {
            let proxies = TrustedProxies::new(vec![own.parse().unwrap()]);
            for peer in ["192.0.2.10", "::ffff:192.0.2.10"] {
                let chain = format!("::ffff:203.0.113.7, {mapped_cf}");
                let event = event(peer, Some(&chain), None);
                assert_eq!(proxies.client_ip(&event), client("203.0.113.7", false));
            }
        }
        let event = event(&mapped_cf, None, Some("::ffff:203.0.113.7"));
        assert_eq!(trusted().client_ip(&event), client("203.0.113.7", false));
    }

    #[test]
    fn mapped_range_keeps_its_size() {
        let proxies = TrustedProxies::new(vec!["::ffff:192.0.2.0/120".parse().unwrap()]);
        let inside = event("192.0.2.200", None, None);
        assert_eq!(proxies.client_ip(&inside), client("192.0.2.200", true));
        let outside = event("192.0.3.1", None, None);
        assert_eq!(proxies.client_ip(&outside), client("192.0.3.1", false));
    }

    #[test]
    fn garbage_header_is_ignored() {
        for cf in ["", "unknown", "203.0.113.7, 203.0.113.8", "203.0.113.7:443"] {
            let event = event(CF, Some("198.51.100.1"), Some(cf));
            assert_eq!(trusted().client_ip(&event), client("198.51.100.1", false));
        }
        // Nothing left of what is not an address is believed.
        let event = event("192.0.2.10", Some("198.51.100.1, x"), None);
        assert_eq!(trusted().client_ip(&event), client("192.0.2.10", true));
    }

    #[test]
    fn no_peer_no_address() {
        let event = Event {
            forwarded_for: Some("198.51.100.1".to_owned()),
            cf_connecting_ip: Some("198.51.100.1".to_owned()),
            ..Event::default()
        };
        assert_eq!(trusted().client_ip(&event), None);
    }

    /// Addresses a client may forge, proxies among them, or any text.
    fn forged() -> impl Strategy<Value = String> {
        let part = prop_oneof![
            any::<IpAddr>().prop_map(|ip| ip.to_string()),
            Just("192.0.2.10".to_owned()),
            Just(CF.to_owned()),
            ".*",
        ];
        prop::collection::vec(part, 0..5).prop_map(|parts| parts.join(", "))
    }

    /// Any address of Cloudflare's, or any other one.
    fn connecting() -> impl Strategy<Value = IpAddr> {
        prop_oneof![
            any::<IpAddr>(),
            Just(CF.parse().unwrap()),
            Just(CF2.parse().unwrap()),
        ]
    }

    proptest! {
        #[test]
        fn a_client_behind_cloudflare_cannot_choose_its_address(
            forged in forged(),
            appended in connecting(),
            edge in prop_oneof![Just(CF), Just(CF2)],
            edge_is_peer: bool,
        ) {
            let proxies = trusted();
            let expected = appended.to_canonical();
            prop_assume!(expected != IpAddr::from([192, 0, 2, 10]));
            // The edge is the peer, or an own proxy appended its address.
            let (peer, chain) = if edge_is_peer {
                (edge, format!("{forged}, {appended}"))
            } else {
                ("192.0.2.10", format!("{forged}, {appended}, {edge}"))
            };
            let event = event(peer, http::trailing_addresses(&chain).as_deref(), None);
            prop_assert_eq!(
                proxies.client_ip(&event),
                Some(ClientIp { ip: expected, is_proxy: proxies.is_trusted(expected) })
            );
        }

        #[test]
        fn a_client_cannot_choose_its_address(
            forged in forged(),
            cf in proptest::option::of(forged()),
            appended in any::<IpAddr>(),
        ) {
            let proxies = trusted();
            // A proxy's own address is skipped like any other proxy.
            prop_assume!(!proxies.is_trusted(appended.to_canonical()));
            let event = Event {
                peer_ip: Some([192, 0, 2, 10].into()),
                forwarded_for: http::trailing_addresses(&format!("{forged}, {appended}")),
                cf_connecting_ip: cf,
                ..Event::default()
            };
            prop_assert_eq!(
                proxies.client_ip(&event),
                Some(ClientIp { ip: appended.to_canonical(), is_proxy: false })
            );
        }
    }
}
