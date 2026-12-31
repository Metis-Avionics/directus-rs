//! Bounded-fuzz battery for `ip_access` matching (unhappy-path audit
//! 2026-12-19). This is the peer-IP policy boundary fixed in the
//! adversarial campaign; it had two hand-picked unit rows and no
//! arbitrary-input property. Invariants: total (never panics), unknown
//! peer matches nothing, garbage network entries match nothing, and a
//! literal entry matches exactly its own address.

use directus_core::ip::ip_in_networks;
use proptest::prelude::*;
use std::net::{Ipv4Addr, Ipv6Addr};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Arbitrary peer + arbitrary entries: never panics.
    #[test]
    fn arbitrary_inputs_never_panic(
        ip in "\\PC{0,50}",
        networks in prop::collection::vec("\\PC{0,50}", 0..5),
    ) {
        let refs: Vec<&str> = networks.iter().map(String::as_str).collect();
        let _ = ip_in_networks(&ip, &refs);
    }

    /// An unparseable peer is inside NOTHING, not even 0.0.0.0/0 / ::/0 —
    /// the unknown-peer fail-closed invariant, over arbitrary garbage.
    #[test]
    fn unparseable_peer_matches_nothing(ip in "[a-zA-Z!@#$%^&*()_+=<>?]{1,40}") {
        prop_assert!(!ip_in_networks(&ip, &["0.0.0.0/0", "::/0", "127.0.0.1"]));
    }

    /// A literal IPv4 entry matches exactly its own address.
    #[test]
    fn literal_ipv4_matches_only_itself(
        a in any::<[u8; 4]>(),
        b in any::<[u8; 4]>(),
    ) {
        let entry = Ipv4Addr::from(a).to_string();
        prop_assert_eq!(
            ip_in_networks(&Ipv4Addr::from(b).to_string(), &[&entry]),
            a == b
        );
    }

    /// CIDR membership agrees with masked-prefix arithmetic for every
    /// prefix length, including the /0 and /32 edges.
    #[test]
    fn cidr_ipv4_agrees_with_mask_arithmetic(
        base in any::<[u8; 4]>(),
        addr in any::<[u8; 4]>(),
        prefix in 0u32..=32,
    ) {
        let network = format!("{}/{prefix}", Ipv4Addr::from(base));
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        let expected =
            u32::from(Ipv4Addr::from(base)) & mask == u32::from(Ipv4Addr::from(addr)) & mask;
        prop_assert_eq!(
            ip_in_networks(&Ipv4Addr::from(addr).to_string(), &[&network]),
            expected
        );
    }

    /// Over-long prefixes and cross-family entries never match.
    #[test]
    fn overlong_prefix_and_cross_family_never_match(
        addr in any::<[u8; 4]>(),
        prefix in 33u32..1000,
    ) {
        let ip = Ipv4Addr::from(addr).to_string();
        let network = format!("{ip}/{prefix}");
        prop_assert!(!ip_in_networks(&ip, &[&network]));
        prop_assert!(!ip_in_networks(&ip, &[&Ipv6Addr::LOCALHOST.to_string()]));
        prop_assert!(!ip_in_networks(
            &Ipv6Addr::LOCALHOST.to_string(),
            &["127.0.0.1", "0.0.0.0/0"]
        ));
    }
}
