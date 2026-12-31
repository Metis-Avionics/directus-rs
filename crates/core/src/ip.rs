//! `ip_access` network matching — the fork's `ipInNetworks` posture.
//!
//! A policy's `ip_access` is a comma-separated list of literal addresses
//! and CIDR ranges. Matching is fail-closed: an empty or unparseable
//! request ip matches nothing (an unknown peer is never "inside" a
//! restricted policy), and an unparseable network entry matches nothing.

use std::net::IpAddr;

/// Whether `ip` is inside any of `networks` (literal address or CIDR,
/// IPv4 or IPv6). Empty/invalid `ip` → `false`.
pub fn ip_in_networks(ip: &str, networks: &[&str]) -> bool {
    let Ok(addr) = ip.trim().parse::<IpAddr>() else {
        return false;
    };
    let addr = normalize_mapped(addr);
    networks
        .iter()
        .any(|network| ip_in_network(addr, network.trim()))
}

/// IPv4-mapped IPv6 (`::ffff:a.b.c.d`, how dual-stack sockets report an
/// IPv4 peer) IS the IPv4 address — normalize both sides so a mapped
/// peer matches IPv4 policy rows and vice versa (harden6b S5). Only the
/// mapped form folds; 6to4/Teredo embeddings do not.
fn normalize_mapped(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Whether a policy row's raw `ip_access` cell admits `ip`.
///
/// Fail-closed on type confusion (2026-12-19 fail-open sweep): only an
/// absent / NULL / empty-string cell means "unrestricted" (the fork's
/// posture). A present non-string cell (number, bool, array, object —
/// sqlite's flexible typing or a hand-edited row can produce one) is a
/// restriction we cannot parse, so it admits NOBODY; the previous
/// `as_str()`-or-unrestricted reads silently dropped the restriction.
pub fn ip_access_allows(cell: Option<&serde_json::Value>, ip: &str) -> bool {
    match cell {
        None | Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::String(text)) if text.trim().is_empty() => true,
        Some(serde_json::Value::String(text)) => {
            let networks: Vec<&str> = text.split(',').map(str::trim).collect();
            ip_in_networks(ip, &networks)
        }
        Some(_) => false,
    }
}

fn ip_in_network(addr: IpAddr, network: &str) -> bool {
    let Some((base, prefix)) = network.split_once('/') else {
        return network
            .parse::<IpAddr>()
            .is_ok_and(|base| normalize_mapped(base) == addr);
    };
    let Ok(base) = base.parse::<IpAddr>() else {
        return false;
    };
    let base = normalize_mapped(base);
    // Digits only: `+8` / ` 8` spellings are ambiguous rows, refuse
    // rather than guess (harden6b S5).
    if prefix.is_empty() || !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let Ok(prefix) = prefix.parse::<u32>() else {
        return false;
    };
    match (addr, base) {
        (IpAddr::V4(addr), IpAddr::V4(base)) => {
            prefix <= 32 && masked(u32::from(addr), prefix) == masked(u32::from(base), prefix)
        }
        (IpAddr::V6(addr), IpAddr::V6(base)) => {
            prefix <= 128 && masked(u128::from(addr), prefix) == masked(u128::from(base), prefix)
        }
        _ => false,
    }
}

fn masked<T>(value: T, prefix: u32) -> T
where
    T: Copy + std::ops::Shl<u32, Output = T> + std::ops::Shr<u32, Output = T> + From<u8>,
{
    let bits = (std::mem::size_of::<T>() * 8) as u32;
    if prefix == 0 {
        return T::from(0);
    }
    if prefix >= bits {
        return value;
    }
    let shift = bits - prefix;
    (value >> shift) << shift
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_and_cidr_match_both_families() {
        assert!(ip_in_networks("127.0.0.1", &["127.0.0.1"]));
        assert!(ip_in_networks("10.1.2.3", &["10.0.0.0/8"]));
        assert!(!ip_in_networks("11.1.2.3", &["10.0.0.0/8"]));
        assert!(ip_in_networks("2001:db8::1", &["2001:db8::/32"]));
        assert!(!ip_in_networks("2001:db9::1", &["2001:db8::/32"]));
        assert!(ip_in_networks("203.0.113.9", &["0.0.0.0/0"]));
    }

    #[test]
    fn ip_access_cell_type_confusion_fails_closed() {
        use serde_json::json;
        // Unrestricted shapes: absent, NULL, empty/whitespace string.
        assert!(ip_access_allows(None, "10.0.0.1"));
        assert!(ip_access_allows(Some(&json!(null)), "10.0.0.1"));
        assert!(ip_access_allows(Some(&json!("")), "10.0.0.1"));
        assert!(ip_access_allows(Some(&json!("  ")), "10.0.0.1"));
        // Restricted string: enforced.
        assert!(ip_access_allows(Some(&json!("10.0.0.0/8")), "10.0.0.1"));
        assert!(!ip_access_allows(Some(&json!("10.0.0.0/8")), "11.0.0.1"));
        // Present-but-non-string cells admit nobody (never unrestricted).
        for cell in [json!(0), json!(true), json!(["10.0.0.0/8"]), json!({})] {
            assert!(!ip_access_allows(Some(&cell), "10.0.0.1"), "{cell}");
        }
    }

    /// Harden6b S5: IPv4-mapped IPv6 peers (dual-stack sockets report
    /// `::ffff:a.b.c.d`) must match the IPv4 policy rows they are, and
    /// spoofing spellings must never widen a restricted policy.
    #[test]
    fn harden6b_mapped_ipv6_and_spoof_spellings() {
        // Mapped peer == its IPv4 address for literal and CIDR rows.
        assert!(ip_in_networks("::ffff:127.0.0.1", &["127.0.0.1"]));
        assert!(ip_in_networks("::ffff:10.1.2.3", &["10.0.0.0/8"]));
        assert!(!ip_in_networks("::ffff:11.1.2.3", &["10.0.0.0/8"]));
        // Mapped policy row == IPv4 peer.
        assert!(ip_in_networks("127.0.0.1", &["::ffff:127.0.0.1"]));
        // Spoof spellings never parse into an allowed address.
        for spoof in [
            "127.0.0.1:8080",
            "127.0.0.1, 10.0.0.1",
            "0x7f.0.0.1",
            "0177.0.0.1",
            "127.1",
            "localhost",
            "[127.0.0.1]",
            "127.0.0.1%25lo",
            " 127.0.0.1 x",
        ] {
            assert!(
                !ip_in_networks(spoof, &["127.0.0.1", "10.0.0.0/8"]),
                "{spoof:?} must not match"
            );
        }
        // CIDR boundary ±1 and degenerate rows stay exact.
        assert!(ip_in_networks("10.255.255.255", &["10.0.0.0/8"]));
        assert!(!ip_in_networks("11.0.0.0", &["10.0.0.0/8"]));
        assert!(!ip_in_networks("10.0.0.1", &["10.0.0.0/32"]));
        assert!(!ip_in_networks("10.0.0.1", &["10.0.0.0/+8"]));
        assert!(!ip_in_networks("10.0.0.1", &["10.0.0.0/8/8"]));
        assert!(!ip_in_networks("0.0.0.0", &["127.0.0.1"]));
        assert!(!ip_in_networks("::", &["::1"]));
    }

    #[test]
    fn unknown_peer_and_bad_entries_fail_closed() {
        assert!(!ip_in_networks("", &["127.0.0.1", "0.0.0.0/0"]));
        assert!(!ip_in_networks("not-an-ip", &["0.0.0.0/0"]));
        assert!(!ip_in_networks("127.0.0.1", &["garbage", "127.0.0.0/33"]));
        assert!(!ip_in_networks("127.0.0.1", &["::1"]));
    }
}
