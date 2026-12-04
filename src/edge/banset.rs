//! The addresses the automatic firewall bans, written as an nftables script
//! (`--ban-export FILE`), for whoever runs this host to load into the kernel:
//! what is dropped there costs this process nothing. Only bans that block
//! (not those that ask for a human check), and only a file: this process
//! runs without the rights to change the kernel's tables, and the host may
//! carry other services the bans should or should not cover.
//!
//! The automatic firewall bans IPv6 by /64 (one subscriber's share), so
//! those go into a set of their own, `banned6net`, declared with `flags
//! interval` as a set of prefixes must be. `banned6` keeps its old
//! declaration (single addresses, `flags timeout`) instead of gaining the
//! interval flag: re-adding an existing set with other flags is an error,
//! and as `nft -f` loads a script all or nothing, a host that had loaded an
//! older script would then lose its IPv4 bans as well.
//!
//! The L3/4 protection of this node (crate::edge::ddos) adds its own bans:
//! single addresses go with the others, IPv4 /24 networks into `banned4net`.
//! Those it made from UDP alone (whose source addresses can be forged) go
//! into sets of their own, `udpbanned4`, `udpbanned4net` and `udpbanned6net`,
//! for the host to drop UDP from only, if it adds rules for them at all. An
//! interval set refuses overlapping elements, so a network that lies inside
//! another one of the same set is left out (the wider one is written; when
//! it runs out the file is written anew).

use crate::store::{Snapshot, Store};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// One thing banned: an address, or a network (its host bits zero); the
/// `Udp` ones only from UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Banned {
    Addr(IpAddr),
    Net4(Ipv4Addr, u8),
    Net6(Ipv6Addr, u8),
    UdpAddr(Ipv4Addr),
    UdpNet4(Ipv4Addr, u8),
    UdpNet6(Ipv6Addr, u8),
}

impl Banned {
    /// A key of a rule's `auto_bans`: `203.0.113.7`, `2001:db8::1` or
    /// `2001:db8:1:2::/64`. A prefix as long as the address (`/32`,
    /// `/128`) is that address. Not written: IPv4 networks (the automatic
    /// firewall makes none, and `banned4` holds single addresses), anything
    /// that does not parse, and IPv6 prefixes shorter than /16, which would
    /// drop a good part of the Internet on one bad entry.
    fn parse(key: &str) -> Option<Banned> {
        let Some((addr, len)) = key.split_once('/') else {
            return key.parse::<IpAddr>().ok().map(|ip| Banned::Addr(ip.to_canonical()));
        };
        let len: u8 = len.parse().ok()?;
        match addr.parse::<IpAddr>().ok()?.to_canonical() {
            IpAddr::V4(v4) if len == 32 => Some(Banned::Addr(IpAddr::V4(v4))),
            IpAddr::V4(_) => None,
            IpAddr::V6(v6) if len == 128 => Some(Banned::Addr(IpAddr::V6(v6))),
            IpAddr::V6(v6) if (16..128).contains(&len) => {
                let mask = u128::MAX << (128 - u32::from(len));
                Some(Banned::Net6(Ipv6Addr::from(u128::from(v6) & mask), len))
            }
            IpAddr::V6(_) => None,
        }
    }

    /// A ban of the L3/4 protection: a source (IPv4 address, IPv6 /64) or
    /// a prefix (IPv4 /24, IPv6 /48), for UDP only or not.
    fn l4(key: &super::ddos::Key, udp_only: bool) -> Banned {
        let len = key.prefix_len();
        match (key.ip(), udp_only) {
            (IpAddr::V4(a), false) if len == 32 => Banned::Addr(IpAddr::V4(a)),
            (IpAddr::V4(a), false) => Banned::Net4(a, len),
            (IpAddr::V4(a), true) if len == 32 => Banned::UdpAddr(a),
            (IpAddr::V4(a), true) => Banned::UdpNet4(a, len),
            (IpAddr::V6(a), false) => Banned::Net6(a, len),
            (IpAddr::V6(a), true) => Banned::UdpNet6(a, len),
        }
    }

    /// The set it goes into.
    fn set(&self) -> &'static str {
        match self {
            Banned::Addr(IpAddr::V4(_)) => "banned4",
            Banned::Addr(IpAddr::V6(_)) => "banned6",
            Banned::Net4(..) => "banned4net",
            Banned::Net6(..) => "banned6net",
            Banned::UdpAddr(_) => "udpbanned4",
            Banned::UdpNet4(..) => "udpbanned4net",
            Banned::UdpNet6(..) => "udpbanned6net",
        }
    }

    /// As an element of that set.
    fn element(&self) -> String {
        match self {
            Banned::Addr(ip) => ip.to_string(),
            Banned::UdpAddr(ip) => ip.to_string(),
            Banned::Net4(net, len) | Banned::UdpNet4(net, len) => format!("{net}/{len}"),
            Banned::Net6(net, len) | Banned::UdpNet6(net, len) => format!("{net}/{len}"),
        }
    }

    /// The addresses a network covers (as bits), for one of an interval set.
    fn range(&self) -> Option<(u128, u128)> {
        let (bits, len, width) = match self {
            Banned::Net4(a, len) | Banned::UdpNet4(a, len) => (u128::from(u32::from(*a)), *len, 32u32),
            Banned::Net6(a, len) | Banned::UdpNet6(a, len) => (u128::from(*a), *len, 128),
            Banned::Addr(_) | Banned::UdpAddr(_) => return None,
        };
        let host = width - u32::from(len).min(width);
        let mask = if host >= 128 { u128::MAX } else { (1u128 << host) - 1 };
        Some((bits & !mask, (bits & !mask) | mask))
    }
}

/// Add the bans of the L3/4 protection (key, for UDP only, seconds left).
fn with_l4(bans: &mut BTreeMap<Banned, u64>, l4: &[(super::ddos::Key, bool, u64)]) {
    for (key, udp_only, left) in l4 {
        let slot = bans.entry(Banned::l4(key, *udp_only)).or_insert(0);
        *slot = (*slot).max(*left);
    }
}

/// What is banned right now, with the seconds each ban still lasts.
fn bans(snap: &Snapshot, now: u64) -> BTreeMap<Banned, u64> {
    let mut out = BTreeMap::new();
    for zone in snap.zones.values() {
        for (rule, _) in zone.firewall.iter().filter(|(r, _)| r.managed_by == super::autofw::MANAGED_BY && r.action == "block") {
            for (key, until) in rule.auto_bans.iter().filter(|(_, until)| **until > now) {
                if let Some(banned) = Banned::parse(key) {
                    let left = out.entry(banned).or_insert(0);
                    *left = (*left).max(until - now);
                }
            }
        }
    }
    out
}

/// The sets of the script: name, element type and flags.
const SETS: [(&str, &str, &str); 7] = [
    ("banned4", "ipv4_addr", "timeout"),
    ("banned6", "ipv6_addr", "timeout"),
    ("banned6net", "ipv6_addr", "interval, timeout"),
    ("banned4net", "ipv4_addr", "interval, timeout"),
    ("udpbanned4", "ipv4_addr", "timeout"),
    ("udpbanned4net", "ipv4_addr", "interval, timeout"),
    ("udpbanned6net", "ipv6_addr", "interval, timeout"),
];

/// The script `nft -f` loads: the sets (made if missing), emptied and filled.
fn script(bans: &BTreeMap<Banned, u64>) -> String {
    let mut out = String::from("# written by fucf: the addresses its automatic firewall and its L3/4 protection ban\nadd table inet fucf\n");
    for (set, kind, flags) in SETS {
        out += &format!("add set inet fucf {set} {{ type {kind}; flags {flags}; }}\nflush set inet fucf {set}\n");
        // in address order, a network inside the last one written is left out
        let mut last_end: Option<u128> = None;
        let mut elements = Vec::new();
        for (b, left) in bans.iter().filter(|(b, _)| b.set() == set) {
            if let Some((low, high)) = b.range() {
                if last_end.is_some_and(|end| low <= end) {
                    continue;
                }
                last_end = Some(high);
            }
            elements.push(format!("{} timeout {left}s", b.element()));
        }
        let list = elements.join(", ");
        if !list.is_empty() {
            out += &format!("add element inet fucf {set} {{ {list} }}\n");
        }
    }
    out
}

/// Keep the file up to date: written when what is banned changes.
pub async fn run(store: Arc<Store>, path: PathBuf) {
    let mut written: Option<Vec<Banned>> = None;
    loop {
        let now = super::stats::now_secs();
        let mut bans = bans(&store.snapshot(), now);
        with_l4(&mut bans, &super::ddos::guard().exported(now));
        let banned: Vec<Banned> = bans.keys().copied().collect();
        if written.as_ref() != Some(&banned) {
            let tmp = path.with_extension("tmp");
            match std::fs::write(&tmp, script(&bans)).and_then(|_| std::fs::rename(&tmp, &path)) {
                Ok(()) => written = Some(banned),
                Err(e) => tracing::warn!("cannot write the banned addresses to {}: {e}", path.display()),
            }
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge::waf::{Event, Waf};
    use crate::items::FirewallRule;
    use serde_json::json;
    use std::collections::HashSet;

    fn addr(s: &str) -> Banned {
        Banned::Addr(s.parse().unwrap())
    }

    fn net(s: &str, len: u8) -> Banned {
        Banned::Net6(s.parse().unwrap(), len)
    }

    #[test]
    fn the_script_fills_a_set_per_kind_of_ban() {
        let bans: BTreeMap<Banned, u64> = [
            (addr("192.0.2.1"), 60),
            (addr("192.0.2.9"), 7),
            (addr("2001:db8::1"), 3600),
            (net("2001:db8:1:2::", 64), 600),
            (net("2001:db8:5::", 64), 5),
        ]
        .into();
        let s = script(&bans);
        assert!(s.contains("add element inet fucf banned4 { 192.0.2.1 timeout 60s, 192.0.2.9 timeout 7s }\n"), "{s}");
        assert!(s.contains("add element inet fucf banned6 { 2001:db8::1 timeout 3600s }\n") && s.contains("flush set inet fucf banned6\n"), "{s}");
        assert!(s.contains("add element inet fucf banned6net { 2001:db8:1:2::/64 timeout 600s, 2001:db8:5::/64 timeout 5s }\n"), "{s}");
        let none = script(&BTreeMap::new());
        assert!(none.contains("flush set inet fucf banned4\n") && none.contains("flush set inet fucf banned6net\n") && !none.contains("add element"), "{none}");
    }

    #[test]
    fn only_the_set_of_prefixes_is_an_interval_set_and_the_old_ones_keep_their_flags() {
        let s = script(&BTreeMap::new());
        assert!(s.contains("add set inet fucf banned4 { type ipv4_addr; flags timeout; }\n"), "{s}");
        assert!(s.contains("add set inet fucf banned6 { type ipv6_addr; flags timeout; }\n"), "{s}");
        assert!(s.contains("add set inet fucf banned6net { type ipv6_addr; flags interval, timeout; }\n"), "{s}");
        // every set is declared before it is flushed, and flushed before it is filled
        for (set, _, _) in SETS {
            let declared = s.find(&format!("add set inet fucf {set} ")).unwrap();
            let flushed = s.find(&format!("flush set inet fucf {set}\n")).unwrap();
            assert!(declared < flushed, "{s}");
        }
    }

    #[test]
    fn keys_of_the_rule_are_read_as_addresses_or_ipv6_networks() {
        assert_eq!(Banned::parse("203.0.113.7"), Some(addr("203.0.113.7")));
        assert_eq!(Banned::parse("2001:db8::7"), Some(addr("2001:db8::7")));
        assert_eq!(Banned::parse("2001:db8:1:2::/64"), Some(net("2001:db8:1:2::", 64)));
        // host bits are dropped: what nft takes for a prefix
        assert_eq!(Banned::parse("2001:db8:1:2:3:4:5:6/64"), Some(net("2001:db8:1:2::", 64)));
        assert_eq!(Banned::parse("2001:db8:1:2ff::/56"), Some(net("2001:db8:1:200::", 56)));
        // a mapped IPv4 address is an IPv4 address, a full-length prefix is an address
        assert_eq!(Banned::parse("::ffff:198.51.100.4"), Some(addr("198.51.100.4")));
        assert_eq!(Banned::parse("198.51.100.4/32"), Some(addr("198.51.100.4")));
        assert_eq!(Banned::parse("2001:db8::9/128"), Some(addr("2001:db8::9")));
        // not written: IPv4 networks, very short or impossible prefixes, junk
        for key in ["198.51.100.0/24", "2001:db8::/8", "2001:db8::/0", "2001:db8::/129", "203.0.113.7/33", "2001:db8::/", "2001:db8::/x", "/64", "", "AS64500", "example.com", "2001:db8::/64/1"] {
            assert_eq!(Banned::parse(key), None, "{key}");
        }
    }

    #[test]
    fn the_same_network_banned_twice_is_written_once_with_the_longer_time() {
        let mut bans = BTreeMap::new();
        for (key, left) in [("2001:db8:1:2::/64", 60u64), ("2001:db8:1:2::1/64", 900), ("203.0.113.7", 30), ("::ffff:203.0.113.7", 40)] {
            let b = Banned::parse(key).unwrap();
            let e = bans.entry(b).or_insert(0);
            *e = (*e).max(left);
        }
        let s = script(&bans);
        assert!(s.contains("add element inet fucf banned6net { 2001:db8:1:2::/64 timeout 900s }\n"), "{s}");
        assert!(s.contains("add element inet fucf banned4 { 203.0.113.7 timeout 40s }\n"), "{s}");
    }

    #[test]
    fn the_bans_of_the_l3_4_protection_go_with_the_others_and_those_from_udp_into_their_own_sets() {
        use crate::edge::ddos::Key;
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut bans: BTreeMap<Banned, u64> = [(addr("203.0.113.7"), 30), (net("2001:db8:1:2::", 64), 600)].into();
        let l4 = vec![
            (Key::source(ip("203.0.113.7")), false, 90),        // also the automatic firewall's: the longer time
            (Key::prefix(ip("198.51.100.9")), false, 600),      // an IPv4 /24
            (Key::source(ip("2001:db8:1:2::5")), false, 60),    // the same /64 as the firewall's
            (Key::prefix(ip("2001:db8:9:1::1")), false, 600),   // an IPv6 /48
            (Key::source(ip("192.0.2.9")), true, 60),           // from UDP alone
            (Key::prefix(ip("192.0.2.9")), true, 60),
            (Key::source(ip("2001:db8:5:1::1")), true, 60),
        ];
        with_l4(&mut bans, &l4);
        let s = script(&bans);
        assert!(s.contains("add element inet fucf banned4 { 203.0.113.7 timeout 90s }\n"), "{s}");
        assert!(s.contains("add set inet fucf banned4net { type ipv4_addr; flags interval, timeout; }\n"), "{s}");
        assert!(s.contains("add element inet fucf banned4net { 198.51.100.0/24 timeout 600s }\n"), "{s}");
        assert!(s.contains("add element inet fucf banned6net { 2001:db8:1:2::/64 timeout 600s, 2001:db8:9::/48 timeout 600s }\n"), "{s}");
        assert!(s.contains("add element inet fucf udpbanned4 { 192.0.2.9 timeout 60s }\n"), "{s}");
        assert!(s.contains("add element inet fucf udpbanned4net { 192.0.2.0/24 timeout 60s }\n"), "{s}");
        assert!(s.contains("add element inet fucf udpbanned6net { 2001:db8:5:1::/64 timeout 60s }\n"), "{s}");
        // a forged source never lands in the sets hosts already drop everything from
        // (the banned4 line above is whole: 192.0.2.9 is not in it)
        assert!(!s.contains("fucf banned4net { 192.0.2.0/24"), "{s}");
    }

    #[test]
    fn a_network_inside_another_of_the_same_interval_set_is_left_out() {
        let bans: BTreeMap<Banned, u64> = [
            (net("2001:db8:1::", 48), 60),
            (net("2001:db8:1:0::", 64), 900),
            (net("2001:db8:1:ff::", 64), 900),
            (net("2001:db8:2::", 64), 30),
            (Banned::Net4("198.51.100.0".parse().unwrap(), 24), 60),
            (Banned::UdpNet4("198.51.100.0".parse().unwrap(), 24), 60),
        ]
        .into();
        let s = script(&bans);
        assert!(s.contains("add element inet fucf banned6net { 2001:db8:1::/48 timeout 60s, 2001:db8:2::/64 timeout 30s }\n"), "{s}");
        // the same network in two different sets is no overlap
        assert!(s.contains("add element inet fucf banned4net { 198.51.100.0/24 timeout 60s }\n") && s.contains("add element inet fucf udpbanned4net { 198.51.100.0/24 timeout 60s }\n"), "{s}");
    }

    fn attack(zone_id: &str, ip: &str, at: u64) -> Event {
        Event {
            ray_id: "r".into(),
            occurred_at: crate::store::rfc3339(at as i64),
            zone_id: zone_id.into(),
            source: "managed".into(),
            rule_id: "x".into(),
            description: String::new(),
            action: "block".into(),
            client_ip: ip.into(),
            country: String::new(),
            node: String::new(),
            host: "example.com".into(),
            method: "GET".into(),
            uri: "/".into(),
            user_agent: String::new(),
            asn: 0,
            threat: 0,
            weak: false,
        }
    }

    #[tokio::test]
    async fn ipv6_bans_of_the_automatic_firewall_are_exported_as_their_64() {
        let dir = std::env::temp_dir().join(format!("fucf-banset-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("store.json"), vec![]).unwrap();
        let zone = store.create_zone("example.com").unwrap();
        store.update_setting(&zone.id, "auto_firewall", json!(true)).unwrap();
        let waf = Waf::new();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let mut events = Vec::new();
        for _ in 0..10 {
            events.push(attack(&zone.id, "2001:db8:1:2::7", now));
            events.push(attack(&zone.id, "2001:db8:1:2::8", now));
            events.push(attack(&zone.id, "203.0.113.7", now));
        }
        waf.absorb("eu", events);
        let none = HashSet::new();
        let settings = store.get_zone(&zone.id).unwrap().settings;
        assert_eq!(crate::edge::autofw::update_zone(&store, &waf, &zone.id, &settings, now, &none).await.unwrap(), 2);

        let banned = bans(&store.snapshot(), now);
        assert_eq!(banned.keys().copied().collect::<Vec<_>>(), vec![addr("203.0.113.7"), net("2001:db8:1:2::", 64)]);
        let s = script(&banned);
        assert!(s.contains("add element inet fucf banned6net { 2001:db8:1:2::/64 timeout "), "{s}");
        assert!(!s.contains("add element inet fucf banned6 "), "{s}");
        // a ban that ran out is gone from the file too
        assert!(bans(&store.snapshot(), now + 10 * 86_400).is_empty());

        // the bans that only ask for a human check are not the kernel's to drop
        store.update_setting(&zone.id, "auto_firewall_action", json!("managed_challenge")).unwrap();
        let settings = store.get_zone(&zone.id).unwrap().settings;
        crate::edge::autofw::update_zone(&store, &waf, &zone.id, &settings, now, &none).await.unwrap();
        assert!(store.items::<FirewallRule>(&zone.id).unwrap().iter().all(|r| r.action != "block"));
        assert!(bans(&store.snapshot(), now).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}
