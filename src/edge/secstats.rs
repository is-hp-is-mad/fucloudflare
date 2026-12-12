//! What the analytics page shows of a zone's security events: the events
//! picked by filters, a page at a time, and the leaderboards of what the
//! automatic firewall (super::autofw) banned for attacking: the addresses,
//! their networks (ASNs) and their countries.
//!
//! Everything here is worked out from the security events this node keeps
//! (super::waf, the newest 5,000 of all zones; a writable node holds those
//! of the whole fleet) and the zone's two automatic rules, so a window
//! reaches back only as far as those events do: the answers say where that is.

use super::autofw;
use super::waf::Event;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

/// Rows per page unless asked otherwise, and at most.
pub const PER_PAGE: usize = 25;
pub const MAX_PER_PAGE: usize = 500;

/// Which events a request asks about. Empty fields match everything.
#[derive(Debug, Default, Clone)]
pub struct Filter {
    /// Events at or after this time (seconds).
    pub from: u64,
    pub source: String,
    pub action: String,
    /// ISO code, upper case.
    pub country: String,
    pub asn: Option<i64>,
    pub node: String,
    /// The client address, or the start of one (`203.0.113.`).
    pub ip: String,
    /// The host name, or its end (`example.com` matches `www.example.com`).
    pub host: String,
    /// Words to find anywhere in the event (lower case).
    pub q: String,
}

fn text(q: &HashMap<String, String>, key: &str) -> String {
    q.get(key).map(|v| v.trim().to_string()).unwrap_or_default()
}

impl Filter {
    /// From the query of a request; `from` is set by the caller (its window).
    pub fn parse(q: &HashMap<String, String>, from: u64) -> Result<Filter, String> {
        let asn = match text(q, "asn").trim_start_matches(['A', 'S', 'a', 's']) {
            "" => None,
            n => Some(n.parse::<i64>().map_err(|_| "'asn' must be a number such as 13335 or AS13335".to_string())?),
        };
        Ok(Filter {
            from,
            source: text(q, "source"),
            action: text(q, "action"),
            country: text(q, "country").to_ascii_uppercase(),
            asn,
            node: text(q, "node"),
            ip: text(q, "ip"),
            host: text(q, "host").to_ascii_lowercase(),
            q: text(q, "q").to_lowercase(),
        })
    }

    /// Does `e` (its node filled in) match? With no source asked for, the
    /// origin errors (which travel with the events but are none) are left out.
    pub fn matches(&self, e: &Event) -> bool {
        let at = secs(&e.occurred_at).unwrap_or(0);
        at >= self.from
            && (if self.source.is_empty() { e.source != "origin" } else { e.source == self.source })
            && (self.action.is_empty() || e.action == self.action)
            && (self.country.is_empty() || e.country.eq_ignore_ascii_case(&self.country))
            && self.asn.is_none_or(|a| e.asn == a)
            && (self.node.is_empty() || e.node == self.node)
            && (self.ip.is_empty() || e.client_ip.starts_with(&self.ip))
            && (self.host.is_empty() || host_matches(&e.host, &self.host))
            && (self.q.is_empty() || words(&self.q).all(|w| haystack(e).contains(w)))
    }
}

fn host_matches(host: &str, want: &str) -> bool {
    let host = host.to_ascii_lowercase();
    host == want || host.strip_suffix(want).is_some_and(|rest| rest.ends_with('.'))
}

fn words(q: &str) -> impl Iterator<Item = &str> {
    q.split_whitespace()
}

/// What a search looks through, lower case.
fn haystack(e: &Event) -> String {
    format!(
        "{} {} {} {} {} {} {} {} {} {} {} as{} {}",
        e.ray_id, e.source, e.rule_id, e.description, e.action, e.client_ip, e.country, e.node, e.host, e.method, e.uri, e.asn, e.user_agent
    )
    .to_lowercase()
}

pub fn secs(at: &str) -> Option<u64> {
    chrono::DateTime::parse_from_rfc3339(at).ok().map(|t| t.timestamp().max(0) as u64)
}

/// One page of `rows` (pages count from 1; one past the end is empty).
pub fn page<T: Clone>(rows: &[T], page: usize, per_page: usize) -> (Vec<T>, usize, usize) {
    let per_page = per_page.clamp(1, MAX_PER_PAGE);
    let pages = rows.len().div_ceil(per_page).max(1);
    let page = page.max(1);
    (rows.iter().skip((page - 1) * per_page).take(per_page).cloned().collect(), page, pages)
}

/// The page and its size a request asks for.
pub fn paging(q: &HashMap<String, String>) -> (usize, usize) {
    let num = |k: &str, d: usize| q.get(k).and_then(|v| v.trim().parse().ok()).unwrap_or(d);
    (num("page", 1).max(1), num("per_page", PER_PAGE).clamp(1, MAX_PER_PAGE))
}

/// How often each value of `key` comes up in `events`, most first.
fn facet(events: &[&Event], key: impl Fn(&Event) -> String, n: usize) -> Value {
    let mut counts: HashMap<String, u64> = HashMap::new();
    for e in events {
        let k = key(e);
        if !k.is_empty() {
            *counts.entry(k).or_default() += 1;
        }
    }
    let mut list: Vec<(String, u64)> = counts.into_iter().collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Value::Array(list.into_iter().take(n).map(|(name, count)| json!({ "name": name, "count": count })).collect())
}

/// The events `filter` picks, newest first, one page of them; with what
/// the window holds for each filter (`facets`, ignoring the other filters
/// but the window, for the filter menus) and the oldest event kept.
pub fn search(events: &[Event], filter: &Filter, page_no: usize, per_page: usize) -> Value {
    let mut picked: Vec<&Event> = events.iter().filter(|e| filter.matches(e)).collect();
    picked.sort_by(|a, b| b.occurred_at.cmp(&a.occurred_at));
    let (items, page_no, pages) = page(&picked, page_no, per_page);
    let in_window: Vec<&Event> = events.iter().filter(|e| secs(&e.occurred_at).unwrap_or(0) >= filter.from && (filter.source == "origin") == (e.source == "origin")).collect();
    json!({
        "items": items,
        "total": picked.len(),
        "page": page_no,
        "pages": pages,
        "per_page": per_page.clamp(1, MAX_PER_PAGE),
        "oldest": events.iter().map(|e| e.occurred_at.as_str()).min(),
        "facets": {
            "sources": facet(&in_window, |e| e.source.clone(), 50),
            "actions": facet(&in_window, |e| e.action.clone(), 50),
            "countries": facet(&in_window, |e| e.country.to_ascii_uppercase(), 300),
            "asns": facet(&in_window, |e| if e.asn > 0 { e.asn.to_string() } else { String::new() }, 300),
            "hosts": facet(&in_window, |e| e.host.to_ascii_lowercase(), 300),
            "nodes": facet(&in_window, |e| e.node.clone(), 100),
        },
    })
}

/// Where an address is and whose network it is in: what GeoIP says.
#[derive(Debug, Default, Clone)]
pub struct Whereabouts {
    pub country: String,
    pub asn: i64,
    pub as_org: String,
}

/// One address (IPv6: its /64, as it is banned) on the leaderboard.
#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct Culprit {
    pub ip: String,
    /// Attacks in the window: what counts towards a ban (super::autofw),
    /// the requests the ban itself stopped aside.
    pub attacks: u64,
    /// Requests the ban stopped in the window.
    pub blocked: u64,
    pub total: u64,
    pub last_at: Option<String>,
    /// While the ban runs; none when it is over.
    pub banned_until: Option<String>,
    pub country: String,
    pub asn: i64,
    pub as_org: String,
}

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct Network {
    pub asn: i64,
    pub as_org: String,
    /// Banned addresses (of the leaderboard) in it.
    pub ips: u64,
    pub attacks: u64,
    pub blocked: u64,
    pub total: u64,
    /// While the whole network is challenged (the automatic network rule).
    pub challenged_until: Option<String>,
}

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct Country {
    pub country: String,
    pub ips: u64,
    pub attacks: u64,
    pub blocked: u64,
    pub total: u64,
}

pub struct Boards {
    pub ips: Vec<Culprit>,
    pub asns: Vec<Network>,
    pub countries: Vec<Country>,
}

/// Did the address rule of the automatic firewall stop this request?
fn ban_hit(e: &Event) -> bool {
    e.source == "firewall" && e.description.starts_with(autofw::BAN_DESCRIPTION)
}

/// The leaderboards. `ip_bans` and `net_bans` are the `auto_bans` of the
/// zone's two automatic rules (key: until, in seconds). With `all`, every
/// address that attacked in the window is on the board, banned or not;
/// otherwise those banned now and those the ban stopped in the window.
/// `filter` keeps its window, country, ASN and words (`q`, on the address
/// board only); the boards of networks and countries are of the addresses kept.
pub fn boards(events: &[Event], ip_bans: &BTreeMap<String, u64>, net_bans: &BTreeMap<String, u64>, now: u64, filter: &Filter, all: bool, locate: impl Fn(IpAddr) -> Whereabouts) -> Boards {
    let none = HashSet::new();
    let rfc = |s: u64| crate::store::rfc3339(s as i64);
    let mut by_ip: BTreeMap<String, Culprit> = BTreeMap::new();
    let mut seen_at: HashMap<String, (u64, Whereabouts)> = HashMap::new();
    for e in events {
        let Some(at) = secs(&e.occurred_at) else { continue };
        if at < filter.from || e.source == "origin" {
            continue;
        }
        let (hit, attack) = (ban_hit(e), autofw::counts(e) && !ban_hit(e));
        if !hit && !attack {
            continue;
        }
        let Some(key) = autofw::culprit(&e.client_ip, &none) else { continue };
        let c = by_ip.entry(key.clone()).or_insert_with(|| Culprit { ip: key.clone(), ..Default::default() });
        if hit {
            c.blocked += 1;
        } else {
            c.attacks += 1;
        }
        // where the address is: as its newest event says
        let slot = seen_at.entry(key).or_insert((0, Whereabouts::default()));
        if at >= slot.0 {
            *slot = (at, Whereabouts { country: e.country.to_ascii_uppercase(), asn: e.asn, as_org: String::new() });
        }
    }
    for (key, until) in ip_bans.iter().filter(|(_, until)| **until > now) {
        by_ip.entry(key.clone()).or_insert_with(|| Culprit { ip: key.clone(), ..Default::default() }).banned_until = Some(rfc(*until));
    }
    let mut ips: Vec<Culprit> = by_ip
        .into_values()
        .filter(|c| all || c.banned_until.is_some() || c.blocked > 0)
        .map(|mut c| {
            c.total = c.attacks + c.blocked;
            let addr: Option<IpAddr> = c.ip.split('/').next().and_then(|a| a.parse().ok());
            let looked = addr.map(&locate).unwrap_or_default();
            let (at, from_events) = seen_at.remove(&c.ip).unwrap_or_default();
            c.last_at = (at > 0).then(|| rfc(at));
            c.country = if from_events.country.is_empty() { looked.country } else { from_events.country };
            c.asn = if from_events.asn > 0 { from_events.asn } else { looked.asn };
            c.as_org = looked.as_org;
            c
        })
        .filter(|c| filter.country.is_empty() || c.country == filter.country)
        .filter(|c| filter.asn.is_none_or(|a| c.asn == a))
        .collect();
    ips.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| b.banned_until.cmp(&a.banned_until)).then_with(|| a.ip.cmp(&b.ip)));

    let mut nets: BTreeMap<i64, Network> = BTreeMap::new();
    let mut lands: BTreeMap<String, Country> = BTreeMap::new();
    for c in &ips {
        if c.asn > 0 {
            let n = nets.entry(c.asn).or_insert_with(|| Network { asn: c.asn, ..Default::default() });
            (n.ips, n.attacks, n.blocked, n.total) = (n.ips + 1, n.attacks + c.attacks, n.blocked + c.blocked, n.total + c.total);
            if n.as_org.is_empty() {
                n.as_org = c.as_org.clone();
            }
        }
        let k = if c.country.is_empty() { "XX".to_string() } else { c.country.clone() };
        let l = lands.entry(k.clone()).or_insert_with(|| Country { country: k, ..Default::default() });
        (l.ips, l.attacks, l.blocked, l.total) = (l.ips + 1, l.attacks + c.attacks, l.blocked + c.blocked, l.total + c.total);
    }
    for (key, until) in net_bans.iter().filter(|(_, until)| **until > now) {
        let Ok(asn) = key.trim_start_matches("AS").parse::<i64>() else { continue };
        if filter.asn.is_some_and(|a| a != asn) || (!filter.country.is_empty() && !nets.contains_key(&asn)) {
            continue;
        }
        nets.entry(asn).or_insert_with(|| Network { asn, ..Default::default() }).challenged_until = Some(rfc(*until));
    }
    let mut asns: Vec<Network> = nets.into_values().collect();
    asns.sort_by(|a, b| b.ips.cmp(&a.ips).then_with(|| b.total.cmp(&a.total)).then_with(|| a.asn.cmp(&b.asn)));
    let mut countries: Vec<Country> = lands.into_values().collect();
    countries.sort_by(|a, b| b.ips.cmp(&a.ips).then_with(|| b.total.cmp(&a.total)).then_with(|| a.country.cmp(&b.country)));

    // words: on the addresses and the networks (the countries are few, and
    // their names are the panel's, so it looks through them itself)
    if !filter.q.is_empty() {
        ips.retain(|c| {
            let h = format!("{} {} as{} {}", c.ip, c.country, c.asn, c.as_org).to_lowercase();
            words(&filter.q).all(|w| h.contains(w))
        });
        asns.retain(|n| {
            let h = format!("as{} {}", n.asn, n.as_org).to_lowercase();
            words(&filter.q).all(|w| h.contains(w))
        });
    }
    Boards { ips, asns, countries }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(ip: &str, source: &str, action: &str, description: &str, at: u64, country: &str, asn: i64) -> Event {
        Event {
            ray_id: format!("r{at}"),
            occurred_at: crate::store::rfc3339(at as i64),
            zone_id: "z".into(),
            source: source.into(),
            rule_id: "x".into(),
            description: description.into(),
            action: action.into(),
            client_ip: ip.into(),
            country: country.into(),
            node: "au".into(),
            host: "www.example.com".into(),
            method: "GET".into(),
            uri: "/wp-login.php".into(),
            user_agent: "curl/8".into(),
            asn,
            threat: 0,
            weak: false,
        }
    }

    fn q(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn filters_and_pages() {
        let now = 1_800_000_000;
        let mut events = Vec::new();
        for i in 0..30 {
            events.push(ev("198.51.100.7", "managed", "block", "SQLi", now - i, "DE", 64500));
        }
        events.push(ev("203.0.113.9", "ratelimit", "block", "login", now - 5, "US", 64501));
        events.push(ev("203.0.113.9", "origin", "502", "down", now - 5, "US", 64501));
        events.push(ev("203.0.113.10", "managed", "block", "old", now - 7200, "US", 64501));

        let f = Filter::parse(&q(&[]), now - 3600).unwrap();
        let r = search(&events, &f, 1, 25);
        assert_eq!((r["total"].clone(), r["pages"].clone(), r["items"].as_array().unwrap().len()), (json!(31), json!(2), 25), "origin errors and older events left out");
        assert_eq!(search(&events, &f, 2, 25)["items"].as_array().unwrap().len(), 6);
        assert_eq!(search(&events, &f, 9, 25)["items"].as_array().unwrap().len(), 0);
        assert_eq!(r["facets"]["sources"][0], json!({ "name": "managed", "count": 30 }));

        let pick = |pairs: &[(&str, &str)]| search(&events, &Filter::parse(&q(pairs), now - 3600).unwrap(), 1, 100)["total"].clone();
        assert_eq!(pick(&[("country", "us")]), json!(1));
        assert_eq!(pick(&[("asn", "AS64500")]), json!(30));
        assert_eq!(pick(&[("source", "origin")]), json!(1));
        assert_eq!(pick(&[("ip", "203.0.113.")]), json!(1));
        assert_eq!(pick(&[("host", "example.com")]), json!(31));
        assert_eq!(pick(&[("host", "ample.com")]), json!(0));
        assert_eq!(pick(&[("q", "WP-LOGIN sqli")]), json!(30));
        assert_eq!(pick(&[("q", "as64501")]), json!(1));
        assert!(Filter::parse(&q(&[("asn", "x")]), 0).is_err());
    }

    #[test]
    fn leaderboards_of_the_banned() {
        let now = 1_800_000_000;
        let ban = format!("{}Auto-banned from security events (2 addresses)", autofw::BAN_DESCRIPTION);
        let mut events = Vec::new();
        for i in 0..5 {
            events.push(ev("198.51.100.7", "managed", "block", "SQLi", now - 100 - i, "DE", 64500));
        }
        for i in 0..3 {
            events.push(ev("198.51.100.7", "firewall", "block", &ban, now - i, "DE", 64500));
            events.push(ev("2001:db8:1:2::5", "ratelimit", "block", "login", now - i, "NL", 64500));
        }
        // attacked, never banned
        events.push(ev("203.0.113.9", "managed", "block", "XSS", now - 3, "US", 64501));
        // only logged: no attack
        events.push(ev("203.0.113.8", "managed", "log", "XSS", now - 3, "US", 64501));
        let ip_bans: BTreeMap<String, u64> = [("2001:db8:1:2::/64".to_string(), now + 600), ("192.0.2.1".to_string(), now + 60), ("192.0.2.2".to_string(), now - 1)].into();
        let net_bans: BTreeMap<String, u64> = [("AS64500".to_string(), now + 900), ("AS64999".to_string(), now + 900)].into();
        let locate = |ip: IpAddr| if ip.to_string() == "192.0.2.1" { Whereabouts { country: "FR".into(), asn: 64999, as_org: "example net".into() } } else { Whereabouts::default() };
        let f = Filter::parse(&q(&[]), now - 3600).unwrap();

        let b = boards(&events, &ip_bans, &net_bans, now, &f, false, locate);
        let ips: Vec<(&str, u64, u64, bool)> = b.ips.iter().map(|c| (c.ip.as_str(), c.attacks, c.blocked, c.banned_until.is_some())).collect();
        assert_eq!(ips, [("198.51.100.7", 5, 3, false), ("2001:db8:1:2::/64", 3, 0, true), ("192.0.2.1", 0, 0, true)]);
        assert_eq!((b.ips[2].country.as_str(), b.ips[2].asn, b.ips[2].as_org.as_str()), ("FR", 64999, "example net"), "a ban with no events is placed by GeoIP");
        let asns: Vec<(i64, u64, u64, bool)> = b.asns.iter().map(|n| (n.asn, n.ips, n.total, n.challenged_until.is_some())).collect();
        assert_eq!(asns, [(64500, 2, 11, true), (64999, 1, 0, true)]);
        let lands: Vec<(&str, u64)> = b.countries.iter().map(|c| (c.country.as_str(), c.ips)).collect();
        assert_eq!(lands, [("DE", 1), ("NL", 1), ("FR", 1)]);

        let all = boards(&events, &ip_bans, &net_bans, now, &f, true, |_| Whereabouts::default());
        assert_eq!(all.ips.len(), 4, "with the attacker never banned");
        let de = boards(&events, &ip_bans, &net_bans, now, &Filter::parse(&q(&[("country", "de")]), now - 3600).unwrap(), false, |_| Whereabouts::default());
        assert_eq!((de.ips.len(), de.asns.len()), (1, 1));
        let found = boards(&events, &ip_bans, &net_bans, now, &Filter::parse(&q(&[("q", "2001:db8")]), now - 3600).unwrap(), false, |_| Whereabouts::default());
        assert_eq!(found.ips.len(), 1);
    }
}
