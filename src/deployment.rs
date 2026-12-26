//! The deployment's own settings, which administrators change in the panel
//! (系统设置) and the fleet keeps in its configuration (newest wins as a
//! whole, like the other account-wide settings):
//!
//! - the name the panel, authenticator apps and passkeys show for the
//!   deployment (empty: `fucloudflare`);
//! - the name servers that zones are given, and for each the node that
//!   answers its address queries.
//!
//! Until an administrator saves them, there are none in the configuration
//! and every node goes on as it was started (`--ns` / `FUCF_NS`, and the
//! A/AAAA records the zones hold for those names): an upgrade changes
//! nothing by itself.
//!
//! A name server that names a node resolves to that node's addresses (one
//! family or both), wherever the name is: in a zone of the fleet, under the
//! CNAME base, or nowhere. Without a node, or when the node is gone or has
//! no address of the family, the name resolves as before (the records of
//! its zone). What the registrar holds (the delegation and its glue) is
//! not changed from here: the panel shows what to set there.

use crate::store::Data;
use crate::sync::SyncMeta;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

/// The name shown when none is set.
pub const DEFAULT_BRAND: &str = "fucloudflare";
const MAX_BRAND: usize = 40;
/// At most this many name servers (13 keep an NS answer under 512 bytes).
const MAX_NAME_SERVERS: usize = 13;
pub const FAMILIES: [&str; 3] = ["both", "ipv4", "ipv6"];

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Deployment {
    /// Empty: [`DEFAULT_BRAND`].
    #[serde(skip_serializing_if = "String::is_empty")]
    pub brand: String,
    /// `None`: the name servers each node was started with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_servers: Option<Vec<NameServer>>,
    /// The human check before a sign-in with a password at fucf's own sign-in
    /// pages is off (crate::edge::signin). It is on unless this says so.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub sign_in_check_off: bool,
    pub modified_on: String,
    #[serde(skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NameServer {
    pub host: String,
    /// The node whose addresses the name resolves to; empty: the records
    /// its zone holds for it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub node: String,
    /// Which of the node's addresses: `both`, `ipv4` or `ipv6`.
    #[serde(default = "both")]
    pub family: String,
}

fn both() -> String {
    "both".into()
}

/// The addresses a name server that names a node resolves to.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NsAddrs {
    pub v4: Vec<Ipv4Addr>,
    pub v6: Vec<Ipv6Addr>,
}

/// What the resolver and the panel go by, worked out once per snapshot.
#[derive(Debug, Clone, Default)]
pub struct Compiled {
    /// The name servers' host names, when the settings name them.
    pub name_servers: Option<Vec<String>>,
    /// The name servers that resolve to a node, by host name. A node that
    /// is gone, or has no address of the family, leaves its name out.
    pub ns_addrs: HashMap<String, NsAddrs>,
    /// See [`Deployment::sign_in_check_off`].
    pub sign_in_check_off: bool,
}

impl Deployment {
    pub fn brand(&self) -> &str {
        if self.brand.trim().is_empty() {
            DEFAULT_BRAND
        } else {
            self.brand.trim()
        }
    }
}

/// The host names the settings give zones, if they give any.
pub fn hosts(d: &Data) -> Option<Vec<String>> {
    d.deployment.as_ref()?.name_servers.as_ref().map(|list| list.iter().map(|n| n.host.clone()).collect())
}

/// The addresses of `node` that a name server of `family` stands for.
pub fn addrs_of(nodes: &[crate::items::EdgeNode], node: &str, family: &str) -> Option<NsAddrs> {
    let n = nodes.iter().find(|n| n.name == node)?;
    let v4: Vec<Ipv4Addr> = n.ipv4.into_iter().filter(|_| family != "ipv6").collect();
    let v6: Vec<Ipv6Addr> = n.ipv6.into_iter().filter(|_| family != "ipv4").collect();
    (!v4.is_empty() || !v6.is_empty()).then_some(NsAddrs { v4, v6 })
}

pub fn compile(d: &Data) -> Compiled {
    let Some(dep) = d.deployment.as_ref() else {
        return Compiled::default();
    };
    let list = dep.name_servers.as_deref().unwrap_or_default();
    let ns_addrs = list
        .iter()
        .filter(|n| !n.node.is_empty())
        .filter_map(|n| Some((n.host.clone(), addrs_of(&d.nodes, &n.node, &n.family)?)))
        .collect();
    Compiled { name_servers: hosts(d), ns_addrs, sign_in_check_off: dep.sign_in_check_off }
}

/// A name server's host name as kept: lower case, no final dot.
pub fn normalize_host(raw: &str) -> Result<String, String> {
    let host = crate::dns::wire::normalize_name(raw).map_err(|_| format!("'{}' is not a valid host name", raw.trim()))?;
    if !host.contains('.') || host.contains(['*', '_']) || host.split('.').any(|l| l.starts_with('-') || l.ends_with('-')) {
        return Err(format!("'{host}' is not a valid host name"));
    }
    if host.parse::<std::net::IpAddr>().is_ok() || host.rsplit('.').next().is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit())) {
        return Err(format!("'{host}' is an address, not a host name"));
    }
    Ok(host)
}

/// The brand as kept: trimmed, at most [`MAX_BRAND`] characters, no
/// control characters or markup.
pub fn normalize_brand(raw: &str) -> Result<String, String> {
    let brand = raw.trim();
    if brand.chars().count() > MAX_BRAND {
        return Err(format!("the name is at most {MAX_BRAND} characters"));
    }
    if brand.chars().any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '`' | '\\')) {
        return Err("the name holds a character it may not have".into());
    }
    Ok(if brand == DEFAULT_BRAND { String::new() } else { brand.to_string() })
}

/// How a name server's host resolves without a node of its own.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolves {
    /// From the records of a zone of the fleet.
    Records { zone: String, v4: Vec<Ipv4Addr>, v6: Vec<Ipv6Addr> },
    /// Under the CNAME base: to the edge nodes, as steered.
    CnameBase,
    /// Outside every zone of the fleet: somebody else answers for it.
    Outside,
}

/// How `host` resolves from the configuration alone (no node named for it).
pub fn resolves(d: &Data, cname_base: Option<&str>, host: &str) -> Resolves {
    let under = |name: &str, parent: &str| name == parent || name.strip_suffix(parent).is_some_and(|rest| rest.ends_with('.'));
    if cname_base.is_some_and(|b| under(host, b)) {
        return Resolves::CnameBase;
    }
    // the longest zone that holds the name
    let zone = d.zones.iter().filter(|z| z.kind != "cert" && under(host, &z.name)).max_by_key(|z| z.name.len());
    let Some(zone) = zone else { return Resolves::Outside };
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for r in d.records.iter().filter(|r| r.zone_id == zone.id && r.name == host) {
        match r.rtype.as_str() {
            "A" => v4.extend(r.content.parse::<Ipv4Addr>().ok()),
            "AAAA" => v6.extend(r.content.parse::<Ipv6Addr>().ok()),
            _ => {}
        }
    }
    Resolves::Records { zone: zone.name.clone(), v4, v6 }
}

/// The settings `raw` (the request body's `name_servers`) asks for, checked
/// against the configuration: every host a valid name and there once, every
/// node one of the fleet with an address of the family, and every host
/// resolvable once saved (a typo that would leave zones delegated to a name
/// with no address is refused).
pub fn checked_name_servers(d: &Data, cname_base: Option<&str>, raw: &serde_json::Value) -> Result<Vec<NameServer>, String> {
    let items = raw.as_array().ok_or("name_servers is a list")?;
    if items.is_empty() {
        return Err("give at least one name server".into());
    }
    if items.len() > MAX_NAME_SERVERS {
        return Err(format!("at most {MAX_NAME_SERVERS} name servers"));
    }
    let mut out: Vec<NameServer> = Vec::new();
    for item in items {
        let (host, node, family) = match item {
            serde_json::Value::String(h) => (h.as_str(), "", "both"),
            serde_json::Value::Object(o) => (
                o.get("host").and_then(|v| v.as_str()).unwrap_or_default(),
                o.get("node").and_then(|v| v.as_str()).unwrap_or_default().trim(),
                o.get("family").and_then(|v| v.as_str()).filter(|f| !f.is_empty()).unwrap_or("both"),
            ),
            _ => return Err("a name server is a host name or {\"host\", \"node\", \"family\"}".into()),
        };
        let host = normalize_host(host)?;
        if out.iter().any(|n| n.host == host) {
            return Err(format!("'{host}' is listed twice"));
        }
        if !FAMILIES.contains(&family) {
            return Err(format!("family is one of {}", FAMILIES.join(", ")));
        }
        if !node.is_empty() {
            if !d.nodes.iter().any(|n| n.name == node) {
                return Err(format!("there is no node '{node}'"));
            }
            if addrs_of(&d.nodes, node, family).is_none() {
                return Err(format!("node '{node}' has no address for '{host}' ({family}): add it under Nodes first"));
            }
        } else if let Resolves::Records { zone, v4, v6 } = resolves(d, cname_base, &host) {
            if v4.is_empty() && v6.is_empty() {
                return Err(format!("'{host}' has no A or AAAA record in the zone '{zone}' and no node: name a node for it, or add the records first"));
            }
        }
        out.push(NameServer { host, node: node.to_string(), family: family.to_string() });
    }
    Ok(out)
}

/// Give every zone `hosts` as its name servers; the number of zones changed.
pub fn apply_to_zones(d: &mut Data, hosts: &[String], mut stamp: impl FnMut(&mut Data) -> SyncMeta) -> usize {
    let ids: Vec<String> = d.zones.iter().filter(|z| z.name_servers != hosts).map(|z| z.id.clone()).collect();
    for id in &ids {
        let sync = stamp(d);
        if let Some(z) = d.zones.iter_mut().find(|z| &z.id == id) {
            z.name_servers = hosts.to_vec();
            z.serial = z.serial.wrapping_add(1);
            z.modified_on = crate::store::now();
            z.sync = sync;
        }
    }
    ids.len()
}

/// The name servers a node is named for (to keep it from being deleted
/// while it answers for one).
pub fn serves(d: &Data, node: &str) -> Vec<String> {
    let list = d.deployment.as_ref().and_then(|dep| dep.name_servers.as_ref());
    list.into_iter().flatten().filter(|n| n.node == node).map(|n| n.host.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_and_brands() {
        assert_eq!(normalize_host("NS1.Example.COM.").unwrap(), "ns1.example.com");
        for bad in ["", "ns1", "*.example.com", "ns_1.example.com", "-ns.example.com", "192.0.2.1", "a..b.com", "ns1.example.com/x"] {
            assert!(normalize_host(bad).is_err(), "{bad}");
        }
        assert_eq!(normalize_brand("  My Edge ").unwrap(), "My Edge");
        assert_eq!(normalize_brand("fucloudflare").unwrap(), "", "the default is kept as no name");
        assert!(normalize_brand("<b>x</b>").is_err());
        assert!(normalize_brand(&"x".repeat(41)).is_err());
        assert_eq!(Deployment::default().brand(), DEFAULT_BRAND);
    }

    #[test]
    fn name_servers_are_checked_against_the_configuration() {
        use crate::store::testutil::{rec, temp_store};
        use serde_json::json;
        let store = temp_store();
        let z = store.create_zone("example.com").unwrap().id;
        store.create_record(&z, rec("ns2", "AAAA", "2001:db8::2")).unwrap();
        store.save_node(None, json!({ "name": "a", "ipv4": "198.51.100.1" })).unwrap();
        let check = |raw: serde_json::Value| store.with_data(|d| checked_name_servers(d, Some("cdn.example.net"), &raw));

        let ok = check(json!(["NS1.example.org.", { "host": "ns2.example.com" }, { "host": "ns3.example.com", "node": "a", "family": "ipv4" }])).unwrap();
        assert_eq!(ok.iter().map(|n| n.host.as_str()).collect::<Vec<_>>(), ["ns1.example.org", "ns2.example.com", "ns3.example.com"]);
        assert_eq!((ok[2].node.as_str(), ok[2].family.as_str()), ("a", "ipv4"));
        // a name in one of the zones with nothing to answer it with: a typo, most likely
        assert!(check(json!(["ns4.example.com"])).unwrap_err().contains("no A or AAAA"));
        assert!(check(json!([{ "host": "ns4.example.com", "node": "b" }])).unwrap_err().contains("no node"));
        assert!(check(json!([{ "host": "ns4.example.com", "node": "a", "family": "ipv6" }])).unwrap_err().contains("no address"));
        assert!(check(json!([{ "host": "ns4.example.com", "node": "a", "family": "v4" }])).is_err());
        assert!(check(json!(["ns1.example.org", "NS1.example.org"])).unwrap_err().contains("twice"));
        assert!(check(json!([])).is_err());
        assert!(check(json!("ns1.example.org")).is_err());
        assert!(check(json!(["192.0.2.1"])).is_err());
        assert!(check(json!(vec!["ns1.example.org"; 14].iter().enumerate().map(|(i, _)| format!("ns{i}.example.org")).collect::<Vec<_>>())).is_err());
        // under the CNAME base the edge answers
        assert!(check(json!(["ns.cdn.example.net"])).is_ok());
    }
}
