//! What a node finds out about itself: its public addresses and the
//! airport its location is named after (`colo`), so that a new node can
//! add itself to the fleet (see [`register`]) and the panel can offer what
//! it found for the nodes that were added by hand.
//!
//! Addresses, in this order: `--edge-ip` (taken as given), the global
//! unicast addresses of the local interfaces, the cloud's metadata service
//! (a host behind 1:1 NAT sees only a private address), and what the peers
//! see this node's requests come from (`GET /replication/whoami`, asked over
//! IPv4 and over IPv6). Nothing private, loopback, link-local, ULA, CGNAT or
//! reserved for documentation counts as public.
//!
//! Location, in this order: the cloud region (tables in [`cloud`]), the
//! GeoIP City coordinates of the public address (nearest airport, see
//! [`airports::nearest`]), the GeoIP country (its main airport).

pub mod airports;
pub mod cloud;
pub mod register;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// What the node found out about itself, and where each part came from.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Detection {
    /// The public IPv4 address.
    pub ipv4: Option<Ipv4Addr>,
    /// `flag` (--edge-ip), `interface`, `metadata:<provider>` or `peer:<host>`.
    pub ipv4_source: Option<String>,
    /// The public IPv6 address.
    pub ipv6: Option<Ipv6Addr>,
    /// Where it came from, as `ipv4_source`.
    pub ipv6_source: Option<String>,
    /// IATA code of the airport the node's location is named after.
    pub colo: Option<String>,
    /// `metadata` (the cloud region), `geoip` (nearest airport to the GeoIP
    /// coordinates) or `country` (the country's main airport).
    pub colo_source: Option<String>,
    /// `high` (metadata), `medium` (an airport near the GeoIP coordinates)
    /// or `low` (an airport far from them, or only the country known).
    pub confidence: Option<String>,
    /// The city (GeoIP's, else the airport's).
    pub city: Option<String>,
    /// ISO 3166-1 alpha-2.
    pub country: Option<String>,
    /// AF AN AS EU NA OC SA.
    pub continent: Option<String>,
    /// The cloud whose metadata service answered (`aws`, `gcp`, ...).
    pub cloud: Option<String>,
    /// That cloud's name of the region.
    pub region: Option<String>,
    /// The `dc` the node would get at that colo (see [`register::dc_for`]).
    pub dc_suggestion: Option<u32>,
    /// When this was found out (RFC 3339).
    pub detected_at: String,
}

impl Detection {
    /// The detected public addresses.
    pub fn ips(&self) -> Vec<IpAddr> {
        self.ipv4.map(IpAddr::V4).into_iter().chain(self.ipv6.map(IpAddr::V6)).collect()
    }

    /// Whether the colo is good enough to be written into the configuration
    /// unasked (`medium` or `high`).
    pub fn colo_trusted(&self) -> bool {
        self.colo.is_some() && matches!(self.confidence.as_deref(), Some("high" | "medium"))
    }
}

/// This node's latest detection, shared with its status report.
#[derive(Default)]
pub struct Detected(RwLock<Option<Detection>>);

impl Detected {
    /// The latest detection, if there was one yet.
    pub fn get(&self) -> Option<Detection> {
        self.0.read().unwrap().clone()
    }

    /// Keep a new detection.
    pub fn set(&self, detection: Detection) {
        *self.0.write().unwrap() = Some(detection);
    }

    /// As the node reports it (null until the first detection is done).
    pub fn to_json(&self) -> Value {
        self.get().map(|d| serde_json::to_value(d).unwrap_or_default()).unwrap_or(Value::Null)
    }
}

/// The public addresses this process detected, for [`crate::fleet::self_name`]
/// (a node started without `--edge-ip` finds its own record by them).
static OWN_IPS: RwLock<Vec<IpAddr>> = RwLock::new(Vec::new());

/// The public addresses this process detected of itself (empty until then).
pub fn own_ips() -> Vec<IpAddr> {
    OWN_IPS.read().unwrap().clone()
}

fn publish_own_ips(ips: Vec<IpAddr>) {
    *OWN_IPS.write().unwrap() = ips;
}

/// Whether an address may stand for this node on the Internet: global
/// unicast, and none of private (RFC 1918), loopback, link-local, CGNAT
/// (100.64/10), ULA (fc00::/7), documentation, benchmarking, multicast,
/// IPv4-mapped, Teredo or otherwise reserved space.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
                || a.is_multicast()
                || a.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (18..20).contains(&o[1]))
                || o[0] >= 240)
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            // global unicast is 2000::/3
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && s[1] == 0x0db8)
                && (s[0] & 0xfff0) != 0x3ff0 // 3fff::/20, documentation too
                && !(s[0] == 0x2001 && s[1] == 0) // Teredo
                && !(s[0] == 0x2001 && s[1] == 2 && s[2] == 0) // benchmarking
                && !(s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0010) // ORCHID
                && !(s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0020) // ORCHIDv2
                && s[0] != 0x2002 // 6to4
        }
    }
}

/// The addresses of the local interfaces.
#[cfg(unix)]
pub fn interface_addrs() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list that is only read here and
    // released with freeifaddrs below; each ifa_addr is checked for null and
    // read as the sockaddr type its family names.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return out;
        }
        let mut cur = head;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() {
                match i32::from((*ifa.ifa_addr).sa_family) {
                    libc::AF_INET => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        out.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr))));
                    }
                    libc::AF_INET6 => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        out.push(IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(head);
    }
    out
}

#[cfg(not(unix))]
pub fn interface_addrs() -> Vec<IpAddr> {
    Vec::new()
}

/// One public IPv4 and one public IPv6 address, each with where it came
/// from: the flag wins as given, then interfaces, metadata and peers (only
/// public addresses of those count).
pub fn choose_addresses(
    flag: &[IpAddr],
    interfaces: &[IpAddr],
    cloud: Option<&cloud::Cloud>,
    echoed: &[(IpAddr, String)],
) -> (Option<(Ipv4Addr, String)>, Option<(Ipv6Addr, String)>) {
    let mut candidates: Vec<(IpAddr, String)> = flag.iter().map(|ip| (ip.to_canonical(), "flag".to_string())).collect();
    let public = |ip: &IpAddr| is_public(ip.to_canonical());
    candidates.extend(interfaces.iter().filter(|ip| public(ip)).map(|ip| (ip.to_canonical(), "interface".to_string())));
    if let Some(c) = cloud {
        let source = format!("metadata:{}", c.provider);
        let ips = c.ipv4.map(IpAddr::V4).into_iter().chain(c.ipv6.iter().copied().map(IpAddr::V6));
        candidates.extend(ips.filter(public).map(|ip| (ip, source.clone())));
    }
    candidates.extend(echoed.iter().filter(|(ip, _)| public(ip)).map(|(ip, host)| (ip.to_canonical(), format!("peer:{host}"))));
    let v4 = candidates.iter().find_map(|(ip, s)| match ip {
        IpAddr::V4(a) => Some((*a, s.clone())),
        _ => None,
    });
    let v6 = candidates.iter().find_map(|(ip, s)| match ip {
        IpAddr::V6(a) => Some((*a, s.clone())),
        _ => None,
    });
    (v4, v6)
}

/// Where GeoIP puts `ip`: the City database's coordinates, else (a Country
/// database, or an address it knows only the country of) the country alone,
/// with no city and no coordinates to go by.
pub fn place_of(geo: &crate::geo::Geo, ip: IpAddr) -> Option<crate::geo::Place> {
    geo.place(ip).or_else(|| {
        let loc = geo.locate(ip);
        loc.country.is_some().then(|| crate::geo::Place { country: loc.country, continent: loc.continent, ..Default::default() })
    })
}

/// Where a node is: the airport, how it was found, and the place around it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Located {
    /// IATA code of the airport.
    pub colo: Option<String>,
    /// `metadata`, `geoip` or `country` (see [`Detection::colo_source`]).
    pub source: Option<&'static str>,
    /// `high`, `medium` or `low` (see [`Detection::confidence`]).
    pub confidence: Option<&'static str>,
    /// The city, GeoIP's or else the airport's.
    pub city: Option<String>,
    /// ISO 3166-1 alpha-2.
    pub country: Option<String>,
    /// AF AN AS EU NA OC SA.
    pub continent: Option<String>,
}

/// Name a location after an airport: the cloud region's, else the one
/// nearest to the GeoIP coordinates, else the main airport of the country.
pub fn locate(cloud: Option<&cloud::Cloud>, place: Option<&crate::geo::Place>) -> Located {
    let mut out = Located {
        country: place.and_then(|p| p.country.clone()),
        continent: place.and_then(|p| p.continent.clone()),
        city: place.and_then(|p| p.city.clone()),
        ..Default::default()
    };
    let airport = if let Some(a) = cloud.and_then(|c| c.colo).and_then(airports::by_code) {
        (out.source, out.confidence) = (Some("metadata"), Some("high"));
        // the region says where the machine is; GeoIP may know only where its addresses are registered
        if out.country.as_deref().is_some_and(|c| c != a.country) {
            out.city = None;
        }
        Some(a)
    } else if let Some(near) = place.filter(|p| p.city.is_some()).and_then(|p| airports::nearest(p.latitude, p.longitude)) {
        (out.source, out.confidence) = (Some("geoip"), Some(if near.close { "medium" } else { "low" }));
        Some(near.airport)
    } else if let Some(a) = out.country.as_deref().and_then(airports::main_of_country) {
        (out.source, out.confidence) = (Some("country"), Some("low"));
        Some(a)
    } else {
        None
    };
    if let Some(a) = airport {
        out.colo = Some(a.iata.to_string());
        if out.source == Some("metadata") || out.country.is_none() {
            out.country = Some(a.country.to_string());
            out.continent = Some(a.continent.to_string());
        }
        if out.city.is_none() && !a.city.is_empty() {
            out.city = Some(a.city.to_string());
        }
        if out.continent.is_none() {
            out.continent = Some(a.continent.to_string());
        }
    }
    out
}

/// What detection works with.
pub struct Config {
    /// `--edge-ip`.
    pub edge_ips: Vec<IpAddr>,
    /// `--node-name`.
    pub node_name: Option<String>,
    /// `--role`.
    pub role: crate::sync::NodeRole,
    /// `--auto-register`.
    pub auto_register: bool,
    /// Where the metadata service is ([`cloud::METADATA_ADDR`] outside tests).
    pub metadata: std::net::SocketAddr,
}

/// Find out where this node is. `echoed` is what the peers said this
/// node's requests come from (see crate::sync::PeerSync::echo_addresses).
pub async fn detect(cfg: &Config, store: &crate::store::Store, geo: &crate::geo::Geo, echoed: &[(IpAddr, String)]) -> Detection {
    let interfaces = tokio::task::spawn_blocking(interface_addrs).await.unwrap_or_default();
    let cloud = cloud::probe(cfg.metadata).await;
    let (v4, v6) = choose_addresses(&cfg.edge_ips, &interfaces, cloud.as_ref(), echoed);
    // GeoIP of the public address: IPv4 first, its databases know those best
    let place = v4.as_ref().map(|(a, _)| IpAddr::V4(*a)).into_iter().chain(v6.as_ref().map(|(a, _)| IpAddr::V6(a.to_owned()))).find_map(|ip| place_of(geo, ip));
    let located = locate(cloud.as_ref(), place.as_ref());
    let nodes = store.list_nodes();
    let own = crate::fleet::self_name(store, &cfg.edge_ips, cfg.node_name.as_deref());
    let me = nodes.iter().find(|n| n.name == own);
    let dc_suggestion = located.colo.as_deref().map(|colo| register::dc_for(&nodes, me.map(|n| n.name.as_str()).or(cfg.node_name.as_deref()), colo, me.map(|n| n.id.as_str())));
    Detection {
        ipv4: v4.as_ref().map(|(a, _)| *a),
        ipv4_source: v4.map(|(_, s)| s),
        ipv6: v6.as_ref().map(|(a, _)| *a),
        ipv6_source: v6.map(|(_, s)| s),
        colo: located.colo,
        colo_source: located.source.map(String::from),
        confidence: located.confidence.map(String::from),
        city: located.city,
        country: located.country,
        continent: located.continent,
        cloud: cloud.as_ref().map(|c| c.provider.to_string()),
        region: cloud.map(|c| c.region),
        dc_suggestion,
        detected_at: crate::store::now(),
    }
}

/// Look up quickly, at start, the addresses this node can find without its
/// peers (interfaces, metadata), so that a node started without
/// `--edge-ip` and `--node-name` finds its own record by them. At most
/// about [`cloud::REQUEST_TIMEOUT`] times the requests one provider needs.
pub async fn early_addresses(metadata: std::net::SocketAddr) {
    let interfaces = tokio::task::spawn_blocking(interface_addrs).await.unwrap_or_default();
    let cloud = tokio::time::timeout(Duration::from_secs(3), cloud::probe(metadata)).await.ok().flatten();
    let (v4, v6) = choose_addresses(&[], &interfaces, cloud.as_ref(), &[]);
    let ips: Vec<IpAddr> = v4.map(|(a, _)| IpAddr::V4(a)).into_iter().chain(v6.map(|(a, _)| IpAddr::V6(a))).collect();
    if !ips.is_empty() {
        tracing::info!("public addresses of this node: {ips:?}");
    }
    publish_own_ips(ips);
}

/// How long a node waits for its first exchange with a peer before it
/// gives up adding itself to the fleet (it tries again later).
const FIRST_SYNC_WAIT: Duration = Duration::from_secs(120);
/// How often a node looks again (addresses can change; a failed
/// registration is tried again).
const AGAIN_EVERY: Duration = Duration::from_secs(3600);

/// Detect now and every hour; with `auto_register`, add this node to the
/// fleet once its peers have been heard (see [`register`]).
pub async fn run(
    cfg: Config,
    detected: Arc<Detected>,
    store: Arc<crate::store::Store>,
    geo: Arc<crate::geo::Geo>,
    sync: Option<Arc<crate::sync::PeerSync>>,
) {
    let mut first = true;
    loop {
        let echoed = match &sync {
            Some(s) => s.echo_addresses().await,
            None => Vec::new(),
        };
        let det = detect(&cfg, &store, &geo, &echoed).await;
        if first || detected.get().map(|d| (d.ipv4, d.ipv6, d.colo.clone())) != Some((det.ipv4, det.ipv6, det.colo.clone())) {
            tracing::info!(
                "detected: ipv4 {:?} ({}), ipv6 {:?} ({}), colo {} ({}, {}){}",
                det.ipv4,
                det.ipv4_source.as_deref().unwrap_or("-"),
                det.ipv6,
                det.ipv6_source.as_deref().unwrap_or("-"),
                det.colo.as_deref().unwrap_or("?"),
                det.colo_source.as_deref().unwrap_or("-"),
                det.confidence.as_deref().unwrap_or("-"),
                det.cloud.as_ref().map(|c| format!(", {c} {}", det.region.as_deref().unwrap_or_default())).unwrap_or_default(),
            );
        }
        publish_own_ips(det.ips());
        detected.set(det.clone());
        if cfg.auto_register {
            match &sync {
                None => {
                    if first {
                        tracing::info!("auto-register: this node has no --peers: it does not add itself to a fleet");
                    }
                }
                Some(s) => {
                    if wait_for_first_sync(s).await {
                        // what the fleet knows now (the first detection may have come before it)
                        let det = detect(&cfg, &store, &geo, &echoed).await;
                        detected.set(det.clone());
                        register::run_once(&cfg, &store, s, &det).await;
                    } else if first {
                        tracing::warn!("auto-register: no peer answered within {} s; trying again later", FIRST_SYNC_WAIT.as_secs());
                    }
                }
            }
        }
        first = false;
        tokio::time::sleep(AGAIN_EVERY).await;
    }
}

async fn wait_for_first_sync(sync: &crate::sync::PeerSync) -> bool {
    let started = std::time::Instant::now();
    while !sync.polled.load(std::sync::atomic::Ordering::Relaxed) {
        if started.elapsed() > FIRST_SYNC_WAIT {
            return false;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    true
}

/// The part of a node's detection that the fleet page shows.
pub fn summary(status: &Value) -> Value {
    let d = &status["detected"];
    if !d.is_object() {
        return Value::Null;
    }
    let mut out = json!({
        "ipv4": d["ipv4"], "ipv6": d["ipv6"], "colo": d["colo"], "colo_source": d["colo_source"],
        "city": d["city"], "country": d["country"], "dc_suggestion": d["dc_suggestion"],
    });
    for extra in ["ipv4_source", "ipv6_source", "confidence", "continent", "cloud", "region", "detected_at"] {
        out[extra] = d[extra].clone();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geo::Place;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn only_public_addresses_count() {
        for private in [
            "10.0.0.1", "172.16.5.4", "192.168.1.1", "127.0.0.1", "169.254.169.254", "100.64.0.1", "100.127.255.254", "0.0.0.0",
            "255.255.255.255", "224.0.0.1", "192.0.2.1", "198.51.100.7", "203.0.113.9", "198.18.0.1", "192.0.0.8", "240.0.0.1",
            "::1", "::", "fe80::1", "fd00::1", "fc12::1", "ff02::1", "2001:db8::1", "3fff::1", "2001::1", "2001:2::1", "::ffff:8.8.8.8",
            "2002:c000:0204::1", "64:ff9b::808:808", "100::1",
        ] {
            assert!(!is_public(ip(private)), "{private} counted as public");
        }
        // public resolvers' well-known anycast addresses
        for public in ["1.1.1.1", "8.8.8.8", "100.128.0.1", "2606:4700:4700::1111", "2001:4860:4860::8888"] {
            assert!(is_public(ip(public)), "{public} not counted as public");
        }
    }

    #[test]
    fn chooses_addresses_in_order_and_says_where_from() {
        let cloud = cloud::Cloud { provider: "aws", ipv4: Some("8.8.4.4".parse().unwrap()), ipv6: vec!["2001:4860:4860::8844".parse().unwrap()], ..Default::default() };
        // behind NAT: the interface is private, the metadata knows the public address
        let (v4, v6) = choose_addresses(&[], &[ip("172.26.3.4"), ip("fe80::1"), ip("127.0.0.1")], Some(&cloud), &[]);
        assert_eq!(v4, Some(("8.8.4.4".parse().unwrap(), "metadata:aws".into())));
        assert_eq!(v6, Some(("2001:4860:4860::8844".parse().unwrap(), "metadata:aws".into())));
        // a public interface address comes before the metadata
        let (v4, _) = choose_addresses(&[], &[ip("1.0.0.1")], Some(&cloud), &[]);
        assert_eq!(v4.unwrap().1, "interface");
        // the flag wins, as given
        let (v4, v6) = choose_addresses(&[ip("192.0.2.5")], &[ip("1.0.0.1")], Some(&cloud), &[]);
        assert_eq!((v4.unwrap(), v6.unwrap().1), (("192.0.2.5".parse().unwrap(), "flag".into()), "metadata:aws".into()));
        // the peers' word comes last, and never for a private address
        let echoed = vec![(ip("10.1.2.3"), "peer-a.example.com".to_string()), (ip("9.9.9.9"), "peer-b.example.com".to_string()), (ip("2620:fe::fe"), "peer-b.example.com".to_string())];
        let (v4, v6) = choose_addresses(&[], &[ip("10.0.0.2")], None, &echoed);
        assert_eq!(v4, Some(("9.9.9.9".parse().unwrap(), "peer:peer-b.example.com".into())));
        assert_eq!(v6.unwrap().1, "peer:peer-b.example.com");
        // a metadata service that names private or documentation addresses is not believed for them
        let lying = cloud::Cloud { provider: "aws", ipv4: Some("10.9.9.9".parse().unwrap()), ipv6: vec!["fd00::9".parse().unwrap()], ..Default::default() };
        assert_eq!(choose_addresses(&[], &[], Some(&lying), &[]), (None, None));
        assert_eq!(choose_addresses(&[], &[ip("192.0.2.1"), ip("2001:db8::1")], None, &[]), (None, None));
    }

    #[test]
    fn names_the_location_after_an_airport() {
        let aws = cloud::Cloud { provider: "aws", region: "ap-northeast-1".into(), colo: Some("NRT"), ..Default::default() };
        let tokyo = Place { latitude: 35.69, longitude: 139.69, accuracy_km: Some(20), city: Some("Tokyo".into()), country: Some("JP".into()), continent: Some("AS".into()) };
        let l = locate(Some(&aws), Some(&tokyo));
        assert_eq!((l.colo.as_deref(), l.source, l.confidence, l.city.as_deref(), l.country.as_deref()), (Some("NRT"), Some("metadata"), Some("high"), Some("Tokyo"), Some("JP")));
        // GeoIP coordinates alone
        let l = locate(None, Some(&tokyo));
        assert!(matches!(l.colo.as_deref(), Some("NRT" | "HND")));
        assert_eq!((l.source, l.confidence, l.continent.as_deref()), (Some("geoip"), Some("medium"), Some("AS")));
        // the country alone (GeoIP has no city: its coordinates are the country's middle)
        let sweden = Place { latitude: 62.0, longitude: 15.0, accuracy_km: Some(1000), city: None, country: Some("SE".into()), continent: Some("EU".into()) };
        let l = locate(None, Some(&sweden));
        assert_eq!((l.colo.as_deref(), l.source, l.confidence), (Some("ARN"), Some("country"), Some("low")));
        // GeoIP says the address is registered elsewhere: the region wins, and its country with it
        let l = locate(Some(&aws), Some(&sweden));
        assert_eq!((l.colo.as_deref(), l.country.as_deref(), l.continent.as_deref(), l.city.as_deref()), (Some("NRT"), Some("JP"), Some("AS"), Some("Narita")));
        // nothing known
        assert_eq!(locate(None, None), Located::default());
        // a region the tables do not know, no GeoIP: nothing
        let unknown = cloud::Cloud { provider: "aws", region: "xx-new-1".into(), ..Default::default() };
        assert!(locate(Some(&unknown), None).colo.is_none());
    }

    #[tokio::test]
    async fn detects_without_cloud_or_geoip_and_falls_back_cleanly() {
        let store = crate::store::testutil::temp_store();
        let geo = crate::geo::Geo::default();
        // nothing listens where the metadata service would be
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let metadata = closed.local_addr().unwrap();
        drop(closed);
        let cfg = Config { edge_ips: vec![ip("1.0.0.1")], node_name: Some("edge".into()), role: crate::sync::NodeRole::Peer, auto_register: false, metadata };
        let d = detect(&cfg, &store, &geo, &[]).await;
        assert_eq!((d.ipv4, d.ipv4_source.as_deref()), (Some("1.0.0.1".parse().unwrap()), Some("flag")));
        assert!(d.colo.is_none() && d.colo_source.is_none() && d.cloud.is_none() && d.dc_suggestion.is_none(), "{d:?}");
        assert!(!d.colo_trusted());
        // with GeoIP for that address
        let mut geo = crate::geo::Geo::default();
        geo.fixed_places.insert(ip("1.0.0.1"), Place { latitude: 1.29, longitude: 103.85, accuracy_km: Some(5), city: Some("Singapore".into()), country: Some("SG".into()), continent: Some("AS".into()) });
        store.save_node(None, serde_json::json!({ "name": "sin1", "ipv4": "198.51.100.1", "colo": "SIN" })).unwrap();
        let d = detect(&cfg, &store, &geo, &[]).await;
        assert_eq!((d.colo.as_deref(), d.colo_source.as_deref(), d.dc_suggestion), (Some("SIN"), Some("geoip"), Some(2)), "{d:?}");
        assert!(d.colo_trusted());
        let s = summary(&serde_json::json!({ "detected": d }));
        assert_eq!((s["colo"].as_str(), s["dc_suggestion"].as_u64(), s["country"].as_str()), (Some("SIN"), Some(2), Some("SG")));
        assert!(summary(&serde_json::json!({})).is_null());
    }

    #[cfg(unix)]
    #[test]
    fn lists_the_interface_addresses() {
        assert!(interface_addrs().iter().any(|a| a.is_loopback()), "{:?}", interface_addrs());
    }
}
