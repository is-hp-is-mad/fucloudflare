//! Client geolocation for DNS steering (MaxMind GeoLite2 Country/City +
//! ASN databases, and ip2region for the provinces of mainland China) and
//! the health view of the edge nodes.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;

pub const CONTINENTS: &[&str] = &["AF", "AN", "AS", "EU", "NA", "OC", "SA"];

/// What is known about where a client is and which network it is on.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Location {
    pub continent: Option<String>,
    /// ISO 3166-1 alpha-2, upper case.
    pub country: Option<String>,
    /// ISO 3166-2 first-level subdivision (province/state), upper case (e.g. `JS`, `ZJ`, `SH`).
    pub region: Option<String>,
    pub asn: Option<u32>,
    /// Network operator name, lower case.
    pub as_org: Option<String>,
}

/// Where GeoIP puts an address: what the node's location detection
/// (crate::detect) names the nearest airport after.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Place {
    /// Degrees north (City database; 0 when only the country is known).
    pub latitude: f64,
    /// Degrees east.
    pub longitude: f64,
    /// MaxMind's radius (km) around the coordinates the address is within.
    pub accuracy_km: Option<u16>,
    /// English name of the city; absent where GeoIP knows only the country
    /// (whose coordinates are then the country's middle).
    pub city: Option<String>,
    /// ISO 3166-1 alpha-2, upper case.
    pub country: Option<String>,
    /// AF AN AS EU NA OC SA.
    pub continent: Option<String>,
}

#[derive(Default)]
pub struct Geo {
    country: Option<maxminddb::Reader<maxminddb::Mmap>>,
    asn: Option<maxminddb::Reader<maxminddb::Mmap>>,
    /// ip2region databases (IPv4 and/or IPv6): provinces of mainland China.
    cn: Vec<crate::geo_cn::Xdb>,
    /// Provinces of mainland IPv6 addresses by ZX (see crate::geo_zx), where its licence was agreed to.
    zx: RwLock<Option<crate::geo_zx::Provinces>>,
    #[cfg(test)]
    pub fixed: HashMap<IpAddr, Location>,
    #[cfg(test)]
    pub fixed_places: HashMap<IpAddr, Place>,
}

fn open(path: &std::path::Path) -> anyhow::Result<maxminddb::Reader<maxminddb::Mmap>> {
    // SAFETY: the GeoIP database files are replaced atomically via rename, never mutated in place.
    unsafe { maxminddb::Reader::open_mmap(path) }
        .map_err(|e| anyhow::anyhow!("cannot open GeoIP database {}: {e}", path.display()))
}

impl Geo {
    pub fn open(country: Option<&std::path::Path>, asn: Option<&std::path::Path>) -> anyhow::Result<Self> {
        Ok(Geo { country: country.map(open).transpose()?, asn: asn.map(open).transpose()?, ..Default::default() })
    }

    /// Add the ip2region databases at `paths`; with none given, the
    /// `ip2region_v4.xdb` / `ip2region_v6.xdb` next to the country
    /// database, if they are there.
    pub fn with_cn(mut self, paths: &[std::path::PathBuf], country: Option<&std::path::Path>) -> anyhow::Result<Self> {
        let found: Vec<std::path::PathBuf> = if paths.is_empty() {
            let dir = country.and_then(|c| c.parent()).map(std::path::Path::to_path_buf);
            dir.into_iter()
                .flat_map(|d| ["ip2region_v4.xdb", "ip2region_v6.xdb"].map(|f| d.join(f)))
                .filter(|p| p.is_file())
                .collect()
        } else {
            paths.to_vec()
        };
        for path in found {
            let db = crate::geo_cn::Xdb::open(&path)?;
            tracing::info!("provinces of mainland China from {} ({})", path.display(), if db.is_v6() { "IPv6" } else { "IPv4" });
            self.cn.push(db);
        }
        Ok(self)
    }

    /// Whether an ip2region database is loaded.
    pub fn has_cn_db(&self) -> bool {
        !self.cn.is_empty()
    }

    /// Use `provinces` from now on.
    pub fn set_zx(&self, provinces: crate::geo_zx::Provinces) {
        *self.zx.write().unwrap() = Some(provinces);
    }

    /// Whether the ZX IPv6 database is loaded.
    pub fn has_zx(&self) -> bool {
        self.zx.read().unwrap().is_some()
    }

    /// Whether a Country/City GeoIP database is loaded.
    pub fn has_country_db(&self) -> bool {
        #[cfg(test)]
        if !self.fixed.is_empty() || !self.fixed_places.is_empty() {
            return true;
        }
        self.country.is_some()
    }

    /// The coordinates, city and country GeoIP has for `ip` (a City
    /// database; a Country database has no coordinates).
    pub fn place(&self, ip: IpAddr) -> Option<Place> {
        #[cfg(test)]
        if let Some(p) = self.fixed_places.get(&ip) {
            return Some(p.clone());
        }
        let c = self.country.as_ref()?.lookup(ip).ok()?.decode::<maxminddb::geoip2::City>().ok()??;
        Some(Place {
            latitude: c.location.latitude?,
            longitude: c.location.longitude?,
            accuracy_km: c.location.accuracy_radius,
            city: c.city.names.english.map(String::from),
            country: c.country.iso_code.map(|s| s.to_ascii_uppercase()),
            continent: c.continent.code.map(String::from),
        })
    }

    pub fn locate(&self, ip: IpAddr) -> Location {
        #[cfg(test)]
        if let Some(l) = self.fixed.get(&ip) {
            return l.clone();
        }
        let mut loc = Location::default();
        // `geoip2::City` decodes both GeoLite2-City (with subdivisions) and GeoLite2-Country (subdivisions empty).
        let city = self.country.as_ref().and_then(|r| r.lookup(ip).ok()?.decode::<maxminddb::geoip2::City>().ok()?);
        if let Some(c) = city {
            loc.continent = c.continent.code.map(String::from);
            loc.country = c.country.iso_code.map(|s| s.to_ascii_uppercase());
            loc.region = c
                .subdivisions
                .first()
                .and_then(|s| s.iso_code)
                .map(|s| s.to_ascii_uppercase());
        }
        // GeoLite2 rarely knows the province of a mainland address: ip2region does
        if matches!(loc.country.as_deref(), None | Some("CN")) {
            let ip = ip.to_canonical();
            let mut place = self.cn.iter().find_map(|db| db.lookup(ip)).and_then(crate::geo_cn::parse);
            // ip2region has much of the mainland's IPv6 space in Beijing: ZX, when there, goes first
            if let IpAddr::V6(v6) = ip {
                if let Some(region) = self.zx.read().unwrap().as_ref().and_then(|zx| zx.lookup(v6)) {
                    place.get_or_insert_with(Default::default).region = Some(region);
                }
            }
            if let Some(place) = place {
                if loc.country.is_none() {
                    (loc.country, loc.continent) = (Some("CN".into()), Some("AS".into()));
                }
                if let Some(region) = place.region {
                    loc.region = Some(region.to_string());
                }
            }
        }
        let asn = self.asn.as_ref().and_then(|r| r.lookup(ip).ok()?.decode::<maxminddb::geoip2::Asn>().ok()?);
        if let Some(a) = asn {
            loc.asn = a.autonomous_system_number;
            loc.as_org = a.autonomous_system_organization.map(|s| s.to_ascii_lowercase());
        }
        loc
    }
}

/// Which edge nodes currently accept connections, as seen from this node.
#[derive(Default)]
pub struct Health(RwLock<HashMap<String, bool>>);

impl Health {
    /// Unknown nodes count as up.
    pub fn is_up(&self, node: &str) -> bool {
        self.0.read().unwrap().get(node).copied().unwrap_or(true)
    }

    /// Whether DNS may hand out a configured node: as [`Health::is_up`],
    /// except that a node still awaiting its first probes (one that added
    /// itself to the fleet, see crate::detect) counts as down until the
    /// probes of this node have seen it up.
    pub fn is_up_node(&self, node: &crate::items::EdgeNode) -> bool {
        self.0.read().unwrap().get(&node.name).copied().unwrap_or(!node.awaiting_probe)
    }

    /// A node still awaiting its first probes that the probes of this node
    /// have not seen up yet: never handed out, not even when every node is down.
    pub fn unproven(&self, node: &crate::items::EdgeNode) -> bool {
        node.awaiting_probe && self.known(&node.name) != Some(true)
    }

    /// What the probes of this node last decided, if they decided anything yet.
    fn known(&self, node: &str) -> Option<bool> {
        self.0.read().unwrap().get(node).copied()
    }
    pub fn set(&self, node: &str, up: bool) {
        self.0.write().unwrap().insert(node.to_string(), up);
    }
}

/// One health probe of a node's HTTPS port. With `sni`, a TLS handshake for
/// that name must complete (the certificate is not checked): this reaches the
/// edge itself even when a layer-4 proxy in front of it routes by SNI, where a
/// bare connection would only prove that the proxy is alive and would be
/// handed to whatever serves unknown names. Without `sni`, connecting is enough.
pub async fn probe(addr: std::net::SocketAddr, sni: Option<&str>, tls: &tokio_rustls::TlsConnector) -> bool {
    let attempt = async {
        let stream = tokio::net::TcpStream::connect(addr).await.ok()?;
        let Some(sni) = sni else { return Some(()) };
        let name = rustls::pki_types::ServerName::try_from(sni.to_string()).ok()?;
        tls.connect(name, stream).await.ok().map(|_| ())
    };
    matches!(tokio::time::timeout(std::time::Duration::from_secs(4), attempt).await, Ok(Some(())))
}

/// Probe every enabled node's HTTPS port (see [`probe`]); a node is marked
/// down after three consecutive failures and up again after two successes.
/// A node awaiting its first probes is marked up by two successes too, and
/// (where the configuration can be written) loses that mark for good.
/// A node whose last two or more probes succeeded is probed every 20
/// seconds, any other (failing, down, unknown) every 10. A node that dies
/// is out of the answers after at most 20 + 10 + 10 seconds plus three probe
/// timeouts (about 52 s; with every node probed every 10 s: about 42 s).
pub async fn health_checker(store: std::sync::Arc<crate::store::Store>, health: std::sync::Arc<Health>, sni: Option<String>) {
    use std::time::Duration;
    let tls = match crate::edge::tls::client_config(false) {
        Ok(cfg) => tokio_rustls::TlsConnector::from(cfg),
        Err(e) => {
            tracing::error!("node health checks disabled: {e}");
            return;
        }
    };
    let mut streak: HashMap<String, i32> = HashMap::new();
    let mut round: u64 = 0;
    loop {
        round += 1;
        let nodes = store.snapshot().nodes.clone();
        streak.retain(|name, _| nodes.iter().any(|n| &n.name == name));
        let awaiting: HashMap<String, String> = nodes.iter().filter(|n| n.awaiting_probe).map(|n| (n.name.clone(), n.id.clone())).collect();
        let settled = |name: &str| streak.get(name).is_some_and(|s| *s >= 2);
        let due: Vec<_> = nodes.into_iter().filter(|n| round % 2 == 0 || !settled(&n.name)).collect();
        let probes = due.into_iter().map(|n| {
            let (tls, sni) = (tls.clone(), sni.clone());
            async move {
                let addr: Option<IpAddr> = n.ipv4.map(Into::into).or(n.ipv6.map(Into::into));
                let Some(addr) = addr else { return (n.name.clone(), false) };
                (n.name.clone(), probe((addr, 443).into(), sni.as_deref(), &tls).await)
            }
        });
        let mut pending = Vec::new();
        for p in probes {
            pending.push(tokio::spawn(p));
        }
        for task in pending {
            let Ok((name, ok)) = task.await else { continue };
            let s = streak.entry(name.clone()).or_insert(0);
            *s = if ok { (*s).max(0) + 1 } else { (*s).min(0) - 1 };
            if *s <= -3 && health.is_up(&name) {
                tracing::warn!("edge node {name} is DOWN (3 failed probes): leaving DNS answers");
                health.set(&name, false);
            } else if *s >= 2 && health.known(&name) != Some(true) {
                if health.known(&name).is_some() {
                    tracing::info!("edge node {name} is back up");
                }
                health.set(&name, true);
            }
            if let (true, Some(id)) = (*s >= 2 && !store.is_read_only(), awaiting.get(&name)) {
                match store.save_node_async(Some(id), serde_json::json!({ "awaiting_probe": false })).await {
                    Ok(_) => tracing::info!("edge node {name} answered its first probes: DNS hands it out from now on"),
                    Err(e) => tracing::warn!("cannot clear the first-probe mark of edge node {name}: {e:?}"),
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn a_node_that_added_itself_waits_for_the_probes() {
        let node = |name: &str, awaiting: bool| {
            let mut n: crate::items::EdgeNode = serde_json::from_value(serde_json::json!({ "name": name, "ipv4": "198.51.100.1" })).unwrap();
            n.awaiting_probe = awaiting;
            n
        };
        let (old, new) = (node("us", false), node("iad2", true));
        let health = Health::default();
        // never probed: a node added by hand counts as up, one that added itself does not
        assert!(health.is_up_node(&old) && !health.unproven(&old));
        assert!(!health.is_up_node(&new) && health.unproven(&new));
        // seen up by this node's probes: handed out, though the mark has not been cleared in the configuration yet
        health.set("iad2", true);
        assert!(health.is_up_node(&new) && !health.unproven(&new));
        // down again: down like any other node
        health.set("iad2", false);
        assert!(!health.is_up_node(&new) && health.unproven(&new));
        health.set("us", false);
        assert!(!health.is_up_node(&old) && !health.unproven(&old), "a node that was up once is never unproven");
    }

    #[tokio::test]
    async fn probe_needs_a_tls_handshake_when_given_a_name() {
        let tls = tokio_rustls::TlsConnector::from(crate::edge::tls::client_config(false).unwrap());

        // an edge: completes the handshake
        let store = Arc::new(crate::store::testutil::temp_store());
        let acceptor = tokio_rustls::TlsAcceptor::from(crate::edge::tls::server_config(store).unwrap());
        let edge = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((s, _)) = edge.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move { acceptor.accept(s).await.map(drop) });
            }
        });
        // something else on the port: accepts, then hangs up without speaking TLS
        let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other_addr = other.local_addr().unwrap();
        tokio::spawn(async move { while let Ok((s, _)) = other.accept().await { drop(s) } });
        // nothing listening
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);

        assert!(probe(edge_addr, Some("cdn.example.net"), &tls).await);
        assert!(probe(edge_addr, None, &tls).await);
        assert!(!probe(other_addr, Some("cdn.example.net"), &tls).await, "an open port is not a healthy edge");
        assert!(probe(other_addr, None, &tls).await);
        assert!(!probe(closed_addr, Some("cdn.example.net"), &tls).await);
        assert!(!probe(closed_addr, None, &tls).await);
    }
}
