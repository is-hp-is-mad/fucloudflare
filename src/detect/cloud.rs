//! What a cloud's instance metadata service says about the machine: its
//! region (named after an airport through the tables here) and its public
//! addresses, which a host behind 1:1 NAT does not see on its interfaces.
//!
//! Only plain HTTP to the link-local metadata address, with short timeouts,
//! small answers and no redirects followed. Providers are asked at once;
//! the first that answers in its own documented way is believed.

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::Method;
use serde_json::Value;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

/// Where every supported provider serves its metadata.
pub const METADATA_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80);
/// How long one request to the metadata service may take, connecting included.
pub const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
/// The most of an answer that is read.
const MAX_BODY: usize = 64 << 10;

/// What a provider's metadata says.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Cloud {
    /// `aws`, `gcp`, `azure`, `oracle`, `digitalocean`, `vultr` or `hetzner`.
    pub provider: &'static str,
    /// The provider's name of the region (or zone, location).
    pub region: String,
    /// The airport the region is named after, when the tables know it.
    pub colo: Option<&'static str>,
    /// The public IPv4 address the metadata names.
    pub ipv4: Option<Ipv4Addr>,
    /// The IPv6 addresses it names.
    pub ipv6: Vec<Ipv6Addr>,
}

/// One answer of the metadata service.
struct Reply {
    status: u16,
    headers: hyper::HeaderMap,
    body: Bytes,
}

impl Reply {
    fn ok(&self) -> bool {
        self.status == 200
    }

    fn text(&self) -> Option<&str> {
        std::str::from_utf8(&self.body).ok().map(str::trim)
    }

    fn json(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }
}

/// One plain HTTP/1.1 request; None when it fails, times out or is too big.
/// A redirect is an answer like any other (status 3xx): it is not followed.
async fn request(addr: SocketAddr, method: Method, path: &str, headers: &[(&str, &str)], limit: Duration) -> Option<Reply> {
    let exchange = async {
        let stream = tokio::net::TcpStream::connect(addr).await.ok()?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await.ok()?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut req = hyper::Request::builder().method(method).uri(path).header(hyper::header::HOST, addr.ip().to_string());
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let resp = sender.send_request(req.body(Full::new(Bytes::new())).ok()?).await.ok()?;
        let (status, headers) = (resp.status().as_u16(), resp.headers().clone());
        let body = Limited::new(resp.into_body(), MAX_BODY).collect().await.ok()?.to_bytes();
        Some(Reply { status, headers, body })
    };
    tokio::time::timeout(limit, exchange).await.ok().flatten()
}

/// Ask every provider at `addr` at once; the first in a fixed order that
/// answered wins. Takes at most a few times [`REQUEST_TIMEOUT`].
pub async fn probe(addr: SocketAddr) -> Option<Cloud> {
    let t = REQUEST_TIMEOUT;
    let (aws, gcp, azure, oracle, digitalocean, vultr, hetzner) =
        tokio::join!(aws(addr, t), gcp(addr, t), azure(addr, t), oracle(addr, t), digitalocean(addr, t), vultr(addr, t), hetzner(addr, t));
    aws.or(gcp).or(azure).or(oracle).or(digitalocean).or(vultr).or(hetzner)
}

/// A region, zone or location name as providers write them.
fn region_name(text: &str) -> Option<String> {
    let text = text.trim();
    let ok = !text.is_empty() && text.len() <= 48 && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok.then(|| text.to_ascii_lowercase())
}

// ---------------------------------------------------------------- AWS ----

/// AWS EC2 and Lightsail, IMDSv2: a session token first (PUT), then the
/// region and the public addresses with it.
pub async fn aws(addr: SocketAddr, t: Duration) -> Option<Cloud> {
    let token = request(addr, Method::PUT, "/latest/api/token", &[("x-aws-ec2-metadata-token-ttl-seconds", "60")], t).await?;
    let token = token.ok().then(|| token.text().map(str::to_string)).flatten()?;
    if token.is_empty() || token.len() > 512 || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let get = |path: &'static str| {
        let token = token.clone();
        async move { request(addr, Method::GET, path, &[("x-aws-ec2-metadata-token", token.as_str())], t).await.filter(Reply::ok) }
    };
    let region = region_name(get("/latest/meta-data/placement/region").await?.text()?)?;
    let ipv4 = get("/latest/meta-data/public-ipv4").await.and_then(|r| r.text()?.parse().ok());
    let mut ipv6 = Vec::new();
    if let Some(mac) = get("/latest/meta-data/mac").await.and_then(|r| r.text().map(str::to_ascii_lowercase)) {
        if mac.len() == 17 && mac.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            let path = format!("/latest/meta-data/network/interfaces/macs/{mac}/ipv6s");
            if let Some(r) = request(addr, Method::GET, &path, &[("x-aws-ec2-metadata-token", token.as_str())], t).await.filter(Reply::ok) {
                ipv6 = lines(r.text().unwrap_or_default());
            }
        }
    }
    Some(Cloud { provider: "aws", colo: aws_colo(&region), region, ipv4, ipv6 })
}

/// What AWS's metadata says of the instance's size: its region, its
/// instance type (Lightsail bundles run as `t3.micro` and the like) and its
/// private IPv4 address (Lightsail's are in 172.26.0.0/16).
pub async fn aws_instance(addr: SocketAddr, t: Duration) -> Option<(String, String, String)> {
    let token = request(addr, Method::PUT, "/latest/api/token", &[("x-aws-ec2-metadata-token-ttl-seconds", "60")], t).await?;
    let token = token.ok().then(|| token.text().map(str::to_string)).flatten()?;
    if token.is_empty() || token.len() > 512 || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let get = |path: &'static str| {
        let token = token.clone();
        async move { request(addr, Method::GET, path, &[("x-aws-ec2-metadata-token", token.as_str())], t).await.filter(Reply::ok) }
    };
    let region = region_name(get("/latest/meta-data/placement/region").await?.text()?)?;
    let kind = region_name(get("/latest/meta-data/instance-type").await?.text()?.replace('.', "_").as_str())?.replace('_', ".");
    let local = get("/latest/meta-data/local-ipv4").await?.text()?.parse::<Ipv4Addr>().ok()?.to_string();
    Some((region, kind, local))
}

/// AWS regions (EC2 and Lightsail) by the airport they are near.
pub const AWS_REGIONS: &[(&str, &str)] = &[
    ("us-east-1", "IAD"), ("us-east-2", "CMH"), ("us-west-1", "SFO"), ("us-west-2", "PDX"),
    ("ca-central-1", "YUL"), ("ca-west-1", "YYC"), ("mx-central-1", "QRO"), ("sa-east-1", "GRU"),
    ("eu-central-1", "FRA"), ("eu-central-2", "ZRH"), ("eu-west-1", "DUB"), ("eu-west-2", "LHR"), ("eu-west-3", "CDG"),
    ("eu-south-1", "MXP"), ("eu-south-2", "ZAZ"), ("eu-north-1", "ARN"),
    ("af-south-1", "CPT"), ("il-central-1", "TLV"), ("me-south-1", "BAH"), ("me-central-1", "DXB"),
    ("ap-east-1", "HKG"), ("ap-east-2", "TPE"), ("ap-south-1", "BOM"), ("ap-south-2", "HYD"),
    ("ap-northeast-1", "NRT"), ("ap-northeast-2", "ICN"), ("ap-northeast-3", "KIX"),
    ("ap-southeast-1", "SIN"), ("ap-southeast-2", "SYD"), ("ap-southeast-3", "CGK"), ("ap-southeast-4", "MEL"),
    ("ap-southeast-5", "KUL"), ("ap-southeast-6", "AKL"), ("ap-southeast-7", "BKK"),
    ("cn-north-1", "PEK"), ("cn-northwest-1", "INC"),
];

/// The airport of an AWS region; Local Zones and the like (a region name
/// with more to it, `us-east-1-bos-1`) count as their parent region.
pub fn aws_colo(region: &str) -> Option<&'static str> {
    lookup(AWS_REGIONS, region).or_else(|| {
        let parent = AWS_REGIONS.iter().filter(|(r, _)| region.starts_with(&format!("{r}-"))).max_by_key(|(r, _)| r.len())?;
        Some(parent.1)
    })
}

// ---------------------------------------------------------------- GCP ----

/// Google Compute Engine: the zone (`projects/<n>/zones/us-central1-a`)
/// and the external address of the first interface. The answer must carry
/// `Metadata-Flavor: Google`.
pub async fn gcp(addr: SocketAddr, t: Duration) -> Option<Cloud> {
    let h = [("metadata-flavor", "Google")];
    let google = |r: &Reply| r.ok() && r.headers.get("metadata-flavor").is_some_and(|v| v == "Google");
    let zone = request(addr, Method::GET, "/computeMetadata/v1/instance/zone", &h, t).await.filter(google)?;
    let region = gcp_region(zone.text()?)?;
    let ip_path = "/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip";
    let ipv4 = request(addr, Method::GET, ip_path, &h, t).await.filter(google).and_then(|r| r.text()?.parse().ok());
    Some(Cloud { provider: "gcp", colo: lookup(GCP_REGIONS, &region), region, ipv4, ipv6: Vec::new() })
}

/// The region of a GCE zone path: `projects/123/zones/europe-west4-b` -> `europe-west4`.
pub fn gcp_region(zone_path: &str) -> Option<String> {
    let zone = region_name(zone_path.trim().rsplit('/').next()?)?;
    let (region, letter) = zone.rsplit_once('-')?;
    (letter.len() == 1 && region.contains('-')).then(|| region.to_string())
}

/// GCP regions by the airport they are near.
pub const GCP_REGIONS: &[(&str, &str)] = &[
    ("us-central1", "OMA"), ("us-east1", "CHS"), ("us-east4", "IAD"), ("us-east5", "CMH"), ("us-south1", "DFW"),
    ("us-west1", "PDX"), ("us-west2", "LAX"), ("us-west3", "SLC"), ("us-west4", "LAS"),
    ("northamerica-northeast1", "YUL"), ("northamerica-northeast2", "YYZ"), ("southamerica-east1", "GRU"), ("southamerica-west1", "SCL"),
    ("europe-west1", "BRU"), ("europe-west2", "LHR"), ("europe-west3", "FRA"), ("europe-west4", "AMS"), ("europe-west6", "ZRH"),
    ("europe-west8", "MXP"), ("europe-west9", "CDG"), ("europe-west10", "BER"), ("europe-west12", "TRN"),
    ("europe-north1", "HEL"), ("europe-central2", "WAW"), ("europe-southwest1", "MAD"),
    ("asia-east1", "TPE"), ("asia-east2", "HKG"), ("asia-northeast1", "NRT"), ("asia-northeast2", "KIX"), ("asia-northeast3", "ICN"),
    ("asia-south1", "BOM"), ("asia-south2", "DEL"), ("asia-southeast1", "SIN"), ("asia-southeast2", "CGK"),
    ("australia-southeast1", "SYD"), ("australia-southeast2", "MEL"),
    ("me-west1", "TLV"), ("me-central1", "DOH"), ("me-central2", "DMM"), ("africa-south1", "JNB"),
];

// -------------------------------------------------------------- Azure ----

/// Azure Instance Metadata Service (`Metadata: true`): `compute.location`
/// and the public address of the first interface, if it has one.
pub async fn azure(addr: SocketAddr, t: Duration) -> Option<Cloud> {
    let r = request(addr, Method::GET, "/metadata/instance?api-version=2021-02-01", &[("metadata", "true")], t).await.filter(Reply::ok)?;
    azure_parse(&r.json()?)
}

/// The region and public address in Azure's `/metadata/instance` answer.
pub fn azure_parse(doc: &Value) -> Option<Cloud> {
    let region = region_name(doc["compute"]["location"].as_str()?)?;
    let iface = &doc["network"]["interface"][0];
    let ipv4 = iface["ipv4"]["ipAddress"].as_array().into_iter().flatten().find_map(|a| a["publicIpAddress"].as_str()?.parse().ok());
    Some(Cloud { provider: "azure", colo: lookup(AZURE_REGIONS, &region), region, ipv4, ipv6: Vec::new() })
}

/// Azure regions by the airport they are near.
pub const AZURE_REGIONS: &[(&str, &str)] = &[
    ("eastus", "IAD"), ("eastus2", "IAD"), ("westus", "SFO"), ("westus2", "SEA"), ("westus3", "PHX"), ("centralus", "DSM"),
    ("northcentralus", "ORD"), ("southcentralus", "SAT"), ("westcentralus", "DEN"), ("canadacentral", "YYZ"), ("canadaeast", "YQB"),
    ("brazilsouth", "GRU"), ("mexicocentral", "QRO"), ("northeurope", "DUB"), ("westeurope", "AMS"), ("uksouth", "LHR"), ("ukwest", "CWL"),
    ("francecentral", "CDG"), ("germanywestcentral", "FRA"), ("switzerlandnorth", "ZRH"), ("norwayeast", "OSL"),
    ("swedencentral", "ARN"), ("polandcentral", "WAW"), ("italynorth", "MXP"), ("spaincentral", "MAD"),
    ("eastasia", "HKG"), ("southeastasia", "SIN"), ("japaneast", "NRT"), ("japanwest", "KIX"), ("koreacentral", "ICN"),
    ("centralindia", "PNQ"), ("southindia", "MAA"), ("westindia", "BOM"), ("australiaeast", "SYD"), ("australiasoutheast", "MEL"),
    ("uaenorth", "DXB"), ("qatarcentral", "DOH"), ("israelcentral", "TLV"), ("southafricanorth", "JNB"),
];

// ------------------------------------------------------------- Oracle ----

/// Oracle Cloud Infrastructure, IMDSv2 (`Authorization: Bearer Oracle`):
/// `canonicalRegionName`. Its public addresses are not in the metadata.
pub async fn oracle(addr: SocketAddr, t: Duration) -> Option<Cloud> {
    let r = request(addr, Method::GET, "/opc/v2/instance/", &[("authorization", "Bearer Oracle")], t).await.filter(Reply::ok)?;
    oracle_parse(&r.json()?)
}

/// The region in OCI's `/opc/v2/instance/` answer.
pub fn oracle_parse(doc: &Value) -> Option<Cloud> {
    let region = region_name(doc["canonicalRegionName"].as_str().or(doc["regionInfo"]["regionIdentifier"].as_str())?)?;
    // the older regions' short key is an airport code (`iad`, `fra`)
    let key = doc["regionInfo"]["regionKey"].as_str().or(doc["region"].as_str()).unwrap_or_default();
    let colo = lookup(ORACLE_REGIONS, &region).or_else(|| airport_code(key));
    Some(Cloud { provider: "oracle", colo, region, ipv4: None, ipv6: Vec::new() })
}

/// Oracle Cloud regions by the airport they are near.
pub const ORACLE_REGIONS: &[(&str, &str)] = &[
    ("us-ashburn-1", "IAD"), ("us-phoenix-1", "PHX"), ("us-sanjose-1", "SJC"), ("us-chicago-1", "ORD"), ("ca-toronto-1", "YYZ"),
    ("ca-montreal-1", "YUL"), ("sa-saopaulo-1", "GRU"), ("sa-vinhedo-1", "VCP"), ("sa-santiago-1", "SCL"), ("mx-queretaro-1", "QRO"),
    ("mx-monterrey-1", "MTY"), ("uk-london-1", "LHR"), ("uk-cardiff-1", "CWL"), ("eu-frankfurt-1", "FRA"), ("eu-amsterdam-1", "AMS"),
    ("eu-zurich-1", "ZRH"), ("eu-paris-1", "CDG"), ("eu-marseille-1", "MRS"), ("eu-milan-1", "LIN"), ("eu-stockholm-1", "ARN"),
    ("eu-madrid-1", "MAD"), ("me-jeddah-1", "JED"), ("me-dubai-1", "DXB"), ("me-abudhabi-1", "AUH"), ("il-jerusalem-1", "TLV"),
    ("af-johannesburg-1", "JNB"), ("ap-tokyo-1", "NRT"), ("ap-osaka-1", "KIX"), ("ap-seoul-1", "ICN"), ("ap-chuncheon-1", "ICN"),
    ("ap-mumbai-1", "BOM"), ("ap-hyderabad-1", "HYD"), ("ap-singapore-1", "SIN"), ("ap-sydney-1", "SYD"), ("ap-melbourne-1", "MEL"),
];

// ------------------------------------------------------- DigitalOcean ----

/// DigitalOcean droplet metadata (`/metadata/v1.json`).
pub async fn digitalocean(addr: SocketAddr, t: Duration) -> Option<Cloud> {
    let r = request(addr, Method::GET, "/metadata/v1.json", &[], t).await.filter(Reply::ok)?;
    digitalocean_parse(&r.json()?)
}

/// The region and public addresses in a droplet's `/metadata/v1.json`.
pub fn digitalocean_parse(doc: &Value) -> Option<Cloud> {
    doc.get("droplet_id")?;
    let region = region_name(doc["region"].as_str()?)?;
    let public = &doc["interfaces"]["public"][0];
    let ipv4 = public["ipv4"]["ip_address"].as_str().and_then(|a| a.parse().ok());
    let ipv6 = public["ipv6"]["ip_address"].as_str().and_then(|a| a.parse().ok()).into_iter().collect();
    // nyc3 -> nyc
    let site = region.trim_end_matches(|c: char| c.is_ascii_digit());
    Some(Cloud { provider: "digitalocean", colo: lookup(DIGITALOCEAN_REGIONS, site), region, ipv4, ipv6 })
}

/// DigitalOcean sites (the region without its number) by airport.
pub const DIGITALOCEAN_REGIONS: &[(&str, &str)] = &[
    ("nyc", "EWR"), ("sfo", "SFO"), ("ams", "AMS"), ("sgp", "SIN"), ("lon", "LHR"), ("fra", "FRA"), ("tor", "YYZ"),
    ("blr", "BLR"), ("syd", "SYD"), ("atl", "ATL"),
];

// -------------------------------------------------------------- Vultr ----

/// Vultr instance metadata (`/v1.json`): `region.regioncode` is an
/// airport or city code.
pub async fn vultr(addr: SocketAddr, t: Duration) -> Option<Cloud> {
    let r = request(addr, Method::GET, "/v1.json", &[], t).await.filter(Reply::ok)?;
    vultr_parse(&r.json()?)
}

/// The location and public addresses in Vultr's `/v1.json`.
pub fn vultr_parse(doc: &Value) -> Option<Cloud> {
    if doc.get("instanceid").is_none() && doc.get("instance-v2-id").is_none() {
        return None;
    }
    let code = region_name(doc["region"]["regioncode"].as_str()?)?;
    let mut cloud = Cloud { provider: "vultr", colo: lookup(VULTR_CITY_CODES, &code).or_else(|| airport_code(&code)), region: code, ..Default::default() };
    for iface in doc["interfaces"].as_array().into_iter().flatten().filter(|i| i["network-type"].as_str().is_none_or(|t| t == "public")) {
        cloud.ipv4 = cloud.ipv4.or_else(|| iface["ipv4"]["address"].as_str()?.parse().ok());
        cloud.ipv6.extend(iface["ipv6"]["address"].as_str().and_then(|a| a.parse::<Ipv6Addr>().ok()));
    }
    Some(cloud)
}

/// Vultr location codes that are city codes rather than airports.
pub const VULTR_CITY_CODES: &[(&str, &str)] = &[
    ("sgp", "SIN"), ("yto", "YYZ"), ("sto", "ARN"), ("sao", "GRU"), ("osa", "KIX"), ("tyo", "NRT"), ("lon", "LHR"), ("par", "CDG"),
];

// ------------------------------------------------------------ Hetzner ----

/// Hetzner Cloud metadata (`/hetzner/v1/metadata`, YAML): the
/// availability zone (`fsn1-dc14`) and `public-ipv4`.
pub async fn hetzner(addr: SocketAddr, t: Duration) -> Option<Cloud> {
    let r = request(addr, Method::GET, "/hetzner/v1/metadata", &[], t).await.filter(Reply::ok)?;
    hetzner_parse(r.text()?)
}

/// The location and public address in Hetzner's metadata (YAML).
pub fn hetzner_parse(yaml: &str) -> Option<Cloud> {
    let field = |key: &str| yaml.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(':').map(|v| v.trim().trim_matches('"').to_string()));
    let zone = region_name(&field("availability-zone")?)?;
    let site = zone.split('-').next().unwrap_or_default().to_string();
    let ipv4 = field("public-ipv4").and_then(|a| a.parse().ok());
    Some(Cloud { provider: "hetzner", colo: lookup(HETZNER_SITES, &site), region: zone, ipv4, ipv6: Vec::new() })
}

/// Hetzner Cloud locations: Falkenstein, Nuremberg, Helsinki, Ashburn,
/// Hillsboro, Singapore.
pub const HETZNER_SITES: &[(&str, &str)] = &[("fsn1", "NUE"), ("nbg1", "NUE"), ("hel1", "HEL"), ("ash", "IAD"), ("hil", "PDX"), ("sin", "SIN")];

// ------------------------------------------------------------- shared ----

fn lookup(table: &'static [(&str, &'static str)], key: &str) -> Option<&'static str> {
    table.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| *v)
}

/// A three-letter code that is an airport of the table, as it is written there.
fn airport_code(code: &str) -> Option<&'static str> {
    (code.len() == 3).then(|| super::airports::by_code(code).map(|a| a.iata)).flatten()
}

/// The IPv6 addresses of a list with one per line.
fn lines(text: &str) -> Vec<Ipv6Addr> {
    text.lines().filter_map(|l| l.trim().parse().ok()).take(16).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;
    use std::convert::Infallible;
    use std::sync::{Arc, Mutex};

    #[test]
    fn every_region_is_named_after_an_airport_of_the_table() {
        for table in [AWS_REGIONS, GCP_REGIONS, AZURE_REGIONS, ORACLE_REGIONS, DIGITALOCEAN_REGIONS, VULTR_CITY_CODES, HETZNER_SITES] {
            for (region, code) in table {
                assert!(super::super::airports::by_code(code).is_some(), "{region} -> {code} is not in the airport table");
            }
        }
        assert_eq!(aws_colo("ap-southeast-5"), Some("KUL"));
        assert_eq!(aws_colo("ap-southeast-1"), Some("SIN"));
        assert_eq!(aws_colo("ap-northeast-1"), Some("NRT"));
        assert_eq!(aws_colo("eu-north-1"), Some("ARN"));
        assert_eq!(aws_colo("us-east-1"), Some("IAD"));
        assert_eq!(aws_colo("us-east-2"), Some("CMH"));
        assert_eq!(aws_colo("us-west-2"), Some("PDX"));
        assert_eq!(aws_colo("ap-southeast-2"), Some("SYD"));
        assert_eq!(aws_colo("eu-central-1"), Some("FRA"));
        assert_eq!(aws_colo("us-east-1-bos-1"), Some("IAD"), "a Local Zone counts as its parent region");
        assert_eq!(aws_colo("xx-nowhere-9"), None);
        assert_eq!(gcp_region("projects/123456789/zones/europe-west4-b").as_deref(), Some("europe-west4"));
        assert_eq!(gcp_region("projects/1/zones/garbage"), None);
        assert_eq!(gcp_region("projects/1/zones/<script>-a"), None);
        assert_eq!(region_name(&"a".repeat(49)), None);
    }

    #[test]
    fn reads_the_documented_answers_of_other_clouds() {
        // Azure IMDS /metadata/instance (abridged from Microsoft's sample)
        let azure = azure_parse(&json!({
            "compute": { "location": "westeurope", "name": "vm1", "vmId": "02aab8a4-74ef-476e-8182-f6d2ba4166a6" },
            "network": { "interface": [{ "ipv4": { "ipAddress": [{ "privateIpAddress": "10.144.133.132", "publicIpAddress": "" }] }, "macAddress": "000D3AF806EC" }] }
        }))
        .unwrap();
        assert_eq!((azure.provider, azure.region.as_str(), azure.colo, azure.ipv4), ("azure", "westeurope", Some("AMS"), None));
        assert!(azure_parse(&json!({ "compute": {} })).is_none());

        // OCI /opc/v2/instance/ (abridged)
        let oci = oracle_parse(&json!({ "canonicalRegionName": "us-ashburn-1", "region": "iad", "regionInfo": { "regionKey": "IAD", "regionIdentifier": "us-ashburn-1" } })).unwrap();
        assert_eq!((oci.provider, oci.colo), ("oracle", Some("IAD")));
        let newer = oracle_parse(&json!({ "canonicalRegionName": "eu-somewhere-1", "regionInfo": { "regionKey": "FRA" } })).unwrap();
        assert_eq!(newer.colo, Some("FRA"), "an unknown region with an airport-code key");
        assert_eq!(oracle_parse(&json!({ "canonicalRegionName": "eu-somewhere-1", "region": "zzz" })).unwrap().colo, None);

        // DigitalOcean /metadata/v1.json (abridged from the API docs; addresses replaced)
        let doc = json!({
            "droplet_id": 2756294, "hostname": "sample-droplet", "region": "nyc3",
            "interfaces": { "public": [{ "ipv4": { "ip_address": "192.0.2.10", "netmask": "255.255.255.0", "gateway": "192.0.2.1" },
                                          "ipv6": { "ip_address": "2001:db8::10", "cidr": 64, "gateway": "2001:db8::1" }, "type": "public" }] }
        });
        let d = digitalocean_parse(&doc).unwrap();
        assert_eq!((d.colo, d.ipv4, d.ipv6.clone()), (Some("EWR"), Some("192.0.2.10".parse().unwrap()), vec!["2001:db8::10".parse().unwrap()]));
        assert!(digitalocean_parse(&json!({ "region": "nyc3" })).is_none(), "not a droplet's metadata");

        // Vultr /v1.json (abridged)
        let v = vultr_parse(&json!({
            "instanceid": "abc", "region": { "regioncode": "SGP" },
            "interfaces": [{ "ipv4": { "address": "192.0.2.20" }, "ipv6": { "address": "2001:db8::20" }, "network-type": "public" },
                           { "ipv4": { "address": "10.0.0.5" }, "network-type": "private" }]
        }))
        .unwrap();
        assert_eq!((v.colo, v.ipv4, v.ipv6.len()), (Some("SIN"), Some("192.0.2.20".parse().unwrap()), 1));
        assert_eq!(vultr_parse(&json!({ "instanceid": "a", "region": { "regioncode": "EWR" } })).unwrap().colo, Some("EWR"));
        assert!(vultr_parse(&json!({ "region": { "regioncode": "EWR" } })).is_none());

        // Hetzner /hetzner/v1/metadata (YAML)
        let h = hetzner_parse("availability-zone: fsn1-dc14\nhostname: my-server\ninstance-id: 42\npublic-ipv4: 192.0.2.30\nregion: eu-central\n").unwrap();
        assert_eq!((h.colo, h.region.as_str(), h.ipv4), (Some("NUE"), "fsn1-dc14", Some("192.0.2.30".parse().unwrap())));
        assert!(hetzner_parse("<html>not here</html>").is_none());
    }

    /// A stand-in for the metadata service: answers by path, or not at all.
    #[derive(Default)]
    struct Mock {
        routes: HashMap<String, (u16, String)>,
        token: Option<String>,
        silent: bool,
        seen: Mutex<Vec<String>>,
    }

    async fn serve(mock: Mock) -> (SocketAddr, Arc<Mock>) {
        let mock = Arc::new(mock);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let m = mock.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let m = m.clone();
                tokio::spawn(async move {
                    if m.silent {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        drop(stream);
                        return;
                    }
                    let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let m = m.clone();
                        async move {
                            let path = req.uri().path_and_query().map(|p| p.to_string()).unwrap_or_default();
                            m.seen.lock().unwrap().push(format!("{} {path}", req.method()));
                            let authorized = m.token.as_ref().is_none_or(|t| {
                                path == "/latest/api/token" || req.headers().get("x-aws-ec2-metadata-token").is_some_and(|v| v == t.as_str())
                            });
                            let (status, body) = match m.routes.get(&format!("{} {path}", req.method())) {
                                Some(_) if !authorized => (401, String::new()),
                                Some((s, b)) => (*s, b.clone()),
                                None => (404, "not found".into()),
                            };
                            let mut resp = hyper::Response::new(Full::new(Bytes::from(body)));
                            *resp.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
                            if status == 302 {
                                resp.headers_mut().insert("location", hyper::header::HeaderValue::from_static("http://192.0.2.99/"));
                            }
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(stream), svc).await;
                });
            }
        });
        (addr, mock)
    }

    fn aws_routes(region: &str) -> HashMap<String, (u16, String)> {
        let mac = "0e:49:61:0f:c3:11";
        [
            ("PUT /latest/api/token", (200, "AQAEAHRva2VuLXZhbHVlLWZvci10ZXN0cw==".to_string())),
            ("GET /latest/meta-data/placement/region", (200, region.to_string())),
            ("GET /latest/meta-data/public-ipv4", (200, "192.0.2.44".to_string())),
            ("GET /latest/meta-data/mac", (200, mac.to_string())),
            ("GET /latest/meta-data/network/interfaces/macs/0e:49:61:0f:c3:11/ipv6s", (200, "2001:db8::44\n2001:db8::45\n".to_string())),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
    }

    #[tokio::test]
    async fn tells_the_size_of_an_aws_instance() {
        let mut routes = aws_routes("eu-north-1");
        routes.insert("GET /latest/meta-data/instance-type".into(), (200, "t3.micro".into()));
        routes.insert("GET /latest/meta-data/local-ipv4".into(), (200, "172.26.11.106".into()));
        let (addr, _) = serve(Mock { routes: routes.clone(), token: Some("AQAEAHRva2VuLXZhbHVlLWZvci10ZXN0cw==".into()), ..Default::default() }).await;
        assert_eq!(aws_instance(addr, REQUEST_TIMEOUT).await, Some(("eu-north-1".into(), "t3.micro".into(), "172.26.11.106".into())));
        routes.insert("GET /latest/meta-data/instance-type".into(), (200, "t3.micro; rm".into()));
        let (addr, _) = serve(Mock { routes, token: Some("AQAEAHRva2VuLXZhbHVlLWZvci10ZXN0cw==".into()), ..Default::default() }).await;
        assert_eq!(aws_instance(addr, REQUEST_TIMEOUT).await, None);
    }

    #[tokio::test]
    async fn asks_aws_with_a_session_token() {
        let (addr, mock) = serve(Mock { routes: aws_routes("ap-southeast-5"), token: Some("AQAEAHRva2VuLXZhbHVlLWZvci10ZXN0cw==".into()), ..Default::default() }).await;
        let cloud = probe(addr).await.unwrap();
        assert_eq!((cloud.provider, cloud.region.as_str(), cloud.colo), ("aws", "ap-southeast-5", Some("KUL")));
        assert_eq!(cloud.ipv4, Some("192.0.2.44".parse().unwrap()));
        assert_eq!(cloud.ipv6, vec!["2001:db8::44".parse::<Ipv6Addr>().unwrap(), "2001:db8::45".parse().unwrap()]);
        assert!(mock.seen.lock().unwrap().iter().any(|s| s == "PUT /latest/api/token"));

        // no public IPv4 (404) and no MAC: the region alone
        let mut routes = aws_routes("us-east-2");
        routes.remove("GET /latest/meta-data/public-ipv4");
        routes.remove("GET /latest/meta-data/mac");
        let (addr, _) = serve(Mock { routes, token: Some("AQAEAHRva2VuLXZhbHVlLWZvci10ZXN0cw==".into()), ..Default::default() }).await;
        let cloud = aws(addr, REQUEST_TIMEOUT).await.unwrap();
        assert_eq!((cloud.colo, cloud.ipv4, cloud.ipv6.len()), (Some("CMH"), None, 0));
    }

    #[tokio::test]
    async fn gives_up_on_garbage_redirects_refusals_and_silence() {
        // the token is refused: nothing else is asked
        let mut routes = aws_routes("us-east-1");
        routes.insert("PUT /latest/api/token".into(), (403, "".into()));
        let (addr, mock) = serve(Mock { routes, ..Default::default() }).await;
        assert!(aws(addr, REQUEST_TIMEOUT).await.is_none());
        assert!(!mock.seen.lock().unwrap().iter().any(|s| s.contains("placement")));

        // a redirect is not followed
        let mut routes = aws_routes("us-east-1");
        routes.insert("PUT /latest/api/token".into(), (302, "".into()));
        let (addr, mock) = serve(Mock { routes, ..Default::default() }).await;
        assert!(aws(addr, REQUEST_TIMEOUT).await.is_none());
        assert_eq!(mock.seen.lock().unwrap().len(), 1);

        // garbage where the region should be, and a token with a line break
        let (addr, _) = serve(Mock { routes: aws_routes("<html>\u{0}oops</html>"), ..Default::default() }).await;
        assert!(aws(addr, REQUEST_TIMEOUT).await.is_none());
        let mut routes = aws_routes("us-east-1");
        routes.insert("PUT /latest/api/token".into(), (200, "abc\ndef".into()));
        let (addr, _) = serve(Mock { routes, ..Default::default() }).await;
        assert!(aws(addr, REQUEST_TIMEOUT).await.is_none());

        // an answer too big to be metadata
        let mut routes = aws_routes("us-east-1");
        routes.insert("GET /latest/meta-data/placement/region".into(), (200, "a".repeat(MAX_BODY + 1)));
        let (addr, _) = serve(Mock { routes, ..Default::default() }).await;
        assert!(aws(addr, REQUEST_TIMEOUT).await.is_none());

        // 404 everywhere: no cloud
        let (addr, _) = serve(Mock::default()).await;
        assert!(probe(addr).await.is_none());

        // a service that never answers: given up on in time
        let (addr, _) = serve(Mock { silent: true, ..Default::default() }).await;
        let started = std::time::Instant::now();
        assert!(probe(addr).await.is_none());
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());

        // nothing listening at all
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        assert!(probe(addr).await.is_none());
    }

    #[tokio::test]
    async fn believes_gcp_only_with_its_flavor_header() {
        let routes: HashMap<String, (u16, String)> =
            [("GET /computeMetadata/v1/instance/zone".to_string(), (200, "projects/123/zones/asia-northeast1-b".to_string()))].into_iter().collect();
        // the mock does not send Metadata-Flavor: not Google
        let (addr, _) = serve(Mock { routes, ..Default::default() }).await;
        assert!(gcp(addr, REQUEST_TIMEOUT).await.is_none());
    }
}
