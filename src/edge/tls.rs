//! TLS for the edge: SNI-based certificate selection (uploaded and managed
//! certificates, falling back to self-signed ones), ACME TLS-ALPN-01
//! challenge answers and client configs for origin pulls.

use crate::store::Store;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs as provider, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

/// Certificates other tools keep on disk (`--tls-cert-dir`), see [`super::certdir`].
static DISK_CERTS: OnceLock<Arc<super::certdir::DiskCerts>> = OnceLock::new();
/// The name to answer for when a client sends no server name (`--tls-default-sni`),
/// e.g. the node's IP address for clients that connect by address.
static DEFAULT_SNI: OnceLock<String> = OnceLock::new();

pub fn set_disk_certs(certs: Arc<super::certdir::DiskCerts>) {
    let _ = DISK_CERTS.set(certs);
}

pub fn set_default_sni(name: &str) {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if !name.is_empty() {
        let _ = DEFAULT_SNI.set(name);
    }
}

/// A certificate for `host` from the disk, if there is one.
pub fn disk_cert(host: &str) -> Option<Arc<CertifiedKey>> {
    DISK_CERTS.get()?.get(host)
}

/// The certificate for a TLS client that named no server, by the address
/// it connected to: one issued for that IP address (on disk or in the
/// configuration). IPv4 addresses written as IPv6 (`::ffff:a.b.c.d`) count as IPv4.
pub fn local_ip_cert(store: &Store, local: std::net::SocketAddr) -> Option<Arc<CertifiedKey>> {
    #[cfg(test)]
    if let Some(c) = TEST_IP_CERTS.lock().unwrap().as_ref().and_then(|m| m.get(&local)) {
        return Some(c.clone());
    }
    let local = local.ip();
    let ip = match local {
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(local, std::net::IpAddr::V4),
        v4 => v4,
    };
    if ip.is_unspecified() {
        return None;
    }
    let name = ip.to_string();
    store.snapshot().certs.get(&name).cloned().or_else(|| disk_cert(&name))
}

/// Certificates the tests give the listeners they start (by the listener's address).
#[cfg(test)]
pub static TEST_IP_CERTS: std::sync::Mutex<Option<HashMap<std::net::SocketAddr, Arc<CertifiedKey>>>> = std::sync::Mutex::new(None);

/// Always this certificate.
#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// `config`, answering every handshake with `cert`.
pub fn with_cert(config: &ServerConfig, cert: Arc<CertifiedKey>) -> Arc<ServerConfig> {
    let mut c = config.clone();
    c.cert_resolver = Arc::new(Fixed(cert));
    Arc::new(c)
}

/// `(not before, not after)` of the certificate on disk that would be used for `host`.
pub fn disk_cert_validity(host: &str) -> Option<(i64, i64)> {
    DISK_CERTS.get()?.validity(host)
}

/// Load the certificate directories again now (after writing one).
pub fn rescan_disk_certs() {
    if let Some(certs) = DISK_CERTS.get() {
        certs.rescan();
    }
}

/// Parse and sanity-check a PEM certificate chain and its private key.
pub fn parse_cert(cert_pem: &str, key_pem: &str) -> Result<Arc<CertifiedKey>, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("invalid certificate PEM: {e}"))?;
    if chain.is_empty() {
        return Err("certificate PEM contains no certificate".into());
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| format!("invalid private key PEM: {e}"))?;
    let key = provider::sign::any_supported_type(&key).map_err(|e| format!("unsupported private key: {e}"))?;
    let ck = CertifiedKey::new(chain, key);
    ck.keys_match().map_err(|e| format!("private key does not match the certificate: {e}"))?;
    Ok(Arc::new(ck))
}

/// ALPN protocol of a CA validating a TLS-ALPN-01 challenge (RFC 8737).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// ALPN protocol a node offers (beside `http/1.1`) when it relays a request
/// to another node of the fleet: the node there answers with the fleet's
/// relay identity (see [`relay_identity`]) instead of the certificate of the
/// server name, which is the visitor's. A node that does not know it picks
/// `http/1.1` and shows the visitor's certificate, which the relay refuses.
pub const RELAY_ALPN: &[u8] = b"fucf-relay/1";

/// ALPN protocol of the same over HTTP/2: every request between two nodes
/// for one host then goes down one connection at once. Offered before
/// [`RELAY_ALPN`] and never alone: a node that does not know it picks
/// `http/1.1`, and the relay goes as it always did.
pub const RELAY_H2_ALPN: &[u8] = b"fucf-relay/2";

/// The relay identity this node answers [`RELAY_ALPN`] with (see [`serve_relays`]).
static RELAY_CERT: RwLock<Option<Arc<CertifiedKey>>> = RwLock::new(None);

/// The Ed25519 public key of the fleet's relay identity, as the
/// subjectPublicKeyInfo of its certificate.
fn relay_spki(edge: &str) -> Option<Vec<u8>> {
    use ring::signature::KeyPair;
    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&crate::fleetkey::relay_tls_seed(edge)).ok()?;
    let mut spki = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    spki.extend_from_slice(pair.public_key().as_ref());
    Some(spki)
}

/// The relay identity of the fleet whose edge secret is `edge`
/// (crate::fleetkey): an Ed25519 key made from the secret, in a
/// self-signed certificate. Every node of the fleet makes the same key, and
/// nobody without the secret can, so a node relaying to another one checks
/// that it reached a node of its fleet by the key alone (no CA, no name, no
/// dates: nodes are often reached by address and their names change).
pub fn relay_identity(edge: &str) -> Option<Arc<CertifiedKey>> {
    // PKCS#8 v1 of an Ed25519 key: a fixed header, then the seed
    let mut pkcs8 = vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    pkcs8.extend_from_slice(&crate::fleetkey::relay_tls_seed(edge));
    let der = rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8);
    let key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&der, &rcgen::PKCS_ED25519).ok()?;
    let mut params = rcgen::CertificateParams::new(vec!["relay.fucf.invalid".to_string()]).ok()?;
    params.serial_number = Some(rcgen::SerialNumber::from(1u64));
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(4000, 1, 1);
    let cert = params.self_signed(&key).ok()?;
    let signing = provider::sign::any_supported_type(&PrivateKeyDer::Pkcs8(der)).ok()?;
    Some(Arc::new(CertifiedKey::new(vec![cert.der().clone()], signing)))
}

/// Answer relays from the other nodes with the relay identity of the edge
/// secret `edge` (all TLS configurations of this process, made before or after).
pub fn serve_relays(edge: &str) {
    if let Some(identity) = relay_identity(edge) {
        *RELAY_CERT.write().unwrap() = Some(identity);
    }
}

/// The subjectPublicKeyInfo of a DER certificate, whole.
fn spki_of(cert: &[u8]) -> Option<&[u8]> {
    let (_, cert, _) = der(cert)?;
    let (_, tbs, _) = der(cert)?;
    let mut rest = tbs;
    let (tag, _, after) = der(rest)?;
    if tag == 0xA0 {
        rest = after; // the optional version
    }
    for _ in 0..5 {
        rest = der(rest)?.2; // serial number, signature algorithm, issuer, validity, subject
    }
    let (tag, _, after) = der(rest)?;
    (tag == 0x30).then(|| &rest[..rest.len() - after.len()])
}

/// Takes only a server that holds the fleet's relay key (see [`relay_identity`]).
#[derive(Debug)]
struct RelayPin {
    /// The keys it may have: one, or two while the edge secret is renewed.
    spki: Vec<Vec<u8>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for RelayPin {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        match spki_of(end_entity) {
            Some(spki) if self.spki.iter().any(|known| crate::auth::ct_eq(spki, known)) => Ok(ServerCertVerified::assertion()),
            _ => Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)),
        }
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// The client configuration of relays to the other nodes of the fleet whose
/// edge secret is `edge`: it offers [`RELAY_ALPN`] and takes only a server
/// with the fleet's relay key. HTTP/1.1 (see [`relay_h2_client_config`]).
pub fn relay_client_config(edges: &[&str]) -> anyhow::Result<Arc<ClientConfig>> {
    let spki = edges.iter().map(|edge| relay_spki(edge)).collect::<Option<Vec<_>>>().ok_or_else(|| anyhow::anyhow!("cannot make the relay key"))?;
    let mut cfg = ClientConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RelayPin { spki, provider: crypto() }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![RELAY_ALPN.to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// `config` (of [`relay_client_config`]) offering HTTP/2 too, for what may go
/// over it. HTTP/1.1 is always offered beside it, to gRPC too, which cannot
/// use it: a node that knows no HTTP/2 for relays would have to refuse the
/// handshake, and pass for one without the relay identity.
pub fn relay_h2_client_config(config: &Arc<ClientConfig>) -> Arc<ClientConfig> {
    let mut cfg = (**config).clone();
    // (the server shows the relay identity to who offers RELAY_ALPN, and picks from the others)
    cfg.alpn_protocols = vec![RELAY_H2_ALPN.to_vec(), RELAY_ALPN.to_vec(), b"http/1.1".to_vec()];
    Arc::new(cfg)
}

/// The self-signed certificate that answers a TLS-ALPN-01 challenge for
/// `host`: it carries the digest of the key authorization.
pub fn acme_challenge_cert(host: &str, digest: &[u8; 32]) -> Option<Arc<CertifiedKey>> {
    let mut params = rcgen::CertificateParams::new(vec![host.to_string()]).ok()?;
    params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(digest)];
    let key = rcgen::KeyPair::generate().ok()?;
    let cert = params.self_signed(&key).ok()?;
    // Assembled by hand: the usual sanity check refuses the certificate over
    // its (critical, and unknown to it) acmeIdentifier extension.
    let key = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()));
    let key = provider::sign::any_supported_type(&key).ok()?;
    Some(Arc::new(CertifiedKey::new(vec![cert.der().clone()], key)))
}

/// One DER element: `(tag, content, what follows it)`.
pub fn der(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        (rest[..n].iter().fold(0usize, |acc, b| acc << 8 | *b as usize), &rest[n..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// A DER `UTCTime` / `GeneralizedTime` as Unix seconds.
fn der_time(tag: u8, value: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(value).ok()?;
    let full = match tag {
        0x17 => {
            let year: u32 = text.get(..2)?.parse().ok()?;
            format!("{}{text}", if year >= 50 { 19 } else { 20 })
        }
        0x18 => text.to_string(),
        _ => return None,
    };
    chrono::NaiveDateTime::parse_from_str(&full, "%Y%m%d%H%M%SZ").ok().map(|t| t.and_utc().timestamp())
}

/// `(not before, not after)` of a DER certificate, in Unix seconds.
pub fn cert_validity(cert: &[u8]) -> Option<(i64, i64)> {
    let (_, cert, _) = der(cert)?;
    let (_, tbs, _) = der(cert)?;
    let mut rest = tbs;
    let (tag, _, after) = der(rest)?;
    if tag == 0xA0 {
        rest = after; // the optional version
    }
    for _ in 0..3 {
        rest = der(rest)?.2; // serial number, signature algorithm, issuer
    }
    let (_, validity, _) = der(rest)?;
    let (tag_from, from, more) = der(validity)?;
    let (tag_until, until, _) = der(more)?;
    Some((der_time(tag_from, from)?, der_time(tag_until, until)?))
}

/// The DNS names a DER certificate is for (its subjectAltName), as written there.
pub fn cert_dns_names(cert: &[u8]) -> Vec<String> {
    fn read(cert: &[u8]) -> Option<Vec<String>> {
        let (_, cert, _) = der(cert)?;
        let (_, mut fields, _) = der(cert)?;
        // the extensions are the last field, [3]
        let mut extensions = loop {
            let (tag, value, more) = der(fields)?;
            if tag == 0xA3 {
                break der(value)?.1;
            }
            fields = more;
        };
        while let Some((_, extension, more)) = der(extensions) {
            extensions = more;
            let (_, oid, mut value) = der(extension)?;
            if oid != [0x55, 0x1D, 0x11] {
                continue;
            }
            // (a "critical" flag may stand before the value)
            let value = loop {
                let (tag, v, more) = der(value)?;
                if tag == 0x04 {
                    break v;
                }
                value = more;
            };
            let mut names = der(value)?.1;
            let mut found = Vec::new();
            while let Some((tag, name, more)) = der(names) {
                if tag == 0x82 {
                    found.extend(std::str::from_utf8(name).ok().map(str::to_ascii_lowercase));
                }
                names = more;
            }
            return Some(found);
        }
        None
    }
    read(cert).unwrap_or_default()
}

/// Validity of the first (leaf) certificate of a PEM chain.
pub fn pem_validity(cert_pem: &str) -> Option<(i64, i64)> {
    let leaf = CertificateDer::pem_slice_iter(cert_pem.as_bytes()).next()?.ok()?;
    cert_validity(&leaf)
}

fn self_signed(name: &str) -> Option<Arc<CertifiedKey>> {
    let names = if name.starts_with("*.") || !name.contains('.') {
        vec![name.to_string()]
    } else {
        vec![name.to_string(), format!("*.{name}")]
    };
    let generated = rcgen::generate_simple_self_signed(names).ok()?;
    parse_cert(&generated.cert.pem(), &generated.signing_key.serialize_pem()).ok()
}

/// Picks the certificate for each TLS handshake.
pub struct CertResolver {
    store: Arc<Store>,
    /// Self-signed certificates per hosted zone, pre-warmed off Tokio workers.
    generated: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    default: Arc<CertifiedKey>,
}

impl std::fmt::Debug for CertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CertResolver")
    }
}

impl CertResolver {
    /// Pre-warm a self-signed zone fallback certificate on a blocking thread
    /// before `into_stream` so `ResolvesServerCert::resolve` never runs `rcgen`
    /// on a Tokio worker thread.
    pub async fn warm_sni(self: &Arc<Self>, sni: &str) {
        let sni = sni.to_ascii_lowercase();
        let snap = self.store.snapshot();
        if snap.find_zone(&sni).is_some_and(|z| z.is_decoy(&sni)) {
            return; // decoy names get no certificate at all
        }
        let wildcard = sni.split_once('.').map(|(_, parent)| format!("*.{parent}"));
        if snap.certs.contains_key(&sni) || wildcard.as_deref().is_some_and(|w| snap.certs.contains_key(w)) {
            return;
        }
        let Some(zone) = snap.find_zone(&sni) else { return };
        let zone_name = zone.zone.name.clone();
        if self.generated.read().unwrap().contains_key(&zone_name) {
            return;
        }
        let this = self.clone();
        let _ = tokio::task::spawn_blocking(move || this.ensure_zone_cert_blocking(&zone_name)).await;
    }

    pub fn ensure_zone_cert_blocking(&self, zone_name: &str) {
        if self.generated.read().unwrap().contains_key(zone_name) {
            return;
        }
        if let Some(cert) = self_signed(zone_name) {
            self.generated.write().unwrap().entry(zone_name.to_string()).or_insert(cert);
        }
    }

    pub fn warm_all_zones_blocking(&self) {
        let snap = self.store.snapshot();
        let missing: Vec<String> = {
            let guard = self.generated.read().unwrap();
            snap.zones.keys().filter(|name| !guard.contains_key(*name)).cloned().collect()
        };
        for name in missing {
            self.ensure_zone_cert_blocking(&name);
        }
    }

    /// Background watcher that pre-warms zone fallback certs whenever `Store` updates.
    pub async fn watch(self: Arc<Self>) {
        let mut changes = self.store.subscribe();
        loop {
            let this = self.clone();
            let _ = tokio::task::spawn_blocking(move || this.warm_all_zones_blocking()).await;
            if changes.changed().await.is_err() {
                return;
            }
        }
    }
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = hello.server_name().map(str::to_ascii_lowercase);
        // another node relaying a request (crate::edge::tunnel): the fleet's relay identity
        if hello.alpn().is_some_and(|mut offered| offered.any(|p| p == RELAY_ALPN)) {
            if let Some(identity) = RELAY_CERT.read().unwrap().clone() {
                return Some(identity);
            }
        }
        if hello.alpn().is_some_and(|mut offered| offered.any(|p| p == ACME_TLS_ALPN)) {
            // A CA validating a challenge: only the challenge certificate will do.
            let sni = sni?;
            return self.store.snapshot().acme_tls.get(&sni).cloned().or_else(|| crate::site_acme::tls_alpn(&sni));
        }
        let Some(sni) = sni.or_else(|| DEFAULT_SNI.get().cloned()) else { return Some(self.default.clone()) };
        let snap = self.store.snapshot();
        if snap.find_zone(&sni).is_some_and(|z| z.is_decoy(&sni)) {
            return None; // decoy names: the handshake fails
        }
        let wildcard = sni.split_once('.').map(|(_, parent)| format!("*.{parent}"));
        if let Some(c) = snap.certs.get(&sni).or_else(|| snap.certs.get(wildcard.as_deref()?)) {
            return Some(c.clone());
        }
        // what other tools issued, on disk
        if let Some(c) = disk_cert(&sni) {
            return Some(c);
        }
        // Only mint certificates for zones we host (bounded by configuration).
        let Some(zone) = snap.find_zone(&sni) else {
            // a custom hostname still without its certificate: its first visitor lets it be ordered
            crate::custom_hostnames::saw(&self.store, &snap, &sni);
            return Some(self.default.clone());
        };
        if let Some(c) = self.generated.read().unwrap().get(&zone.zone.name) {
            return Some(c.clone());
        }
        // Fallback only if resolve() was called before warm_sni (e.g., direct HTTP/3 test).
        let cert = self_signed(&zone.zone.name)?;
        let stored = self.generated.write().unwrap().entry(zone.zone.name.clone()).or_insert(cert).clone();
        Some(stored)
    }
}

/// Whether the edge has a certificate for `host` other than one it signed
/// itself: uploaded, issued by a CA or put on this machine by another tool.
pub fn certified(snap: &crate::store::Snapshot, host: &str) -> bool {
    let wildcard = host.split_once('.').map(|(_, parent)| format!("*.{parent}"));
    snap.certs.contains_key(host) || wildcard.is_some_and(|w| snap.certs.contains_key(&w)) || disk_cert(host).is_some()
}

/// The one crypto provider of the process: every TLS configuration (the
/// edge's listeners, origin pulls, ACME and outbound probes) is built from it,
/// so no code relies on rustls' process-wide default and nothing ever races
/// over `CryptoProvider::install_default`.
///
/// It is aws-lc-rs because ring has no post-quantum key exchange. Its groups
/// put the hybrid `X25519MLKEM768` first: a TLS 1.3 server takes the group
/// the client prefers (so visitors' browsers get it whatever the order here),
/// but as a client (origin pulls) the order is ours, and the hybrid share is
/// sent along with a plain X25519 one, so an origin without it costs no extra
/// round trip. TLS 1.2 clients and clients without it still get X25519.
pub(crate) fn crypto() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let mut kx = provider::default_provider();
            let hybrid = provider::kx_group::X25519MLKEM768;
            kx.kx_groups.retain(|group| group.name() != hybrid.name());
            kx.kx_groups.insert(0, hybrid);
            Arc::new(kx)
        })
        .clone()
}

/// The keys that seal TLS session tickets: random, made by this node, kept
/// only in memory and replaced every few hours (rustls' `Ticketer`). They
/// used to be derived from the fleet's token, which let anyone holding the
/// token open every ticket of every node, past ones included; now a visitor
/// the DNS sends to another node shakes hands in full there.
static TICKETS: OnceLock<Arc<dyn rustls::server::ProducesTickets>> = OnceLock::new();

/// Have the TLS configurations made from now on hand out session tickets
/// (one set of keys for all of them, so a visitor resumes across the
/// configurations this node rebuilds).
pub fn share_tickets() {
    if TICKETS.get().is_none() {
        match rustls::crypto::aws_lc_rs::Ticketer::new() {
            Ok(t) => {
                let _ = TICKETS.set(t);
            }
            Err(e) => tracing::warn!("tls: no session tickets: {e}"),
        }
    }
}

/// Checks the client certificates visitors present (`--mtls-ca`); unset:
/// none are asked for, and the handshake is exactly what it was without it.
static VISITOR_CA: OnceLock<Arc<dyn ClientCertVerifier>> = OnceLock::new();

/// A verifier of client certificates issued by the CA certificates in
/// `ca_pem`. A visitor without a certificate is still let in: whether one is
/// needed is the zone's (`mtls` setting, decided per request in
/// crate::edge::mtls), and the certificate resolver cannot make that choice
/// per server name during the handshake. A certificate that is presented and
/// does not verify fails the handshake.
pub fn visitor_verifier(ca_pem: &str) -> Result<Arc<dyn ClientCertVerifier>, String> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        let cert = cert.map_err(|e| format!("invalid certificate PEM: {e}"))?;
        roots.add(cert).map_err(|e| format!("not a usable CA certificate: {e}"))?;
    }
    if roots.is_empty() {
        return Err("the file holds no certificate".into());
    }
    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crypto())
        .allow_unauthenticated()
        .build()
        .map_err(|e| format!("cannot verify client certificates with it: {e}"))
}

/// Have the visitor-facing TLS configurations made from now on (TCP and QUIC,
/// not mail's) ask for client certificates issued by the CA in `ca_pem`.
pub fn verify_visitors(ca_pem: &str) -> Result<(), String> {
    let verifier = visitor_verifier(ca_pem)?;
    let _ = VISITOR_CA.set(verifier);
    Ok(())
}

fn base_server_config(store: Arc<Store>, client_auth: Option<Arc<dyn ClientCertVerifier>>) -> anyhow::Result<(ServerConfig, Arc<CertResolver>)> {
    let default = self_signed("fucf.invalid").ok_or_else(|| anyhow::anyhow!("cannot generate default certificate"))?;
    let resolver = Arc::new(CertResolver { store, generated: RwLock::default(), default });
    let builder = ServerConfig::builder_with_provider(crypto()).with_safe_default_protocol_versions()?;
    let builder = match client_auth {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    let mut cfg = builder.with_cert_resolver(resolver.clone());
    if let Some(tickets) = TICKETS.get() {
        cfg.ticketer = tickets.clone();
    }
    Ok((cfg, resolver))
}

/// TLS config and resolver for the TCP listener (HTTP/2 and HTTP/1.1).
pub fn server_config_with_resolver(store: Arc<Store>) -> anyhow::Result<(Arc<ServerConfig>, Arc<CertResolver>)> {
    server_config_verifying(store, VISITOR_CA.get().cloned())
}

/// As [`server_config_with_resolver`], with the given client certificate
/// verifier (or none) instead of the one of `--mtls-ca`.
pub fn server_config_verifying(store: Arc<Store>, client_auth: Option<Arc<dyn ClientCertVerifier>>) -> anyhow::Result<(Arc<ServerConfig>, Arc<CertResolver>)> {
    let (mut cfg, resolver) = base_server_config(store, client_auth)?;
    cfg.alpn_protocols = vec![RELAY_H2_ALPN.to_vec(), b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok((Arc::new(cfg), resolver))
}

/// TLS config that never asks for a client certificate, for listeners other
/// than the visitors' (mail's STARTTLS) and for tests.
pub fn server_config(store: Arc<Store>) -> anyhow::Result<Arc<ServerConfig>> {
    Ok(server_config_verifying(store, None)?.0)
}

/// TLS config for the QUIC listener (HTTP/3).
pub fn quic_server_config(store: Arc<Store>) -> anyhow::Result<Arc<ServerConfig>> {
    let (mut cfg, resolver) = base_server_config(store, VISITOR_CA.get().cloned())?;
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(resolver.watch());
    }
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    Ok(Arc::new(cfg))
}

/// Accepts any origin certificate (Cloudflare's "Full" mode): the link is
/// encrypted but the origin is not authenticated.
#[derive(Debug)]
struct NoVerify(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Client config for origin connections; `verify` selects strict mode.
/// The certificate this edge shows the origins that ask for one (see [`present_to_origins`]).
static ORIGIN_IDENTITY: OnceLock<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> = OnceLock::new();

/// Authenticated origin pulls: have the client configurations made from now
/// on present this certificate, so an origin can take requests from this
/// fleet alone (it asks for a client certificate and checks it against ours).
pub fn present_to_origins(cert_pem: &str, key_pem: &str) -> Result<(), String> {
    parse_cert(cert_pem, key_pem)?;
    let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>().map_err(|e| format!("invalid certificate PEM: {e}"))?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| format!("invalid private key PEM: {e}"))?;
    let _ = ORIGIN_IDENTITY.set((chain, key));
    Ok(())
}

pub fn client_config(verify: bool) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_presenting(verify, ORIGIN_IDENTITY.get().map(|(chain, key)| (chain.clone(), key.clone_key())))
}

/// As [`client_config`], presenting `identity` (a chain and its key) to
/// servers that ask for a client certificate.
pub fn client_config_presenting(verify: bool, identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>) -> anyhow::Result<Arc<ClientConfig>> {
    let builder = ClientConfig::builder_with_provider(crypto()).with_safe_default_protocol_versions()?;
    let builder = if verify {
        builder.with_root_certificates(RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() })
    } else {
        builder.dangerous().with_custom_certificate_verifier(Arc::new(NoVerify(crypto())))
    };
    Ok(Arc::new(match identity {
        Some((chain, key)) => builder.with_client_auth_cert(chain, key)?,
        None => builder.with_no_client_auth(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_parsing() {
        let a = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let b = rcgen::generate_simple_self_signed(vec!["b.test".to_string()]).unwrap();
        assert!(parse_cert(&a.cert.pem(), &a.signing_key.serialize_pem()).is_ok());
        assert!(parse_cert(&a.cert.pem(), &b.signing_key.serialize_pem()).is_err());
        assert!(parse_cert("garbage", &a.signing_key.serialize_pem()).is_err());
        assert!(self_signed("example.com").is_some());
    }

    #[test]
    fn reads_certificate_validity() {
        let mut params = rcgen::CertificateParams::new(vec!["a.test".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 3, 1);
        params.not_after = rcgen::date_time_ymd(2051, 6, 30);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let day = |y, m, d| chrono::NaiveDate::from_ymd_opt(y, m, d).unwrap().and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp();
        // 2026 is written as UTCTime, 2051 as GeneralizedTime
        assert_eq!(pem_validity(&cert.pem()), Some((day(2026, 3, 1), day(2051, 6, 30))));
        assert_eq!(pem_validity("garbage"), None);
        assert_eq!(cert_validity(&[0x30, 0x03, 0x02, 0x01]), None);

        // the challenge certificate carries the digest in the acmeIdentifier extension
        let ck = acme_challenge_cert("a.test", &[7u8; 32]).unwrap();
        let der = ck.cert[0].as_ref();
        assert!(der.windows(8).any(|w| w == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f]));
        assert!(der.windows(32).any(|w| w == [7u8; 32]));
    }
}

#[cfg(test)]
mod ticket_tests {
    use super::*;

    #[test]
    fn session_tickets_are_sealed_with_this_nodes_own_keys() {
        share_tickets();
        let here = TICKETS.get().unwrap().clone();
        let sealed = here.encrypt(b"session state").unwrap();
        assert_eq!(here.decrypt(&sealed).as_deref(), Some(b"session state".as_slice()));
        assert!(here.enabled() && here.lifetime() > 0);
        // another node (another set of keys) cannot open it, whatever token the two share
        let there = rustls::crypto::aws_lc_rs::Ticketer::new().unwrap();
        assert_eq!(there.decrypt(&sealed), None);
        share_tickets();
        assert!(Arc::ptr_eq(&here, TICKETS.get().unwrap()), "one set for the whole process");
    }
}

#[cfg(test)]
mod kex_tests {
    use super::*;
    use rustls::crypto::SupportedKxGroup;
    use rustls::{ClientConnection, NamedGroup, ProtocolVersion, ServerConnection};

    /// A server config from the process provider with a certificate made for
    /// the test (nothing kept on disk), and a client config that trusts it,
    /// offering `client_kx` (or the provider's groups when `None`).
    fn configs(client_kx: Option<Vec<&'static dyn SupportedKxGroup>>) -> (ClientConfig, ServerConfig) {
        let cert = rcgen::generate_simple_self_signed(vec!["pq.example.com".to_string()]).unwrap();
        let key = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        let server = ServerConfig::builder_with_provider(crypto())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let provider = match client_kx {
            Some(kx_groups) => Arc::new(CryptoProvider { kx_groups, ..(*crypto()).clone() }),
            None => crypto(),
        };
        let client = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (client, server)
    }

    /// Run a whole handshake in memory, passing each side's bytes to the other
    /// until neither is handshaking; the first error either side raises ends it.
    fn shake(client: ClientConfig, server: ServerConfig) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
        let mut c = ClientConnection::new(Arc::new(client), ServerName::try_from("pq.example.com").unwrap())?;
        let mut s = ServerConnection::new(Arc::new(server))?;
        for _ in 0..10 {
            let mut wire = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut wire).unwrap();
            }
            let mut rd = wire.as_slice();
            while !rd.is_empty() {
                s.read_tls(&mut rd).unwrap();
                s.process_new_packets()?;
            }
            let mut wire = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut wire).unwrap();
            }
            let mut rd = wire.as_slice();
            while !rd.is_empty() {
                c.read_tls(&mut rd).unwrap();
                c.process_new_packets()?;
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok((c, s));
            }
        }
        panic!("the handshake did not finish in ten rounds");
    }

    /// The group each side says was agreed on.
    fn groups(c: &ClientConnection, s: &ServerConnection) -> (Option<NamedGroup>, Option<NamedGroup>) {
        (c.negotiated_key_exchange_group().map(|g| g.name()), s.negotiated_key_exchange_group().map(|g| g.name()))
    }

    #[test]
    fn the_provider_puts_the_post_quantum_hybrid_first_and_keeps_the_classical_groups() {
        let names: Vec<NamedGroup> = crypto().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names.first(), Some(&NamedGroup::X25519MLKEM768), "{names:?}");
        assert_eq!(names.iter().filter(|n| **n == NamedGroup::X25519MLKEM768).count(), 1, "listed once: {names:?}");
        for classical in [NamedGroup::X25519, NamedGroup::secp256r1, NamedGroup::secp384r1] {
            assert!(names.contains(&classical), "{classical:?} missing from {names:?}");
        }
        assert!(Arc::ptr_eq(&crypto(), &crypto()), "one provider for the whole process");
    }

    #[test]
    fn two_of_our_configs_agree_on_x25519mlkem768_and_the_trace_names_it() {
        let (client, server) = configs(None);
        let (c, s) = shake(client, server).unwrap();
        assert_eq!(groups(&c, &s), (Some(NamedGroup::X25519MLKEM768), Some(NamedGroup::X25519MLKEM768)));
        assert_eq!(s.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        // what the edge writes in the trace's `kex=` (see `TlsInfo` in edge/mod.rs)
        let kex = s.negotiated_key_exchange_group().map(|group| format!("{:?}", group.name())).unwrap_or_default();
        assert_eq!(kex, "X25519MLKEM768");
    }

    #[test]
    fn a_client_that_offers_only_x25519_still_shakes_hands() {
        let (client, server) = configs(Some(vec![provider::kx_group::X25519]));
        let (c, s) = shake(client, server).unwrap();
        assert_eq!(groups(&c, &s), (Some(NamedGroup::X25519), Some(NamedGroup::X25519)));
    }

    #[test]
    fn the_server_follows_a_client_that_prefers_x25519_over_the_hybrid() {
        let (client, server) = configs(Some(vec![provider::kx_group::X25519, provider::kx_group::X25519MLKEM768]));
        let (c, s) = shake(client, server).unwrap();
        assert_eq!(groups(&c, &s), (Some(NamedGroup::X25519), Some(NamedGroup::X25519)));
    }

    #[test]
    fn a_client_that_offers_only_the_hybrid_gets_it() {
        let (client, server) = configs(Some(vec![provider::kx_group::X25519MLKEM768]));
        let (c, s) = shake(client, server).unwrap();
        assert_eq!(groups(&c, &s), (Some(NamedGroup::X25519MLKEM768), Some(NamedGroup::X25519MLKEM768)));
    }

    #[test]
    fn a_tls12_client_falls_back_to_x25519() {
        let (_, server) = configs(None);
        let client = ClientConfig::builder_with_provider(crypto())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(crypto())))
            .with_no_client_auth();
        let (c, s) = shake(client, server).unwrap();
        assert_eq!(s.protocol_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(groups(&c, &s), (Some(NamedGroup::X25519), Some(NamedGroup::X25519)));
    }

    #[test]
    fn a_client_with_no_group_in_common_is_refused() {
        // pure ML-KEM is not among the server's groups, and nothing else is offered
        let (client, server) = configs(Some(vec![provider::kx_group::MLKEM768]));
        assert!(shake(client, server).is_err());
    }

    #[test]
    fn the_edge_listeners_and_origin_pulls_are_built_from_the_post_quantum_provider() {
        let store = Arc::new(Store::open_ephemeral(vec![]));
        let tcp = server_config(store.clone()).unwrap();
        let quic = quic_server_config(store).unwrap();
        let (strict, blind) = (client_config(true).unwrap(), client_config(false).unwrap());
        for provider in [tcp.crypto_provider(), quic.crypto_provider(), strict.crypto_provider(), blind.crypto_provider()] {
            assert!(Arc::ptr_eq(provider, &crypto()));
        }
        // a real handshake against the edge's own server config (its fallback certificate)
        let (c, s) = shake((*blind).clone(), (*tcp).clone()).unwrap();
        assert_eq!(groups(&c, &s), (Some(NamedGroup::X25519MLKEM768), Some(NamedGroup::X25519MLKEM768)));
    }

    /// Answers every handshake with one certificate.
    #[derive(Debug)]
    struct Always(Arc<CertifiedKey>);

    impl ResolvesServerCert for Always {
        fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    fn serving(identity: Arc<CertifiedKey>) -> ServerConfig {
        let mut cfg = ServerConfig::builder_with_provider(crypto()).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_cert_resolver(Arc::new(Always(identity)));
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        cfg
    }

    #[test]
    fn a_relay_reaches_only_a_node_that_holds_the_fleets_relay_key() {
        let (ours, theirs) = (crate::fleetkey::edge_secret("test-only-fleet-token"), crate::fleetkey::edge_secret("another-fleet"));
        let identity = relay_identity(&ours).unwrap();
        assert_eq!(identity.cert, relay_identity(&ours).unwrap().cert, "every node makes the same one");
        assert_eq!(spki_of(&identity.cert[0]), relay_spki(&ours).as_deref());
        let client = (*relay_client_config(&[&ours]).unwrap()).clone();
        // a node of the fleet: HTTP/1.1, whatever the server name
        let (c, _) = shake(client.clone(), serving(identity)).unwrap();
        assert_eq!(c.alpn_protocol(), Some(b"http/1.1".as_slice()));
        // another fleet's key, or a certificate for the name (anyone on the path can show a valid one of their own)
        assert!(shake(client.clone(), serving(relay_identity(&theirs).unwrap())).is_err());
        let (_, visitor_cert) = configs(None);
        assert!(shake(client.clone(), visitor_cert).is_err());
        // the edge's own listeners answer the relay ALPN with it, and visitors as before
        serve_relays(&ours);
        let store = Arc::new(crate::store::Store::open_ephemeral(vec![]));
        let edge = server_config(store).unwrap();
        let (c, _) = shake(client, (*edge).clone()).unwrap();
        assert_eq!(c.alpn_protocol(), Some(b"http/1.1".as_slice()));
        assert!(shake((*client_config(false).unwrap()).clone(), (*edge).clone()).is_ok());
    }
}
