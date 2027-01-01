//! What the nodes of a fleet hold of its secrets, and the credential of an
//! accelerate node.
//!
//! The fleet's API token is the System credential of every node's API: who
//! holds it administers the fleet. Full nodes (the primary and the peers)
//! keep it. An accelerate node, a read-only edge often on a cheap host, can
//! instead be started with an *accelerate credential* that `fucf
//! accelerate-key --node NAME` prints where the token is:
//!
//! ```text
//! fucf_acc1.<node>.<edge secret>.<mac>
//! ```
//!
//! - `edge secret` is HMAC-SHA256(token, "fucf edge secret v1"), hex: the
//!   root of the secrets every edge needs (the relay keys and the relay TLS
//!   identity, the panel hop seal, challenge clearances, SRS). The token
//!   cannot be found from it.
//! - `mac` is HMAC-SHA256(token, "fucf accelerate v1\n" + node), hex: only
//!   the token makes it, so the credential cannot be made for another name,
//!   and full nodes check it with the token they hold.
//!
//! A full node that is shown such a credential lets its holder do only what
//! an accelerate node does, as that one node (see crate::api, `Via::Accelerate`),
//! unless the fleet's security settings name the node as revoked.
//!
//! Taking a credential back (`revoked_accelerate`) also renews the edge
//! secret, because the node has seen it: `edge_generation` counts up, full
//! nodes make the next secret from the token, and the accelerate nodes that
//! stay are handed it in the configuration, each in an envelope only its own
//! credential opens (`edge_handed`). Until then nothing changes: generation
//! 0 is the secret the credentials were made with.
//!
//! Secrets derived from the token itself (the "legacy" forms) are still made
//! and accepted by full nodes, so that a fleet can be upgraded node by node;
//! see [`Secrets`].

use serde::{Deserialize, Serialize};

/// What an accelerate credential starts with.
pub const PREFIX: &str = "fucf_acc1.";

fn hmac_hex(key: &[u8], message: &[u8]) -> String {
    let tag = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key), message);
    tag.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The edge secret of the fleet whose token is `token`.
pub fn edge_secret(token: &str) -> String {
    hmac_hex(token.as_bytes(), b"fucf edge secret v1")
}

/// The edge secret after it was renewed `generation` times.
pub fn edge_secret_at(token: &str, generation: u64) -> String {
    match generation {
        0 => edge_secret(token),
        n => hmac_hex(token.as_bytes(), format!("fucf edge secret v1\ngeneration {n}").as_bytes()),
    }
}

/// The key of the envelopes for the node whose credential has this `mac`.
fn envelope_key(mac: &str) -> Option<ring::aead::LessSafeKey> {
    let key = crate::acme::sha256(format!("fucf edge handed v1\n{mac}").as_bytes());
    Some(ring::aead::LessSafeKey::new(ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &key).ok()?))
}

/// `edge`, the secret of `generation`, for the node whose credential has
/// this `mac`. The same every time it is made (the nonce comes from what is
/// in it), so that full nodes that make it at once write the same.
fn seal_for(mac: &str, generation: u64, edge: &str) -> Option<String> {
    use base64::Engine;
    let about = format!("generation {generation}");
    let nonce: [u8; 12] = crate::acme::sha256(format!("fucf edge nonce v1\n{mac}\n{about}\n{edge}").as_bytes())[..12].try_into().ok()?;
    let mut data = edge.as_bytes().to_vec();
    envelope_key(mac)?.seal_in_place_append_tag(ring::aead::Nonce::assume_unique_for_key(nonce), ring::aead::Aad::from(about.as_bytes()), &mut data).ok()?;
    Some(base64::engine::general_purpose::STANDARD.encode([&nonce[..], &data].concat()))
}

fn open_sealed(mac: &str, generation: u64, sealed: &str) -> Option<String> {
    use base64::Engine;
    let all = base64::engine::general_purpose::STANDARD.decode(sealed).ok()?;
    let (nonce, data) = all.split_at_checked(12)?;
    let mut data = data.to_vec();
    let about = format!("generation {generation}");
    let plain = envelope_key(mac)?.open_in_place(ring::aead::Nonce::try_assume_unique_for_key(nonce).ok()?, ring::aead::Aad::from(about.as_bytes()), &mut data).ok()?;
    String::from_utf8(plain.to_vec()).ok().filter(|s| is_hex64(s))
}

fn accelerate_mac(token: &str, node: &str) -> String {
    hmac_hex(token.as_bytes(), format!("fucf accelerate v1\n{node}").as_bytes())
}

/// A name an accelerate credential can be bound to: what node names look
/// like (lower-case letters, digits and hyphens, at most 63).
pub fn valid_node_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 63 && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The accelerate credential of the node `node` of the fleet whose token is `token`.
pub fn issue(token: &str, node: &str) -> Result<String, String> {
    let node = node.trim().to_ascii_lowercase();
    if !valid_node_name(&node) {
        return Err(format!("'{node}' is not a node name: lower-case letters, digits and hyphens, at most 63"));
    }
    if token.starts_with(PREFIX) {
        return Err("that is an accelerate credential, not the fleet's token".into());
    }
    Ok(format!("{PREFIX}{node}.{}.{}", edge_secret(token), accelerate_mac(token, &node)))
}

/// An accelerate credential, as written (nothing checked but its form).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    pub node: String,
    pub edge_secret: String,
    mac: String,
}

impl Credential {
    pub fn parse(text: &str) -> Option<Credential> {
        let mut parts = text.trim().strip_prefix(PREFIX)?.split('.');
        let (node, edge, mac) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() || !valid_node_name(node) || !is_hex64(edge) || !is_hex64(mac) {
            return None;
        }
        Some(Credential { node: node.to_string(), edge_secret: edge.to_string(), mac: mac.to_string() })
    }
}

/// The node an accelerate credential stands for, if `presented` is one that
/// the fleet whose token is `token` issued.
pub fn verify(token: &str, presented: &str) -> Option<String> {
    let c = Credential::parse(presented)?;
    let edge_ok = crate::auth::ct_eq(c.edge_secret.as_bytes(), edge_secret(token).as_bytes());
    let mac_ok = crate::auth::ct_eq(c.mac.as_bytes(), accelerate_mac(token, &c.node).as_bytes());
    (edge_ok && mac_ok).then_some(c.node)
}

/// The panel hop seal made from the token (what nodes before the edge
/// secret send, and full nodes still send).
pub fn legacy_panel_seal(token: &str) -> String {
    crate::release::sha256_hex(format!("fucf panel hop\n{token}").as_bytes())
}

/// The panel hop seal made from the edge secret.
pub fn panel_seal(edge: &str) -> String {
    crate::release::sha256_hex(format!("fucf panel hop v2\n{edge}").as_bytes())
}

/// The seal a node that presents `bearer` to its peers sets on sync
/// requests sent to a node by its address (crate::edge::SYNC_DIRECT): the
/// token's own form for the token, the edge secret's for a credential.
pub fn direct_seal(bearer: &str) -> String {
    match Credential::parse(bearer) {
        Some(c) => panel_seal(&c.edge_secret),
        None => legacy_panel_seal(bearer),
    }
}

/// The seed of the relay signing key made from the edge secret.
pub fn relay_key_seed(edge: &str) -> [u8; 32] {
    crate::acme::sha256(format!("fucf tunnel relay v2\n{edge}").as_bytes())
}

/// The seed of the Ed25519 key of the TLS identity nodes present to each
/// other's relays (crate::edge::tls::relay_identity).
pub fn relay_tls_seed(edge: &str) -> [u8; 32] {
    crate::acme::sha256(format!("fucf relay tls v1\n{edge}").as_bytes())
}

/// The secret challenge clearances, widget tokens and waiting room
/// admissions are made with (crate::edge::waf::Waf::with_secret).
pub fn clearance_secret(edge: &str) -> Vec<u8> {
    crate::acme::sha256(format!("fucf clearance v2\n{edge}").as_bytes()).to_vec()
}

/// The secret rewritten senders (SRS) are signed with (crate::mail).
pub fn mail_secret(edge: &str) -> Vec<u8> {
    crate::acme::sha256(format!("fucf mail srs v2\n{edge}").as_bytes()).to_vec()
}

/// What this node holds of the fleet's secrets, from what it was started
/// with as `--api-token`.
#[derive(Debug, Clone)]
pub struct Secrets {
    /// The fleet's token: on full nodes, and on accelerate nodes still started with it.
    pub token: Option<String>,
    /// The edge secret (from the token, or out of the credential).
    pub edge: String,
    /// The name an accelerate credential binds this node to.
    pub accelerate_as: Option<String>,
    /// What only that credential has (see [`seal_for`]).
    mac: String,
}

impl Secrets {
    pub fn new(api_token: &str) -> Secrets {
        let api_token = api_token.trim();
        match Credential::parse(api_token) {
            Some(c) => Secrets { token: None, edge: c.edge_secret, accelerate_as: Some(c.node), mac: c.mac },
            None => Secrets { token: Some(api_token.to_string()), edge: edge_secret(api_token), accelerate_as: None, mac: String::new() },
        }
    }

    /// The edge secret in effect under `security`. A node with a credential
    /// that was not handed the renewed one has none but its own, which the
    /// others no longer take.
    pub fn edge_in(&self, security: &FleetSecurity) -> String {
        let n = security.edge_generation;
        match (&self.token, &self.accelerate_as) {
            (Some(token), _) => edge_secret_at(token, n),
            (None, Some(node)) if n > 0 => security.edge_handed.get(node).and_then(|s| open_sealed(&self.mac, n, s)).unwrap_or_else(|| self.edge.clone()),
            _ => self.edge.clone(),
        }
    }

    /// `security` with the secret in effect handed to every one of
    /// `accelerate` whose credential still counts; `None`: nothing to change.
    pub fn handing_out(&self, security: &FleetSecurity, accelerate: &[String]) -> Option<FleetSecurity> {
        let token = self.token.as_ref().filter(|_| security.edge_generation > 0)?;
        let edge = edge_secret_at(token, security.edge_generation);
        let handed: std::collections::BTreeMap<String, String> = accelerate
            .iter()
            .map(|n| n.to_ascii_lowercase())
            .filter(|n| valid_node_name(n) && !security.is_revoked(n))
            .filter_map(|n| Some((n.clone(), seal_for(&accelerate_mac(token, &n), security.edge_generation, &edge)?)))
            .collect();
        (handed != security.edge_handed).then(|| FleetSecurity { edge_handed: handed, ..security.clone() })
    }

    /// The panel hop seal this node sends: the token's form while it holds
    /// the token (nodes not upgraded yet know only that one).
    pub fn panel_seal(&self) -> String {
        match &self.token {
            Some(token) => legacy_panel_seal(token),
            None => panel_seal(&self.edge),
        }
    }

    /// The clearance secret this node makes clearances with, and the one it
    /// also takes (the token's, made before the upgrade).
    pub fn clearance(&self, security: &FleetSecurity) -> (Vec<u8>, Option<Vec<u8>>) {
        (clearance_secret(&self.edge_in(security)), self.token.as_ref().map(|t| t.as_bytes().to_vec()))
    }

    /// The SRS secret this node signs with, and the one it also takes. Only
    /// full nodes forward mail, so it is made from what only they hold (every
    /// build takes the token's form); what was signed with the edge
    /// secret's before is taken until the last of those addresses has run out.
    pub fn mail(&self, today: u64) -> (Vec<u8>, Option<Vec<u8>>) {
        /// 2027-02-15.
        const EDGE_FORM_UNTIL: u64 = 20_864;
        match &self.token {
            Some(token) => (token.as_bytes().to_vec(), (today < EDGE_FORM_UNTIL).then(|| mail_secret(&self.edge))),
            None => (mail_secret(&self.edge), None),
        }
    }
}

/// The fleet's own security settings, newest wins as a whole (left out of
/// the configuration while unset).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FleetSecurity {
    /// Relays between nodes go only over TLS pinned to the fleet's relay
    /// identity, signed with the edge secret's key: nodes stop sending and
    /// taking the token-signed relays over unverified TLS. On unless it was
    /// turned off, for a fleet with nodes that do not know the edge secret
    /// (builds from before December 2026).
    #[serde(default = "yes")]
    pub strict_relays: bool,
    /// Node names whose accelerate credentials full nodes no longer take.
    #[serde(default)]
    pub revoked_accelerate: Vec<String>,
    /// How often the edge secret was renewed (see the module notes).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub edge_generation: u64,
    /// The secret of that generation, for each accelerate node by name.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub edge_handed: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub modified_on: String,
    #[serde(default, skip_serializing_if = "crate::sync::SyncMeta::is_unset")]
    pub sync: crate::sync::SyncMeta,
}

fn yes() -> bool {
    true
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl Default for FleetSecurity {
    fn default() -> Self {
        FleetSecurity { strict_relays: true, revoked_accelerate: Vec::new(), edge_generation: 0, edge_handed: Default::default(), modified_on: String::new(), sync: Default::default() }
    }
}

impl FleetSecurity {
    pub fn is_revoked(&self, node: &str) -> bool {
        self.revoked_accelerate.iter().any(|n| n.eq_ignore_ascii_case(node))
    }

    /// The settings with `patch` (the fields it has) applied.
    pub fn patched(&self, patch: &serde_json::Value) -> Result<FleetSecurity, String> {
        let obj = patch.as_object().ok_or("the body must be a JSON object")?;
        let mut next = self.clone();
        for (key, value) in obj {
            match key.as_str() {
                "strict_relays" => next.strict_relays = value.as_bool().ok_or("strict_relays must be true or false")?,
                "revoked_accelerate" => {
                    let names = value.as_array().ok_or("revoked_accelerate must be a list of node names")?;
                    let mut list = Vec::new();
                    for n in names {
                        let n = n.as_str().map(|s| s.trim().to_ascii_lowercase()).filter(|s| valid_node_name(s)).ok_or("revoked_accelerate must be a list of node names")?;
                        if !list.contains(&n) {
                            list.push(n);
                        }
                    }
                    // (what a node has seen, it still has: the others go on with another secret)
                    if list.iter().any(|n| !self.is_revoked(n)) {
                        next.edge_generation = self.edge_generation + 1;
                        next.edge_handed.clear();
                    }
                    next.revoked_accelerate = list;
                }
                "modified_on" | "edge_generation" => {}
                other => return Err(format!("unknown field '{other}': strict_relays and revoked_accelerate can be set")),
            }
        }
        Ok(next)
    }

    /// As the API shows it.
    pub fn view(&self) -> serde_json::Value {
        serde_json::json!({
            "strict_relays": self.strict_relays,
            "revoked_accelerate": self.revoked_accelerate,
            "edge_generation": self.edge_generation,
            "modified_on": if self.modified_on.is_empty() { serde_json::Value::Null } else { self.modified_on.clone().into() },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "test-only-fleet-token";

    #[test]
    fn a_credential_names_one_node_and_only_the_token_makes_it() {
        let c = issue(TOKEN, "Tyo1").unwrap();
        assert!(c.starts_with("fucf_acc1.tyo1."));
        assert_eq!(verify(TOKEN, &c).as_deref(), Some("tyo1"));
        assert_eq!(verify("another-fleet-token", &c), None, "another fleet's");
        // the name cannot be changed, nor the secret, nor the tag
        let renamed = c.replacen("tyo1", "tyo2", 1);
        assert_eq!(verify(TOKEN, &renamed), None, "another name with the same tag");
        let parsed = Credential::parse(&c).unwrap();
        let other_edge = c.replacen(&parsed.edge_secret, &"0".repeat(64), 1);
        assert_eq!(verify(TOKEN, &other_edge), None);
        assert_eq!(verify(TOKEN, &format!("{c}0")), None);
        assert_eq!(verify(TOKEN, TOKEN), None, "the token is no credential");
        assert!(issue(TOKEN, "bad.name").is_err() && issue(TOKEN, "").is_err() && issue(&c, "x").is_err());
    }

    #[test]
    fn a_credential_carries_the_edge_secret_and_not_the_token() {
        let c = issue(TOKEN, "tyo1").unwrap();
        let full = Secrets::new(TOKEN);
        let accel = Secrets::new(&c);
        assert_eq!(accel.edge, full.edge, "the same edge secret on both");
        assert_eq!((accel.token.as_deref(), accel.accelerate_as.as_deref()), (None, Some("tyo1")));
        assert!(!c.contains(TOKEN));
        // what the accelerate node sends, the full node takes
        assert_eq!(panel_seal(&full.edge), accel.panel_seal());
        assert_eq!(full.panel_seal(), legacy_panel_seal(TOKEN), "full nodes still send what old nodes know");
        assert_eq!(direct_seal(&c), accel.panel_seal());
        assert_eq!(direct_seal(TOKEN), full.panel_seal());
        let now = FleetSecurity::default();
        assert_eq!(full.clearance(&now).0, accel.clearance(&now).0);
        assert_eq!(accel.clearance(&now).1, None);
        // forwarded mail is signed with what accelerate nodes do not have
        assert_ne!(full.mail(20_000).0, accel.mail(20_000).0);
        assert_eq!((full.mail(20_000).1, full.mail(30_000).1), (Some(accel.mail(20_000).0), None));
    }

    #[test]
    fn taking_a_credential_back_renews_the_secret_for_those_that_stay() {
        let full = Secrets::new(TOKEN);
        let [stays, goes, late] = ["tyo1", "sin2", "hkg3"].map(|n| Secrets::new(&issue(TOKEN, n).unwrap()));
        let before = FleetSecurity::default();
        assert_eq!((before.edge_generation, full.edge_in(&before), stays.edge_in(&before)), (0, full.edge.clone(), full.edge.clone()));
        assert!(full.handing_out(&before, &["tyo1".into()]).is_none());
        assert!(!serde_json::to_string(&before).unwrap().contains("edge_"), "older builds read what they know");

        let after = before.patched(&serde_json::json!({ "revoked_accelerate": ["sin2"] })).unwrap();
        assert_eq!(after.edge_generation, 1);
        let after = full.handing_out(&after, &["TYO1".into(), "sin2".into()]).unwrap();
        assert_eq!(full.handing_out(&after, &["tyo1".into(), "sin2".into()]), None, "nothing more to hand out");
        let secret = full.edge_in(&after);
        assert!(secret != full.edge && is_hex64(&secret));
        assert_eq!(stays.edge_in(&after), secret);
        assert_eq!(goes.edge_in(&after), goes.edge, "the one that goes has only the old one");
        assert!(!serde_json::to_string(&after).unwrap().contains(&secret) && !after.view().to_string().contains("handed"));
        // another node's envelope is of no use to it
        let mut stolen = after.clone();
        stolen.edge_handed.insert("sin2".into(), after.edge_handed["tyo1"].clone());
        assert_eq!(goes.edge_in(&stolen), goes.edge);
        // one that is added later gets it; the same list again renews nothing, another name does
        let more = full.handing_out(&after, &["tyo1".into(), "hkg3".into()]).unwrap();
        assert_eq!(late.edge_in(&more), secret);
        assert_eq!(more.patched(&serde_json::json!({ "revoked_accelerate": ["sin2"] })).unwrap().edge_generation, 1);
        let again = more.patched(&serde_json::json!({ "revoked_accelerate": ["sin2", "hkg3"] })).unwrap();
        assert_eq!((again.edge_generation, again.edge_handed.len()), (2, 0));
        assert_ne!(full.edge_in(&again), secret);
    }

    #[test]
    fn the_security_settings_take_only_their_own_fields() {
        let s = FleetSecurity::default();
        let next = s.patched(&serde_json::json!({ "strict_relays": true, "revoked_accelerate": ["TYO1", "tyo1", "sin2"] })).unwrap();
        assert!(next.strict_relays && next.is_revoked("tyo1") && next.is_revoked("SIN2") && !next.is_revoked("hkg1"));
        assert_eq!(next.revoked_accelerate.len(), 2);
        assert!(s.patched(&serde_json::json!({ "strict": true })).is_err());
        assert!(s.patched(&serde_json::json!({ "revoked_accelerate": ["a.b"] })).is_err());
        assert!(s.patched(&serde_json::json!({ "strict_relays": "yes" })).is_err());
    }
}
