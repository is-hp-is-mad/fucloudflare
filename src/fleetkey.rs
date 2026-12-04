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
}

impl Secrets {
    pub fn new(api_token: &str) -> Secrets {
        let api_token = api_token.trim();
        match Credential::parse(api_token) {
            Some(c) => Secrets { token: None, edge: c.edge_secret, accelerate_as: Some(c.node) },
            None => Secrets { token: Some(api_token.to_string()), edge: edge_secret(api_token), accelerate_as: None },
        }
    }

    /// The panel hop seal this node sends: the token's form while it holds
    /// the token (nodes not upgraded yet know only that one).
    pub fn panel_seal(&self) -> String {
        match &self.token {
            Some(token) => legacy_panel_seal(token),
            None => panel_seal(&self.edge),
        }
    }

    /// The other panel hop seal this node takes.
    pub fn other_panel_seal(&self) -> Option<String> {
        self.token.as_ref().map(|_| panel_seal(&self.edge))
    }

    /// The clearance secret this node makes clearances with, and the one it
    /// also takes (the token's, made before the upgrade).
    pub fn clearance(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        (clearance_secret(&self.edge), self.token.as_ref().map(|t| t.as_bytes().to_vec()))
    }

    /// The SRS secret this node signs with, and the one it also takes.
    pub fn mail(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        (mail_secret(&self.edge), self.token.as_ref().map(|t| t.as_bytes().to_vec()))
    }
}

/// The fleet's own security settings, newest wins as a whole (left out of
/// the configuration while unset).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FleetSecurity {
    /// Relays between nodes go only over TLS pinned to the fleet's relay
    /// identity, signed with the edge secret's key: nodes stop sending and
    /// taking the token-signed relays over unverified TLS. Turn on once
    /// every node runs a build that knows the edge secret.
    #[serde(default)]
    pub strict_relays: bool,
    /// Node names whose accelerate credentials full nodes no longer take.
    #[serde(default)]
    pub revoked_accelerate: Vec<String>,
    #[serde(default)]
    pub modified_on: String,
    #[serde(default, skip_serializing_if = "crate::sync::SyncMeta::is_unset")]
    pub sync: crate::sync::SyncMeta,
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
                    next.revoked_accelerate = list;
                }
                "modified_on" => {}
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
        assert_eq!(full.other_panel_seal(), Some(accel.panel_seal()));
        assert_eq!(accel.other_panel_seal(), None, "and the accelerate node only the edge secret's form");
        assert_eq!(full.panel_seal(), legacy_panel_seal(TOKEN), "full nodes still send what old nodes know");
        assert_eq!(direct_seal(&c), accel.panel_seal());
        assert_eq!(direct_seal(TOKEN), full.panel_seal());
        assert_eq!(full.clearance().0, accel.clearance().0);
        assert_eq!(full.mail().0, accel.mail().0);
        assert_eq!(accel.clearance().1, None);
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
