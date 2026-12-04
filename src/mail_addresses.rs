//! The mailboxes mail may be forwarded to: Cloudflare's destination
//! addresses. A forwarding rule, or a Worker's `message.forward()`, hands a
//! message only to an address its zone's owner has proven to read: one
//! that got a mail with a link, and whose link was followed. Without this
//! anybody with a zone could point it at a stranger's mailbox and use the
//! fleet's good name to fill it.
//!
//! An address belongs to an account as Workers objects do (`owner: None`
//! is the administrators', `Some(user)` a user's): every zone of that
//! owner may forward to it. Administrators may also set one verified
//! themselves, which is how a fleet without outbound mail gets any.
//!
//! The link carries a random secret; only its digest is kept (and
//! replicated, so that whichever node serves the panel can check it). It is
//! good for [`LINK_VALID_SECS`]; asking again sends a new one, at most every
//! [`RESEND_AFTER_SECS`].

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::sync::SyncMeta;

/// How many addresses an account may have (Cloudflare's limit).
pub const MAX_PER_ACCOUNT: usize = 200;
/// How long a link works.
pub const LINK_VALID_SECS: i64 = 24 * 3600;
/// How soon the same address may be sent another link.
pub const RESEND_AFTER_SECS: i64 = 300;
/// How many links one account may have sent in an hour, per node.
pub const SENDS_PER_HOUR: u32 = 10;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EmailAddress {
    /// [`id_of`] the owner and the address: the same on every node.
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    pub email: String,
    /// When the link was followed (or an administrator said so); none while pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<String>,
    #[serde(default)]
    pub created: String,
    #[serde(default)]
    pub modified: String,
    /// The digest of the last link's secret; none once verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_sha256: Option<String>,
    /// Unix seconds the last link was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<i64>,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

impl EmailAddress {
    /// What the API shows: Cloudflare's fields, never the digest.
    pub fn public(&self) -> Value {
        json!({
            "id": self.id,
            "tag": self.id,
            "email": self.email,
            "verified": self.verified,
            "created": self.created,
            "modified": self.modified,
            "status": if self.verified.is_some() { "verified" } else { "pending" },
        })
    }

    pub fn is_verified(&self) -> bool {
        self.verified.is_some()
    }

    /// Does this link's secret open this address, now?
    pub fn opens(&self, token: &str, now: i64) -> bool {
        let (Some(kept), Some(sent)) = (&self.token_sha256, self.sent_at) else { return false };
        now - sent <= LINK_VALID_SECS && crate::auth::ct_eq(digest(token).as_bytes(), kept.as_bytes())
    }
}

/// The id of an owner's address: the same wherever it is made, so that two
/// nodes that make it (or adopt it, see crate::store) make one.
pub fn id_of(owner: Option<&str>, email: &str) -> String {
    let h = crate::release::sha256_hex(format!("{}\n{}", owner.unwrap_or(""), email.to_ascii_lowercase()).as_bytes());
    h[..32].to_string()
}

/// A new link secret and its digest.
pub fn new_token() -> (String, String) {
    use base64::Engine;
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut bytes).expect("the system's random number generator");
    let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let kept = digest(&token);
    (token, kept)
}

pub fn digest(token: &str) -> String {
    crate::release::sha256_hex(token.as_bytes())
}

/// The mail that carries the link: plain text, ASCII, from `noreply@` the
/// zone that sends it.
pub fn verification_message(zone: &str, to: &str, link: &str, now: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    let id = uuid::Uuid::new_v4().simple();
    format!(
        "From: {zone} <noreply@{zone}>\r\n\
         To: <{to}>\r\n\
         Subject: Verify this address for e-mail forwarding\r\n\
         Date: {date}\r\n\
         Message-ID: <{id}@{zone}>\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=us-ascii\r\n\
         Content-Transfer-Encoding: 7bit\r\n\
         Auto-Submitted: auto-generated\r\n\
         \r\n\
         Somebody asked for mail to be forwarded to {to}.\r\n\
         \r\n\
         If that was you, open this link and press Verify (it works for 24 hours):\r\n\
         \r\n\
         {link}\r\n\
         \r\n\
         If it was not you, ignore this message: nothing is forwarded to this\r\n\
         address until the link is followed.\r\n",
        date = now.to_rfc2822(),
    )
    .into_bytes()
}

/// The page the link opens: a button, so that a mail program that looks at
/// links before anybody clicks them does not verify the address by itself.
pub fn page(title: &str, text: &str, button: bool) -> String {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    let form = if button { "<form method=\"post\"><button type=\"submit\">Verify</button></form>" } else { "" };
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\">\
         <title>{t}</title><style>body{{font-family:system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem}}button{{font-size:1rem;padding:.5rem 1.5rem}}</style></head>\
         <body><h1>{t}</h1><p>{x}</p>{form}</body></html>",
        t = esc(title),
        x = esc(text),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_links() {
        assert_eq!(id_of(None, "A@B.example"), id_of(None, "a@b.example"));
        assert_ne!(id_of(None, "a@b.example"), id_of(Some("u1"), "a@b.example"));
        let (token, kept) = new_token();
        let a = EmailAddress { token_sha256: Some(kept), sent_at: Some(1000), ..Default::default() };
        assert!(a.opens(&token, 1000 + LINK_VALID_SECS));
        assert!(!a.opens(&token, 1001 + LINK_VALID_SECS), "too old");
        assert!(!a.opens("another", 1000));
        assert!(!EmailAddress::default().opens(&token, 0));
        let m = String::from_utf8(verification_message("example.com", "x@y.example", "https://panel.example/v?t=1", chrono::Utc::now())).unwrap();
        assert!(m.is_ascii() && m.starts_with("From: example.com <noreply@example.com>\r\n") && m.contains("\r\n\r\nSomebody"));
        assert!(page("<x>", "a&b", true).contains("&lt;x&gt;") && page("t", "x", true).contains("method=\"post\""));
    }
}
