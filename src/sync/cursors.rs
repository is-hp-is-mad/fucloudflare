//! Where this node's sync with each peer stands, kept in the data dir
//! (`sync-cursors.json`) so that a restart takes up from there instead of
//! pulling (and pushing) everything again.
//!
//! A cursor is only as good as the local state it was taken against: each
//! one notes what the local domain stood at (its epoch and revision) when
//! it was taken, and is used again only when the local state that was
//! loaded is at least that far. Local state that was lost or written
//! later than the cursor (a crash before a debounced write, a restored
//! backup, a wiped data dir) drops the cursor, and that domain is pulled or
//! pushed whole, as before there were cursors on disk.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// A peer's domain as last pulled, and the local domain it was merged into.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Pulled {
    pub epoch: String,
    pub rev: u64,
    pub local_epoch: String,
    pub local_rev: u64,
}

/// How far the local domain was pushed to a peer (in the local numbering).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Pushed {
    pub local_epoch: String,
    pub rev: u64,
}

/// One peer's cursors, by domain (`config`, `accounts`, and the providers').
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerState {
    pub pulled: BTreeMap<String, Pulled>,
    pub pushed: BTreeMap<String, Pushed>,
}

/// The file: by peer (`host:port`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Saved {
    /// [`SCHEMA`] of the build that wrote it (one from before there was such
    /// a number leaves it out).
    pub schema: u32,
    pub peers: BTreeMap<String, PeerState>,
}

/// Counted up when the configuration has a kind of thing that builds before
/// drop from what they are sent: a node put back to one of them and updated
/// again has its cursors, but not those things, and so pulls it all once.
/// 1: the sign-in rules.
pub const SCHEMA: u32 = 1;

/// What of `saved` still holds against the local state now: `local(domain)`
/// gives that domain's epoch and revision (None: no such domain here).
pub fn still_valid(saved: PeerState, local: impl Fn(&str) -> Option<(String, u64)>) -> PeerState {
    let holds = |domain: &str, epoch: &str, rev: u64| local(domain).is_some_and(|(e, r)| !e.is_empty() && e == epoch && r >= rev);
    PeerState {
        pulled: saved.pulled.into_iter().filter(|(d, p)| holds(d, &p.local_epoch, p.local_rev)).collect(),
        pushed: saved.pushed.into_iter().filter(|(d, p)| holds(d, &p.local_epoch, p.rev)).collect(),
    }
}

/// The file, or nothing when there is none or it cannot be read.
pub fn load(path: &Path) -> Saved {
    let mut saved: Saved = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    if saved.schema != SCHEMA {
        saved.peers.values_mut().for_each(|p| drop(p.pulled.remove("config")));
    }
    saved
}

/// Written whole, by way of a temporary file.
pub fn save(path: &Path, saved: &Saved) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(saved).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> PeerState {
        let pulled = |epoch: &str, rev, local_rev| Pulled { epoch: epoch.into(), rev, local_epoch: "L".into(), local_rev };
        PeerState {
            pulled: [("config".into(), pulled("R1", 40, 10)), ("accounts".into(), pulled("R2", 7, 5)), ("kv".into(), pulled("R3", 3, 2))].into(),
            pushed: [("config".into(), Pushed { local_epoch: "L".into(), rev: 10 }), ("kv".into(), Pushed { local_epoch: "L".into(), rev: 2 })].into(),
        }
    }

    #[test]
    fn a_cursor_holds_only_while_the_local_state_is_as_far() {
        // everything written since: all of it holds
        let all = still_valid(state(), |_| Some(("L".into(), 12)));
        assert_eq!(all, state());
        // accounts lost what was merged last (written later than the cursor): pulled whole again;
        // kv has another epoch (wiped): pulled and pushed whole; d1 not here: nothing of it
        let local = |d: &str| match d {
            "config" => Some(("L".to_string(), 10)),
            "accounts" => Some(("L".to_string(), 4)),
            "kv" => Some(("other".to_string(), 99)),
            _ => None,
        };
        let left = still_valid(state(), local);
        assert_eq!(left.pulled.keys().collect::<Vec<_>>(), ["config"]);
        assert_eq!(left.pushed.keys().collect::<Vec<_>>(), ["config"]);
        // a local domain without an epoch is never trusted
        assert!(still_valid(state(), |_| Some((String::new(), 99))).pulled.is_empty());
    }

    #[test]
    fn saved_and_loaded() {
        let dir = std::env::temp_dir().join(format!("fucf-cursors-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sync-cursors.json");
        assert_eq!(load(&path), Saved::default());
        let saved = Saved { schema: SCHEMA, peers: [("eu.example.net:443".to_string(), state())].into() };
        save(&path, &saved).unwrap();
        assert_eq!(load(&path), saved);
        // written by a build that keeps less of the configuration: that is pulled whole once
        std::fs::write(&path, serde_json::json!({ "peers": saved.peers }).to_string()).unwrap();
        let left = load(&path).peers.remove("eu.example.net:443").unwrap();
        assert_eq!(left.pulled.keys().collect::<Vec<_>>(), ["accounts", "kv"]);
        assert_eq!(left.pushed, state().pushed);
        std::fs::write(&path, b"{not json").unwrap();
        assert_eq!(load(&path), Saved::default());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
