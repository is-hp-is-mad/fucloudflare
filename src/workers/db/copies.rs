//! A copy of a database on its way from its primary to another node: a file
//! of its own on the primary, sent a part at a time, so that neither node
//! holds a whole database in memory.
//!
//! `{"op": "snapshot", "parts": true, "copy": "<token>", "at": <offset>}` is
//! answered with `{term, seq, copy, size, at, b64}`, one part; the first
//! request names no copy. Builds without parts are sent the whole database in
//! one answer if it is small, and answer so themselves, which is taken too.

use super::*;
use crate::sync::storage::Fwd;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::time::Duration;

/// One part.
const PART: usize = 4 << 20;
/// The largest database that is sent in one answer (to an older build, or in
/// a full delta).
pub(super) const WHOLE: u64 = 64 << 20;
/// Copies being sent at once, and how long one waits for its next request.
const AT_ONCE: usize = 4;
const IDLE: Duration = Duration::from_secs(120);
/// What a node without a disk of its own keeps: of one database, and of all.
pub(super) const IN_MEMORY: u64 = 64 << 20;
pub(super) const IN_MEMORY_ALL: u64 = 192 << 20;
/// How long a database that is too large for that is not asked for again.
pub(super) const TOO_LARGE_FOR: Duration = Duration::from_secs(3600);

pub(super) struct Copy {
    db_id: String,
    path: PathBuf,
    size: u64,
    term: u64,
    seq: u64,
    used: Instant,
}

impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// A file that goes when this does, unless it was moved.
struct Arriving(PathBuf);

impl Drop for Arriving {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn io(e: std::io::Error) -> String {
    e.to_string()
}

impl D1Store {
    fn copies_dir(&self) -> PathBuf {
        match &self.dir {
            Some(dir) => dir.join("copies"),
            None => std::env::temp_dir().join(format!("fucf-d1-copies-{}", std::process::id())),
        }
    }

    /// What an earlier run of this node left half sent or half taken.
    pub(super) fn clear_copies(&self) {
        let _ = std::fs::remove_dir_all(self.copies_dir());
    }

    /// The database's file and its size; the caller holds its lock.
    pub(super) fn checkpointed(&self, db_id: &str) -> Option<(PathBuf, u64)> {
        let path = self.db_path(db_id)?;
        if !path.exists() {
            return None;
        }
        // Checkpoint WAL so the main .sqlite file is self-contained.
        if let Ok(conn) = Connection::open(&path) {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        let size = std::fs::metadata(&path).ok()?.len();
        Some((path, size))
    }

    fn start_copy(&self, db_id: &str) -> Result<String, String> {
        let mut copies = self.copies.lock().unwrap();
        copies.retain(|_, c| c.used.elapsed() < IDLE);
        let lock = self.db_lock(db_id);
        let _g = lock.lock().unwrap();
        let (term, seq) = self.position(db_id);
        // the same database at the same moment, for another node
        if let Some((token, c)) = copies.iter_mut().find(|(_, c)| c.db_id == db_id && (c.term, c.seq) == (term, seq)) {
            c.used = Instant::now();
            return Ok(token.clone());
        }
        if copies.len() >= AT_ONCE {
            return Err("busy sending other copies; try again in a moment".into());
        }
        let (from, _) = self.checkpointed(db_id).ok_or("no copy of the database here")?;
        let dir = self.copies_dir();
        crate::auth::private_dir(&dir).map_err(|e| e.to_string())?;
        let token = new_id();
        let path = dir.join(format!("{token}.out"));
        let mut copy = Copy { db_id: db_id.to_string(), path, size: 0, term, seq, used: Instant::now() };
        crate::auth::write_private(&copy.path, b"").map_err(|e| e.to_string())?;
        let mut to = std::fs::OpenOptions::new().write(true).open(&copy.path).map_err(io)?;
        copy.size = std::io::copy(&mut std::fs::File::open(from).map_err(io)?, &mut to).map_err(io)?;
        copies.insert(token.clone(), copy);
        Ok(token)
    }

    /// Answer a request for a copy (see above).
    pub(super) fn serve_copy(&self, db_id: &str, req: &Value) -> Result<Value, String> {
        if !req["parts"].as_bool().unwrap_or(false) {
            let lock = self.db_lock(db_id);
            let _g = lock.lock().unwrap();
            let (term, seq) = self.position(db_id);
            let (path, size) = self.checkpointed(db_id).ok_or("no copy of the database here")?;
            if size > WHOLE {
                return Err("the database is too large to send in one piece; the node asking needs a newer build".into());
            }
            return Ok(json!({ "term": term, "seq": seq, "b64": B64.encode(std::fs::read(path).map_err(io)?) }));
        }
        let token = match req["copy"].as_str() {
            Some(t) => t.to_string(),
            None => self.start_copy(db_id)?,
        };
        let at = req["at"].as_u64().unwrap_or(0);
        let (path, size, term, seq) = {
            let mut copies = self.copies.lock().unwrap();
            let c = copies.get_mut(&token).filter(|c| c.db_id == db_id).ok_or("that copy is gone; ask for another")?;
            c.used = Instant::now();
            (c.path.clone(), c.size, c.term, c.seq)
        };
        let mut file = std::fs::File::open(path).map_err(io)?;
        file.seek(SeekFrom::Start(at.min(size))).map_err(io)?;
        let mut part = Vec::with_capacity(PART.min((size - at.min(size)) as usize));
        file.take(PART as u64).read_to_end(&mut part).map_err(io)?;
        Ok(json!({ "term": term, "seq": seq, "copy": token, "size": size, "at": at, "b64": B64.encode(part) }))
    }

    /// Take a copy of the database from `primary` and put it in place.
    pub fn take_copy(&self, fwd: &dyn Forward, primary: &str, db_id: &str) -> Result<(), String> {
        let dir = self.copies_dir();
        crate::auth::private_dir(&dir).map_err(|e| e.to_string())?;
        let here = Arriving(dir.join(format!("{}.in", new_id())));
        crate::auth::write_private(&here.0, b"").map_err(|e| e.to_string())?;
        let mut file = std::fs::OpenOptions::new().append(true).open(&here.0).map_err(io)?;
        let (mut at, mut token) = (0u64, None::<String>);
        let (term, seq) = loop {
            let mut req = json!({ "store": "d1", "op": "snapshot", "db_id": db_id, "parts": true, "at": at });
            if let Some(t) = &token {
                req["copy"] = json!(t);
            }
            let v = fwd.call(primary, req).map_err(|e: Fwd| e.to_string())?;
            let (Some(term), Some(seq), Some(b64)) = (v["term"].as_u64(), v["seq"].as_u64(), v["b64"].as_str()) else {
                return Err("not a copy of a database".into());
            };
            let part = B64.decode(b64).map_err(|e| e.to_string())?;
            file.write_all(&part).map_err(io)?;
            at += part.len() as u64;
            let Some(size) = v["size"].as_u64() else { break (term, seq) }; // (an older build: all of it)
            if !self.has_room(db_id, size) {
                self.too_large(db_id, size);
                return Ok(());
            }
            if at >= size {
                break (term, seq);
            }
            if part.is_empty() {
                return Err("the copy ended early".into());
            }
            token = v["copy"].as_str().map(str::to_string);
        };
        drop(file);
        if !self.has_room(db_id, at) {
            self.too_large(db_id, at);
            return Ok(());
        }
        self.install_copy(db_id, &here.0, term, seq)
    }

    /// Is there room for this much of it? On a disk, the quotas see to that.
    fn has_room(&self, db_id: &str, size: u64) -> bool {
        if self.dir.is_some() {
            return true;
        }
        let others: u64 = self.mem_sizes.lock().unwrap().iter().filter(|(id, _)| *id != db_id).map(|(_, n)| n).sum();
        size <= IN_MEMORY && others + size <= IN_MEMORY_ALL
    }

    /// Too large to keep here: nothing of it is kept, so its queries go to the primary.
    fn too_large(&self, db_id: &str, size: u64) {
        tracing::info!(db = %db_id, "D1: {} MiB are too much for this node's memory; its queries go to the primary", size >> 20);
        self.mem_conns.lock().unwrap().remove(db_id);
        self.mem_sizes.lock().unwrap().remove(db_id);
        self.left_out.lock().unwrap().insert(db_id.to_string(), Instant::now());
    }
}
