//! Per-site access logs of `LocalProxyRule`s (`access_log`, what Caddy's
//! `log { output file ... }` gives): one JSON line per request, in
//! `<dir>/<name>.log`, kept below a size by turning the full file into
//! `<name>.log.1`. Off unless this node was given a directory
//! (`--proxy-log-dir`). Lines are written by one thread; when it falls
//! behind, lines are dropped rather than slowing requests down.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::OnceLock;

/// A file is turned over past this size.
const MAX_BYTES: u64 = 100 << 20;
/// Lines waiting to be written; past this they are dropped.
const QUEUE: usize = 16_384;

static WRITER: OnceLock<SyncSender<(String, String)>> = OnceLock::new();

/// Write logs into `dir` (created if missing).
pub fn start(dir: PathBuf) -> std::io::Result<()> {
    std::fs::create_dir_all(&dir)?;
    let (tx, rx) = sync_channel::<(String, String)>(QUEUE);
    std::thread::Builder::new().name("fucf-access-log".into()).spawn(move || {
        let mut files: HashMap<String, (BufWriter<File>, u64)> = HashMap::new();
        while let Ok((name, line)) = rx.recv() {
            write_line(&dir, &mut files, &name, &line);
            // what queued up meanwhile goes in the same writes
            while let Ok((name, line)) = rx.try_recv() {
                write_line(&dir, &mut files, &name, &line);
            }
            flush_all(&mut files);
        }
    })?;
    let _ = WRITER.set(tx);
    Ok(())
}

pub fn enabled() -> bool {
    WRITER.get().is_some()
}

/// Write out what the files hold back (when no more lines are waiting).
fn flush_all(files: &mut HashMap<String, (BufWriter<File>, u64)>) {
    for (f, _) in files.values_mut() {
        let _ = f.flush();
    }
}

fn write_line(dir: &Path, files: &mut HashMap<String, (BufWriter<File>, u64)>, name: &str, line: &str) {
    if !files.contains_key(name) {
        let Ok(f) = OpenOptions::new().create(true).append(true).open(dir.join(format!("{name}.log"))) else { return };
        let len = f.metadata().map_or(0, |m| m.len());
        files.insert(name.to_string(), (BufWriter::with_capacity(64 << 10, f), len));
    }
    let (f, len) = files.get_mut(name).expect("opened above");
    if *len + line.len() as u64 + 1 > MAX_BYTES {
        // what is held back belongs to the file being turned over
        let _ = f.flush();
        let path = dir.join(format!("{name}.log"));
        let _ = std::fs::rename(&path, dir.join(format!("{name}.log.1")));
        let Ok(nf) = OpenOptions::new().create(true).append(true).open(&path) else {
            files.remove(name);
            return;
        };
        *f = BufWriter::with_capacity(64 << 10, nf);
        *len = 0;
    }
    if f.write_all(line.as_bytes()).and_then(|_| f.write_all(b"\n")).is_ok() {
        *len += line.len() as u64 + 1;
    }
}

/// One request, as it is logged.
pub struct Entry<'a> {
    pub rule: &'a str,
    pub ip: std::net::IpAddr,
    pub method: &'a str,
    pub host: &'a str,
    pub uri: &'a str,
    pub proto: &'a str,
    pub status: u16,
    pub size: Option<u64>,
    pub duration: std::time::Duration,
    pub user_agent: &'a str,
    pub referer: &'a str,
    pub user: Option<&'a str>,
}

impl Entry<'_> {
    pub fn line(&self) -> String {
        serde_json::json!({
            "ts": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "rule": self.rule,
            "remote_ip": self.ip.to_string(),
            "method": self.method,
            "host": self.host,
            "uri": self.uri,
            "proto": self.proto,
            "status": self.status,
            "size": self.size,
            "duration_ms": (self.duration.as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
            "user_agent": self.user_agent,
            "referer": self.referer,
            "user_id": self.user,
        })
        .to_string()
    }
}

/// Queue a line for log `name`; nothing happens when logs are off.
pub fn record(name: &str, entry: &Entry) {
    let Some(tx) = WRITER.get() else { return };
    match tx.try_send((name.to_string(), entry.line())) {
        Ok(()) | Err(TrySendError::Disconnected(_)) => {}
        Err(TrySendError::Full(_)) => {
            static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                tracing::warn!("access log writer is behind: dropping lines");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_go_to_their_file_and_turn_over() {
        let dir = std::env::temp_dir().join(format!("fucf-alog-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut files = HashMap::new();
        let e = Entry {
            rule: "site",
            ip: "203.0.113.9".parse().unwrap(),
            method: "GET",
            host: "a.example",
            uri: "/x?y=1",
            proto: "HTTP/1.1",
            status: 200,
            size: Some(12),
            duration: std::time::Duration::from_micros(1500),
            user_agent: "curl",
            referer: "",
            user: None,
        };
        let line = e.line();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["status"], 200);
        assert_eq!(v["uri"], "/x?y=1");
        assert_eq!(v["duration_ms"], 1.5);
        write_line(&dir, &mut files, "site", &line);
        write_line(&dir, &mut files, "site", &line);
        flush_all(&mut files);
        let text = std::fs::read_to_string(dir.join("site.log")).unwrap();
        assert_eq!(text.lines().count(), 2);
        // a file that is full is turned over
        files.get_mut("site").unwrap().1 = MAX_BYTES;
        write_line(&dir, &mut files, "site", &line);
        flush_all(&mut files);
        assert_eq!(std::fs::read_to_string(dir.join("site.log")).unwrap().lines().count(), 1);
        assert_eq!(std::fs::read_to_string(dir.join("site.log.1")).unwrap().lines().count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
