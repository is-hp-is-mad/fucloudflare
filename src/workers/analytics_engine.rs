//! Workers Analytics Engine: `env.<BINDING>.writeDataPoint({ blobs, doubles,
//! indexes })` from Workers, and read-only SQL over what they wrote
//! (`POST /accounts/{id}/analytics_engine/sql`), the Cloudflare way.
//!
//! Points are kept per node: each node writes what its own Workers wrote
//! into one SQLite file (`analytics-engine.sqlite` in the data directory),
//! one table per dataset, named as the dataset. Nothing is replicated, and
//! a query is answered by the node that receives it, with its own points
//! (the answer names that node): summing across nodes is the caller's, as
//! for the request log. Fanning a query out and merging the answers would
//! only be right for some aggregates (a sum, but not an average or a
//! quantile), and a peer's merged numbers could not be told from local ones.
//!
//! The write path never waits on the disk: a point is checked, cut to the
//! limits where it is too big, and queued in memory; a background task
//! writes the queue in one transaction about once a second (or sooner when
//! it fills). What is lost or cut is counted (see [`Counters`]):
//!
//! - wrong types (a blob that is a number, more than 20 blobs or doubles,
//!   more than one index) throw a `TypeError` in the Worker, as at
//!   Cloudflare: those are mistakes in the code, seen on its first run;
//! - an index over 96 bytes, and blobs over 16 KiB together, are cut to fit
//!   (counted as `truncated`), since they depend on what visitors send;
//! - points past 250 in one invocation, points while the queue is full
//!   (more than [`QUEUE_POINTS`] points or [`QUEUE_BYTES`] bytes waiting),
//!   and points on a node where the engine is off (accelerate nodes, which
//!   keep nothing on disk) are dropped without an error;
//! - points queued when the process stops, at most about a second of them,
//!   are lost.
//!
//! The columns are Cloudflare's: `timestamp` (UTC, `YYYY-MM-DD HH:MM:SS`
//! text, so SQLite's date functions and plain comparisons work on it),
//! `dataset`, `index1`, `blob1`..`blob20` (text; bytes that are not UTF-8
//! stay bytes), `double1`..`double20` (REAL; a NaN or an infinity is NULL)
//! and `_sample_interval`, which is always 1 because nothing is sampled
//! here, so `SUM(_sample_interval)` counts points as it does at Cloudflare.
//! A blob or double the point did not give is `''` or `0`, as there.
//!
//! The SQL is SQLite's, not ClickHouse's. A query is one `SELECT` (or
//! `WITH ... SELECT`), or `SHOW TABLES`, optionally ending in `FORMAT JSON`
//! or `FORMAT JSONEachRow`. It runs on a connection opened read-only with
//! `query_only` on, behind an authorizer that allows nothing but selecting,
//! reading the dataset tables (not `sqlite_master`, not table-valued
//! functions) and calling functions other than `load_extension` and
//! `fts3_tokenizer`; a progress handler ends it after
//! [`QUERY_TIME`], values are capped at 1 MiB, and the answer at
//! [`MAX_ROWS`] rows and [`MAX_ANSWER_BYTES`] bytes. At most
//! [`QUERY_SLOTS`] queries run at once on a node.
//!
//! Points older than the retention (90 days unless the node says otherwise)
//! are deleted every [`CLEANUP_EVERY`], and when the file's live data grows
//! past the node's cap the oldest points, whatever their dataset, are
//! deleted until it is under nine tenths of the cap.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Cloudflare's limits on one data point.
pub const MAX_BLOBS: usize = 20;
pub const MAX_DOUBLES: usize = 20;
pub const MAX_INDEXES: usize = 1;
pub const MAX_INDEX_BYTES: usize = 96;
pub const MAX_BLOB_BYTES: usize = 16 * 1024;
/// Points one Worker invocation may write; later ones are dropped.
pub const MAX_POINTS_PER_INVOCATION: u32 = 250;
/// Analytics Engine bindings one Worker may have.
pub const MAX_BINDINGS: usize = 20;

/// What may wait in memory for the writer before new points are dropped.
pub const QUEUE_POINTS: usize = 50_000;
pub const QUEUE_BYTES: usize = 16 << 20;
/// A queue this long wakes the writer before its next tick.
const FLUSH_POINTS: usize = 1000;
const FLUSH_EVERY: Duration = Duration::from_secs(1);
pub const CLEANUP_EVERY: Duration = Duration::from_secs(600);
/// Rows deleted at a time while the file is over its cap: a fiftieth of
/// the points, within these bounds, so a small file does not lose much
/// more than it must and a big one is not cut a few rows at a time.
const CAP_CHUNK: std::ops::RangeInclusive<u64> = 10..=5000;

pub const DEFAULT_RETENTION_DAYS: u32 = 90;
pub const DEFAULT_MAX_MB: u64 = 1024;

/// How long one query may run, and how much it may answer.
pub const QUERY_TIME: Duration = Duration::from_secs(5);
pub const MAX_ROWS: usize = 10_000;
pub const MAX_ANSWER_BYTES: usize = 16 << 20;
pub const MAX_SQL_BYTES: usize = 64 << 10;
/// The largest string or blob a query may make (SQLITE_LIMIT_LENGTH), so a
/// `randomblob(1e9)` cannot take a gigabyte of memory.
const MAX_VALUE_BYTES: i32 = 1 << 20;
/// Queries running at once on one node.
pub const QUERY_SLOTS: usize = 2;

static SLOTS: std::sync::LazyLock<tokio::sync::Semaphore> = std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(QUERY_SLOTS));

/// Is this a dataset name here? Lower-case letters, digits and `_`,
/// starting with a letter, at most 64 characters, and not SQLite's own
/// `sqlite_` prefix: the name is the table's, and SQLite's table names
/// ignore case, so `Clicks` and `clicks` could not be two datasets.
pub fn valid_dataset(name: &str) -> bool {
    name.len() <= 64
        && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        && !name.starts_with("sqlite_")
}

/// Check a Worker's `analytics_engine_bindings` (binding name -> dataset)
/// before they are kept: names a script can use as a property, datasets
/// named as [`valid_dataset`] says, no name shared with the Worker's other
/// bindings. A dataset needs no making: its table appears with its first point.
pub fn check_bindings(bindings: &BTreeMap<String, String>, others: &[&str]) -> Result<(), String> {
    if bindings.len() > MAX_BINDINGS {
        return Err(format!("at most {MAX_BINDINGS} Analytics Engine bindings"));
    }
    for (name, dataset) in bindings {
        let ident = name.len() <= 64
            && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
        if !ident {
            return Err(format!("Analytics Engine binding '{name}': a name is a JavaScript identifier of at most 64 characters"));
        }
        if others.contains(&name.as_str()) {
            return Err(format!("Analytics Engine binding '{name}': the Worker already has a binding of that name"));
        }
        if !valid_dataset(dataset) {
            return Err(format!(
                "Analytics Engine binding '{name}': a dataset name is 1 to 64 lower-case letters, digits and _, starting with a letter (not sqlite_)"
            ));
        }
    }
    Ok(())
}

// --------------------------------------------------------------- points ----

/// A blob or an index: text, or bytes that are not UTF-8.
#[derive(Debug, Clone, PartialEq)]
pub enum Cell {
    Text(String),
    Bytes(Vec<u8>),
}

impl Cell {
    fn len(&self) -> usize {
        match self {
            Cell::Text(s) => s.len(),
            Cell::Bytes(b) => b.len(),
        }
    }

    /// Cut to at most `max` bytes (text at a character boundary); was it cut?
    fn cut(&mut self, max: usize) -> bool {
        match self {
            Cell::Text(s) if s.len() > max => {
                let mut at = max;
                while !s.is_char_boundary(at) {
                    at -= 1;
                }
                s.truncate(at);
                true
            }
            Cell::Bytes(b) if b.len() > max => {
                b.truncate(max);
                true
            }
            _ => false,
        }
    }

    fn to_sql(&self) -> SqlValue {
        match self {
            Cell::Text(s) => SqlValue::Text(s.clone()),
            Cell::Bytes(b) => SqlValue::Blob(b.clone()),
        }
    }
}

/// One point as it waits for the writer.
#[derive(Debug, Clone, PartialEq)]
pub struct DataPoint {
    pub dataset: String,
    /// Unix seconds, when the Worker wrote it.
    pub timestamp: i64,
    pub index: Cell,
    pub blobs: Vec<Cell>,
    /// `None` for a NaN or an infinity.
    pub doubles: Vec<Option<f64>>,
}

impl DataPoint {
    /// About what it holds in memory, for the queue's byte bound.
    fn weight(&self) -> usize {
        64 + self.dataset.len() + self.index.len() + self.blobs.iter().map(|b| b.len() + 16).sum::<usize>() + self.doubles.len() * 16
    }
}

/// What the prelude's `writeDataPoint` hands the host: the binding's
/// dataset and the point, blobs given as strings, `null` or `{ "b64": ... }`.
#[derive(Debug, Deserialize)]
pub struct WriteCall {
    pub dataset: String,
    #[serde(default)]
    pub point: Value,
}

fn list<'a>(point: &'a Map<String, Value>, key: &str) -> Result<&'a [Value], String> {
    match point.get(key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(a)) => Ok(a),
        Some(_) => Err(format!("writeDataPoint: {key} must be an array")),
    }
}

fn cell(v: &Value, what: &str) -> Result<Cell, String> {
    let bad = || format!("writeDataPoint: {what} must be strings, ArrayBuffers or null");
    match v {
        Value::Null => Ok(Cell::Text(String::new())),
        Value::String(s) => Ok(Cell::Text(s.clone())),
        Value::Object(o) if o.len() == 1 => {
            let b64 = o.get("b64").and_then(Value::as_str).ok_or_else(bad)?;
            let bytes = B64.decode(b64).map_err(|_| bad())?;
            Ok(String::from_utf8(bytes).map(Cell::Text).unwrap_or_else(|e| Cell::Bytes(e.into_bytes())))
        }
        _ => Err(bad()),
    }
}

/// Check one point, as the binding wrote it, and cut what is too big. An
/// error is a `TypeError` for the Worker; `true` beside the point says it
/// was cut.
pub fn parse_point(dataset: &str, point: &Value, now_secs: i64) -> Result<(DataPoint, bool), String> {
    let empty = Map::new();
    let point = match point {
        Value::Null => &empty,
        Value::Object(o) => o,
        _ => return Err("writeDataPoint: the data point must be an object".into()),
    };
    let (blobs, doubles, indexes) = (list(point, "blobs")?, list(point, "doubles")?, list(point, "indexes")?);
    if blobs.len() > MAX_BLOBS {
        return Err(format!("writeDataPoint: at most {MAX_BLOBS} blobs (got {})", blobs.len()));
    }
    if doubles.len() > MAX_DOUBLES {
        return Err(format!("writeDataPoint: at most {MAX_DOUBLES} doubles (got {})", doubles.len()));
    }
    if indexes.len() > MAX_INDEXES {
        return Err(format!("writeDataPoint: at most {MAX_INDEXES} index (got {})", indexes.len()));
    }
    let mut cut = false;
    let mut budget = MAX_BLOB_BYTES;
    let mut out_blobs = Vec::with_capacity(blobs.len());
    for b in blobs {
        let mut c = cell(b, "blobs")?;
        cut |= c.cut(budget);
        budget -= c.len();
        out_blobs.push(c);
    }
    let out_doubles = doubles
        .iter()
        .map(|d| match d {
            Value::Null => Ok(None),
            Value::Number(n) => Ok(n.as_f64().filter(|f| f.is_finite())),
            _ => Err("writeDataPoint: doubles must be numbers".to_string()),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut index = match indexes.first() {
        Some(i) => cell(i, "indexes")?,
        None => Cell::Text(String::new()),
    };
    cut |= index.cut(MAX_INDEX_BYTES);
    Ok((DataPoint { dataset: dataset.to_string(), timestamp: now_secs, index, blobs: out_blobs, doubles: out_doubles }, cut))
}

// ------------------------------------------------------------- counters ----

/// What happened to the points written on this node since it started.
#[derive(Debug, Default)]
pub struct Counters {
    /// Taken into the queue.
    pub accepted: AtomicU64,
    /// Written to the file.
    pub written: AtomicU64,
    /// Taken, but with an index or blobs cut to the limits.
    pub truncated: AtomicU64,
    /// Thrown back to the Worker as a `TypeError` by the host (the prelude
    /// throws for most wrong types before the point gets here).
    pub rejected: AtomicU64,
    pub dropped_disabled: AtomicU64,
    pub dropped_queue_full: AtomicU64,
    pub dropped_invocation_limit: AtomicU64,
    /// Lost because the file could not be written.
    pub dropped_write_failed: AtomicU64,
    pub deleted_retention: AtomicU64,
    pub deleted_size_cap: AtomicU64,
}

impl Counters {
    fn add(c: &AtomicU64, n: u64) {
        c.fetch_add(n, Ordering::Relaxed);
    }

    pub fn json(&self) -> Value {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        json!({
            "accepted": g(&self.accepted),
            "written": g(&self.written),
            "truncated": g(&self.truncated),
            "rejected": g(&self.rejected),
            "dropped_disabled": g(&self.dropped_disabled),
            "dropped_queue_full": g(&self.dropped_queue_full),
            "dropped_invocation_limit": g(&self.dropped_invocation_limit),
            "dropped_write_failed": g(&self.dropped_write_failed),
            "deleted_retention": g(&self.deleted_retention),
            "deleted_size_cap": g(&self.deleted_size_cap),
        })
    }
}

// --------------------------------------------------------------- engine ----

#[derive(Default)]
struct Queue {
    points: VecDeque<DataPoint>,
    bytes: usize,
}

/// The file and its writer, once the node turned the engine on.
struct Backend {
    path: PathBuf,
    retention_days: u32,
    max_bytes: u64,
    /// The one connection that writes; also keeps the WAL files there for
    /// the read-only query connections.
    writer: Mutex<Connection>,
    /// Dataset tables known to exist, so a flush does not ask each time.
    tables: Mutex<HashSet<String>>,
}

/// This node's Analytics Engine: off (points dropped and counted) until
/// [`AnalyticsEngine::enable`].
#[derive(Default)]
pub struct AnalyticsEngine {
    backend: OnceLock<Backend>,
    queue: Mutex<Queue>,
    wake: tokio::sync::Notify,
    pub counters: Counters,
}

/// Why a query got no answer.
#[derive(Debug, PartialEq)]
pub enum QueryError {
    /// The engine is off on this node.
    Off,
    /// Too many queries are running on this node.
    Busy,
    /// Not a query this accepts, or SQLite refused it.
    Refused(String),
    /// It ran past the time limit.
    TimedOut,
}

/// How the answer is written: Cloudflare's `FORMAT JSON` (the default) or
/// `FORMAT JSONEachRow`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Format {
    Json,
    JsonEachRow,
}

/// A query's answer.
#[derive(Debug)]
pub struct Answer {
    pub format: Format,
    pub columns: Vec<(String, &'static str)>,
    pub rows: Vec<Vec<Value>>,
    /// More rows were there than [`MAX_ROWS`].
    pub truncated: bool,
}

impl Answer {
    /// The body, in ClickHouse's JSON shapes as Cloudflare answers them;
    /// `node` names the node whose points these are.
    pub fn body(&self, node: &str) -> (String, &'static str) {
        let object = |row: &Vec<Value>| -> Value {
            Value::Object(self.columns.iter().zip(row).map(|((name, _), v)| (name.clone(), v.clone())).collect())
        };
        match self.format {
            Format::JsonEachRow => {
                let mut out = String::new();
                for row in &self.rows {
                    out.push_str(&object(row).to_string());
                    out.push('\n');
                }
                (out, "application/x-ndjson")
            }
            Format::Json => {
                let mut body = self.json();
                if let Some(fields) = body.as_object_mut() {
                    fields.remove("format");
                }
                body["node"] = json!(node);
                (body.to_string(), "application/json")
            }
        }
    }

    /// The answer as ClickHouse's `JSON` object whatever format the query
    /// named, without the node: what a node gives the one that gathers the
    /// fleet's answers (crate::fleetview).
    pub fn json(&self) -> Value {
        let object = |row: &Vec<Value>| -> Value {
            Value::Object(self.columns.iter().zip(row).map(|((name, _), v)| (name.clone(), v.clone())).collect())
        };
        let mut body = json!({
            "meta": self.columns.iter().map(|(name, ty)| json!({ "name": name, "type": ty })).collect::<Vec<_>>(),
            "data": self.rows.iter().map(object).collect::<Vec<_>>(),
            "rows": self.rows.len(),
            "rows_before_limit_at_least": self.rows.len() + usize::from(self.truncated),
            "format": match self.format {
                Format::Json => "JSON",
                Format::JsonEachRow => "JSONEachRow",
            },
        });
        if self.truncated {
            body["truncated"] = json!(true);
        }
        body
    }
}

fn ts_text(secs: i64) -> String {
    chrono::DateTime::from_timestamp(secs, 0).unwrap_or_default().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn sql_err(e: impl std::fmt::Display) -> String {
    format!("Analytics Engine: {e}")
}

/// The dataset tables in the file (other tables, SQLite's own among them,
/// are never shown).
fn dataset_tables(conn: &Connection) -> Result<Vec<String>, String> {
    let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").map_err(sql_err)?;
    let names = stmt.query_map([], |r| r.get::<_, String>(0)).map_err(sql_err)?.collect::<Result<Vec<_>, _>>().map_err(sql_err)?;
    Ok(names.into_iter().filter(|n| valid_dataset(n)).collect())
}

/// Bytes the file's live pages take (free pages left out: they are reused
/// before the file grows, and given back by the incremental vacuum).
fn used_bytes(conn: &Connection) -> Result<u64, String> {
    let q = |p: &str| conn.query_row(&format!("PRAGMA {p}"), [], |r| r.get::<_, i64>(0)).map_err(sql_err);
    let (pages, free, size) = (q("page_count")?, q("freelist_count")?, q("page_size")?);
    Ok(u64::try_from((pages - free).max(0) * size).unwrap_or(0))
}

fn create_table_sql(name: &str) -> String {
    let mut cols = vec!["timestamp TEXT NOT NULL".to_string(), "index1 TEXT NOT NULL DEFAULT ''".to_string()];
    cols.extend((1..=MAX_BLOBS).map(|i| format!("blob{i} TEXT NOT NULL DEFAULT ''")));
    cols.extend((1..=MAX_DOUBLES).map(|i| format!("double{i} REAL DEFAULT 0")));
    cols.push("_sample_interval INTEGER NOT NULL DEFAULT 1".into());
    // the dataset's name as a column, as at Cloudflare, without storing it in every row
    cols.push(format!("dataset TEXT GENERATED ALWAYS AS ('{name}') VIRTUAL"));
    // `$` is not in dataset names, so the index cannot take a dataset's name
    format!("CREATE TABLE IF NOT EXISTS \"{name}\" ({});\nCREATE INDEX IF NOT EXISTS \"{name}$ts\" ON \"{name}\" (timestamp);", cols.join(", "))
}

fn insert_sql(name: &str) -> String {
    let mut cols = vec!["timestamp".to_string(), "index1".to_string()];
    cols.extend((1..=MAX_BLOBS).map(|i| format!("blob{i}")));
    cols.extend((1..=MAX_DOUBLES).map(|i| format!("double{i}")));
    let marks = (1..=cols.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ");
    format!("INSERT INTO \"{name}\" ({}) VALUES ({marks})", cols.join(", "))
}

impl AnalyticsEngine {
    /// Turn the engine on with its file at `path` (made if missing).
    /// `retention_days` 1 to 3650, `max_mb` at least 1.
    pub fn enable(&self, path: &Path, retention_days: u32, max_mb: u64) -> Result<(), String> {
        if !(1..=3650).contains(&retention_days) {
            return Err("the Analytics Engine retention is 1 to 3650 days".into());
        }
        if max_mb == 0 {
            return Err("the Analytics Engine size cap is at least 1 MB".into());
        }
        self.enable_bytes(path, retention_days, max_mb.saturating_mul(1 << 20))
    }

    fn enable_bytes(&self, path: &Path, retention_days: u32, max_bytes: u64) -> Result<(), String> {
        if self.backend.get().is_some() {
            return Err("Analytics Engine is on already".into());
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(sql_err)?;
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(sql_err)?;
        conn.busy_timeout(Duration::from_secs(5)).map_err(sql_err)?;
        // before the first table, so deleted points can be given back to the disk
        conn.pragma_update(None, "auto_vacuum", "INCREMENTAL").map_err(sql_err)?;
        let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0)).map_err(sql_err)?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(sql_err(format!("the file would not take WAL mode ({mode})")));
        }
        conn.pragma_update(None, "synchronous", "NORMAL").map_err(sql_err)?;
        conn.pragma_update(None, "journal_size_limit", 64i64 << 20).map_err(sql_err)?;
        conn.pragma_update(None, "cache_size", -2000i64).map_err(sql_err)?;
        conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true).map_err(sql_err)?;
        let tables = dataset_tables(&conn)?.into_iter().collect();
        let backend = Backend { path: path.to_path_buf(), retention_days, max_bytes, writer: Mutex::new(conn), tables: Mutex::new(tables) };
        self.backend.set(backend).map_err(|_| "Analytics Engine is on already".to_string())
    }

    pub fn enabled(&self) -> bool {
        self.backend.get().is_some()
    }

    /// Queue a point, or drop it (counted) when the engine is off or the
    /// queue is full. Never blocks on the disk.
    pub fn write(&self, point: DataPoint, truncated: bool) {
        if !self.enabled() {
            Counters::add(&self.counters.dropped_disabled, 1);
            return;
        }
        let weight = point.weight();
        let wake = {
            let mut q = self.queue.lock().unwrap();
            if q.points.len() >= QUEUE_POINTS || q.bytes + weight > QUEUE_BYTES {
                drop(q);
                Counters::add(&self.counters.dropped_queue_full, 1);
                return;
            }
            q.points.push_back(point);
            q.bytes += weight;
            q.points.len() >= FLUSH_POINTS
        };
        Counters::add(&self.counters.accepted, 1);
        if truncated {
            Counters::add(&self.counters.truncated, 1);
        }
        if wake {
            self.wake.notify_one();
        }
    }

    /// Points waiting for the writer.
    pub fn queued(&self) -> usize {
        self.queue.lock().unwrap().points.len()
    }

    /// Write everything queued, in one transaction (blocking: call it off
    /// the async threads). Returns how many points were written; on an error
    /// they are lost and counted.
    pub fn flush(&self) -> Result<usize, String> {
        let Some(b) = self.backend.get() else { return Ok(0) };
        let batch: Vec<DataPoint> = {
            let mut q = self.queue.lock().unwrap();
            q.bytes = 0;
            q.points.drain(..).collect()
        };
        if batch.is_empty() {
            return Ok(0);
        }
        let n = batch.len();
        let mut conn = b.writer.lock().unwrap();
        let result = (|| -> Result<(), String> {
            let tx = conn.transaction().map_err(sql_err)?;
            let mut by_dataset: BTreeMap<&str, Vec<&DataPoint>> = BTreeMap::new();
            for p in &batch {
                by_dataset.entry(p.dataset.as_str()).or_default().push(p);
            }
            let mut made = Vec::new();
            for (name, points) in by_dataset {
                if !valid_dataset(name) {
                    return Err(format!("Analytics Engine: '{name}' is not a dataset name"));
                }
                if !b.tables.lock().unwrap().contains(name) {
                    tx.execute_batch(&create_table_sql(name)).map_err(sql_err)?;
                    made.push(name.to_string());
                }
                let mut stmt = tx.prepare(&insert_sql(name)).map_err(sql_err)?;
                for p in points {
                    let mut vals = Vec::with_capacity(2 + MAX_BLOBS + MAX_DOUBLES);
                    vals.push(SqlValue::Text(ts_text(p.timestamp)));
                    vals.push(p.index.to_sql());
                    vals.extend((0..MAX_BLOBS).map(|i| p.blobs.get(i).map(Cell::to_sql).unwrap_or(SqlValue::Text(String::new()))));
                    vals.extend((0..MAX_DOUBLES).map(|i| match p.doubles.get(i) {
                        Some(Some(f)) => SqlValue::Real(*f),
                        Some(None) => SqlValue::Null,
                        None => SqlValue::Real(0.0),
                    }));
                    stmt.execute(rusqlite::params_from_iter(vals.iter())).map_err(sql_err)?;
                }
            }
            tx.commit().map_err(sql_err)?;
            b.tables.lock().unwrap().extend(made);
            Ok(())
        })();
        match result {
            Ok(()) => {
                Counters::add(&self.counters.written, n as u64);
                // over the cap: the oldest points go now, not at the next cleanup
                if used_bytes(&conn).is_ok_and(|used| used > b.max_bytes) {
                    let deleted = cap_size(&conn, b)?;
                    Counters::add(&self.counters.deleted_size_cap, deleted);
                }
                Ok(n)
            }
            Err(e) => {
                Counters::add(&self.counters.dropped_write_failed, n as u64);
                Err(e)
            }
        }
    }

    /// Delete points older than the retention, then the oldest ones while
    /// the file is over its cap, and give the freed pages back. Returns the
    /// points deleted for each reason.
    pub fn cleanup(&self, now_secs: i64) -> Result<(u64, u64), String> {
        let Some(b) = self.backend.get() else { return Ok((0, 0)) };
        let conn = b.writer.lock().unwrap();
        let cutoff = ts_text(now_secs - i64::from(b.retention_days) * 86_400);
        let mut old = 0u64;
        for t in dataset_tables(&conn)? {
            let tx = conn.unchecked_transaction().map_err(sql_err)?;
            roll_up(&tx, &t, &format!("SELECT timestamp, _sample_interval FROM \"{t}\" WHERE timestamp < ?1"), [&cutoff])?;
            old += tx.execute(&format!("DELETE FROM \"{t}\" WHERE timestamp < ?1"), [&cutoff]).map_err(sql_err)? as u64;
            tx.commit().map_err(sql_err)?;
        }
        let _ = conn.execute(&format!("DELETE FROM \"{ROLLUP}\" WHERE day < ?1"), [&ts_text(now_secs - ROLLUP_DAYS * 86_400)[..10]]);
        Counters::add(&self.counters.deleted_retention, old);
        let capped = cap_size(&conn, b)?;
        Counters::add(&self.counters.deleted_size_cap, capped);
        let _ = conn.execute_batch("PRAGMA incremental_vacuum; PRAGMA wal_checkpoint(TRUNCATE);");
        Ok((old, capped))
    }

    /// Flush about once a second (sooner when the queue fills) and clean up
    /// every [`CLEANUP_EVERY`], off the async threads.
    pub fn spawn(self: Arc<Self>) {
        if !self.enabled() {
            return;
        }
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(FLUSH_EVERY);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last_cleanup: Option<Instant> = None;
            loop {
                tokio::select! {
                    _ = tick.tick() => {}
                    _ = self.wake.notified() => {}
                }
                let clean = last_cleanup.is_none_or(|t| t.elapsed() >= CLEANUP_EVERY);
                // Nothing to write and no cleanup due: skip the hop to a
                // blocking thread, which idle nodes paid every second.
                if !clean && self.queued() == 0 {
                    continue;
                }
                let engine = self.clone();
                if clean {
                    last_cleanup = Some(Instant::now());
                }
                let done = tokio::task::spawn_blocking(move || {
                    if let Err(e) = engine.flush() {
                        tracing::warn!("Analytics Engine: points were lost: {e}");
                    }
                    if clean {
                        if let Err(e) = engine.cleanup(chrono::Utc::now().timestamp()) {
                            tracing::warn!("Analytics Engine cleanup failed: {e}");
                        }
                    }
                })
                .await;
                if let Err(e) = done {
                    tracing::warn!("Analytics Engine writer stopped: {e}");
                }
            }
        });
    }

    /// What `GET /analytics_engine/status` shows: whether it is on, its
    /// limits, the datasets and the counters.
    pub fn status(&self) -> Value {
        let Some(b) = self.backend.get() else {
            return json!({ "enabled": false, "counters": self.counters.json() });
        };
        let (datasets, used, history) = {
            let conn = b.writer.lock().unwrap();
            (dataset_tables(&conn).unwrap_or_default(), used_bytes(&conn).unwrap_or(0), rolled_up(&conn))
        };
        json!({
            "enabled": true,
            "retention_days": b.retention_days,
            "max_bytes": b.max_bytes,
            "used_bytes": used,
            "queued": self.queued(),
            "datasets": datasets,
            // what was deleted (retention, size cap), as counts a dataset a day
            "history": history,
            "counters": self.counters.json(),
        })
    }

    /// Answer one query, waiting for a slot no longer than a moment; for
    /// the API, which runs it off the async threads.
    pub async fn query_async(self: Arc<Self>, sql: String) -> Result<Answer, QueryError> {
        if !self.enabled() {
            return Err(QueryError::Off);
        }
        let _slot = tokio::time::timeout(Duration::from_millis(500), SLOTS.acquire()).await.map_err(|_| QueryError::Busy)?.map_err(|_| QueryError::Busy)?;
        tokio::task::spawn_blocking(move || self.query(&sql, QUERY_TIME, MAX_ROWS))
            .await
            .map_err(|e| QueryError::Refused(e.to_string()))?
    }

    /// Answer one query (blocking), within `time` and `max_rows`.
    pub fn query(&self, sql: &str, time: Duration, max_rows: usize) -> Result<Answer, QueryError> {
        let Some(b) = self.backend.get() else { return Err(QueryError::Off) };
        let refused = |m: &str| QueryError::Refused(m.to_string());
        if sql.len() > MAX_SQL_BYTES {
            return Err(QueryError::Refused(format!("a query is at most {MAX_SQL_BYTES} bytes")));
        }
        let (sql, format) = split_format(one_statement(sql).map_err(QueryError::Refused)?)?;
        let words: Vec<&str> = sql.split_whitespace().collect();
        if words.len() == 2 && words[0].eq_ignore_ascii_case("SHOW") && words[1].eq_ignore_ascii_case("TABLES") {
            let conn = open_reader(&b.path).map_err(QueryError::Refused)?;
            let rows = dataset_tables(&conn).map_err(QueryError::Refused)?.into_iter().map(|t| vec![Value::String(t)]).collect();
            return Ok(Answer { format, columns: vec![("dataset".into(), "String")], rows, truncated: false });
        }
        let start = strip_leading_comments(sql);
        if !(starts_with_keyword(start, "SELECT") || starts_with_keyword(start, "WITH")) {
            return Err(refused("only a SELECT (or WITH ... SELECT) or SHOW TABLES is answered here"));
        }
        let mut conn = open_reader(&b.path).map_err(QueryError::Refused)?;
        let tables: HashSet<String> = dataset_tables(&conn).map_err(QueryError::Refused)?.into_iter().collect();
        // without the lock or the clock, the query is not run
        lock_down(&mut conn, tables, cte_names(sql)).map_err(|e| QueryError::Refused(sql_err(e)))?;
        let deadline = Instant::now() + time;
        conn.progress_handler(1000, Some(move || Instant::now() >= deadline)).map_err(|e| QueryError::Refused(sql_err(e)))?;
        let timed_out = |e: rusqlite::Error| match e {
            rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::OperationInterrupted => QueryError::TimedOut,
            e => QueryError::Refused(sql_err(e)),
        };
        let mut stmt = conn.prepare(sql).map_err(timed_out)?;
        if !stmt.readonly() {
            return Err(refused("only reading queries are answered here"));
        }
        let names: Vec<String> = stmt.column_names().into_iter().map(str::to_string).collect();
        let mut types: Vec<Option<&'static str>> = vec![None; names.len()];
        let mut rows_out = Vec::new();
        let mut bytes = 0usize;
        let mut truncated = false;
        let mut rows = stmt.query([]).map_err(timed_out)?;
        while let Some(row) = rows.next().map_err(timed_out)? {
            if rows_out.len() == max_rows {
                truncated = true;
                break;
            }
            let mut out = Vec::with_capacity(names.len());
            for (i, ty) in types.iter_mut().enumerate() {
                let v = row.get_ref(i).map_err(timed_out)?;
                let (json, t, size) = cell_json(v, &names[i]);
                if ty.is_none() {
                    *ty = t;
                }
                bytes += size + names[i].len() + 8;
                out.push(json);
            }
            if bytes > MAX_ANSWER_BYTES {
                return Err(QueryError::Refused(format!("the answer is over {} MiB: select fewer rows or columns", MAX_ANSWER_BYTES >> 20)));
            }
            rows_out.push(out);
        }
        let columns = names.into_iter().zip(types).map(|(n, t)| (n, t.unwrap_or("Nullable(Nothing)"))).collect();
        Ok(Answer { format, columns, rows: rows_out, truncated })
    }
}

/// A value as JSON, the ClickHouse type it shows as (`None` for a NULL,
/// which says nothing about the column), and about its size.
fn cell_json(v: ValueRef<'_>, column: &str) -> (Value, Option<&'static str>, usize) {
    match v {
        ValueRef::Null => (Value::Null, None, 4),
        ValueRef::Integer(i) => (json!(i), Some(if column == "_sample_interval" { "UInt32" } else { "Int64" }), 20),
        ValueRef::Real(f) => (if f.is_finite() { json!(f) } else { Value::Null }, Some("Float64"), 24),
        ValueRef::Text(t) | ValueRef::Blob(t) => {
            let s = String::from_utf8_lossy(t).into_owned();
            let size = s.len();
            (Value::String(s), Some(if column == "timestamp" { "DateTime" } else { "String" }), size)
        }
    }
}

/// A connection that can only read the file: opened read-only (no URI
/// names), `query_only`, defensive, and with small limits.
fn open_reader(path: &Path) -> Result<Connection, String> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(sql_err)?;
    conn.busy_timeout(Duration::from_secs(2)).map_err(sql_err)?;
    conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true).map_err(sql_err)?;
    conn.pragma_update(None, "query_only", true).map_err(sql_err)?;
    conn.pragma_update(None, "cache_size", -2000i64).map_err(sql_err)?;
    for (limit, value) in [
        (rusqlite::ffi::SQLITE_LIMIT_LENGTH, MAX_VALUE_BYTES),
        (rusqlite::ffi::SQLITE_LIMIT_SQL_LENGTH, MAX_SQL_BYTES as i32),
        (rusqlite::ffi::SQLITE_LIMIT_ATTACHED, 0),
        (rusqlite::ffi::SQLITE_LIMIT_COMPOUND_SELECT, 50),
        (rusqlite::ffi::SQLITE_LIMIT_EXPR_DEPTH, 200),
    ] {
        // SAFETY: the handle is this live connection's, used on this thread
        // only, and sqlite3_limit only lowers a number SQLite keeps for it.
        unsafe { rusqlite::ffi::sqlite3_limit(conn.handle(), limit, value) };
    }
    Ok(conn)
}

/// Allow nothing but selecting, reading the dataset tables and the query's
/// own common table expressions (`ctes`, lower case), and calling functions
/// that touch nothing outside the query. SQLite names no database for a
/// read of no column (`count(*)`) or of a CTE, so `main` or none is taken;
/// a temporary table cannot be there, since nothing may be created.
fn lock_down(conn: &mut Connection, tables: HashSet<String>, ctes: HashSet<String>) -> rusqlite::Result<()> {
    conn.authorizer(Some(move |ctx: rusqlite::hooks::AuthContext<'_>| {
        use rusqlite::hooks::{AuthAction, Authorization};
        let main_or_none = matches!(ctx.database_name, None | Some("main"));
        match ctx.action {
            AuthAction::Select | AuthAction::Recursive => Authorization::Allow,
            AuthAction::Read { table_name, .. } if main_or_none && (tables.contains(table_name) || ctes.contains(&table_name.to_ascii_lowercase())) => {
                Authorization::Allow
            }
            AuthAction::Function { function_name } => {
                if matches!(function_name.to_ascii_lowercase().as_str(), "load_extension" | "fts3_tokenizer") {
                    Authorization::Deny
                } else {
                    Authorization::Allow
                }
            }
            _ => Authorization::Deny,
        }
    }))
}

/// The names a query gives its own common table expressions (and its
/// windows: `name [(columns)] AS [[NOT] MATERIALIZED] (`), lower case.
/// Names of SQLite's own tables and table-valued functions (`sqlite_`,
/// `pragma_`, `dbstat`) are left out, so a CTE cannot lend its name to them.
fn cte_names(sql: &str) -> HashSet<String> {
    // words (bare or quoted, lower case) and single punctuation marks; a
    // string literal is kept as a lone quote, comments are dropped
    let mut tokens: Vec<String> = Vec::new();
    let mut chars = sql.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '\'' | '"' | '`' | '[' => {
                let close = if c == '[' { ']' } else { c };
                let mut word = String::new();
                while let Some((_, d)) = chars.next() {
                    if d == close {
                        if close != ']' && chars.peek().map(|(_, n)| *n) == Some(close) {
                            chars.next();
                            word.push(d);
                            continue;
                        }
                        break;
                    }
                    word.push(d);
                }
                tokens.push(if c == '\'' { "'".to_string() } else { word.to_ascii_lowercase() });
            }
            '-' if sql[i + 1..].starts_with('-') => {
                while chars.peek().is_some_and(|(_, d)| *d != '\n') {
                    chars.next();
                }
            }
            '/' if sql[i + 1..].starts_with('*') => {
                chars.next();
                let mut last = ' ';
                for (_, d) in chars.by_ref() {
                    if last == '*' && d == '/' {
                        break;
                    }
                    last = d;
                }
            }
            c if c.is_alphanumeric() || c == '_' || c == '$' => {
                let mut word = c.to_string();
                while let Some((_, d)) = chars.peek().copied().filter(|(_, d)| d.is_alphanumeric() || *d == '_' || *d == '$') {
                    chars.next();
                    word.push(d);
                }
                tokens.push(word.to_ascii_lowercase());
            }
            c if c.is_whitespace() => {}
            c => tokens.push(c.to_string()),
        }
    }
    let mut names = HashSet::new();
    for (i, name) in tokens.iter().enumerate() {
        let mut j = i + 1;
        if tokens.get(j).map(String::as_str) == Some("(") {
            // the CTE's column list
            let mut depth = 0;
            while let Some(t) = tokens.get(j) {
                depth += i32::from(t == "(") - i32::from(t == ")");
                j += 1;
                if depth == 0 {
                    break;
                }
            }
        }
        if tokens.get(j).map(String::as_str) != Some("as") {
            continue;
        }
        j += 1;
        if tokens.get(j).map(String::as_str) == Some("not") {
            j += 1;
        }
        if tokens.get(j).map(String::as_str) == Some("materialized") {
            j += 1;
        }
        let shadows = name.starts_with("sqlite_") || name.starts_with("pragma_") || name == "dbstat";
        let word = name.chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '$');
        if tokens.get(j).map(String::as_str) == Some("(") && word && !shadows {
            names.insert(name.clone());
        }
    }
    names
}

/// While the file is over its cap, delete the oldest points, whichever
/// dataset holds them, down to nine tenths of the cap.
/// Where the points that are deleted (past the retention, or over the size
/// cap) are kept as counts: one row a dataset a day. `$` is in no dataset's
/// name, so it is no dataset and no query can read it.
const ROLLUP: &str = "$rollup";
/// How long those counts are kept.
const ROLLUP_DAYS: i64 = 3 * 365;

/// Add the points `rows` selects (their timestamp and sample interval) to
/// the counts of `dataset`'s days, before they are deleted.
fn roll_up(conn: &Connection, dataset: &str, rows: &str, params: impl rusqlite::Params) -> Result<(), String> {
    conn.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS \"{ROLLUP}\" (dataset TEXT NOT NULL, day TEXT NOT NULL, points INTEGER NOT NULL, sampled INTEGER NOT NULL, PRIMARY KEY (dataset, day))"
    ))
    .map_err(sql_err)?;
    conn.execute(
        &format!(
            "INSERT INTO \"{ROLLUP}\" (dataset, day, points, sampled) SELECT '{dataset}', substr(timestamp, 1, 10), count(*), sum(_sample_interval) FROM ({rows}) WHERE true GROUP BY 2 \
             ON CONFLICT (dataset, day) DO UPDATE SET points = points + excluded.points, sampled = sampled + excluded.sampled"
        ),
        params,
    )
    .map_err(sql_err)?;
    Ok(())
}

/// The counts kept of deleted points, newest day first.
fn rolled_up(conn: &Connection) -> Vec<Value> {
    let Ok(mut stmt) = conn.prepare(&format!("SELECT dataset, day, points, sampled FROM \"{ROLLUP}\" ORDER BY day DESC, dataset LIMIT 2000")) else { return Vec::new() };
    stmt.query_map([], |r| Ok(json!({ "dataset": r.get::<_, String>(0)?, "day": r.get::<_, String>(1)?, "points": r.get::<_, i64>(2)?, "sampled": r.get::<_, i64>(3)? })))
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
}

fn cap_size(conn: &Connection, b: &Backend) -> Result<u64, String> {
    if used_bytes(conn)? <= b.max_bytes {
        return Ok(0);
    }
    let target = b.max_bytes / 10 * 9;
    let tables = dataset_tables(conn)?;
    let mut total = 0u64;
    for t in &tables {
        total += conn.query_row(&format!("SELECT count(*) FROM \"{t}\""), [], |r| r.get::<_, i64>(0)).map_err(sql_err)?.max(0) as u64;
    }
    let chunk = (total / 50).clamp(*CAP_CHUNK.start(), *CAP_CHUNK.end());
    let mut deleted = 0u64;
    while used_bytes(conn)? > target {
        let mut oldest: Option<(String, String)> = None;
        for t in &tables {
            let min: Option<String> = conn.query_row(&format!("SELECT min(timestamp) FROM \"{t}\""), [], |r| r.get(0)).map_err(sql_err)?;
            if let Some(min) = min {
                if oldest.as_ref().is_none_or(|(_, o)| min < *o) {
                    oldest = Some((t.clone(), min));
                }
            }
        }
        let Some((t, _)) = oldest else { break };
        let tx = conn.unchecked_transaction().map_err(sql_err)?;
        roll_up(&tx, &t, &format!("SELECT timestamp, _sample_interval FROM \"{t}\" ORDER BY timestamp, rowid LIMIT {chunk}"), [])?;
        let n = tx
            .execute(&format!("DELETE FROM \"{t}\" WHERE rowid IN (SELECT rowid FROM \"{t}\" ORDER BY timestamp, rowid LIMIT {chunk})"), [])
            .map_err(sql_err)?;
        tx.commit().map_err(sql_err)?;
        if n == 0 {
            break;
        }
        deleted += n as u64;
    }
    // the freed pages are already out of the count; this gives them back to the disk
    let _ = conn.execute_batch("PRAGMA incremental_vacuum;");
    Ok(deleted)
}

fn strip_leading_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("--") {
            s = rest.split_once('\n').map(|(_, r)| r).unwrap_or("");
        } else if let Some(rest) = s.strip_prefix("/*") {
            s = rest.split_once("*/").map(|(_, r)| r).unwrap_or("");
        } else {
            return s;
        }
    }
}

fn starts_with_keyword(s: &str, kw: &str) -> bool {
    s.len() >= kw.len()
        && s.is_char_boundary(kw.len())
        && s[..kw.len()].eq_ignore_ascii_case(kw)
        && s.as_bytes().get(kw.len()).is_none_or(|c| !c.is_ascii_alphanumeric() && *c != b'_')
}

/// The one statement in `sql`, without a final `;`. A second statement
/// after a `;` is refused (SQLite would quietly compile only the first, so
/// it is caught here); quotes, bracketed names and comments are skipped.
fn one_statement(sql: &str) -> Result<&str, String> {
    let b = sql.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            q @ (b'\'' | b'"' | b'`') => {
                i += 1;
                loop {
                    match b.get(i) {
                        None => return Err("a quote is not closed".into()),
                        Some(&c) if c == q && b.get(i + 1) == Some(&q) => i += 2,
                        Some(&c) if c == q => break,
                        Some(_) => i += 1,
                    }
                }
                i += 1;
            }
            b'[' => match sql[i..].find(']') {
                Some(end) => i += end + 1,
                None => return Err("a [ is not closed".into()),
            },
            b'-' if b.get(i + 1) == Some(&b'-') => i = sql[i..].find('\n').map_or(b.len(), |e| i + e + 1),
            b'/' if b.get(i + 1) == Some(&b'*') => i = sql[i + 2..].find("*/").map_or(b.len(), |e| i + 2 + e + 2),
            b';' => {
                if !strip_leading_comments(&sql[i + 1..]).is_empty() {
                    return Err("one statement only".into());
                }
                return Ok(&sql[..i]);
            }
            _ => i += 1,
        }
    }
    Ok(sql)
}

/// Take a final `FORMAT JSON` / `FORMAT JSONEachRow` off the query.
fn split_format(sql: &str) -> Result<(&str, Format), QueryError> {
    let trimmed = sql.trim_end();
    let mut words = trimmed.rsplitn(3, |c: char| c.is_ascii_whitespace());
    let (last, before) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
    if !before.eq_ignore_ascii_case("FORMAT") {
        return Ok((trimmed, Format::Json));
    }
    let format = if last.eq_ignore_ascii_case("JSON") {
        Format::Json
    } else if last.eq_ignore_ascii_case("JSONEachRow") {
        Format::JsonEachRow
    } else {
        return Err(QueryError::Refused(format!("FORMAT {last} is not answered here: use JSON or JSONEachRow")));
    };
    let cut = trimmed.len() - last.len();
    let rest = trimmed[..cut].trim_end();
    Ok((rest[..rest.len() - before.len()].trim_end(), format))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_engine(max_bytes: u64) -> (AnalyticsEngine, PathBuf) {
        let dir = std::env::temp_dir().join(format!("fucf-ae-{}", uuid::Uuid::new_v4().simple()));
        let engine = AnalyticsEngine::default();
        engine.enable_bytes(&dir.join("analytics-engine.sqlite"), 90, max_bytes).unwrap();
        (engine, dir)
    }

    fn point(dataset: &str, ts: i64, blob: &str, double: f64) -> DataPoint {
        DataPoint { dataset: dataset.into(), timestamp: ts, index: Cell::Text("idx".into()), blobs: vec![Cell::Text(blob.into())], doubles: vec![Some(double)] }
    }

    fn q(engine: &AnalyticsEngine, sql: &str) -> Result<Answer, QueryError> {
        engine.query(sql, QUERY_TIME, MAX_ROWS)
    }

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn a_data_point_is_checked_and_its_index_and_blobs_are_cut_to_the_limits() {
        let (p, cut) = parse_point("clicks", &json!({ "blobs": ["a", null, { "b64": B64.encode([0xff, 0x00]) }, { "b64": B64.encode("ok") }], "doubles": [1.5, null, 3], "indexes": ["user-1"] }), NOW).unwrap();
        assert!(!cut);
        assert_eq!(p.blobs, vec![Cell::Text("a".into()), Cell::Text(String::new()), Cell::Bytes(vec![0xff, 0]), Cell::Text("ok".into())]);
        assert_eq!(p.doubles, vec![Some(1.5), None, Some(3.0)]);
        assert_eq!((p.index, p.timestamp, p.dataset.as_str()), (Cell::Text("user-1".into()), NOW, "clicks"));
        let (empty, cut) = parse_point("clicks", &Value::Null, NOW).unwrap();
        assert!(!cut && empty.blobs.is_empty() && empty.doubles.is_empty() && empty.index == Cell::Text(String::new()));

        // an index past 96 bytes is cut at a character boundary
        let long = "é".repeat(60);
        let (p, cut) = parse_point("clicks", &json!({ "indexes": [long] }), NOW).unwrap();
        assert!(cut);
        assert_eq!(p.index, Cell::Text("é".repeat(48)));
        // blobs share 16 KiB: the one that crosses it is cut, later ones are emptied
        let big = "x".repeat(10_000);
        let (p, cut) = parse_point("clicks", &json!({ "blobs": [big, big, "tail"] }), NOW).unwrap();
        assert!(cut);
        assert_eq!(p.blobs.iter().map(Cell::len).collect::<Vec<_>>(), vec![10_000, MAX_BLOB_BYTES - 10_000, 0]);
        let exact = "y".repeat(MAX_BLOB_BYTES);
        assert!(!parse_point("clicks", &json!({ "blobs": [exact] }), NOW).unwrap().1);

        for (bad, why) in [
            (json!("text"), "object"),
            (json!([1, 2]), "object"),
            (json!({ "blobs": "a" }), "array"),
            (json!({ "doubles": { "a": 1 } }), "array"),
            (json!({ "blobs": [1] }), "strings"),
            (json!({ "blobs": [{ "b64": "!!" }] }), "strings"),
            (json!({ "blobs": [{ "b64": "aa", "x": 1 }] }), "strings"),
            (json!({ "blobs": [true] }), "strings"),
            (json!({ "doubles": ["1"] }), "numbers"),
            (json!({ "indexes": [5] }), "strings"),
            (json!({ "indexes": ["a", "b"] }), "at most 1 index"),
            (json!({ "blobs": vec![""; 21] }), "at most 20 blobs"),
            (json!({ "doubles": vec![0; 21] }), "at most 20 doubles"),
        ] {
            let e = parse_point("clicks", &bad, NOW).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
        assert!(parse_point("clicks", &json!({ "blobs": vec![""; 20], "doubles": vec![0; 20], "indexes": [] }), NOW).is_ok());
    }

    #[test]
    fn dataset_names_and_bindings_are_checked() {
        for good in ["clicks", "a", "web_hits_2", &"a".repeat(64)] {
            assert!(valid_dataset(good), "{good}");
        }
        for bad in ["", "Clicks", "1clicks", "_x", "a-b", "a b", "sqlite_stat1", "a$ts", "a\"b", &"a".repeat(65)] {
            assert!(!valid_dataset(bad), "{bad}");
        }
        let one = |k: &str, v: &str| BTreeMap::from([(k.to_string(), v.to_string())]);
        assert!(check_bindings(&one("AE", "clicks"), &["KV"]).is_ok());
        assert!(check_bindings(&one("AE", "clicks"), &["AE"]).unwrap_err().contains("already"));
        assert!(check_bindings(&one("not a name", "clicks"), &[]).is_err());
        assert!(check_bindings(&one("AE", "Bad"), &[]).unwrap_err().contains("dataset"));
        let many: BTreeMap<String, String> = (0..=MAX_BINDINGS).map(|i| (format!("AE{i}"), "clicks".to_string())).collect();
        assert!(check_bindings(&many, &[]).is_err());
    }

    #[test]
    fn queued_points_are_written_in_one_batch_and_a_select_with_group_by_reads_them() {
        let (engine, dir) = temp_engine(1 << 30);
        for i in 0..5 {
            engine.write(point("clicks", NOW + i, if i % 2 == 0 { "even" } else { "odd" }, i as f64), false);
        }
        engine.write(point("orders", NOW, "x", 9.5), true);
        assert_eq!(engine.queued(), 6);
        assert!(q(&engine, "SELECT count(*) AS n FROM clicks").is_err(), "nothing is on disk before the flush");
        assert_eq!(engine.flush().unwrap(), 6);
        assert_eq!((engine.queued(), engine.flush().unwrap()), (0, 0));
        let c = engine.counters.json();
        assert_eq!((c["accepted"].as_u64(), c["written"].as_u64(), c["truncated"].as_u64()), (Some(6), Some(6), Some(1)));

        let a = q(&engine, "SELECT blob1, SUM(_sample_interval) AS n, SUM(double1) AS total FROM clicks GROUP BY blob1 ORDER BY blob1").unwrap();
        assert_eq!(a.columns, vec![("blob1".into(), "String"), ("n".into(), "Int64"), ("total".into(), "Float64")]);
        assert_eq!(a.rows, vec![vec![json!("even"), json!(3), json!(6.0)], vec![json!("odd"), json!(2), json!(4.0)]]);
        let a = q(&engine, "SELECT timestamp, dataset, index1, blob2, double2, _sample_interval FROM orders").unwrap();
        assert_eq!(a.rows, vec![vec![json!(ts_text(NOW)), json!("orders"), json!("idx"), json!(""), json!(0.0), json!(1)]]);
        assert_eq!(a.columns[0].1, "DateTime");
        assert_eq!(a.columns[5].1, "UInt32");
        let (body, ct) = a.body("au");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(ct, "application/json");
        assert_eq!((v["rows"].as_u64(), v["node"].as_str(), v["data"][0]["blob2"].as_str()), (Some(1), Some("au"), Some("")));
        assert_eq!(v["meta"][1], json!({ "name": "dataset", "type": "String" }));

        // SQLite's own functions and a time filter, a trailing ; and FORMAT
        let a = q(&engine, &format!("WITH t AS (SELECT * FROM clicks WHERE timestamp >= '{}') SELECT count(*) AS n FROM t;", ts_text(NOW + 3))).unwrap();
        assert_eq!(a.rows, vec![vec![json!(2)]]);
        let a = q(&engine, "SELECT blob1 FROM clicks ORDER BY timestamp LIMIT 2 FORMAT JSONEachRow").unwrap();
        assert_eq!(a.body("au"), ("{\"blob1\":\"even\"}\n{\"blob1\":\"odd\"}\n".to_string(), "application/x-ndjson"));
        assert_eq!(q(&engine, "select 1 as x format json ;").unwrap().rows, vec![vec![json!(1)]]);
        assert!(matches!(q(&engine, "SELECT 1 FORMAT CSV"), Err(QueryError::Refused(_))));
        let shown = q(&engine, "show tables").unwrap();
        assert_eq!(shown.rows, vec![vec![json!("clicks")], vec![json!("orders")]]);
        // a semicolon inside a string or a comment is not a second statement
        assert_eq!(q(&engine, "SELECT 'a;b' AS s -- ; DROP TABLE clicks\n").unwrap().rows, vec![vec![json!("a;b")]]);
        assert_eq!(q(&engine, "SELECT \"blob1\" FROM [clicks] /* ; */ LIMIT 1").unwrap().rows.len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn writes_queries_other_tables_files_and_extensions_are_refused() {
        let (engine, dir) = temp_engine(1 << 30);
        engine.write(point("clicks", NOW, "a", 1.0), false);
        engine.flush().unwrap();
        let path = dir.join("analytics-engine.sqlite");
        for sql in [
            "INSERT INTO clicks (timestamp) VALUES ('x')",
            "UPDATE clicks SET blob1 = 'b'",
            "DELETE FROM clicks",
            "DROP TABLE clicks",
            "CREATE TABLE x (a)",
            "CREATE TEMP TABLE x (a)",
            "ATTACH DATABASE 'other.sqlite' AS other",
            "PRAGMA table_info(clicks)",
            "PRAGMA writable_schema = ON",
            "VACUUM INTO 'copy.sqlite'",
            "BEGIN",
            "EXPLAIN SELECT 1",
            "SELECT 1; DELETE FROM clicks",
            "SELECT 1; SELECT 2",
            "SELECT load_extension('evil')",
            "SELECT LOAD_EXTENSION('evil', 'entry')",
            "SELECT fts3_tokenizer('simple')",
            "SELECT * FROM sqlite_master",
            "SELECT name FROM sqlite_schema",
            "SELECT * FROM sqlite_temp_master",
            "SELECT * FROM pragma_table_info('clicks')",
            "SELECT * FROM json_each('[1]')",
            "SELECT * FROM main.sqlite_master",
            "SELECT * FROM temp.clicks",
            "SELECT * FROM nothing_here",
            "WITH x AS (SELECT 1) DELETE FROM clicks",
            "SELECT 'unclosed",
            "SELECT [unclosed",
            "",
            "   ",
            "-- only a comment",
        ] {
            let r = q(&engine, sql);
            assert!(matches!(r, Err(QueryError::Refused(_))), "{sql}: {r:?}");
        }
        assert!(matches!(q(&engine, &format!("SELECT '{}'", "x".repeat(MAX_SQL_BYTES))), Err(QueryError::Refused(_))));
        // a value cannot grow past 1 MiB
        assert!(matches!(q(&engine, "SELECT length(randomblob(100000000))"), Err(QueryError::Refused(_))));
        assert!(!dir.join("other.sqlite").exists() && !dir.join("copy.sqlite").exists() && !dir.join("evil").exists());
        assert_eq!(q(&engine, "SELECT count(*) FROM clicks").unwrap().rows, vec![vec![json!(1)]], "nothing changed");
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_query_stops_at_its_time_limit_and_its_answer_at_the_row_limit() {
        let (engine, dir) = temp_engine(1 << 30);
        let started = Instant::now();
        let r = engine.query("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT count(*) FROM n", Duration::from_millis(200), MAX_ROWS);
        assert_eq!(r.unwrap_err(), QueryError::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(3));
        let a = engine.query("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100) SELECT i FROM n", QUERY_TIME, 5).unwrap();
        assert_eq!((a.rows.len(), a.truncated), (5, true));
        let v: Value = serde_json::from_str(&a.body("au").0).unwrap();
        assert_eq!((v["rows"].as_u64(), v["rows_before_limit_at_least"].as_u64(), v["truncated"].as_bool()), (Some(5), Some(6), Some(true)));
        let a = engine.query("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5) SELECT i FROM n", QUERY_TIME, 5).unwrap();
        assert_eq!((a.rows.len(), a.truncated), (5, false));
        // the answer's bytes are bounded too
        let r = engine.query("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 40) SELECT zeroblob(1000000) FROM n", QUERY_TIME, MAX_ROWS);
        assert!(matches!(r, Err(QueryError::Refused(m)) if m.contains("MiB")));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn retention_deletes_old_points_and_the_size_cap_deletes_the_oldest_first() {
        let (engine, dir) = temp_engine(1 << 30);
        engine.write(point("clicks", NOW - 91 * 86_400, "old", 1.0), false);
        engine.write(point("clicks", NOW - 89 * 86_400, "kept", 1.0), false);
        engine.write(point("orders", NOW - 100 * 86_400, "old", 1.0), false);
        engine.flush().unwrap();
        assert_eq!(engine.cleanup(NOW).unwrap(), (2, 0));
        assert_eq!(q(&engine, "SELECT blob1 FROM clicks").unwrap().rows, vec![vec![json!("kept")]]);
        assert!(q(&engine, "SELECT * FROM orders").unwrap().rows.is_empty());
        assert_eq!(engine.counters.json()["deleted_retention"], 2);
        // what was deleted stays as one count a dataset a day; no query reads it
        let history = engine.status()["history"].clone();
        let day = |secs: i64| ts_text(secs)[..10].to_string();
        assert_eq!(history, json!([
            { "dataset": "clicks", "day": day(NOW - 91 * 86_400), "points": 1, "sampled": 1 },
            { "dataset": "orders", "day": day(NOW - 100 * 86_400), "points": 1, "sampled": 1 },
        ]));
        assert!(q(&engine, "SELECT * FROM \"$rollup\"").is_err());
        assert_eq!(engine.cleanup(NOW).unwrap(), (0, 0));
        assert_eq!(engine.status()["history"].as_array().unwrap().len(), 2, "nothing counted twice");
        let _ = std::fs::remove_dir_all(dir);

        // a 256 KiB cap: older points of either dataset go first, the newest stay
        let (engine, dir) = temp_engine(256 << 10);
        let blob = "z".repeat(1000);
        for i in 0..1500 {
            let ds = if i % 2 == 0 { "clicks" } else { "orders" };
            engine.write(DataPoint { blobs: vec![Cell::Text(blob.clone())], ..point(ds, NOW + i, "", i as f64) }, false);
            if i % 300 == 299 {
                engine.flush().unwrap();
            }
        }
        let b = engine.backend.get().unwrap();
        assert!(used_bytes(&b.writer.lock().unwrap()).unwrap() <= 256 << 10);
        let capped = engine.counters.json()["deleted_size_cap"].as_u64().unwrap();
        assert!(capped > 1000, "{capped}");
        let left = |ds: &str| q(&engine, &format!("SELECT min(double1), max(double1), count(*) FROM {ds}")).unwrap().rows[0].clone();
        let (c, o) = (left("clicks"), left("orders"));
        assert_eq!((c[1].clone(), o[1].clone()), (json!(1498.0), json!(1499.0)), "the newest stay");
        let oldest_left = c[0].as_f64().unwrap().min(o[0].as_f64().unwrap());
        assert!(oldest_left > 1000.0, "the oldest went first: {oldest_left}");
        assert!((c[0].as_f64().unwrap() - o[0].as_f64().unwrap()).abs() < 1000.0, "both datasets lost their oldest");
        assert_eq!(c[2].as_u64().unwrap() + o[2].as_u64().unwrap() + capped, 1500);
        let rolled: i64 = engine.status()["history"].as_array().unwrap().iter().map(|r| r["points"].as_i64().unwrap()).sum();
        assert_eq!(rolled as u64, capped, "every point deleted for the cap is counted");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_node_with_the_engine_off_drops_points_and_answers_no_query() {
        let engine = AnalyticsEngine::default();
        engine.write(point("clicks", NOW, "a", 1.0), false);
        assert_eq!((engine.queued(), engine.flush().unwrap()), (0, 0));
        assert_eq!(engine.counters.json()["dropped_disabled"], 1);
        assert_eq!(q(&engine, "SELECT 1").unwrap_err(), QueryError::Off);
        assert_eq!(engine.status()["enabled"], false);
        let dir = std::env::temp_dir().join(format!("fucf-ae-{}", uuid::Uuid::new_v4().simple()));
        assert!(engine.enable(&dir.join("a.sqlite"), 0, 10).is_err());
        assert!(engine.enable(&dir.join("a.sqlite"), 90, 0).is_err());
        engine.enable(&dir.join("a.sqlite"), 90, 10).unwrap();
        assert!(engine.enable(&dir.join("a.sqlite"), 90, 10).is_err(), "once only");
        assert_eq!(engine.status()["max_bytes"], 10u64 << 20);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_full_queue_drops_new_points_and_counts_them() {
        let (engine, dir) = temp_engine(1 << 30);
        for i in 0..QUEUE_POINTS + 3 {
            engine.write(point("clicks", NOW, "", i as f64), false);
        }
        assert_eq!(engine.queued(), QUEUE_POINTS);
        assert_eq!(engine.counters.json()["dropped_queue_full"], 3);
        // the byte bound holds as well: big points fill it long before the count
        assert_eq!(engine.flush().unwrap(), QUEUE_POINTS);
        let big = DataPoint { blobs: vec![Cell::Text("b".repeat(MAX_BLOB_BYTES))], ..point("clicks", NOW, "", 0.0) };
        for _ in 0..QUEUE_BYTES / MAX_BLOB_BYTES + 10 {
            engine.write(big.clone(), false);
        }
        assert!(engine.queued() < QUEUE_BYTES / MAX_BLOB_BYTES);
        assert!(engine.counters.json()["dropped_queue_full"].as_u64().unwrap() > 3);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_query_s_own_cte_names_are_found_and_none_may_borrow_a_system_name() {
        let names = |sql: &str| {
            let mut v: Vec<String> = cte_names(sql).into_iter().collect();
            v.sort();
            v
        };
        assert_eq!(names("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n), \"Big\" AS MATERIALIZED (SELECT 2) SELECT * FROM n"), ["big", "n"]);
        assert_eq!(names("WITH t AS NOT MATERIALIZED (SELECT 1) SELECT * FROM t"), ["t"]);
        assert!(names("WITH sqlite_master AS (SELECT 1), pragma_table_info AS (SELECT 1), dbstat AS (SELECT 1) SELECT 1").is_empty());
        assert!(names("SELECT 'x AS (' AS a -- y AS (\n FROM clicks /* z AS ( */").is_empty());
        assert!(names("SELECT CAST(1 AS INTEGER)").is_empty());
        let (engine, dir) = temp_engine(1 << 30);
        engine.write(point("clicks", NOW, "a", 1.0), false);
        engine.flush().unwrap();
        for sql in ["SELECT count(*) FROM sqlite_master", "WITH sqlite_master AS (SELECT 1) SELECT count(*) FROM main.sqlite_master", "SELECT count(*) FROM dbstat"] {
            assert!(matches!(q(&engine, sql), Err(QueryError::Refused(_))), "{sql}");
        }
        assert_eq!(q(&engine, "SELECT count(*) FROM clicks").unwrap().rows, vec![vec![json!(1)]]);
        let a = q(&engine, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3) SELECT count(*), max(i) FROM n").unwrap();
        assert_eq!(a.rows, vec![vec![json!(3), json!(3)]]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_statement_splitter_and_format_suffix_follow_quotes_and_comments() {
        assert_eq!(one_statement("SELECT 1;").unwrap(), "SELECT 1");
        assert_eq!(one_statement("SELECT 1 ; -- done\n /* end */ ").unwrap(), "SELECT 1 ");
        assert_eq!(one_statement("SELECT 'it''s;'").unwrap(), "SELECT 'it''s;'");
        assert!(one_statement("SELECT 1;;").is_err());
        assert!(one_statement("SELECT \"a\"\"b; ").is_err());
        assert_eq!(split_format("SELECT 1 FORMAT JSON").unwrap(), ("SELECT 1", Format::Json));
        assert_eq!(split_format("SELECT 1\n format\tjsoneachrow  ").unwrap(), ("SELECT 1", Format::JsonEachRow));
        assert_eq!(split_format("SELECT 'FORMAT JSON'").unwrap(), ("SELECT 'FORMAT JSON'", Format::Json));
        assert_eq!(split_format("SELECT format").unwrap(), ("SELECT format", Format::Json));
        assert!(starts_with_keyword("select*", "SELECT") && !starts_with_keyword("selection", "SELECT") && !starts_with_keyword("sé", "SELECT"));
    }
}
