//! Workers D1 (`env.<BINDING>`): bundled SQLite databases (`rusqlite`) with
//! bounded `PRAGMA cache_size = -2000`, atomic `batch()`, `D1_TYPE_ERROR` on
//! `undefined`, and HLC/LWW + oplog/snapshot peer sync.

use crate::sync::clock::{unix_ms, HlcClock, SyncMeta};
use crate::sync::storage::{Forward, Placement};
use crate::sync::{DomainDelta, SyncProvider};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

mod answer;
mod copies;
mod repl;
pub use repl::{Served, Session};
use repl::{Change, DbRepl, Pending};

const MAX_OPLOG: usize = 2000;
/// What the kept writes may take together. A node that misses one that is
/// gone takes a copy of the database instead.
const MAX_OPLOG_BYTES: usize = 16 << 20;
/// Writes longer than this are kept as the rows they changed alone (what
/// builds from before primaries replay is left out).
const MAX_STATEMENTS: usize = 64 << 10;
/// The longest string, blob, row or SQL text SQLite works with.
const SQLITE_LENGTH: i32 = 16 << 20;
/// Databases up to this much together go along in a full delta; the others
/// are asked for one by one (copies.rs).
const INLINE_COPIES: u64 = 16 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct D1Database {
    pub id: String,
    pub name: String,
    /// Whose database it is (crate::tenancy::Reach): `None`, the
    /// administrators'. Left out while `None`, so older nodes read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default)]
    pub created_on: String,
    #[serde(default)]
    pub modified_on: String,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum D1Param {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(String), // base64
}

impl D1Param {
    /// What it takes in memory, about.
    fn bytes(&self) -> usize {
        match self {
            D1Param::Text(s) => s.len(),
            D1Param::Blob(b) => b.len() / 4 * 3,
            _ => 8,
        }
    }

    fn to_sql(&self) -> Result<SqlValue, String> {
        Ok(match self {
            D1Param::Null => SqlValue::Null,
            D1Param::Integer(i) => SqlValue::Integer(*i),
            D1Param::Real(f) => SqlValue::Real(*f),
            D1Param::Text(s) => SqlValue::Text(s.clone()),
            D1Param::Blob(b) => SqlValue::Blob(B64.decode(b).map_err(|e| e.to_string())?),
        })
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        match v {
            Value::Null => Ok(D1Param::Null),
            Value::Bool(b) => Ok(D1Param::Integer(if *b { 1 } else { 0 })),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(D1Param::Integer(i))
                } else if let Some(f) = n.as_f64() {
                    Ok(D1Param::Real(f))
                } else {
                    Err("D1_TYPE_ERROR: unsupported number".into())
                }
            }
            Value::String(s) => Ok(D1Param::Text(s.clone())),
            Value::Object(obj) => {
                if let Some(b64) = obj.get("__d1_blob").and_then(|x| x.as_str()) {
                    Ok(D1Param::Blob(b64.to_string()))
                } else if obj.get("__d1_undefined").and_then(|x| x.as_bool()) == Some(true) {
                    Err("D1_TYPE_ERROR: Type 'undefined' not supported for value".into())
                } else {
                    Err("D1_TYPE_ERROR: unsupported object parameter".into())
                }
            }
            Value::Array(_) => Err("D1_TYPE_ERROR: unsupported array parameter".into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct D1StmtSpec {
    sql: String,
    #[serde(default)]
    params: Vec<D1Param>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct D1Op {
    db_id: String,
    #[serde(default)]
    is_exec: bool,
    /// The SQL as it was asked for: what older builds replay.
    statements: Vec<D1StmtSpec>,
    sync: SyncMeta,
    /// Made by the database's primary in this term, as its `seq`-th write
    /// (0: by an older build, or before the database had a primary).
    #[serde(default, skip_serializing_if = "is_zero")]
    term: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    seq: u64,
    /// What the write did, row by row: what the other nodes apply (`None`:
    /// they replay `statements`, in order).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    changes: Option<Vec<Change>>,
    /// Too much changed to send: the other nodes take a copy instead.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    snapshot: bool,
}

impl D1Op {
    /// What it takes, about.
    fn bytes(&self) -> usize {
        let params = |ps: &[D1Param]| ps.iter().map(|p| p.bytes() + 16).sum::<usize>();
        let said: usize = self.statements.iter().map(|s| s.sql.len() + params(&s.params) + 32).sum();
        let did: usize = self.changes.iter().flatten().map(Change::bytes).sum();
        256 + said + did
    }
}

/// The newest writes that [`MAX_OPLOG`] and [`MAX_OPLOG_BYTES`] leave room for.
fn trim_oplog(oplog: &mut Vec<D1Op>) {
    let (mut keep, mut bytes) = (0, 0);
    for op in oplog.iter().rev().take(MAX_OPLOG) {
        bytes += op.bytes();
        if bytes > MAX_OPLOG_BYTES && keep > 0 {
            break;
        }
        keep += 1;
    }
    let gone = oplog.len() - keep;
    oplog.drain(..gone);
}

/// Read a list of writes without ever holding more than is kept of it: a
/// list that an earlier build let grow is no reason not to start.
fn read_oplog<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<D1Op>, D::Error> {
    struct Ops;
    impl<'de> serde::de::Visitor<'de> for Ops {
        type Value = Vec<D1Op>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a list of writes")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<D1Op>, A::Error> {
            let (mut ops, mut bytes) = (std::collections::VecDeque::<(usize, D1Op)>::new(), 0);
            while let Some(op) = seq.next_element::<D1Op>()? {
                let n = op.bytes();
                bytes += n;
                ops.push_back((n, op));
                while ops.len() > MAX_OPLOG || (bytes > MAX_OPLOG_BYTES && ops.len() > 1) {
                    bytes -= ops.pop_front().map_or(0, |(n, _)| n);
                }
            }
            Ok(ops.into_iter().map(|(_, op)| op).collect())
        }
    }
    d.deserialize_seq(Ops)
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct D1Index {
    epoch: String,
    local_rev: u64,
    databases: BTreeMap<String, D1Database>,
    db_tombstones: BTreeMap<String, SyncMeta>,
    #[serde(deserialize_with = "read_oplog")]
    oplog: Vec<D1Op>,
    /// Where each database's primary is (crate::sync::storage).
    placements: BTreeMap<String, Placement>,
    /// How far this node is in each database's history (not sent).
    repl: BTreeMap<String, DbRepl>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct D1DeltaPayload {
    databases: Vec<D1Database>,
    db_tombstones: Vec<(String, SyncMeta)>,
    ops: Vec<D1Op>,
    snapshots: Vec<(String, String)>, // (db_id, sqlite_bytes_b64)
    /// (Not known to older builds.) Where the primaries are, and the
    /// position `(db_id, term, seq)` each snapshot was taken at.
    placements: Vec<(String, Placement)>,
    positions: Vec<(String, u64, u64)>,
}

pub struct D1Store {
    dir: Option<PathBuf>,
    read_only: AtomicBool,
    clock: Arc<HlcClock>,
    sync_node: std::sync::RwLock<String>,
    index: Mutex<D1Index>,
    write_lock: Mutex<()>,
    /// Per-DB mutex serializing SQLite writes and ensuring bounded cache.
    db_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// In-memory connections for `open_ephemeral` (`--role accelerate`).
    mem_conns: Mutex<HashMap<String, Arc<Mutex<Connection>>>>,
    /// Deduplication of applied remote ops `(node, updated_ms, seq)`.
    seen_ops: Mutex<HashSet<(String, u64, u64)>>,
    /// Where the quotas of users' databases come from; none: no quotas.
    limits: std::sync::OnceLock<Box<dyn Fn() -> crate::workers::quota::WorkerLimits + Send + Sync>>,
    /// How writes reach a database's primary on another node.
    forward: std::sync::OnceLock<Arc<dyn Forward>>,
    /// Writes that came before the ones they follow, kept until those come.
    pending: Mutex<HashMap<String, Pending>>,
    /// Databases whose primary is moving away from this node, until when.
    frozen: Mutex<HashMap<String, Instant>>,
    /// When a copy of each database was last asked for.
    asked: Mutex<HashMap<String, Instant>>,
    /// Since when this copy has been a term behind the primary.
    behind: Mutex<HashMap<String, Instant>>,
    /// Copies on their way to other nodes, by their tokens (copies.rs).
    copies: Mutex<HashMap<String, copies::Copy>>,
    /// The sizes of the copies kept in memory, and the databases too large
    /// for that, since when.
    mem_sizes: Mutex<HashMap<String, u64>>,
    left_out: Mutex<HashMap<String, Instant>>,
    /// What each account's databases take, and when that was measured.
    account_bytes: Mutex<HashMap<String, (Instant, u64)>>,
}

fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// How long one query (or batch, or exec) may run.
#[cfg(not(test))]
const QUERY_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(test)]
const QUERY_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

/// `max_bytes`: how large the file may grow (a user's database, see
/// crate::workers::quota); set before the authorizer, which refuses the
/// pragma to the queries that follow.
fn configure_conn(conn: &mut Connection, wal: bool, max_bytes: Option<u64>) -> Result<(), String> {
    conn.pragma_update(None, "cache_size", -2000i64)
        .map_err(|e| e.to_string())?;
    for limit in [rusqlite::ffi::SQLITE_LIMIT_LENGTH, rusqlite::ffi::SQLITE_LIMIT_SQL_LENGTH] {
        // SAFETY: the handle is this live connection's, used on this thread
        // only, and sqlite3_limit only lowers a number SQLite keeps for it.
        unsafe { rusqlite::ffi::sqlite3_limit(conn.handle(), limit, SQLITE_LENGTH) };
    }
    if let Some(max) = max_bytes {
        let page: i64 = conn.pragma_query_value(None, "page_size", |r| r.get(0)).map_err(|e| e.to_string())?;
        conn.pragma_update(None, "max_page_count", (max / page.max(512) as u64).max(1) as i64).map_err(|e| e.to_string())?;
    }
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(|e| e.to_string())?;
    if wal {
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        let _ = conn.pragma_update(None, "synchronous", "NORMAL");
    }
    conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(|e| e.to_string())?;
    install_authorizer(conn)
}

/// What the SQL a Worker sends may do: no other files, no pragmas that
/// change anything, no extensions.
fn install_authorizer(conn: &mut Connection) -> Result<(), String> {
    install_authorizer_noting(conn, None)
}

/// The same, also noting each `(table, column)` a statement sets
/// (crate::workers::db::repl watches for writes to the rowid).
fn install_authorizer_noting(conn: &mut Connection, sets: Option<Arc<Mutex<Vec<(String, String)>>>>) -> Result<(), String> {
    conn.authorizer(Some(move |ctx: rusqlite::hooks::AuthContext<'_>| {
        use rusqlite::hooks::{AuthAction, Authorization};
        if let (Some(sets), AuthAction::Update { table_name, column_name }) = (&sets, &ctx.action) {
            sets.lock().unwrap().push((table_name.to_string(), column_name.to_string()));
        }
        match ctx.action {
            AuthAction::Attach { .. } | AuthAction::Detach { .. } => Authorization::Deny,
            AuthAction::Pragma { pragma_name, pragma_value } => {
                let name = pragma_name.to_ascii_lowercase();
                let inspect_schema = matches!(
                    name.as_str(),
                    "table_info" | "table_xinfo" | "table_list" | "index_list" | "index_info" | "index_xinfo" | "foreign_key_list" | "foreign_key_check" | "quick_check"
                );
                // taken without an error, as at Cloudflare, where they do
                // nothing in a transaction (every query is one), or nothing
                // to the queries that follow
                let without_effect = matches!(
                    name.as_str(),
                    "foreign_keys" | "legacy_alter_table" | "recursive_triggers" | "reverse_unordered_selects" | "case_sensitive_like" | "ignore_check_constraints"
                );
                // data_version: FTS5 reads it to know whether its cached
                // structure is still current (a counter, nothing else)
                let safe_read = matches!(
                    name.as_str(),
                    "cache_size" | "foreign_keys" | "user_version" | "collation_list" | "data_version"
                );
                // (back to off by itself at the end of the transaction)
                if inspect_schema || name == "defer_foreign_keys" || (safe_read && pragma_value.is_none()) {
                    Authorization::Allow
                } else if (without_effect && pragma_value.is_some()) || name == "optimize" {
                    Authorization::Ignore
                } else {
                    Authorization::Deny
                }
            }
            AuthAction::Function { function_name } => {
                let name = function_name.to_ascii_lowercase();
                if matches!(name.as_str(), "load_extension" | "fts3_tokenizer") {
                    Authorization::Deny
                } else {
                    Authorization::Allow
                }
            }
            _ => {
                if ctx.database_name == Some("vacuum_db") {
                    Authorization::Deny
                } else {
                    Authorization::Allow
                }
            }
        }
    }))
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// What went wrong with a query, in D1's words: SQLite's message, where in
/// the SQL it is about, and the name of its code.
pub(super) fn sql_err(e: &rusqlite::Error) -> String {
    use rusqlite::Error;
    let (msg, code) = match e {
        Error::SqliteFailure(code, Some(msg)) => (msg.clone(), code),
        Error::SqlInputError { error, msg, offset, .. } => (if *offset >= 0 { format!("{msg} at offset {offset}") } else { msg.clone() }, error),
        Error::InvalidParameterCount(..) => return "D1_ERROR: Wrong number of parameter bindings for SQL query.".into(),
        _ => return format!("D1_ERROR: {e}"),
    };
    let name = match code.extended_code & 0xff {
        rusqlite::ffi::SQLITE_ERROR => "SQLITE_ERROR",
        rusqlite::ffi::SQLITE_BUSY => "SQLITE_BUSY",
        rusqlite::ffi::SQLITE_READONLY => "SQLITE_READONLY",
        rusqlite::ffi::SQLITE_INTERRUPT => "SQLITE_INTERRUPT",
        rusqlite::ffi::SQLITE_FULL => "SQLITE_FULL",
        rusqlite::ffi::SQLITE_TOOBIG => "SQLITE_TOOBIG",
        rusqlite::ffi::SQLITE_CONSTRAINT => "SQLITE_CONSTRAINT",
        rusqlite::ffi::SQLITE_MISMATCH => "SQLITE_MISMATCH",
        rusqlite::ffi::SQLITE_AUTH => "SQLITE_AUTH",
        rusqlite::ffi::SQLITE_RANGE => "SQLITE_RANGE",
        _ => return format!("D1_ERROR: {msg}"),
    };
    let constraint = match code.extended_code {
        rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE => "UNIQUE",
        rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY => "PRIMARYKEY",
        rusqlite::ffi::SQLITE_CONSTRAINT_NOTNULL => "NOTNULL",
        rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY => "FOREIGNKEY",
        rusqlite::ffi::SQLITE_CONSTRAINT_CHECK => "CHECK",
        rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER => "TRIGGER",
        rusqlite::ffi::SQLITE_CONSTRAINT_ROWID => "ROWID",
        rusqlite::ffi::SQLITE_CONSTRAINT_DATATYPE => "DATATYPE",
        _ => return format!("D1_ERROR: {msg}: {name}"),
    };
    format!("D1_ERROR: {msg}: {name} (extended: SQLITE_CONSTRAINT_{constraint})")
}

fn sql_val_to_json(v: ValueRef<'_>) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => json!({ "__d1_blob": B64.encode(b) }),
    }
}

/// One table, index, trigger or view of a database, as `sqlite_master` has it.
struct SchemaObject {
    kind: String,
    name: String,
    sql: String,
}

/// The objects a database's own SQL made, in the order it made them:
/// SQLite's own (`sqlite_*`, indexes it makes for constraints, which have
/// no SQL) are left out.
fn user_objects(conn: &Connection) -> Result<Vec<SchemaObject>, String> {
    let mut stmt = conn
        .prepare("SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY rowid")
        .map_err(|e| sql_err(&e))?;
    let rows = stmt
        .query_map([], |r| Ok(SchemaObject { kind: r.get(0)?, name: r.get(1)?, sql: r.get(2)? }))
        .map_err(|e| sql_err(&e))?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| sql_err(&e))
}

/// An SQL identifier in double quotes.
fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn strip_leading_sql_comments(mut s: &str) -> &str {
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
    if s.len() < kw.len() {
        return false;
    }
    let (head, tail) = s.split_at(kw.len());
    head.eq_ignore_ascii_case(kw)
        && (tail.is_empty() || (!tail.as_bytes()[0].is_ascii_alphanumeric() && tail.as_bytes()[0] != b'_'))
}

fn is_read_only_sql(sql: &str) -> bool {
    let s = strip_leading_sql_comments(sql);
    starts_with_keyword(s, "SELECT")
        || starts_with_keyword(s, "EXPLAIN")
        || starts_with_keyword(s, "PRAGMA")
        || starts_with_keyword(s, "WITH")
}

fn exec_query_on_conn(
    conn: &Connection,
    sql: &str,
    params: &[D1Param],
    raw: bool,
    column_names: bool,
    first_col: Option<&str>,
    enforce_read_only: bool,
) -> Result<Value, String> {
    let mut stmt = conn.prepare(sql).map_err(|e| sql_err(&e))?;
    if enforce_read_only && !stmt.readonly() {
        return Err("D1_READ_ONLY: write queries are not allowed on accelerate nodes".into());
    }
    run_stmt(conn, &mut stmt, params, raw, column_names, first_col)
}

/// Run a prepared statement and shape its answer the way D1 does.
fn run_stmt(
    conn: &Connection,
    stmt: &mut rusqlite::Statement<'_>,
    params: &[D1Param],
    raw: bool,
    column_names: bool,
    first_col: Option<&str>,
) -> Result<Value, String> {
    let started = Instant::now();
    let before = conn.total_changes();
    let sql_vals: Vec<SqlValue> = params.iter().map(|p| p.to_sql()).collect::<Result<_, _>>()?;
    let col_count = stmt.column_count();
    let col_names: Vec<String> = (0..col_count)
        .map(|i| stmt.column_name(i).unwrap_or("").to_string())
        .collect();

    if col_count == 0 {
        let changes = stmt
            .execute(rusqlite::params_from_iter(sql_vals.iter()))
            .map_err(|e| sql_err(&e))?;
        let last_row_id = conn.last_insert_rowid();
        let duration = started.elapsed().as_secs_f64() * 1000.0;
        if raw {
            return Ok(json!([]));
        }
        if first_col.is_some() {
            return Ok(Value::Null);
        }
        return Ok(json!({
            "results": [],
            "success": true,
            "meta": {
                "duration": duration,
                "changes": if stmt.readonly() || conn.total_changes() == before { 0 } else { changes },
                "last_row_id": last_row_id,
                "rows_read": 0,
                "rows_written": conn.total_changes() - before,
                "changed_db": conn.total_changes() != before,
            }
        }));
    }

    let mut rows = stmt
        .query(rusqlite::params_from_iter(sql_vals.iter()))
        .map_err(|e| sql_err(&e))?;

    if raw {
        let mut out: Vec<Value> = Vec::new();
        if column_names {
            out.push(Value::Array(col_names.iter().cloned().map(Value::String).collect()));
        }
        while let Some(row) = rows.next().map_err(|e| sql_err(&e))? {
            let mut arr = Vec::with_capacity(col_count);
            for i in 0..col_count {
                let v = sql_val_to_json(row.get_ref(i).map_err(|e| sql_err(&e))?);
                answer::spend(answer::size_of(&v))?;
                arr.push(v);
            }
            out.push(Value::Array(arr));
            if first_col.is_some() {
                break;
            }
        }
        return Ok(Value::Array(out));
    }

    let mut objects: Vec<Value> = Vec::new();
    while let Some(row) = rows.next().map_err(|e| sql_err(&e))? {
        let mut map = Map::new();
        for (i, name) in col_names.iter().enumerate() {
            let v = sql_val_to_json(row.get_ref(i).map_err(|e| sql_err(&e))?);
            answer::spend(name.len() + answer::size_of(&v))?;
            map.insert(name.clone(), v);
        }
        objects.push(Value::Object(map));
        if first_col.is_some() {
            break;
        }
    }

    if let Some(col) = first_col {
        return match objects.into_iter().next() {
            None => Ok(Value::Null),
            Some(Value::Object(mut m)) => {
                if col.is_empty() {
                    Ok(Value::Object(m))
                } else {
                    m.remove(col).ok_or_else(|| format!("D1_COLUMN_NOTFOUND: Column not found ({col})"))
                }
            }
            Some(v) => Ok(v),
        };
    }

    let rows_read = objects.len();
    let duration = started.elapsed().as_secs_f64() * 1000.0;
    drop(rows);
    let changes = conn.total_changes() - before; // (of a statement with RETURNING)
    Ok(json!({
        "results": objects,
        "success": true,
        // (the rows are maps in the order of their names: the script gets
        // them in the order of the query, see `inOrder` in prelude.js)
        "columns": col_names,
        "meta": {
            "duration": duration,
            "changes": changes,
            "last_row_id": conn.last_insert_rowid(),
            "rows_read": rows_read,
            "rows_written": changes,
            "changed_db": changes > 0,
        }
    }))
}

impl D1Store {
    pub fn open(dir: PathBuf, clock: Arc<HlcClock>, sync_node: String) -> anyhow::Result<Arc<Self>> {
        crate::auth::private_dir(&dir)?;
        let idx_path = dir.join("index.json");
        // (read as it comes: see `read_oplog`)
        let mut idx: D1Index = match std::fs::File::open(&idx_path) {
            Ok(file) => serde_json::from_reader(std::io::BufReader::with_capacity(1 << 20, file))
                .map_err(|e| anyhow::anyhow!("corrupt D1 index {}: {e}", idx_path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => D1Index::default(),
            Err(e) => return Err(e.into()),
        };
        if idx.epoch.is_empty() {
            idx.epoch = new_id();
        }
        let store = Arc::new(D1Store {
            dir: Some(dir),
            read_only: AtomicBool::new(false),
            clock,
            sync_node: std::sync::RwLock::new(sync_node),
            index: Mutex::new(idx),
            write_lock: Mutex::new(()),
            db_locks: Mutex::new(HashMap::new()),
            mem_conns: Mutex::new(HashMap::new()),
            seen_ops: Mutex::new(HashSet::new()),
            limits: std::sync::OnceLock::new(),
            forward: std::sync::OnceLock::new(),
            pending: Mutex::new(HashMap::new()),
            frozen: Mutex::new(HashMap::new()),
            asked: Mutex::new(HashMap::new()),
            behind: Mutex::new(HashMap::new()),
            copies: Mutex::new(HashMap::new()),
            mem_sizes: Mutex::new(HashMap::new()),
            left_out: Mutex::new(HashMap::new()),
            account_bytes: Mutex::new(HashMap::new()),
        });
        store.clear_copies();
        Ok(store)
    }

    pub fn open_ephemeral(clock: Arc<HlcClock>, sync_node: String) -> Arc<Self> {
        let mut idx = D1Index::default();
        idx.epoch = new_id();
        Arc::new(D1Store {
            dir: None,
            read_only: AtomicBool::new(true),
            clock,
            sync_node: std::sync::RwLock::new(sync_node),
            index: Mutex::new(idx),
            write_lock: Mutex::new(()),
            db_locks: Mutex::new(HashMap::new()),
            mem_conns: Mutex::new(HashMap::new()),
            seen_ops: Mutex::new(HashSet::new()),
            limits: std::sync::OnceLock::new(),
            forward: std::sync::OnceLock::new(),
            pending: Mutex::new(HashMap::new()),
            frozen: Mutex::new(HashMap::new()),
            asked: Mutex::new(HashMap::new()),
            behind: Mutex::new(HashMap::new()),
            copies: Mutex::new(HashMap::new()),
            mem_sizes: Mutex::new(HashMap::new()),
            left_out: Mutex::new(HashMap::new()),
            account_bytes: Mutex::new(HashMap::new()),
        })
    }

    fn db_path(&self, id: &str) -> Option<PathBuf> {
        if !crate::workers::kv::is_valid_id(id) {
            return None;
        }
        self.dir.as_ref().map(|d| d.join(format!("{id}.sqlite")))
    }

    fn db_lock(&self, id: &str) -> Arc<Mutex<()>> {
        self.db_locks
            .lock()
            .unwrap()
            .entry(id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn save_index(&self, idx: &D1Index) -> Result<(), String> {
        let Some(dir) = &self.dir else { return Ok(()) };
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let data = serde_json::to_vec(idx).map_err(|e| e.to_string())?;
        let tmp = dir.join(format!("index.{}.tmp", uuid::Uuid::new_v4().simple()));
        std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, dir.join("index.json")).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn stamp(&self, idx: &mut D1Index, deleted: bool) -> SyncMeta {
        idx.local_rev = idx.local_rev.saturating_add(1);
        let node = self.sync_node.read().unwrap().clone();
        self.clock.stamp(&node, deleted, idx.local_rev)
    }

    /// Hold users' databases to the quotas `limits` gives
    /// (crate::workers::quota), asked for at each query.
    pub fn set_limits(&self, limits: impl Fn() -> crate::workers::quota::WorkerLimits + Send + Sync + 'static) {
        let _ = self.limits.set(Box::new(limits));
    }

    /// How large a database may grow by a query, if it is a user's: to the
    /// quota of one, and to what the account's others leave of the quota of all.
    fn size_limit(&self, db_id: &str) -> Option<u64> {
        let owner = self.index.lock().unwrap().databases.get(db_id)?.owner.clone()?;
        let limits = self.limits.get()?();
        let here = self.db_path(db_id).and_then(|p| std::fs::metadata(p).ok()).map_or(0, |m| m.len());
        let others = self.account_bytes(&owner).saturating_sub(here);
        Some(limits.d1_bytes.min(limits.d1_total_bytes.saturating_sub(others)))
    }

    /// What the account's databases take together, measured now and then
    /// (there may be thousands of them).
    fn account_bytes(&self, owner: &str) -> u64 {
        const MEASURED_FOR: std::time::Duration = std::time::Duration::from_secs(10);
        if let Some((at, n)) = self.account_bytes.lock().unwrap().get(owner) {
            if at.elapsed() < MEASURED_FOR {
                return *n;
            }
        }
        let n = self.usage(Some(owner))["bytes"].as_u64().unwrap_or(0);
        let mut all = self.account_bytes.lock().unwrap();
        all.retain(|_, (at, _)| at.elapsed() < MEASURED_FOR);
        all.insert(owner.to_string(), (Instant::now(), n));
        n
    }

    /// What the account `owner` keeps: `{databases, bytes}`.
    pub fn usage(&self, owner: Option<&str>) -> Value {
        let ids: Vec<String> = self.index.lock().unwrap().databases.values().filter(|db| db.owner.as_deref() == owner).map(|db| db.id.clone()).collect();
        let bytes: u64 = ids.iter().filter_map(|id| self.db_path(id)).filter_map(|p| std::fs::metadata(p).ok()).map(|m| m.len()).sum();
        json!({ "databases": ids.len(), "bytes": bytes })
    }

    /// Run `f` on a connection to the database, held to its size quota if
    /// it is a user's (what replication applies is not: the node that
    /// took the write held it to the quota already).
    fn with_conn<T>(&self, db_id: &str, f: impl FnOnce(&mut Connection) -> Result<T, String>) -> Result<T, String> {
        self.with_conn_limited(db_id, None, f)
    }

    fn with_query_conn<T>(&self, db_id: &str, f: impl FnOnce(&mut Connection) -> Result<T, String>) -> Result<T, String> {
        let limit = self.size_limit(db_id);
        self.with_conn_limited(db_id, limit, f).map_err(|e| match limit {
            Some(max) if e.contains("database or disk is full") => crate::workers::quota::Quota::D1Bytes.message(max),
            _ => e,
        })
    }

    fn with_conn_limited<T>(&self, db_id: &str, max_bytes: Option<u64>, f: impl FnOnce(&mut Connection) -> Result<T, String>) -> Result<T, String> {
        // every statement within a time limit: a recursive CTE that never
        // ends would hold the database (and a blocking thread) for good
        let bounded = |conn: &mut Connection| {
            let deadline = Instant::now() + QUERY_LIMIT;
            conn.progress_handler(20_000, Some(move || Instant::now() > deadline)).map_err(|e| sql_err(&e))?;
            let out = f(&mut *conn).map_err(|e| if e.contains("interrupted") { format!("D1_ERROR: the query ran longer than {}s and was stopped", QUERY_LIMIT.as_secs()) } else { e });
            let _ = conn.progress_handler(0, None::<fn() -> bool>);
            out
        };
        let f = bounded;
        if !crate::workers::kv::is_valid_id(db_id) {
            return Err("invalid database id".into());
        }
        {
            let idx = self.index.lock().unwrap();
            if !idx.databases.contains_key(db_id) {
                return Err(format!("D1 database '{db_id}' not found"));
            }
        }
        if let Some(path) = self.db_path(db_id) {
            let mut conn = Connection::open_with_flags(
                &path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
            )
            .map_err(|e| e.to_string())?;
            configure_conn(&mut conn, true, max_bytes)?;
            f(&mut conn)
        } else {
            let mc = {
                let mut map = self.mem_conns.lock().unwrap();
                map.entry(db_id.to_string())
                    .or_insert_with(|| {
                        let mut c = Connection::open_in_memory().expect("in-memory sqlite");
                        let _ = configure_conn(&mut c, false, Some(copies::IN_MEMORY));
                        Arc::new(Mutex::new(c))
                    })
                    .clone()
            };
            let mut conn = mc.lock().unwrap();
            f(&mut conn)
        }
    }

    fn record_op(&self, db_id: &str, is_exec: bool, statements: Vec<D1StmtSpec>) -> Result<(), String> {
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        let sync = self.stamp(&mut idx, false);
        idx.oplog.push(D1Op { db_id: db_id.to_string(), is_exec, statements, sync, term: 0, seq: 0, changes: None, snapshot: false });
        trim_oplog(&mut idx.oplog);
        self.save_index(&idx)?;
        *self.index.lock().unwrap() = idx;
        Ok(())
    }

    // ---- Database Management ----

    pub fn list_databases(&self) -> Vec<D1Database> {
        self.index.lock().unwrap().databases.values().cloned().collect()
    }

    pub fn get_database(&self, id: &str) -> Option<D1Database> {
        self.index.lock().unwrap().databases.get(id).cloned()
    }

    pub fn create_database(&self, name: &str) -> Result<D1Database, String> {
        self.create_database_for(name, None)
    }

    /// Make a database of the account `owner` (`None`: the
    /// administrators'); a user's account stays within its quota of
    /// databases. Names are unique within an account.
    pub fn create_database_for(&self, name: &str, owner: Option<String>) -> Result<D1Database, String> {
        self.create_database_on(name, owner, None)
    }

    /// Make a database of `owner` whose primary is `primary` (by default
    /// this node), on the leader, so that two nodes never make two of one
    /// name, and the leader holds the account to its quota.
    pub fn create_database_on(&self, name: &str, owner: Option<String>, primary: Option<&str>) -> Result<D1Database, String> {
        let primary = primary.map(|p| p.trim().to_ascii_lowercase()).filter(|p| !p.is_empty()).unwrap_or_else(|| self.me());
        if let Some(v) = self.to_leader(json!({ "store": "d1", "op": "create_db", "name": name, "owner": owner, "primary": primary }))? {
            self.adopt_meta(&v);
            return serde_json::from_value(v["database"].clone()).map_err(|e| e.to_string());
        }
        self.create_here(name, owner, &primary).map(|(db, _)| db)
    }

    fn create_here(&self, name: &str, owner: Option<String>, primary: &str) -> Result<(D1Database, Placement), String> {
        if self.read_only.load(Ordering::Relaxed) {
            return Err("read-only accelerate node".into());
        }
        let name = name.trim();
        if name.is_empty() || name.len() > 64 {
            return Err("database name must be 1..=64 characters".into());
        }
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        if idx.databases.values().any(|d| d.name == name && d.owner == owner) {
            return Err(format!("D1 database '{name}' already exists"));
        }
        if let (Some(me), Some(limits)) = (&owner, self.limits.get()) {
            let have = idx.databases.values().filter(|d| d.owner.as_ref() == Some(me)).count() as u64;
            crate::workers::quota::Quota::D1Databases.within(have + 1, limits().d1_databases)?;
        }
        let ts = now_iso();
        let sync = self.stamp(&mut idx, false);
        let db = D1Database {
            id: new_id(),
            name: name.to_string(),
            owner,
            created_on: ts.clone(),
            modified_on: ts,
            sync,
        };
        if let Some(path) = self.db_path(&db.id) {
            let mut conn = Connection::open(&path).map_err(|e| e.to_string())?;
            configure_conn(&mut conn, true, None)?;
        }
        // a new database's history starts empty everywhere: no copy needed to follow it
        let placement = Placement { node: primary.to_string(), term: 1, sync: self.stamp(&mut idx, false), ..Default::default() };
        idx.repl.insert(db.id.clone(), DbRepl { term: 1, ..Default::default() });
        idx.db_tombstones.remove(&db.id);
        idx.databases.insert(db.id.clone(), db.clone());
        idx.placements.insert(db.id.clone(), placement.clone());
        self.save_index(&idx)?;
        *self.index.lock().unwrap() = idx;
        Ok((db, placement))
    }

    pub fn delete_database(&self, id: &str) -> Result<(), String> {
        if let Some(v) = self.to_leader(json!({ "store": "d1", "op": "delete_db", "db_id": id }))? {
            self.adopt_meta(&v);
            return Ok(());
        }
        self.delete_here(id).map(|_| ())
    }

    fn delete_here(&self, id: &str) -> Result<SyncMeta, String> {
        if self.read_only.load(Ordering::Relaxed) {
            return Err("read-only accelerate node".into());
        }
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        if idx.databases.remove(id).is_none() {
            return Err("database not found".into());
        }
        let tomb = self.stamp(&mut idx, true);
        idx.db_tombstones.insert(id.to_string(), tomb.clone());
        idx.oplog.retain(|op| op.db_id != id);
        idx.placements.remove(id);
        idx.repl.remove(id);
        self.save_index(&idx)?;
        *self.index.lock().unwrap() = idx;
        if let Some(path) = self.db_path(id) {
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(format!("{}-wal", path.display()));
            let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        } else {
            self.mem_conns.lock().unwrap().remove(id);
        }
        Ok(tomb)
    }

    // ---- Query Execution ----

    pub fn query(
        &self,
        db_id: &str,
        sql: &str,
        params: Vec<D1Param>,
        raw: bool,
        column_names: bool,
        first_col: Option<&str>,
    ) -> Result<Value, String> {
        let work = repl::Work::Query { sql: sql.into(), params, raw, column_names, first_col: first_col.map(String::from) };
        self.run(db_id, work, &Session::default()).map(|(v, _)| v)
    }

    /// A query in a session (`env.DB.withSession()`): what it answered,
    /// and where.
    #[allow(clippy::too_many_arguments)]
    pub fn query_in(
        &self,
        db_id: &str,
        sql: &str,
        params: Vec<D1Param>,
        raw: bool,
        column_names: bool,
        first_col: Option<&str>,
        session: &Session,
    ) -> Result<(Value, Served), String> {
        let work = repl::Work::Query { sql: sql.into(), params, raw, column_names, first_col: first_col.map(String::from) };
        self.run(db_id, work, session)
    }

    pub fn batch(&self, db_id: &str, stmts: Vec<(String, Vec<D1Param>)>) -> Result<Value, String> {
        self.run(db_id, repl::Work::Batch(stmts), &Session::default()).map(|(v, _)| v)
    }

    pub fn batch_in(&self, db_id: &str, stmts: Vec<(String, Vec<D1Param>)>, session: &Session) -> Result<(Value, Served), String> {
        self.run(db_id, repl::Work::Batch(stmts), session)
    }

    pub fn exec(&self, db_id: &str, sql: &str) -> Result<Value, String> {
        self.run(db_id, repl::Work::Exec(sql.into()), &Session::default()).map(|(v, _)| v)
    }

    pub fn exec_in(&self, db_id: &str, sql: &str, session: &Session) -> Result<(Value, Served), String> {
        self.run(db_id, repl::Work::Exec(sql.into()), session)
    }

    /// A query the way it was made before primaries: here, then replayed
    /// by every other node (a database without a primary yet).
    fn legacy_query(
        &self,
        db_id: &str,
        sql: &str,
        params: Vec<D1Param>,
        raw: bool,
        column_names: bool,
        first_col: Option<&str>,
    ) -> Result<Value, String> {
        let lock = self.db_lock(db_id);
        let _g = lock.lock().unwrap();
        let ro = self.read_only.load(Ordering::Relaxed);
        if ro && !is_read_only_sql(sql) {
            return Err("D1_READ_ONLY: write queries are not allowed on accelerate nodes".into());
        }
        let (out, wrote) = self.with_query_conn(db_id, |conn| {
            let val = exec_query_on_conn(conn, sql, &params, raw, column_names, first_col, ro)?;
            let wrote = val["meta"]["changes"].as_u64().unwrap_or(0) > 0
                || !sql.trim_start().to_ascii_uppercase().starts_with("SELECT");
            Ok((val, wrote))
        })?;
        if wrote && !ro {
            // Only record DDL/DML mutations (skip pure PRAGMA/EXPLAIN/WITH SELECT).
            let upper = sql.trim_start().to_ascii_uppercase();
            let is_read = upper.starts_with("SELECT")
                || upper.starts_with("EXPLAIN")
                || upper.starts_with("PRAGMA")
                || upper.starts_with("WITH");
            if !is_read {
                self.record_op(
                    db_id,
                    false,
                    vec![D1StmtSpec {
                        sql: sql.to_string(),
                        params,
                    }],
                )?;
            }
        }
        Ok(out)
    }

    fn legacy_batch(&self, db_id: &str, stmts: Vec<(String, Vec<D1Param>)>) -> Result<Value, String> {
        if self.read_only.load(Ordering::Relaxed) {
            return Err("read-only accelerate node".into());
        }
        let lock = self.db_lock(db_id);
        let _g = lock.lock().unwrap();
        let results = self.with_query_conn(db_id, |conn| {
            conn.execute_batch("BEGIN IMMEDIATE").map_err(|e| sql_err(&e))?;
            let mut out = Vec::with_capacity(stmts.len());
            for (sql, params) in &stmts {
                match exec_query_on_conn(conn, sql, params, false, false, None, false) {
                    Ok(v) => out.push(v),
                    Err(e) => {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err(e);
                    }
                }
            }
            conn.execute_batch("COMMIT").map_err(|e| sql_err(&e))?;
            Ok(out)
        })?;
        let specs = stmts
            .into_iter()
            .map(|(sql, params)| D1StmtSpec { sql, params })
            .collect();
        self.record_op(db_id, false, specs)?;
        Ok(Value::Array(results))
    }

    fn legacy_exec(&self, db_id: &str, sql: &str) -> Result<Value, String> {
        if self.read_only.load(Ordering::Relaxed) {
            return Err("read-only accelerate node".into());
        }
        let lock = self.db_lock(db_id);
        let _g = lock.lock().unwrap();
        let started = Instant::now();
        let count = self.with_query_conn(db_id, |conn| {
            conn.execute_batch(sql).map_err(|e| sql_err(&e))?;
            Ok(sql.split(';').filter(|s| !s.trim().is_empty()).count())
        })?;
        self.record_op(
            db_id,
            true,
            vec![D1StmtSpec {
                sql: sql.to_string(),
                params: Vec::new(),
            }],
        )?;
        Ok(json!({
            "count": count,
            "duration": started.elapsed().as_secs_f64() * 1000.0,
        }))
    }

    /// The tables of a database (not SQLite's own) with their numbers of
    /// rows, in the order they were made.
    pub fn table_counts(&self, db_id: &str) -> Result<Vec<(String, u64)>, String> {
        let lock = self.db_lock(db_id);
        let _g = lock.lock().unwrap();
        self.with_conn(db_id, |conn| {
            let tables = user_objects(conn)?.into_iter().filter(|o| o.kind == "table").map(|o| o.name);
            tables
                .map(|name| {
                    let n: i64 = conn
                        .query_row(&format!("SELECT COUNT(*) FROM {}", quote_ident(&name)), [], |r| r.get(0))
                        .map_err(|e| sql_err(&e))?;
                    Ok((name, n.max(0) as u64))
                })
                .collect()
        })
    }

    /// Make the database `to` a copy of `from`: every table, index, trigger
    /// and view of `to` is dropped, then those of `from` are made again from
    /// their own SQL and every row of every table is inserted. All of it is
    /// one `batch` (one transaction, one entry of the oplog), so it lands
    /// whole or not at all and replicates to the peers like any other write.
    /// Triggers are made after the rows are in, so none fires for them.
    /// Only stored columns are copied (generated ones are computed again);
    /// tables are filled in the order they were made, which is the order
    /// their foreign keys allow unless a table names one made after it (the
    /// copy then fails as a whole). A virtual table is refused. `from` is
    /// only read. The tables copied with their numbers of rows.
    pub fn copy_database(&self, from: &str, to: &str) -> Result<Vec<(String, u64)>, String> {
        if self.read_only.load(Ordering::Relaxed) {
            return Err("read-only accelerate node".into());
        }
        if from == to {
            return Err("a database cannot be copied into itself".into());
        }
        let source = {
            let lock = self.db_lock(from);
            let _g = lock.lock().unwrap();
            self.with_conn(from, |conn| {
                let objects = user_objects(conn)?;
                if let Some(v) = objects.iter().find(|o| o.kind == "table" && o.sql.trim_start().to_ascii_uppercase().starts_with("CREATE VIRTUAL")) {
                    return Err(format!("the table '{}' is a virtual table, which is not copied", v.name));
                }
                let mut rows: Vec<(String, Vec<String>, Vec<Vec<D1Param>>)> = Vec::new();
                for o in objects.iter().filter(|o| o.kind == "table") {
                    // the stored columns: generated ones are computed again by the copy
                    let mut info = conn.prepare(&format!("PRAGMA table_xinfo({})", quote_ident(&o.name))).map_err(|e| sql_err(&e))?;
                    let cols = info
                        .query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(6)?)))
                        .map_err(|e| sql_err(&e))?
                        .filter_map(|c| match c {
                            Ok((name, 0)) => Some(Ok(name)),
                            Ok(_) => None,
                            Err(e) => Some(Err(sql_err(&e))),
                        })
                        .collect::<Result<Vec<String>, String>>()?;
                    let list = cols.iter().map(|c| quote_ident(c)).collect::<Vec<_>>().join(", ");
                    let mut stmt = conn.prepare(&format!("SELECT {list} FROM {}", quote_ident(&o.name))).map_err(|e| sql_err(&e))?;
                    let mut q = stmt.query([]).map_err(|e| sql_err(&e))?;
                    let mut table = Vec::new();
                    while let Some(row) = q.next().map_err(|e| sql_err(&e))? {
                        let mut values = Vec::with_capacity(cols.len());
                        for i in 0..cols.len() {
                            values.push(match row.get_ref(i).map_err(|e| sql_err(&e))? {
                                ValueRef::Null => D1Param::Null,
                                ValueRef::Integer(n) => D1Param::Integer(n),
                                ValueRef::Real(f) => D1Param::Real(f),
                                ValueRef::Text(t) => D1Param::Text(String::from_utf8_lossy(t).into_owned()),
                                ValueRef::Blob(b) => D1Param::Blob(B64.encode(b)),
                            });
                        }
                        table.push(values);
                    }
                    rows.push((o.name.clone(), cols, table));
                }
                Ok((objects, rows))
            })?
        };
        let existing = {
            let lock = self.db_lock(to);
            let _g = lock.lock().unwrap();
            self.with_conn(to, |c| user_objects(c))?
        };
        let (objects, rows) = source;
        let mut stmts: Vec<(String, Vec<D1Param>)> = Vec::new();
        // views and triggers first, then the tables newest first (a table
        // that names another in a foreign key was made after it)
        for kind in ["view", "trigger", "table"] {
            for o in existing.iter().rev().filter(|o| o.kind == kind) {
                stmts.push((format!("DROP {} IF EXISTS {}", kind.to_ascii_uppercase(), quote_ident(&o.name)), Vec::new()));
            }
        }
        for o in objects.iter().filter(|o| o.kind == "table") {
            stmts.push((o.sql.clone(), Vec::new()));
        }
        let mut counts = Vec::new();
        for (table, cols, values) in rows {
            counts.push((table.clone(), values.len() as u64));
            let list = cols.iter().map(|c| quote_ident(c)).collect::<Vec<_>>().join(", ");
            let marks = vec!["?"; cols.len()].join(", ");
            let insert = format!("INSERT INTO {} ({list}) VALUES ({marks})", quote_ident(&table));
            for row in values {
                stmts.push((insert.clone(), row));
            }
        }
        for kind in ["index", "trigger", "view"] {
            for o in objects.iter().filter(|o| o.kind == kind) {
                stmts.push((o.sql.clone(), Vec::new()));
            }
        }
        if !stmts.is_empty() {
            self.batch(to, stmts)?;
        }
        Ok(counts)
    }

    /// The database as a file and the position `(term, seq)` it is at;
    /// `None` also when it is larger than `most`.
    fn export_with_position(&self, db_id: &str, most: u64) -> Result<Option<(Vec<u8>, u64, u64)>, String> {
        let lock = self.db_lock(db_id);
        let _g = lock.lock().unwrap();
        let (term, seq) = self.position(db_id);
        let Some((path, _)) = self.checkpointed(db_id).filter(|(_, size)| *size <= most) else { return Ok(None) };
        Ok(Some((std::fs::read(path).map_err(|e| e.to_string())?, term, seq)))
    }

    fn restore_sqlite_bytes(&self, db_id: &str, bytes: &[u8]) -> Result<(), String> {
        let lock = self.db_lock(db_id);
        let _g = lock.lock().unwrap();
        self.restore_unlocked(db_id, bytes)
    }

    /// Replace the database with `bytes`; the caller holds its lock.
    fn restore_unlocked(&self, db_id: &str, bytes: &[u8]) -> Result<(), String> {
        // owner-only: another user on the machine would read the replica
        let tmp = match self.db_path(db_id) {
            Some(path) => path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4().simple())),
            None => std::env::temp_dir().join(format!("fucf-d1-sync-{}.sqlite", uuid::Uuid::new_v4().simple())),
        };
        if let Some(parent) = tmp.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        crate::auth::write_private(&tmp, bytes).map_err(|e| e.to_string())?;
        self.restore_file(db_id, &tmp)
    }

    /// Replace the database with the one in the file `tmp`, which is gone
    /// afterwards; the caller holds its lock.
    fn restore_file(&self, db_id: &str, tmp: &std::path::Path) -> Result<(), String> {
        if let Some(path) = self.db_path(db_id) {
            let _ = std::fs::remove_file(format!("{}-wal", path.display()));
            let _ = std::fs::remove_file(format!("{}-shm", path.display()));
            std::fs::rename(tmp, &path).map_err(|e| e.to_string())?;
        } else {
            let size = std::fs::metadata(tmp).map_or(0, |m| m.len());
            let src = Connection::open_with_flags(tmp, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
            let mc = {
                let mut map = self.mem_conns.lock().unwrap();
                map.entry(db_id.to_string())
                    .or_insert_with(|| {
                        let mut c = Connection::open_in_memory().expect("in-memory sqlite");
                        let _ = configure_conn(&mut c, false, Some(copies::IN_MEMORY));
                        Arc::new(Mutex::new(c))
                    })
                    .clone()
            };
            {
                let mut dst = mc.lock().unwrap();
                let backup = rusqlite::backup::Backup::new(&src, &mut dst).map_err(|e| e.to_string())?;
                backup.run_to_completion(100, std::time::Duration::from_millis(0), None).map_err(|e| e.to_string())?;
            }
            drop(src);
            let _ = std::fs::remove_file(tmp);
            self.mem_sizes.lock().unwrap().insert(db_id.to_string(), size);
        }
        Ok(())
    }
}

impl SyncProvider for D1Store {
    fn domain(&self) -> &'static str {
        "d1"
    }

    fn current_rev(&self) -> u64 {
        self.index.lock().unwrap().local_rev
    }

    fn epoch(&self) -> String {
        self.index.lock().unwrap().epoch.clone()
    }

    fn export_since(&self, since_rev: u64, peer_epoch: Option<&str>) -> Result<DomainDelta, String> {
        let idx = self.index.lock().unwrap().clone();
        let oldest_op_rev = idx.oplog.first().map(|o| o.sync.local_rev).unwrap_or(u64::MAX);
        let full_resync = peer_epoch != Some(idx.epoch.as_str())
            || since_rev == 0
            || since_rev > idx.local_rev
            || (!idx.oplog.is_empty() && since_rev + 1 < oldest_op_rev);
        let threshold = if full_resync { 0 } else { since_rev };

        let mut payload = D1DeltaPayload::default();
        for db in idx.databases.values() {
            if full_resync || db.sync.local_rev > threshold {
                payload.databases.push(db.clone());
            }
        }
        for (id, t) in &idx.db_tombstones {
            if full_resync || t.local_rev > threshold {
                payload.db_tombstones.push((id.clone(), t.clone()));
            }
        }
        for (id, p) in &idx.placements {
            if full_resync || p.sync.local_rev > threshold {
                payload.placements.push((id.clone(), p.clone()));
            }
        }
        if full_resync {
            let mut room = INLINE_COPIES;
            for id in idx.databases.keys() {
                // a node that is waiting for a copy has none to give
                if idx.repl.get(id).is_some_and(|r| r.stale) {
                    continue;
                }
                // (one without a primary can be had no other way)
                let most = if idx.placements.contains_key(id) { room } else { copies::WHOLE };
                if let Some((bytes, term, seq)) = self.export_with_position(id, most)? {
                    room = room.saturating_sub(bytes.len() as u64);
                    payload.snapshots.push((id.clone(), B64.encode(&bytes)));
                    payload.positions.push((id.clone(), term, seq));
                }
            }
        } else {
            for op in &idx.oplog {
                if op.sync.local_rev > threshold {
                    payload.ops.push(op.clone());
                }
            }
        }

        Ok(DomainDelta {
            domain: "d1".into(),
            epoch: idx.epoch,
            from_rev: if full_resync { 0 } else { since_rev },
            to_rev: idx.local_rev,
            full_resync,
            payload: serde_json::to_value(payload).map_err(|e| e.to_string())?,
        })
    }

    fn merge_delta(&self, delta: &DomainDelta, clock: &HlcClock) -> Result<bool, String> {
        if delta.domain != "d1" {
            return Err("wrong domain for D1Store".into());
        }
        let payload = D1DeltaPayload::deserialize(&delta.payload).map_err(|e| e.to_string())?;
        self.merge_payload(payload, clock)
    }
}

// ---- Worker Host Functions ----

/// What the binding says of its session (`withSession`), and that it
/// wants to know where the answer came from (`wrap`).
#[derive(Deserialize, Default)]
struct D1SessionReq {
    #[serde(default)]
    wrap: bool,
    #[serde(default)]
    constraint: Option<String>,
    #[serde(default)]
    bookmark: Option<String>,
}

impl D1SessionReq {
    fn session(&self) -> Session {
        Session::new(self.constraint.as_deref(), self.bookmark.as_deref())
    }
}

#[derive(Deserialize)]
struct D1QueryReq {
    db_id: String,
    sql: String,
    #[serde(default)]
    params: Vec<Value>,
    #[serde(default)]
    raw: bool,
    #[serde(default)]
    column_names: bool,
    first_col: Option<String>,
    #[serde(default, flatten)]
    session: D1SessionReq,
}

#[derive(Deserialize)]
struct D1BatchItem {
    sql: String,
    #[serde(default)]
    params: Vec<Value>,
}

#[derive(Deserialize)]
struct D1BatchReq {
    db_id: String,
    statements: Vec<D1BatchItem>,
    #[serde(default, flatten)]
    session: D1SessionReq,
}

#[derive(Deserialize)]
struct D1ExecReq {
    db_id: String,
    sql: String,
    #[serde(default, flatten)]
    session: D1SessionReq,
}

/// The answer for the binding: as it was, or (`wrap`) with the session's
/// new bookmark, and in each result's `meta` where it was answered.
fn d1_answer(v: Value, served: Served, wrap: bool) -> String {
    if !wrap {
        return v.to_string();
    }
    let mark = |r: &mut Value| {
        if let Some(meta) = r.get_mut("meta").and_then(Value::as_object_mut) {
            meta.insert("served_by_primary".into(), json!(served.primary));
            meta.insert("served_by_node".into(), json!(served.node));
        }
    };
    let mut v = v;
    match &mut v {
        Value::Array(list) => list.iter_mut().for_each(mark),
        other => mark(other),
    }
    json!({ "v": v, "bm": served.bookmark }).to_string()
}

pub fn host_d1_query(
    d1: &Arc<D1Store>,
    runtime: &tokio::runtime::Handle,
    arg_json: &str,
) -> Result<String, String> {
    let req: D1QueryReq = serde_json::from_str(arg_json).map_err(|e| e.to_string())?;
    let params = req
        .params
        .iter()
        .map(D1Param::from_json)
        .collect::<Result<Vec<_>, _>>()?;
    let d1 = d1.clone();
    runtime.block_on(async move {
        tokio::task::spawn_blocking(move || {
            let (v, served) = d1.query_in(
                &req.db_id,
                &req.sql,
                params,
                req.raw,
                req.column_names,
                req.first_col.as_deref(),
                &req.session.session(),
            )?;
            Ok(d1_answer(v, served, req.session.wrap))
        })
        .await
        .map_err(|e| e.to_string())?
    })
}

pub fn host_d1_batch(
    d1: &Arc<D1Store>,
    runtime: &tokio::runtime::Handle,
    arg_json: &str,
) -> Result<String, String> {
    let req: D1BatchReq = serde_json::from_str(arg_json).map_err(|e| e.to_string())?;
    let mut stmts = Vec::with_capacity(req.statements.len());
    for s in req.statements {
        let p = s.params.iter().map(D1Param::from_json).collect::<Result<Vec<_>, _>>()?;
        stmts.push((s.sql, p));
    }
    let d1 = d1.clone();
    let session = req.session;
    runtime.block_on(async move {
        tokio::task::spawn_blocking(move || {
            let (v, served) = d1.batch_in(&req.db_id, stmts, &session.session())?;
            Ok(d1_answer(v, served, session.wrap))
        })
        .await
        .map_err(|e| e.to_string())?
    })
}

pub fn host_d1_exec(
    d1: &Arc<D1Store>,
    runtime: &tokio::runtime::Handle,
    arg_json: &str,
) -> Result<String, String> {
    let req: D1ExecReq = serde_json::from_str(arg_json).map_err(|e| e.to_string())?;
    let d1 = d1.clone();
    runtime.block_on(async move {
        tokio::task::spawn_blocking(move || {
            let (v, served) = d1.exec_in(&req.db_id, &req.sql, &req.session.session())?;
            Ok(d1_answer(v, served, req.session.wrap))
        })
        .await
        .map_err(|e| e.to_string())?
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn d1_crud_batch_rollback_type_error_and_sync() {
        let dir_a = std::env::temp_dir().join(format!("fucf-d1-a-{}", uuid::Uuid::new_v4().simple()));
        let dir_b = std::env::temp_dir().join(format!("fucf-d1-b-{}", uuid::Uuid::new_v4().simple()));
        let clk_a = Arc::new(HlcClock::default());
        let clk_b = Arc::new(HlcClock::default());
        let a = D1Store::open(dir_a.clone(), clk_a, "au".into()).unwrap();
        let b = D1Store::open(dir_b.clone(), clk_b.clone(), "eu".into()).unwrap();

        let db = a.create_database("app").unwrap();

        // Verify PRAGMA cache_size = -2000
        let cache = a.query(&db.id, "PRAGMA cache_size", vec![], true, false, None).unwrap();
        assert_eq!(cache[0][0], -2000);

        // Reject undefined with D1_TYPE_ERROR
        let err = D1Param::from_json(&json!({ "__d1_undefined": true })).unwrap_err();
        assert!(err.contains("D1_TYPE_ERROR"), "got: {err}");

        a.exec(&db.id, "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL);").unwrap();
        a.query(&db.id, "INSERT INTO users (id, name) VALUES (?, ?)", vec![D1Param::Integer(1), D1Param::Text("Alice".into())], false, false, None).unwrap();

        let first = a.query(&db.id, "SELECT name FROM users WHERE id = ?", vec![D1Param::Integer(1)], false, false, Some("name")).unwrap();
        assert_eq!(first, "Alice");

        let raw = a.query(&db.id, "SELECT id, name FROM users", vec![], true, true, None).unwrap();
        assert_eq!(raw, json!([["id", "name"], [1, "Alice"]]));

        // Batch atomic rollback: second statement violates NOT NULL, first must roll back
        let batch_err = a.batch(&db.id, vec![
            ("INSERT INTO users (id, name) VALUES (?, ?)".into(), vec![D1Param::Integer(2), D1Param::Text("Bob".into())]),
            ("INSERT INTO users (id, name) VALUES (?, ?)".into(), vec![D1Param::Integer(3), D1Param::Null]),
        ]);
        assert!(batch_err.is_err());
        let check_bob = a.query(&db.id, "SELECT name FROM users WHERE id = 2", vec![], false, false, Some("name")).unwrap();
        assert_eq!(check_bob, Value::Null);

        // Sync A -> B (full resync + incremental op)
        let d0 = a.export_since(0, None).unwrap();
        assert!(b.merge_delta(&d0, &clk_b).unwrap());
        let b_alice = b.query(&db.id, "SELECT name FROM users WHERE id = 1", vec![], false, false, Some("name")).unwrap();
        assert_eq!(b_alice, "Alice");

        let rev_b = d0.to_rev;
        let ep_a = d0.epoch;
        a.query(&db.id, "INSERT INTO users (id, name) VALUES (?, ?)", vec![D1Param::Integer(4), D1Param::Text("Dave".into())], false, false, None).unwrap();
        let d1 = a.export_since(rev_b, Some(&ep_a)).unwrap();
        assert!(!d1.full_resync);
        assert!(b.merge_delta(&d1, &clk_b).unwrap());
        let b_dave = b.query(&db.id, "SELECT name FROM users WHERE id = 4", vec![], false, false, Some("name")).unwrap();
        assert_eq!(b_dave, "Dave");

        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[test]
    fn d1_pragma_not_replicated_and_stale_snapshot_ignored() {
        let dir_a = std::env::temp_dir().join(format!("fucf-d1-p1-{}", uuid::Uuid::new_v4().simple()));
        let dir_b = std::env::temp_dir().join(format!("fucf-d1-p2-{}", uuid::Uuid::new_v4().simple()));
        let clk_a = Arc::new(HlcClock::default());
        let clk_b = Arc::new(HlcClock::default());
        let a = D1Store::open(dir_a.clone(), clk_a, "au".into()).unwrap();
        let b = D1Store::open(dir_b.clone(), clk_b.clone(), "eu".into()).unwrap();

        let db = a.create_database("app").unwrap();
        a.exec(&db.id, "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT);").unwrap();
        a.query(&db.id, "INSERT INTO t (id, v) VALUES (1, 'one')", vec![], false, false, None).unwrap();

        let rev_before = a.current_rev();
        a.query(&db.id, "PRAGMA table_info(t)", vec![], false, false, None).unwrap();
        a.query(&db.id, "WITH x AS (SELECT 1 AS n) SELECT * FROM x", vec![], false, false, None).unwrap();
        assert_eq!(a.current_rev(), rev_before, "PRAGMA/WITH must not record oplog entries");

        // B pulls initial snapshot (has id=1)
        let d0 = a.export_since(0, None).unwrap();
        assert!(b.merge_delta(&d0, &clk_b).unwrap());

        // A writes id=2 locally
        a.query(&db.id, "INSERT INTO t (id, v) VALUES (2, 'two')", vec![], false, false, None).unwrap();

        // B pushes its stale full_resync snapshot back to A: A must NOT overwrite id=2!
        let stale_push = b.export_since(0, None).unwrap();
        assert!(stale_push.full_resync);
        let _ = a.merge_delta(&stale_push, &Arc::new(HlcClock::default())).unwrap();
        let row2 = a.query(&db.id, "SELECT v FROM t WHERE id = 2", vec![], false, false, Some("v")).unwrap();
        assert_eq!(row2, "two", "stale peer snapshot must not overwrite newer local DB");

        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[test]
    fn d1_authorizer_blocks_attach_unsafe_pragma_vacuum_into_and_path_traversal() {
        let dir = std::env::temp_dir().join(format!("fucf-d1-sec-{}", uuid::Uuid::new_v4().simple()));
        let clk = Arc::new(HlcClock::default());
        let d1 = D1Store::open(dir.clone(), clk, "au".into()).unwrap();
        let db = d1.create_database("sec").unwrap();

        let attach_err = d1.exec(&db.id, "ATTACH DATABASE ':memory:' AS evil;").unwrap_err();
        assert!(attach_err.contains("D1_ERROR"), "ATTACH must be denied: {attach_err}");

        let pragma_err = d1.exec(&db.id, "PRAGMA writable_schema = ON;").unwrap_err();
        assert!(pragma_err.contains("D1_ERROR"), "writable_schema must be denied: {pragma_err}");

        let vacuum_err = d1.exec(&db.id, "VACUUM INTO 'evil.sqlite';").unwrap_err();
        assert!(vacuum_err.contains("D1_ERROR"), "VACUUM INTO must be denied: {vacuum_err}");

        let trav_err = d1.query("../evil", "SELECT 1", vec![], false, false, None).unwrap_err();
        assert!(trav_err.contains("invalid database id"), "path traversal must be rejected: {trav_err}");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_query_that_never_ends_is_stopped_and_files_stay_private() {
        let dir = std::env::temp_dir().join(format!("fucf-d1-long-{}", uuid::Uuid::new_v4().simple()));
        let d1 = D1Store::open(dir.clone(), Arc::new(HlcClock::default()), "au".into()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700, "only the owner reads tenants' databases");
        }
        let db = d1.create_database("long").unwrap();
        let started = std::time::Instant::now();
        let err = d1.query(&db.id, "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c", vec![], false, false, None).unwrap_err();
        assert!(err.contains("ran longer than"), "{err}");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        // and the database still answers afterwards
        assert!(d1.query(&db.id, "SELECT 1 AS one", vec![], false, false, None).is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn d1_read_only_rejects_write_queries() {
        let dir_a = std::env::temp_dir().join(format!("fucf-d1-ro-a-{}", uuid::Uuid::new_v4().simple()));
        let clk_a = Arc::new(HlcClock::default());
        let clk_ro = Arc::new(HlcClock::default());
        let a = D1Store::open(dir_a.clone(), clk_a, "au".into()).unwrap();
        let ro = D1Store::open_ephemeral(clk_ro, "edge-ro".into());

        let db = a.create_database("app").unwrap();
        a.exec(&db.id, "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT);").unwrap();
        a.query(&db.id, "INSERT INTO t (id, v) VALUES (1, 'hello')", vec![], false, false, None).unwrap();

        let delta = a.export_since(0, None).unwrap();
        assert!(ro.merge_delta(&delta, &Arc::new(HlcClock::default())).unwrap());

        // Read-only queries succeed
        let sel = ro.query(&db.id, "SELECT v FROM t WHERE id = 1", vec![], false, false, Some("v")).unwrap();
        assert_eq!(sel, "hello");
        ro.query(&db.id, "EXPLAIN SELECT v FROM t", vec![], false, false, None).unwrap();
        ro.query(&db.id, "PRAGMA table_info(t)", vec![], false, false, None).unwrap();
        let cte = ro.query(&db.id, "WITH c AS (SELECT v FROM t) SELECT v FROM c", vec![], false, false, Some("v")).unwrap();
        assert_eq!(cte, "hello");

        // Write queries are rejected with D1_READ_ONLY
        for bad_sql in [
            "INSERT INTO t (id, v) VALUES (2, 'nope')",
            "CREATE TABLE evil (x INT)",
            "  -- comment\nINSERT INTO t (id, v) VALUES (3, 'nope')",
            "/* c */ UPDATE t SET v = 'x'",
            "WITH c AS (SELECT 2 AS id, 'x' AS v) INSERT INTO t (id, v) SELECT id, v FROM c",
        ] {
            let err = ro.query(&db.id, bad_sql, vec![], false, false, None).unwrap_err();
            assert!(err.contains("D1_READ_ONLY"), "expected D1_READ_ONLY for '{bad_sql}', got: {err}");
        }

        let _ = std::fs::remove_dir_all(dir_a);
    }

    #[test]
    fn a_database_is_copied_whole_in_one_replicated_write() {
        let dir_a = std::env::temp_dir().join(format!("fucf-d1-ca-{}", uuid::Uuid::new_v4().simple()));
        let dir_b = std::env::temp_dir().join(format!("fucf-d1-cb-{}", uuid::Uuid::new_v4().simple()));
        let clk_b = Arc::new(HlcClock::default());
        let a = D1Store::open(dir_a.clone(), Arc::new(HlcClock::default()), "au".into()).unwrap();
        let b = D1Store::open(dir_b.clone(), clk_b.clone(), "eu".into()).unwrap();
        let from = a.create_database("old").unwrap().id;
        let to = a.create_database("new").unwrap().id;
        a.exec(
            &from,
            "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT UNIQUE, score REAL, avatar BLOB, n INTEGER, twice INTEGER GENERATED ALWAYS AS (n * 2) VIRTUAL);
             CREATE TABLE \"odd \"\"name\" (k INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT REFERENCES users(id));
             CREATE INDEX users_score ON users(score);
             CREATE TABLE log (msg TEXT);
             CREATE TRIGGER users_log AFTER INSERT ON users BEGIN INSERT INTO log (msg) VALUES ('added ' || NEW.id); END;
             CREATE VIEW emails AS SELECT email FROM users;",
        )
        .unwrap();
        a.batch(
            &from,
            vec![
                ("INSERT INTO users (id, email, score, avatar, n) VALUES (?, ?, ?, ?, ?)".into(), vec![D1Param::Text("u1".into()), D1Param::Text("a@example.com".into()), D1Param::Real(1.5), D1Param::Blob(B64.encode([0u8, 1, 255])), D1Param::Integer(21)]),
                ("INSERT INTO users (id, email, score, avatar, n) VALUES (?, ?, ?, ?, ?)".into(), vec![D1Param::Text("u2".into()), D1Param::Null, D1Param::Null, D1Param::Null, D1Param::Null]),
                ("INSERT INTO \"odd \"\"name\" (user_id) VALUES ('u1')".into(), vec![]),
            ],
        )
        .unwrap();
        // the target holds something of its own, which goes
        a.exec(&to, "CREATE TABLE mine (x); CREATE VIEW v AS SELECT x FROM mine; INSERT INTO mine VALUES (1);").unwrap();
        let d0 = a.export_since(0, None).unwrap();
        assert!(b.merge_delta(&d0, &clk_b).unwrap());

        let counts = a.copy_database(&from, &to).unwrap();
        assert_eq!(counts, vec![("users".to_string(), 2), ("odd \"name".to_string(), 1), ("log".to_string(), 2)]);
        assert_eq!(a.table_counts(&to).unwrap(), counts);
        assert_eq!(a.table_counts(&from).unwrap(), counts, "the source is only read");
        let check = |s: &D1Store| {
            let rows = s.query(&to, "SELECT id, email, score, avatar, n, twice FROM users ORDER BY id", vec![], true, false, None).unwrap();
            assert_eq!(rows, json!([["u1", "a@example.com", 1.5, { "__d1_blob": B64.encode([0u8, 1, 255]) }, 21, 42], ["u2", null, null, null, null, null]]));
            let objects: Vec<String> = s
                .query(&to, "SELECT type || ':' || name AS o FROM sqlite_master WHERE name NOT LIKE 'sqlite%' ORDER BY type, name", vec![], true, false, None)
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r[0].as_str().unwrap().to_string())
                .collect();
            assert_eq!(objects, ["index:users_score", "table:log", "table:odd \"name", "table:users", "trigger:users_log", "view:emails"]);
            // the copied trigger did not fire for the copied rows, and works afterwards
            assert_eq!(s.query(&to, "SELECT COUNT(*) AS n FROM log", vec![], false, false, Some("n")).unwrap(), 2);
        };
        check(&a);
        a.query(&to, "INSERT INTO users (id) VALUES ('u3')", vec![], false, false, None).unwrap();
        assert_eq!(a.query(&to, "SELECT COUNT(*) AS n FROM log", vec![], false, false, Some("n")).unwrap(), 3);
        // the autoincrement counter came along with the rows
        a.query(&to, "INSERT INTO \"odd \"\"name\" (user_id) VALUES ('u2')", vec![], false, false, None).unwrap();
        assert_eq!(a.query(&to, "SELECT MAX(k) AS k FROM \"odd \"\"name\"", vec![], false, false, Some("k")).unwrap(), 2);

        // the peer gets the copy through the oplog, like any other write
        let d1 = a.export_since(d0.to_rev, Some(&d0.epoch)).unwrap();
        assert!(!d1.full_resync);
        assert!(b.merge_delta(&d1, &clk_b).unwrap());
        assert_eq!(b.table_counts(&to).unwrap(), vec![("users".to_string(), 3), ("odd \"name".to_string(), 2), ("log".to_string(), 3)]);

        // refusals change nothing
        assert!(a.copy_database(&from, &from).is_err());
        a.exec(&from, "CREATE VIRTUAL TABLE docs USING fts5(body);").ok();
        if a.table_counts(&from).unwrap().iter().any(|(t, _)| t == "docs") {
            assert!(a.copy_database(&from, &to).unwrap_err().contains("virtual"));
            assert_eq!(a.table_counts(&to).unwrap()[0], ("users".to_string(), 3));
        }

        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }
}
