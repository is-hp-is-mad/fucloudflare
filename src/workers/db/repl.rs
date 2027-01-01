//! One writer for each D1 database (crate::sync::storage).
//!
//! A database's primary runs every write. A query that writes, sent to any
//! other node, goes to the primary and is run there. The primary numbers
//! its writes (`term`, `seq`) and sends each one to the other nodes as the
//! rows it changed (the row's whole new content, or that it is gone) and
//! the schema statements it ran. A replica applies them in that order,
//! with triggers and foreign key actions off, since the primary's rows
//! already show what those did. Two nodes can then never change one
//! database at the same moment, and a replica ends up with the primary's
//! exact rows even when the SQL was not deterministic (`random()`,
//! `CURRENT_TIMESTAMP`, a `LIMIT` without `ORDER BY`).
//!
//! A replica that misses a write, fails to apply one, or finds the primary
//! moved without it (a forced move) takes a copy of the database from the
//! primary instead. So do all nodes when a database made before primaries
//! gets one: the primary's copy is then the database.
//!
//! The rows of a write cannot always be seen: SQLite says nothing of rows
//! in WITHOUT ROWID or virtual tables (FTS), nor of a `DELETE` without
//! `WHERE` on a table without triggers, nor of a row whose rowid an
//! `UPDATE` changed. A database with such tables is sent statement by
//! statement, which are replayed in order. A write whose rows did not add
//! up asks the replicas to take a copy.
//!
//! Older builds see the same writes as statements (`statements`) and
//! replay them, as they always did; a write an older build makes on a
//! database that has a primary is run again by the primary, as one of its
//! own, under the same name, so that the older builds do not run it twice.

use super::*;
use crate::sync::storage::{self, Fwd};
use rusqlite::OptionalExtension;
use std::collections::BTreeSet;
use std::time::Duration;

/// A write's rows above this go as "take a copy" instead.
const MAX_CHANGES_BYTES: usize = 6 << 20;
/// Writes held while the ones before them have not come.
const MAX_PENDING: usize = 4096;
const MAX_PENDING_BYTES: usize = 16 << 20;
/// How long a replica waits for a missing write before it takes a copy.
const GAP_PATIENCE: Duration = Duration::from_secs(15);
/// How long a replica a term behind waits before it takes a copy.
const BEHIND_PATIENCE: Duration = Duration::from_secs(15);
/// At most one copy asked for each database in this time.
const ASK_AGAIN: Duration = Duration::from_secs(10);
/// How long a primary refuses writes while it hands the database over.
const FREEZE: Duration = Duration::from_secs(30);
/// The longest a hand-over may keep the old primary from writing.
const HAND_OVER_LIMIT: Duration = Duration::from_secs(15 * 60);

/// What a Worker asked of a database.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "v", rename_all = "snake_case")]
pub(super) enum Work {
    Query {
        sql: String,
        #[serde(default)]
        params: Vec<D1Param>,
        #[serde(default)]
        raw: bool,
        #[serde(default)]
        column_names: bool,
        #[serde(default)]
        first_col: Option<String>,
    },
    Batch(Vec<(String, Vec<D1Param>)>),
    Exec(String),
}

impl Work {
    fn within(&self) -> Result<(), String> {
        match self {
            Work::Query { params, .. } => answer::within(params.iter()),
            Work::Batch(stmts) => answer::within(stmts.iter().flat_map(|(_, ps)| ps)),
            Work::Exec(_) => Ok(()),
        }
    }
}

/// What a D1 session (`env.DB.withSession(...)`) asks of a query.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Session {
    /// Answered by the primary (`"first-primary"`, before any bookmark).
    pub primary: bool,
    /// Answered from a copy at least this far (a bookmark).
    pub after: Option<(u64, u64)>,
}

impl Session {
    /// From what the binding sends: the constraint given to `withSession`
    /// and the newest bookmark the session has seen.
    pub fn new(constraint: Option<&str>, bookmark: Option<&str>) -> Session {
        let after = bookmark.and_then(parse_bookmark);
        Session { primary: after.is_none() && constraint == Some("first-primary"), after }
    }
}

/// Where a query was answered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Served {
    /// How far the copy that answered was (empty: a database without a
    /// primary yet).
    pub bookmark: String,
    pub primary: bool,
    pub node: String,
}

pub fn bookmark(term: u64, seq: u64) -> String {
    format!("{term:016x}-{seq:016x}")
}

pub fn parse_bookmark(s: &str) -> Option<(u64, u64)> {
    let (t, q) = s.trim().split_once('-')?;
    Some((u64::from_str_radix(t, 16).ok()?, u64::from_str_radix(q, 16).ok()?))
}

/// One change a write made, as a replica applies it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "snake_case")]
pub(super) enum Change {
    /// The row as it is now.
    Put { t: String, rowid: i64, cols: Vec<String>, vals: Vec<D1Param> },
    /// The row is gone.
    Del { t: String, rowid: i64 },
    /// A table's AUTOINCREMENT counter.
    Seq { t: String, seq: i64 },
    /// A schema statement (CREATE, ALTER, DROP...), run again.
    Sql {
        sql: String,
        #[serde(default)]
        params: Vec<D1Param>,
    },
    /// A statement replayed with triggers and foreign keys on (a database
    /// with tables whose rows cannot be seen).
    Replay {
        sql: String,
        #[serde(default)]
        params: Vec<D1Param>,
    },
}

impl Change {
    /// What it takes, about.
    pub fn bytes(&self) -> usize {
        let params = |ps: &[D1Param]| ps.iter().map(|p| p.bytes() + 16).sum::<usize>();
        64 + match self {
            Change::Put { t, cols, vals, .. } => t.len() + cols.iter().map(|c| c.len() + 24).sum::<usize>() + params(vals),
            Change::Del { t, .. } | Change::Seq { t, .. } => t.len(),
            Change::Sql { sql, params: ps } | Change::Replay { sql, params: ps } => sql.len() + params(ps),
        }
    }
}

/// How far this node is in a database's history.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct DbRepl {
    pub term: u64,
    pub seq: u64,
    /// Waiting for a copy from the primary.
    pub stale: bool,
}

/// Writes that came before the ones they follow.
pub(super) struct Pending {
    ops: BTreeMap<(u64, u64), D1Op>,
    bytes: usize,
    since: Instant,
}

/// What running a piece of work did.
struct Outcome {
    value: Value,
    /// Something was written (else there is nothing to send).
    wrote: bool,
    changes: Vec<Change>,
    /// The replicas take a copy instead of `changes`.
    snapshot: bool,
    /// An `exec` stopped by an error after some of its statements ran:
    /// those are kept (as an `exec` always did) and this is the error.
    err_after: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Read,
    Write,
    /// Could not be prepared here (a table this copy does not have yet).
    Unknown,
}

fn is_ddl(sql: &str) -> bool {
    let s = strip_leading_sql_comments(sql);
    ["CREATE", "DROP", "ALTER", "ANALYZE", "REINDEX"].iter().any(|k| starts_with_keyword(s, k))
}

/// `Some(true)`: a statement a whole `exec` stands in for (BEGIN, COMMIT);
/// `Some(false)`: one D1 does not run (ROLLBACK, SAVEPOINT...).
fn transaction_control(sql: &str) -> Option<bool> {
    let s = strip_leading_sql_comments(sql);
    if ["BEGIN", "COMMIT", "END"].iter().any(|k| starts_with_keyword(s, k)) {
        Some(true)
    } else if ["ROLLBACK", "SAVEPOINT", "RELEASE"].iter().any(|k| starts_with_keyword(s, k)) {
        Some(false)
    } else {
        None
    }
}

const NO_TRANSACTIONS: &str =
    "D1_ERROR: transaction statements are not supported; use batch() to run statements in one transaction";

fn d1_err(e: rusqlite::Error) -> String {
    super::sql_err(&e)
}

/// Tables whose rows SQLite does not report: WITHOUT ROWID and virtual ones.
fn rows_unseen(conn: &Connection) -> Result<bool, String> {
    conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' \
         AND (sql LIKE 'CREATE VIRTUAL%' OR sql LIKE '%WITHOUT%ROWID%')",
        [],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n > 0)
    .map_err(d1_err)
}

fn param_of(v: ValueRef<'_>) -> D1Param {
    match v {
        ValueRef::Null => D1Param::Null,
        ValueRef::Integer(i) => D1Param::Integer(i),
        ValueRef::Real(f) => D1Param::Real(f),
        ValueRef::Text(t) => D1Param::Text(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => D1Param::Blob(B64.encode(b)),
    }
}

struct TableInfo {
    cols: Vec<String>,
    /// The INTEGER PRIMARY KEY column, which is the rowid.
    rowid_alias: Option<String>,
}

/// What a write changes, statement by statement, on the primary.
struct Capture {
    events: Arc<Mutex<Vec<(String, i64)>>>,
    sets: Arc<Mutex<Vec<(String, String)>>>,
    tables: HashMap<String, Option<TableInfo>>,
    changes: Vec<Change>,
    touched: BTreeSet<String>,
    /// The database has tables whose rows cannot be seen: statements go
    /// as they are.
    replay: bool,
    snapshot: bool,
}

impl Capture {
    fn table(&mut self, conn: &Connection, t: &str) -> Result<Option<&TableInfo>, String> {
        if !self.tables.contains_key(t) {
            let mut stmt = conn.prepare(&format!("PRAGMA table_xinfo({})", quote_ident(t))).map_err(d1_err)?;
            let rows: Vec<(String, String, i64, i64)> = stmt
                .query_map([], |r| Ok((r.get(1)?, r.get::<_, Option<String>>(2)?.unwrap_or_default(), r.get(5)?, r.get(6)?)))
                .map_err(d1_err)?
                .collect::<Result<_, _>>()
                .map_err(d1_err)?;
            let info = (!rows.is_empty()).then(|| {
                let pks: Vec<&(String, String, i64, i64)> = rows.iter().filter(|r| r.2 > 0).collect();
                TableInfo {
                    cols: rows.iter().filter(|r| r.3 == 0).map(|r| r.0.clone()).collect(),
                    rowid_alias: match pks.as_slice() {
                        [one] if one.1.eq_ignore_ascii_case("INTEGER") => Some(one.0.clone()),
                        _ => None,
                    },
                }
            });
            self.tables.insert(t.to_string(), info);
        }
        Ok(self.tables.get(t).and_then(|i| i.as_ref()))
    }

    /// Turn the rows changed so far into what they are now.
    fn flush(&mut self, conn: &Connection) -> Result<(), String> {
        let events = std::mem::take(&mut *self.events.lock().unwrap());
        let mut seen = HashSet::new();
        let (mut dels, mut puts) = (Vec::new(), Vec::new());
        for (t, rowid) in events {
            if !seen.insert((t.clone(), rowid)) || t.starts_with("sqlite_") {
                continue;
            }
            let Some(cols) = self.table(conn, &t)?.map(|i| i.cols.clone()) else {
                continue; // dropped since
            };
            self.touched.insert(t.clone());
            let list = cols.iter().map(|c| quote_ident(c)).collect::<Vec<_>>().join(", ");
            let sql = format!("SELECT {list} FROM {} WHERE rowid = ?1", quote_ident(&t));
            let mut stmt = conn.prepare_cached(&sql).map_err(d1_err)?;
            let row = stmt
                .query_row([rowid], |r| (0..cols.len()).map(|i| r.get_ref(i).map(param_of)).collect::<Result<Vec<_>, _>>())
                .optional()
                .map_err(d1_err)?;
            match row {
                Some(vals) => puts.push(Change::Put { t, rowid, cols, vals }),
                None => dels.push(Change::Del { t, rowid }),
            }
        }
        // the deletes first: they free the unique values the rows now hold
        self.changes.extend(dels);
        self.changes.extend(puts);
        Ok(())
    }

    /// An UPDATE changed a rowid: SQLite reports the new one only.
    fn rowid_moved(&mut self, conn: &Connection, sets: &[(String, String)]) -> Result<bool, String> {
        for (t, c) in sets {
            if ["rowid", "oid", "_rowid_"].iter().any(|r| c.eq_ignore_ascii_case(r)) {
                return Ok(true);
            }
            if self.table(conn, t)?.and_then(|i| i.rowid_alias.as_ref()).is_some_and(|a| a.eq_ignore_ascii_case(c)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn sequences(&mut self, conn: &Connection) {
        if self.touched.is_empty() {
            return;
        }
        let Ok(mut stmt) = conn.prepare("SELECT name, seq FROM sqlite_sequence") else { return };
        let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))) else { return };
        for (t, seq) in rows.flatten() {
            if self.touched.contains(&t) {
                self.changes.push(Change::Seq { t, seq });
            }
        }
    }
}

/// Run one statement of a write, noting what it changed.
fn write_one(
    conn: &Connection,
    cap: &mut Capture,
    stmt: &mut rusqlite::Statement<'_>,
    sql: &str,
    params: &[D1Param],
    opts: (bool, bool, Option<&str>),
) -> Result<Value, String> {
    let (raw, column_names, first_col) = opts;
    if stmt.readonly() {
        return run_stmt(conn, stmt, params, raw, column_names, first_col);
    }
    if cap.replay {
        let v = run_stmt(conn, stmt, params, raw, column_names, first_col)?;
        cap.events.lock().unwrap().clear();
        cap.changes.push(Change::Replay { sql: sql.to_string(), params: params.to_vec() });
        return Ok(v);
    }
    let ddl = is_ddl(sql);
    if ddl {
        cap.flush(conn)?;
    }
    let h0 = cap.events.lock().unwrap().len();
    let n0 = conn.total_changes();
    let sets = std::mem::take(&mut *cap.sets.lock().unwrap());
    let v = match run_stmt(conn, stmt, params, raw, column_names, first_col) {
        Ok(v) => v,
        Err(e) => {
            cap.events.lock().unwrap().truncate(h0);
            return Err(e);
        }
    };
    if ddl {
        cap.tables.clear();
        cap.changes.push(Change::Sql { sql: sql.to_string(), params: params.to_vec() });
        // rows the statement itself changed (CREATE TABLE ... AS SELECT,
        // the rows a DROP TABLE deleted from other tables by cascade)
        cap.flush(conn)?;
        if rows_unseen(conn)? {
            // the rest of this write cannot be seen: copy it
            cap.replay = true;
            cap.snapshot = true;
        }
    } else {
        let hooked = (cap.events.lock().unwrap().len() - h0) as u64;
        if conn.total_changes().saturating_sub(n0) != hooked || cap.rowid_moved(conn, &sets)? {
            cap.snapshot = true;
        }
    }
    Ok(v)
}

/// Run `work` as the primary: in one transaction, noting what it changes.
fn write_work(conn: &mut Connection, work: &Work) -> Result<Outcome, String> {
    let events: Arc<Mutex<Vec<(String, i64)>>> = Arc::default();
    let sets: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let ev = events.clone();
    conn.update_hook(Some(move |_: rusqlite::hooks::Action, db: &str, t: &str, rowid: i64| {
        if db == "main" {
            ev.lock().unwrap().push((t.to_string(), rowid));
        }
    }))
    .map_err(d1_err)?;
    install_authorizer_noting(conn, Some(sets.clone()))?;
    let res = (|| {
        let replay = rows_unseen(conn)?;
        let mut cap = Capture { events, sets, tables: HashMap::new(), changes: Vec::new(), touched: BTreeSet::new(), replay, snapshot: false };
        write_in(conn, work, &mut cap)
    })();
    let _ = conn.update_hook(None::<fn(rusqlite::hooks::Action, &str, &str, i64)>);
    install_authorizer(conn)?;
    res
}

fn write_in(conn: &Connection, work: &Work, cap: &mut Capture) -> Result<Outcome, String> {
    let started = Instant::now();
    conn.execute_batch("BEGIN IMMEDIATE").map_err(d1_err)?;
    let mut err_after = None;
    let ran: Result<Value, String> = (|| match work {
        Work::Query { sql, params, raw, column_names, first_col } => {
            if transaction_control(sql).is_some() {
                return Err(NO_TRANSACTIONS.into());
            }
            let mut stmt = conn.prepare(sql).map_err(d1_err)?;
            write_one(conn, cap, &mut stmt, sql, params, (*raw, *column_names, first_col.as_deref()))
        }
        Work::Batch(stmts) => {
            let mut out = Vec::with_capacity(stmts.len());
            for (sql, params) in stmts {
                if transaction_control(sql).is_some() {
                    return Err(NO_TRANSACTIONS.into());
                }
                let mut stmt = conn.prepare(sql).map_err(d1_err)?;
                out.push(write_one(conn, cap, &mut stmt, sql, params, (false, false, None))?);
            }
            Ok(Value::Array(out))
        }
        Work::Exec(sql) => {
            use rusqlite::fallible_iterator::FallibleIterator;
            let mut batch = rusqlite::Batch::new(conn, sql);
            let mut count = 0usize;
            let mut done = 0usize;
            loop {
                let next = match batch.next() {
                    Ok(Some(s)) => s,
                    Ok(None) => break,
                    Err(e) => {
                        err_after = Some(d1_err(e));
                        break;
                    }
                };
                let mut stmt = next;
                let text = stmt.expanded_sql().unwrap_or_default();
                count += 1;
                match transaction_control(&text) {
                    Some(true) => continue, // the whole exec is one transaction
                    Some(false) => {
                        err_after = Some(NO_TRANSACTIONS.into());
                        break;
                    }
                    None => {}
                }
                if let Err(e) = write_one(conn, cap, &mut stmt, &text, &[], (false, false, None)) {
                    err_after = Some(e);
                    break;
                }
                done += 1;
            }
            // nothing ran: an error as it is, with nothing to keep
            if done == 0 {
                if let Some(e) = err_after.take() {
                    return Err(e);
                }
            }
            Ok(json!({ "count": count, "duration": started.elapsed().as_secs_f64() * 1000.0 }))
        }
    })();
    let value = match ran {
        Ok(v) => v,
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            return Err(e);
        }
    };
    if !cap.replay {
        if let Err(e) = cap.flush(conn) {
            let _ = conn.execute_batch("ROLLBACK");
            return Err(e);
        }
        cap.sequences(conn);
    }
    let wrote = !cap.changes.is_empty() || cap.snapshot;
    if conn.execute_batch("COMMIT").is_err() {
        let _ = conn.execute_batch("ROLLBACK");
        return Err("D1_ERROR: the write could not be committed".into());
    }
    let mut changes = std::mem::take(&mut cap.changes);
    let mut snapshot = cap.snapshot;
    if !snapshot && changes.iter().map(Change::bytes).sum::<usize>() > MAX_CHANGES_BYTES {
        snapshot = true;
    }
    if snapshot {
        changes.clear();
    }
    Ok(Outcome { value, wrote, changes, snapshot, err_after })
}

/// Apply a write the primary made: its rows, with triggers and foreign
/// keys off (their effects are among the rows), or its statements again.
fn apply_on(conn: &mut Connection, op: &D1Op) -> Result<(), String> {
    let replay = match &op.changes {
        Some(c) => c.iter().any(|c| matches!(c, Change::Replay { .. })),
        None => true,
    };
    let _ = conn.authorizer(None::<fn(rusqlite::hooks::AuthContext<'_>) -> rusqlite::hooks::Authorization>);
    let res = (|| {
        if !replay {
            conn.pragma_update(None, "foreign_keys", "OFF").map_err(d1_err)?;
            conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false).map_err(d1_err)?;
        }
        conn.execute_batch("BEGIN IMMEDIATE").map_err(d1_err)?;
        let applied = (|| {
            match &op.changes {
                Some(changes) => {
                    for c in changes {
                        apply_change(conn, c)?;
                    }
                }
                None => {
                    for s in &op.statements {
                        if op.is_exec {
                            conn.execute_batch(&s.sql).map_err(d1_err)?;
                        } else {
                            exec_query_on_conn(conn, &s.sql, &s.params, false, false, None, false)?;
                        }
                    }
                }
            }
            Ok::<_, String>(())
        })();
        match applied {
            Ok(()) => conn.execute_batch("COMMIT").map_err(d1_err),
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    })();
    let _ = conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, true);
    let _ = conn.pragma_update(None, "foreign_keys", "ON");
    install_authorizer(conn)?;
    res
}

fn apply_change(conn: &Connection, c: &Change) -> Result<(), String> {
    let vals = |ps: &[D1Param]| ps.iter().map(|p| p.to_sql()).collect::<Result<Vec<_>, _>>();
    match c {
        Change::Put { t, rowid, cols, vals: v } => {
            let names: String = cols.iter().map(|c| format!(", {}", quote_ident(c))).collect();
            let marks: String = (0..cols.len()).map(|i| format!(", ?{}", i + 2)).collect();
            let sql = format!("INSERT OR REPLACE INTO {} (rowid{names}) VALUES (?1{marks})", quote_ident(t));
            let mut args = vec![SqlValue::Integer(*rowid)];
            args.extend(vals(v)?);
            conn.prepare_cached(&sql).map_err(d1_err)?.execute(rusqlite::params_from_iter(args)).map_err(d1_err)?;
        }
        Change::Del { t, rowid } => {
            let sql = format!("DELETE FROM {} WHERE rowid = ?1", quote_ident(t));
            conn.prepare_cached(&sql).map_err(d1_err)?.execute([rowid]).map_err(d1_err)?;
        }
        Change::Seq { t, seq } => {
            let n = conn.execute("UPDATE sqlite_sequence SET seq = ?2 WHERE name = ?1", rusqlite::params![t, seq]).map_err(d1_err)?;
            if n == 0 {
                conn.execute("INSERT INTO sqlite_sequence (name, seq) VALUES (?1, ?2)", rusqlite::params![t, seq]).map_err(d1_err)?;
            }
        }
        Change::Sql { sql, params } | Change::Replay { sql, params } => {
            if params.is_empty() {
                conn.execute_batch(sql).map_err(d1_err)?;
            } else {
                exec_query_on_conn(conn, sql, params, false, false, None, false)?;
            }
        }
    }
    Ok(())
}

/// Whether `work` only reads, prepared against this copy.
fn kind_on(conn: &Connection, work: &Work) -> Kind {
    let all = |sqls: &mut dyn Iterator<Item = &str>| {
        let mut kind = Kind::Read;
        for sql in sqls {
            if transaction_control(sql).is_some() {
                return Kind::Write;
            }
            match conn.prepare(sql) {
                Ok(s) if s.readonly() => {}
                Ok(_) => kind = Kind::Write,
                Err(_) => return Kind::Unknown,
            }
        }
        kind
    };
    match work {
        Work::Query { sql, .. } => all(&mut std::iter::once(sql.as_str())),
        Work::Batch(stmts) => all(&mut stmts.iter().map(|(s, _)| s.as_str())),
        Work::Exec(sql) => {
            use rusqlite::fallible_iterator::FallibleIterator;
            let mut batch = rusqlite::Batch::new(conn, sql);
            loop {
                match batch.next() {
                    Ok(Some(s)) => {
                        if !s.readonly() {
                            return Kind::Write;
                        }
                    }
                    Ok(None) => return Kind::Read,
                    Err(_) => return Kind::Unknown,
                }
            }
        }
    }
}

/// Run `work` that only reads.
fn read_on(conn: &Connection, work: &Work) -> Result<Value, String> {
    match work {
        Work::Query { sql, params, raw, column_names, first_col } => {
            exec_query_on_conn(conn, sql, params, *raw, *column_names, first_col.as_deref(), true)
        }
        Work::Batch(stmts) => stmts
            .iter()
            .map(|(sql, params)| exec_query_on_conn(conn, sql, params, false, false, None, true))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        Work::Exec(sql) => {
            use rusqlite::fallible_iterator::FallibleIterator;
            let started = Instant::now();
            let mut batch = rusqlite::Batch::new(conn, sql);
            let mut count = 0usize;
            while let Some(mut stmt) = batch.next().map_err(d1_err)? {
                if !stmt.readonly() {
                    return Err("D1_READ_ONLY: write queries are not allowed here".into());
                }
                run_stmt(conn, &mut stmt, &[], false, false, None)?;
                count += 1;
            }
            Ok(json!({ "count": count, "duration": started.elapsed().as_secs_f64() * 1000.0 }))
        }
    }
}

fn refused(e: String) -> Fwd {
    Fwd::Refused(e)
}

impl D1Store {
    pub fn set_forward(&self, fwd: Arc<dyn Forward>) {
        let _ = self.forward.set(fwd);
    }

    pub(super) fn me(&self) -> String {
        self.sync_node.read().unwrap().clone()
    }

    /// Where the database's primary is (`None`: made before primaries, not
    /// placed yet).
    pub fn placement(&self, db_id: &str) -> Option<Placement> {
        self.index.lock().unwrap().placements.get(db_id).cloned()
    }

    /// `(term, seq)`: how far this copy is.
    pub(super) fn position(&self, db_id: &str) -> (u64, u64) {
        self.index.lock().unwrap().repl.get(db_id).map(|r| (r.term, r.seq)).unwrap_or_default()
    }

    fn frozen_now(&self, db_id: &str) -> bool {
        let mut f = self.frozen.lock().unwrap();
        match f.get(db_id) {
            Some(until) if *until > Instant::now() => true,
            Some(_) => {
                f.remove(db_id);
                false
            }
            None => false,
        }
    }

    /// Send a request that makes or deletes a database to the leader.
    /// `Ok(None)`: do it here (this node leads, or the leader cannot be
    /// reached or runs an older build).
    pub(super) fn to_leader(&self, req: Value) -> Result<Option<Value>, String> {
        let Some(fwd) = self.forward.get() else { return Ok(None) };
        let leader = fwd.leader();
        if leader.is_empty() || leader == self.me() {
            return Ok(None);
        }
        match fwd.call(&leader, req) {
            Ok(v) => Ok(Some(v)),
            Err(Fwd::Refused(e)) => Err(e),
            Err(e) if self.read_only.load(Ordering::Relaxed) => Err(e.to_string()),
            Err(e) => {
                tracing::warn!("D1: the leader {leader} could not make the change ({e}); making it here");
                Ok(None)
            }
        }
    }

    /// Take in what another node did (its answer's `delta`).
    pub(super) fn adopt_meta(&self, v: &Value) {
        if let Ok(p) = serde_json::from_value::<D1DeltaPayload>(v["delta"].clone()) {
            let clock = self.clock.clone();
            if let Err(e) = self.merge_payload(p, &clock) {
                tracing::warn!("D1: {e}");
            }
        }
    }

    // ---- Queries ----

    pub(super) fn run(&self, db_id: &str, work: Work, session: &Session) -> Result<(Value, Served), String> {
        work.within()?;
        let _counting = answer::Counting::begin();
        let me = self.me();
        let Some(p) = self.placement(db_id) else {
            let v = match work {
                Work::Query { sql, params, raw, column_names, first_col } => {
                    self.legacy_query(db_id, &sql, params, raw, column_names, first_col.as_deref())
                }
                Work::Batch(stmts) => self.legacy_batch(db_id, stmts),
                Work::Exec(sql) => self.legacy_exec(db_id, &sql),
            }?;
            return Ok((v, Served { bookmark: String::new(), primary: false, node: me }));
        };
        if p.node == me {
            let (v, op, (t, s)) = self.primary_run(db_id, &work)?;
            if op.is_some() {
                self.durable()?;
            }
            return Ok((v, Served { bookmark: bookmark(t, s), primary: true, node: me }));
        }
        let kind = self.with_conn(db_id, |c| Ok(kind_on(c, &work)))?;
        let (t, s, stale) = {
            let idx = self.index.lock().unwrap();
            idx.repl.get(db_id).map(|r| (r.term, r.seq, r.stale)).unwrap_or_default()
        };
        let fresh_enough = session.after.is_none_or(|a| !stale && (t, s) >= a);
        let read_here = || -> Result<(Value, Served), String> {
            let v = self.with_conn(db_id, |c| read_on(c, &work))?;
            Ok((v, Served { bookmark: bookmark(t, s), primary: false, node: me.clone() }))
        };
        if kind == Kind::Read && !session.primary && fresh_enough {
            return read_here();
        }
        let Some(fwd) = self.forward.get() else {
            return match kind {
                Kind::Write if self.read_only.load(Ordering::Relaxed) => {
                    Err("D1_READ_ONLY: write queries are not allowed on accelerate nodes".into())
                }
                Kind::Write => Err(String::from("D1_ERROR: this node has no way to reach the database's primary")),
                _ => read_here(),
            };
        };
        let req = json!({ "store": "d1", "op": "run", "db_id": db_id, "work": work });
        match fwd.call(&p.node, req) {
            Ok(v) => {
                if let Ok(op) = serde_json::from_value::<D1Op>(v["op"].clone()) {
                    // read what was just written, here too
                    if let Err(e) = self.receive_ops(db_id, vec![op]) {
                        tracing::warn!(db = %db_id, "D1: {e}");
                    }
                }
                let node = v["node"].as_str().unwrap_or(&p.node).to_string();
                let bm = v["bm"].as_str().unwrap_or_default().to_string();
                Ok((v["value"].clone(), Served { bookmark: bm, primary: true, node }))
            }
            Err(Fwd::Refused(e)) => Err(e),
            Err(Fwd::Unsupported) if kind != Kind::Read => {
                // the primary runs an older build: write the old way
                tracing::warn!(db = %db_id, "D1: the primary {} runs an older build; writing here", p.node);
                let v = match work {
                    Work::Query { sql, params, raw, column_names, first_col } => {
                        self.legacy_query(db_id, &sql, params, raw, column_names, first_col.as_deref())
                    }
                    Work::Batch(stmts) => self.legacy_batch(db_id, stmts),
                    Work::Exec(sql) => self.legacy_exec(db_id, &sql),
                }?;
                Ok((v, Served { bookmark: bookmark(t, s), primary: false, node: me }))
            }
            Err(e) if kind != Kind::Write => {
                // a read the primary could not answer: this copy answers
                tracing::debug!(db = %db_id, "D1 read from the primary: {e}");
                read_here()
            }
            Err(e) => Err(format!("D1_ERROR: the database's primary ({}) can't be reached right now: {e}", p.node)),
        }
    }

    /// Run `work` here, as the primary: the answer, the write it made (to
    /// send), and the position after it.
    fn primary_run(&self, db_id: &str, work: &Work) -> Result<(Value, Option<D1Op>, (u64, u64)), String> {
        work.within()?;
        let _counting = answer::Counting::begin();
        if self.frozen_now(db_id) {
            return Err(String::from("D1_ERROR: this database's primary is moving to another node; try again in a moment"));
        }
        let kind = self.with_conn(db_id, |c| Ok(kind_on(c, work)))?;
        if kind == Kind::Read {
            let v = self.with_conn(db_id, |c| read_on(c, work))?;
            return Ok((v, None, self.position(db_id)));
        }
        let lock = self.db_lock(db_id);
        let _g = lock.lock().unwrap();
        // again under the lock: a hand-over that froze the database while
        // this write waited has already read the position it hands on, and
        // a write made now would be past it, lost on the new primary
        if self.frozen_now(db_id) {
            return Err(String::from("D1_ERROR: this database's primary is moving to another node; try again in a moment"));
        }
        if self.placement(db_id).is_none_or(|p| p.node != self.me()) {
            return Err(String::from("D1_ERROR: this node is no longer the database's primary; try again"));
        }
        // held to the database's size quota here, where the write is made
        let out = self.with_query_conn(db_id, |c| write_work(c, work))?;
        let mut op = None;
        if out.wrote {
            let (is_exec, statements) = match work {
                Work::Query { sql, params, .. } => (false, vec![D1StmtSpec { sql: sql.clone(), params: params.clone() }]),
                Work::Batch(stmts) => (false, stmts.iter().map(|(sql, params)| D1StmtSpec { sql: sql.clone(), params: params.clone() }).collect()),
                Work::Exec(sql) => (true, vec![D1StmtSpec { sql: sql.clone(), params: Vec::new() }]),
            };
            let _w = self.write_lock.lock().unwrap();
            let mut idx = self.index.lock().unwrap().clone();
            let made = self.push_primary_op(&mut idx, db_id, is_exec, statements, out.changes, out.snapshot, None);
            self.save_index(&idx)?;
            *self.index.lock().unwrap() = idx;
            op = Some(made);
        }
        if let Some(e) = out.err_after {
            return Err(e);
        }
        Ok((out.value, op, self.position(db_id)))
    }

    /// Number a write of this primary and keep it to send. `sync`: the
    /// name an older build gave it (a write of an older build run again).
    #[allow(clippy::too_many_arguments)]
    fn push_primary_op(
        &self,
        idx: &mut D1Index,
        db_id: &str,
        is_exec: bool,
        statements: Vec<D1StmtSpec>,
        changes: Vec<Change>,
        snapshot: bool,
        sync: Option<SyncMeta>,
    ) -> D1Op {
        let p = idx.placements.get(db_id).cloned().unwrap_or_default();
        let r = idx.repl.entry(db_id.to_string()).or_default();
        if r.term < p.term {
            (r.term, r.seq) = (p.term, r.seq.max(p.from_seq));
        }
        r.seq += 1;
        r.stale = false;
        // (only builds from before primaries look at them; where the rows say it all, or a copy
        // is to be taken, long ones are left out)
        let statements = if statements.iter().map(|s| s.sql.len() + s.params.iter().map(D1Param::bytes).sum::<usize>()).sum::<usize>() > MAX_STATEMENTS { Vec::new() } else { statements };
        let (term, seq) = (r.term, r.seq);
        let sync = match sync {
            Some(mut s) => {
                idx.local_rev = idx.local_rev.saturating_add(1);
                s.local_rev = idx.local_rev;
                s
            }
            None => self.stamp(idx, false),
        };
        let op = D1Op {
            db_id: db_id.to_string(),
            is_exec,
            statements,
            sync,
            term,
            seq,
            changes: (!snapshot).then_some(changes),
            snapshot,
        };
        idx.oplog.push(op.clone());
        trim_oplog(&mut idx.oplog);
        op
    }

    // ---- Writes from other nodes ----

    /// Take in the writes another node sent for one database, in order.
    fn receive_ops(&self, db_id: &str, ops: Vec<D1Op>) -> Result<bool, String> {
        let lock = self.db_lock(db_id);
        let _g = lock.lock().unwrap();
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        let (rev0, repl0) = (idx.local_rev, idx.repl.get(db_id).cloned());
        let mut dirty = false;
        for op in ops {
            dirty |= self.take_op(&mut idx, op)?;
        }
        // writes held until now (the placement they follow has come)
        self.drain(&mut idx, db_id)?;
        dirty |= idx.local_rev != rev0 || idx.repl.get(db_id) != repl0.as_ref();
        if dirty {
            self.save_index(&idx)?;
            *self.index.lock().unwrap() = idx;
        }
        Ok(dirty)
    }

    /// One write from another node; the caller holds the database's lock
    /// and the write lock. Whether `idx` changed.
    fn take_op(&self, idx: &mut D1Index, op: D1Op) -> Result<bool, String> {
        if op.term == 0 {
            return self.take_old_op(idx, op);
        }
        let me = self.me();
        let Some(p) = idx.placements.get(&op.db_id).cloned() else {
            self.hold(op); // the placement is on its way
            return Ok(false);
        };
        if op.term > p.term {
            self.hold(op); // of a placement not known here yet
            return Ok(false);
        }
        if p.node == me {
            return Ok(false); // ours, back from a peer (or of a term that has ended)
        }
        let r = idx.repl.get(&op.db_id).cloned().unwrap_or_default();
        if (op.term, op.seq) <= (r.term, r.seq) {
            return Ok(false);
        }
        if r.stale || !next_in_line(&p, &r, op.term, op.seq) {
            let behind = op.term > r.term && op.term == p.term && (p.resync || r.seq > p.from_seq);
            let db = op.db_id.clone();
            self.hold(op);
            if behind && !r.stale {
                idx.repl.entry(db).or_default().stale = true;
                return Ok(true);
            }
            return Ok(false);
        }
        let db = op.db_id.clone();
        self.apply_next(idx, op)?;
        self.drain(idx, &db)?;
        Ok(true)
    }

    /// Apply the write that comes next (or note that a copy is needed).
    fn apply_next(&self, idx: &mut D1Index, mut op: D1Op) -> Result<(), String> {
        let db = op.db_id.clone();
        let applied = if op.snapshot { Err("too much changed to send".to_string()) } else { self.with_conn(&db, |c| apply_on(c, &op)) };
        let r = idx.repl.entry(db.clone()).or_default();
        match applied {
            Ok(()) => (r.term, r.seq) = (op.term, op.seq),
            Err(e) => {
                if !op.snapshot {
                    tracing::warn!(db = %db, "D1 write {}-{} could not be applied ({e}); taking a copy from the primary", op.term, op.seq);
                }
                r.term = r.term.max(op.term);
                r.stale = true;
            }
        }
        // pass it on to the nodes that sync from this one
        idx.local_rev = idx.local_rev.saturating_add(1);
        op.sync.local_rev = idx.local_rev;
        idx.oplog.push(op);
        trim_oplog(&mut idx.oplog);
        Ok(())
    }

    /// Apply the held writes that now come next.
    fn drain(&self, idx: &mut D1Index, db: &str) -> Result<(), String> {
        loop {
            let Some(p) = idx.placements.get(db).cloned() else { return Ok(()) };
            let r = idx.repl.get(db).cloned().unwrap_or_default();
            if r.stale {
                return Ok(());
            }
            let op = {
                let mut pending = self.pending.lock().unwrap();
                let Some(pd) = pending.get_mut(db) else { return Ok(()) };
                while pd.ops.first_key_value().is_some_and(|(k, _)| *k <= (r.term, r.seq)) {
                    pd.ops.pop_first();
                }
                let next = pd.ops.first_key_value().is_some_and(|(k, _)| next_in_line(&p, &r, k.0, k.1));
                let op = if next { pd.ops.pop_first().map(|(_, op)| op) } else { None };
                if pd.ops.is_empty() {
                    pending.remove(db);
                }
                op
            };
            let Some(op) = op else { return Ok(()) };
            self.apply_next(idx, op)?;
        }
    }

    fn hold(&self, op: D1Op) {
        let mut pending = self.pending.lock().unwrap();
        let pd = pending.entry(op.db_id.clone()).or_insert_with(|| Pending { ops: BTreeMap::new(), bytes: 0, since: Instant::now() });
        // (one that is not kept is missed: a copy comes instead)
        let n = op.bytes();
        if pd.ops.len() < MAX_PENDING && pd.bytes + n <= MAX_PENDING_BYTES && pd.ops.insert((op.term, op.seq), op).is_none() {
            pd.bytes += n;
        }
    }

    /// A write from a build without primaries (or from before the
    /// database had one).
    fn take_old_op(&self, idx: &mut D1Index, mut op: D1Op) -> Result<bool, String> {
        let key = (op.sync.node.clone(), op.sync.updated_ms, op.sync.seq);
        let known = |o: &D1Op| o.sync.node == key.0 && o.sync.updated_ms == key.1 && o.sync.seq == key.2;
        if !self.seen_ops.lock().unwrap().insert(key.clone()) || idx.oplog.iter().any(known) {
            return Ok(false);
        }
        match idx.placements.get(&op.db_id).cloned() {
            None => {
                // as before primaries: replay it, and pass it on
                self.with_conn(&op.db_id, |conn| {
                    if op.is_exec {
                        for s in &op.statements {
                            let _ = conn.execute_batch(&s.sql);
                        }
                    } else {
                        let _ = conn.execute_batch("BEGIN IMMEDIATE");
                        let ok = op.statements.iter().all(|s| exec_query_on_conn(conn, &s.sql, &s.params, false, false, None, false).is_ok());
                        let _ = conn.execute_batch(if ok { "COMMIT" } else { "ROLLBACK" });
                    }
                    Ok(())
                })?;
                idx.local_rev = idx.local_rev.saturating_add(1);
                op.sync.local_rev = idx.local_rev;
                idx.oplog.push(op);
                trim_oplog(&mut idx.oplog);
                Ok(true)
            }
            Some(p) if p.node == self.me() => {
                // made on an older build while this node was the primary:
                // run it as one of this primary's writes, under its name
                if self.frozen_now(&op.db_id) {
                    tracing::warn!(db = %op.db_id, "D1: a write from an older build came while the primary was moving; dropped");
                    return Ok(false);
                }
                let work = if op.is_exec {
                    Work::Exec(op.statements.iter().map(|s| s.sql.as_str()).collect::<Vec<_>>().join(";\n"))
                } else {
                    Work::Batch(op.statements.iter().map(|s| (s.sql.clone(), s.params.clone())).collect())
                };
                match self.with_conn(&op.db_id, |c| write_work(c, &work)) {
                    Ok(out) if out.wrote => {
                        self.push_primary_op(idx, &op.db_id, op.is_exec, op.statements, out.changes, out.snapshot, Some(op.sync));
                        Ok(true)
                    }
                    Ok(_) => Ok(false),
                    Err(e) => {
                        tracing::warn!(db = %op.db_id, "D1: a write from an older build failed on the primary: {e}");
                        Ok(false)
                    }
                }
            }
            // the primary runs it and sends it back numbered
            Some(_) => Ok(false),
        }
    }

    // ---- Gossip ----

    pub(super) fn merge_payload(&self, payload: D1DeltaPayload, clock: &HlcClock) -> Result<bool, String> {
        let me = self.me();
        let now_ms = unix_ms();
        let mut changed = false;
        let mut adopted_dbs: HashSet<String> = HashSet::new();
        {
            let _w = self.write_lock.lock().unwrap();
            let mut idx = self.index.lock().unwrap().clone();
            let mut dirty = false;
            for mut db in payload.databases {
                if !crate::workers::kv::is_valid_id(&db.id) {
                    continue;
                }
                db.sync.clamp_skew(now_ms);
                clock.observe(db.sync.updated_ms, db.sync.seq);
                if idx.db_tombstones.get(&db.id).is_some_and(|t| !db.sync.wins_over(t)) {
                    continue;
                }
                if idx.databases.get(&db.id).is_none_or(|c| db.sync.wins_over(&c.sync)) {
                    idx.local_rev = idx.local_rev.saturating_add(1);
                    db.sync.local_rev = idx.local_rev;
                    idx.db_tombstones.remove(&db.id);
                    adopted_dbs.insert(db.id.clone());
                    idx.databases.insert(db.id.clone(), db);
                    dirty = true;
                }
            }
            for (id, mut tomb) in payload.db_tombstones {
                if !crate::workers::kv::is_valid_id(&id) {
                    continue;
                }
                tomb.deleted = true;
                tomb.clamp_skew(now_ms);
                clock.observe(tomb.updated_ms, tomb.seq);
                let live = idx.databases.get(&id).map(|x| &x.sync);
                let dead = idx.db_tombstones.get(&id);
                if live.is_none_or(|c| tomb.wins_over(c)) && dead.is_none_or(|c| tomb.wins_over(c)) {
                    idx.local_rev = idx.local_rev.saturating_add(1);
                    tomb.local_rev = idx.local_rev;
                    idx.databases.remove(&id);
                    idx.oplog.retain(|op| op.db_id != id);
                    idx.placements.remove(&id);
                    idx.repl.remove(&id);
                    idx.db_tombstones.insert(id.clone(), tomb);
                    self.pending.lock().unwrap().remove(&id);
                    if let Some(path) = self.db_path(&id) {
                        let _ = std::fs::remove_file(&path);
                        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
                        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
                    } else {
                        self.mem_conns.lock().unwrap().remove(&id);
                    }
                    dirty = true;
                }
            }
            for (id, mut p) in payload.placements {
                if !idx.databases.contains_key(&id) {
                    continue;
                }
                p.sync.clamp_skew(now_ms);
                clock.observe(p.sync.updated_ms, p.sync.seq);
                if idx.placements.get(&id).is_some_and(|c| !p.wins_over(c)) {
                    continue;
                }
                idx.local_rev = idx.local_rev.saturating_add(1);
                p.sync.local_rev = idx.local_rev;
                settle(idx.repl.entry(id.clone()).or_default(), &p, &me);
                idx.placements.insert(id, p);
                dirty = true;
            }
            if dirty {
                self.save_index(&idx)?;
                *self.index.lock().unwrap() = idx;
                changed = true;
            }
        }

        let positions: HashMap<String, (u64, u64)> = payload.positions.into_iter().map(|(id, t, s)| (id, (t, s))).collect();
        for (db_id, b64) in payload.snapshots {
            let (live, placed, has_ops) = {
                let idx = self.index.lock().unwrap();
                (idx.databases.contains_key(&db_id), idx.placements.get(&db_id).cloned(), idx.oplog.iter().any(|op| op.db_id == db_id))
            };
            if !crate::workers::kv::is_valid_id(&db_id) || !live {
                continue;
            }
            match placed {
                None => {
                    // as before primaries
                    if !adopted_dbs.contains(&db_id) && has_ops {
                        continue;
                    }
                    let bytes = B64.decode(&b64).map_err(|e| e.to_string())?;
                    self.restore_sqlite_bytes(&db_id, &bytes)?;
                    changed = true;
                }
                Some(p) if p.node != me => {
                    // only a copy that says how far it is, from the history
                    // of the current primary
                    let Some(&(t, s)) = positions.get(&db_id) else { continue };
                    if t != p.term {
                        continue;
                    }
                    let v = json!({ "term": t, "seq": s, "b64": b64 });
                    if self.install_snapshot(&db_id, &v).is_ok() {
                        changed = true;
                    }
                }
                Some(_) => {}
            }
        }

        let mut by_db: BTreeMap<String, Vec<D1Op>> = BTreeMap::new();
        for mut op in payload.ops {
            if !crate::workers::kv::is_valid_id(&op.db_id) {
                continue;
            }
            op.sync.clamp_skew(now_ms);
            clock.observe(op.sync.updated_ms, op.sync.seq);
            by_db.entry(op.db_id.clone()).or_default().push(op);
        }
        for (db_id, mut ops) in by_db {
            if !self.index.lock().unwrap().databases.contains_key(&db_id) {
                continue;
            }
            ops.sort_by_key(|op| (op.term, op.seq));
            changed |= self.receive_ops(&db_id, ops)?;
        }
        Ok(changed)
    }

    // ---- Copies ----

    /// Replace this copy with one taken by the primary (`{term, seq, b64}`).
    pub fn install_snapshot(&self, db_id: &str, v: &Value) -> Result<(), String> {
        let (Some(term), Some(seq), Some(b64)) = (v["term"].as_u64(), v["seq"].as_u64(), v["b64"].as_str()) else {
            return Err("not a copy of a database".into());
        };
        let bytes = B64.decode(b64).map_err(|e| e.to_string())?;
        self.install(db_id, term, seq, |s| s.restore_unlocked(db_id, &bytes))
    }

    /// The same, from a file, which is gone afterwards.
    pub(super) fn install_copy(&self, db_id: &str, file: &std::path::Path, term: u64, seq: u64) -> Result<(), String> {
        self.install(db_id, term, seq, |s| s.restore_file(db_id, file))
    }

    fn install(&self, db_id: &str, term: u64, seq: u64, restore: impl FnOnce(&Self) -> Result<(), String>) -> Result<(), String> {
        let lock = self.db_lock(db_id);
        let _g = lock.lock().unwrap();
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        if !idx.databases.contains_key(db_id) {
            return Err("no such database".into());
        }
        let Some(p) = idx.placements.get(db_id).cloned() else { return Err("the database has no primary".into()) };
        if p.node == self.me() {
            return Err("this node is the primary".into());
        }
        if term != p.term {
            return Err(format!("a copy of term {term}, while the primary's term is {}", p.term));
        }
        let r = idx.repl.get(db_id).cloned().unwrap_or_default();
        if !r.stale && r.term == term && seq <= r.seq {
            return Err("not newer than this copy".into());
        }
        restore(self)?;
        idx.repl.insert(db_id.to_string(), DbRepl { term, seq, stale: false });
        self.asked.lock().unwrap().remove(db_id);
        self.behind.lock().unwrap().remove(db_id);
        self.drain(&mut idx, db_id)?;
        self.save_index(&idx)?;
        *self.index.lock().unwrap() = idx;
        tracing::info!(db = %db_id, "D1: took a copy from the primary at {term}-{seq}");
        Ok(())
    }

    /// The databases this node needs a copy of, with their primaries.
    pub fn wanted_snapshots(&self) -> Vec<(String, String)> {
        let me = self.me();
        let (placements, repl) = {
            let idx = self.index.lock().unwrap();
            let placed: Vec<(String, Placement)> =
                idx.placements.iter().filter(|(id, _)| idx.databases.contains_key(*id)).map(|(id, p)| (id.clone(), p.clone())).collect();
            (placed, idx.repl.clone())
        };
        let gaps: HashSet<String> = {
            let pending = self.pending.lock().unwrap();
            pending.iter().filter(|(_, pd)| pd.since.elapsed() > GAP_PATIENCE).map(|(id, _)| id.clone()).collect()
        };
        let mut out = Vec::new();
        let mut asked = self.asked.lock().unwrap();
        let mut behind = self.behind.lock().unwrap();
        for (id, p) in placements {
            if p.node.is_empty() || p.node == me {
                continue;
            }
            let r = repl.get(&id).cloned().unwrap_or_default();
            let want = if r.stale || gaps.contains(&id) {
                true
            } else if r.term < p.term {
                let since = *behind.entry(id.clone()).or_insert_with(Instant::now);
                since.elapsed() > BEHIND_PATIENCE
            } else {
                behind.remove(&id);
                false
            };
            // (too large for this node: copies.rs)
            let left_out = self.left_out.lock().unwrap().get(&id).is_some_and(|t| t.elapsed() < copies::TOO_LARGE_FOR);
            if left_out || !want || asked.get(&id).is_some_and(|t| t.elapsed() < ASK_AGAIN) {
                continue;
            }
            asked.insert(id.clone(), Instant::now());
            out.push((id, p.node));
        }
        out
    }

    // ---- Placement ----

    /// The databases that have no primary yet (made by an older build).
    pub fn unplaced(&self) -> Vec<String> {
        if self.read_only.load(Ordering::Relaxed) {
            return Vec::new();
        }
        let idx = self.index.lock().unwrap();
        idx.databases.keys().filter(|id| !idx.placements.contains_key(*id)).cloned().collect()
    }

    /// Give a database made before primaries one (on the leader). The
    /// others take a copy of `node`'s.
    pub fn place(&self, db_id: &str, node: &str) {
        let lock = self.db_lock(db_id);
        let _g = lock.lock().unwrap();
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        if !idx.databases.contains_key(db_id) || idx.placements.contains_key(db_id) {
            return;
        }
        let p = Placement { node: node.to_string(), term: 1, from_seq: 0, resync: true, sync: self.stamp(&mut idx, false) };
        settle(idx.repl.entry(db_id.to_string()).or_default(), &p, &self.me());
        idx.placements.insert(db_id.to_string(), p);
        if self.save_index(&idx).is_ok() {
            *self.index.lock().unwrap() = idx;
            tracing::info!(db = %db_id, "D1: {node} is now the primary of this database");
        }
    }

    /// Move the database's primary to `node`. Without `force`, the
    /// current primary stops writing, `node` catches up with it, and takes
    /// over: nothing is lost, but the primary must be reachable. With
    /// `force` (the primary is gone), `node` takes over as it is, and the
    /// others take a copy of it: writes it did not have yet are lost.
    pub fn move_primary(&self, db_id: &str, node: &str, force: bool) -> Result<Placement, String> {
        let node = node.trim().to_ascii_lowercase();
        if node.is_empty() {
            return Err("name the node".into());
        }
        let p = self.placement(db_id).ok_or("the database has no primary yet; one is given to it shortly after every node runs this build")?;
        if p.node == node && !force {
            return Ok(p);
        }
        let me = self.me();
        let (target, req) = if force {
            (node.clone(), json!({ "store": "d1", "op": "takeover", "db_id": db_id, "force": true }))
        } else {
            (p.node.clone(), json!({ "store": "d1", "op": "move", "db_id": db_id, "node": node }))
        };
        let placed = if target == me {
            if force {
                self.take_over(db_id, None)?
            } else {
                self.hand_over(db_id, &node)?
            }
        } else {
            let fwd = self.forward.get().ok_or("no way to reach the other nodes")?;
            let v = fwd.call(&target, req).map_err(|e| e.to_string())?;
            serde_json::from_value::<Placement>(v["placement"].clone()).map_err(|e| e.to_string())?
        };
        self.adopt_placement(db_id, placed.clone());
        Ok(placed)
    }

    /// Wait until another node holds the write just made here (see
    /// crate::sync::Durability).
    fn durable(&self) -> Result<(), String> {
        match self.forward.get() {
            Some(fwd) => fwd.replicated().map_err(|e| format!("D1_ERROR: the write was made but is not on another node yet: {e}")),
            None => Ok(()),
        }
    }

    /// The placed databases with their primaries.
    pub fn primaries(&self) -> Vec<(String, String)> {
        let idx = self.index.lock().unwrap();
        idx.placements.iter().filter(|(id, _)| idx.databases.contains_key(*id)).map(|(id, p)| (id.clone(), p.node.clone())).collect()
    }

    /// On the leader, the primary `gone` having been silent for long (see
    /// crate::sync::storage::spawn): the copy furthest along among the
    /// nodes online, this one included, becomes the primary, and the
    /// copies as far along carry on from it. A write is answered only once
    /// another node holds it (crate::sync::Durability), so the furthest
    /// copy holds every write that was answered.
    pub fn fail_over(&self, db_id: &str, gone: &str) -> Result<Placement, String> {
        let fwd = self.forward.get().ok_or("no way to reach the other nodes")?.clone();
        let me = self.me();
        let mut best: Option<((u64, u64), String)> = None;
        let mut consider = |node: String, v: &Value| {
            if !v["has"].as_bool().unwrap_or(false) || v["stale"].as_bool().unwrap_or(true) {
                return;
            }
            let at = (v["term"].as_u64().unwrap_or(0), v["seq"].as_u64().unwrap_or(0));
            // furthest along; among equals this node (nothing to send), then the lowest name
            let better = match &best {
                None => true,
                Some((b, n)) => at > *b || (at == *b && *n != me && (node == me || node < *n)),
            };
            if better {
                best = Some((at, node));
            }
        };
        if !self.read_only.load(Ordering::Relaxed) {
            let here = self.serve(&json!({ "op": "position", "db_id": db_id })).map_err(|e| e.to_string())?;
            consider(me.clone(), &here);
        }
        for node in fwd.online() {
            if node == me || node == gone {
                continue;
            }
            match fwd.call(&node, json!({ "store": "d1", "op": "position", "db_id": db_id })) {
                Ok(v) => consider(node, &v),
                Err(e) => tracing::debug!(db = %db_id, "D1: where {node}'s copy is: {e}"),
            }
        }
        let (_, node) = best.ok_or("no node online holds an up-to-date copy")?;
        let placed = if node == me {
            self.take_over_as(db_id, None, true)?
        } else {
            let v = fwd
                .call(&node, json!({ "store": "d1", "op": "takeover", "db_id": db_id, "force": true, "keep": true }))
                .map_err(|e| e.to_string())?;
            serde_json::from_value::<Placement>(v["placement"].clone()).map_err(|e| e.to_string())?
        };
        self.adopt_placement(db_id, placed.clone());
        Ok(placed)
    }

    fn adopt_placement(&self, db_id: &str, p: Placement) {
        let payload = D1DeltaPayload { placements: vec![(db_id.to_string(), p)], ..Default::default() };
        let clock = self.clock.clone();
        if let Err(e) = self.merge_payload(payload, &clock) {
            tracing::warn!(db = %db_id, "D1: {e}");
        }
    }

    /// On the primary: stop writing, and have `node` take over from here.
    fn hand_over(&self, db_id: &str, node: &str) -> Result<Placement, String> {
        let fwd = self.forward.get().ok_or("no way to reach the other nodes")?.clone();
        // frozen for as long as the other node may take (it may first fetch
        // a whole copy, longer than FREEZE): a write made here after the
        // position below is read would be lost on the new primary
        self.frozen.lock().unwrap().insert(db_id.to_string(), Instant::now() + HAND_OVER_LIMIT);
        // the write under way, if any, ends before the position is read
        let (term, seq) = {
            let lock = self.db_lock(db_id);
            let _g = lock.lock().unwrap();
            self.position(db_id)
        };
        let answer = fwd.call(node, json!({ "store": "d1", "op": "takeover", "db_id": db_id, "term": term, "seq": seq, "from": self.me() }));
        let unsure = matches!(answer, Err(Fwd::Unreachable(_)));
        let res = answer
            .map_err(|e| e.to_string())
            .and_then(|v| serde_json::from_value::<Placement>(v["placement"].clone()).map_err(|e| e.to_string()));
        if let Ok(p) = &res {
            self.adopt_placement(db_id, p.clone());
        }
        if unsure {
            // no answer (timed out, cut off): the other node may have taken
            // over all the same, so stay frozen a while longer for its new
            // placement to arrive before writing here again
            self.frozen.lock().unwrap().insert(db_id.to_string(), Instant::now() + FREEZE);
        } else {
            self.frozen.lock().unwrap().remove(db_id);
        }
        res
    }

    /// Become the primary. `from`: the primary handing over, and how far
    /// it is (this node catches up first); `None`: a forced move.
    fn take_over(&self, db_id: &str, from: Option<(u64, u64, String)>) -> Result<Placement, String> {
        self.take_over_as(db_id, from, false)
    }

    /// `keep`: a forced takeover by the copy that is furthest along (see
    /// `fail_over`): the copies at the same position carry on from it
    /// instead of all taking a fresh copy.
    fn take_over_as(&self, db_id: &str, from: Option<(u64, u64, String)>, keep: bool) -> Result<Placement, String> {
        if self.read_only.load(Ordering::Relaxed) {
            return Err("an accelerate node can't be a primary".into());
        }
        if let Some((term, seq, from)) = &from {
            let (t, s) = self.position(db_id);
            let stale = self.index.lock().unwrap().repl.get(db_id).is_some_and(|r| r.stale);
            if (t, s) != (*term, *seq) || stale {
                let fwd = self.forward.get().ok_or("no way to reach the other nodes")?;
                self.take_copy(fwd.as_ref(), from, db_id)?;
            }
            if self.position(db_id) != (*term, *seq) {
                return Err("could not catch up with the primary".into());
            }
        }
        let lock = self.db_lock(db_id);
        let _g = lock.lock().unwrap();
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        let cur = idx.placements.get(db_id).cloned().ok_or("the database has no primary yet")?;
        let r = idx.repl.get(db_id).cloned().unwrap_or_default();
        let p = Placement {
            node: self.me(),
            term: cur.term.max(r.term) + 1,
            from_seq: r.seq,
            resync: from.is_none() && !(keep && !r.stale),
            sync: self.stamp(&mut idx, false),
        };
        idx.repl.insert(db_id.to_string(), DbRepl { term: p.term, seq: r.seq, stale: false });
        idx.placements.insert(db_id.to_string(), p.clone());
        self.pending.lock().unwrap().remove(db_id);
        self.save_index(&idx)?;
        *self.index.lock().unwrap() = idx;
        tracing::info!(db = %db_id, "D1: this node is now the database's primary (term {})", p.term);
        Ok(p)
    }

    // ---- Requests from other nodes ----

    pub fn serve(&self, req: &Value) -> Result<Value, Fwd> {
        let me = self.me();
        let db_id = req["db_id"].as_str().unwrap_or_default();
        let to_primary = |p: Option<Placement>| -> Result<Option<Value>, Fwd> {
            match p {
                Some(p) if p.node == me => Ok(None),
                Some(p) => {
                    let fwd = self.forward.get().ok_or_else(|| Fwd::Unreachable("no way to reach the other nodes".into()))?;
                    storage::pass_on(fwd.as_ref(), &p.node, req).map(Some)
                }
                None => Err(Fwd::Refused("the database has no primary".into())),
            }
        };
        let op = req["op"].as_str().unwrap_or_default();
        // asked of one node in particular: not answered by another on its way
        if matches!(op, "position" | "takeover") && req["for_node"].as_str().is_some_and(|to| !to.is_empty() && to != me) {
            return Err(Fwd::Unreachable(format!("asked of {}, not of {me}", req["for_node"].as_str().unwrap_or_default())));
        }
        match op {
            "run" => {
                if let Some(v) = to_primary(self.placement(db_id))? {
                    return Ok(v);
                }
                let work: Work = serde_json::from_value(req["work"].clone()).map_err(|e| refused(e.to_string()))?;
                let (value, op, (t, s)) = self.primary_run(db_id, &work).map_err(refused)?;
                if op.is_some() {
                    self.durable().map_err(refused)?;
                }
                Ok(json!({ "value": value, "op": op, "bm": bookmark(t, s), "node": me }))
            }
            // how far this copy is, for the leader choosing a new primary
            // when the old one is gone (see `fail_over`)
            "position" => {
                let idx = self.index.lock().unwrap();
                let r = idx.repl.get(db_id).cloned().unwrap_or_default();
                Ok(json!({ "term": r.term, "seq": r.seq, "stale": r.stale, "has": idx.databases.contains_key(db_id) }))
            }
            "snapshot" => {
                if let Some(v) = to_primary(self.placement(db_id))? {
                    return Ok(v);
                }
                self.serve_copy(db_id, req).map_err(refused)
            }
            "move" => {
                if let Some(v) = to_primary(self.placement(db_id))? {
                    return Ok(v);
                }
                let node = req["node"].as_str().unwrap_or_default();
                self.hand_over(db_id, node).map(|p| json!({ "placement": p })).map_err(refused)
            }
            "takeover" => {
                let from = match (req["term"].as_u64(), req["seq"].as_u64(), req["from"].as_str()) {
                    (Some(t), Some(s), Some(f)) if !req["force"].as_bool().unwrap_or(false) => Some((t, s, f.to_string())),
                    _ if req["force"].as_bool().unwrap_or(false) => None,
                    _ => return Err(refused("a takeover names the primary handing over".into())),
                };
                let keep = from.is_none() && req["keep"].as_bool().unwrap_or(false);
                self.take_over_as(db_id, from, keep).map(|p| json!({ "placement": p })).map_err(refused)
            }
            "create_db" => {
                let name = req["name"].as_str().unwrap_or_default();
                let primary = req["primary"].as_str().filter(|p| !p.is_empty()).unwrap_or(&me).to_string();
                // the account it is made for, held to its quota here
                let owner = req["owner"].as_str().filter(|o| !o.is_empty()).map(str::to_string);
                let (db, p) = self.create_here(name, owner, &primary).map_err(refused)?;
                let id = db.id.clone();
                Ok(json!({ "database": db.clone(), "delta": { "databases": [db], "placements": [[id, p]] } }))
            }
            "delete_db" => {
                let tomb = self.delete_here(db_id).map_err(refused)?;
                Ok(json!({ "delta": { "db_tombstones": [[db_id, tomb]] } }))
            }
            other => Err(refused(format!("unknown D1 request '{other}'"))),
        }
    }
}

/// The write `(term, seq)` is the one a copy at `r` applies next.
fn next_in_line(p: &Placement, r: &DbRepl, term: u64, seq: u64) -> bool {
    if r.stale {
        return false;
    }
    if term == r.term {
        return seq == r.seq + 1;
    }
    // the first write of the current term, from where it began
    term == p.term && term > r.term && !p.resync && r.seq == p.from_seq && seq == p.from_seq + 1
}

/// How far a copy is, once it learns of placement `p`.
fn settle(r: &mut DbRepl, p: &Placement, me: &str) {
    if r.term >= p.term {
        return;
    }
    if p.node == me {
        // this node made the placement (or was named by the leader): its
        // copy is the database
        *r = DbRepl { term: p.term, seq: r.seq.max(p.from_seq), stale: false };
    } else if !p.resync && r.seq == p.from_seq {
        // carries on where the term began
        *r = DbRepl { term: p.term, seq: p.from_seq, stale: r.stale };
    } else if p.resync || r.seq > p.from_seq {
        r.stale = true;
    }
}

#[cfg(test)]
#[path = "repl_tests.rs"]
mod tests;
