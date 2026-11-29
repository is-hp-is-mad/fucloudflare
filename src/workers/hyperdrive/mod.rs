//! Hyperdrive: a Worker binding to a PostgreSQL database, with the
//! connections pooled on each edge node.
//!
//! A [`HyperdriveConfig`] is an account-level object in Cloudflare's shape
//! (`/accounts/{id}/hyperdrive/configs`: `name`, `origin {scheme, host,
//! port, database, user, password}`, `caching`, `mtls.sslmode`,
//! `origin_connection_limit`). Only administrators see or change one: it
//! names a database and holds its password. The password is kept with the
//! config and replicated to every node (any node may run the Worker), like
//! the DKIM key; the API never answers it, `Debug` output never shows it,
//! and the administrators' backup carries it.
//!
//! A Worker bound to a config (`hyperdrive_bindings` in its settings) gets
//! `env.<NAME>` with Cloudflare's fields (`connectionString`, `host`,
//! `port`, `user`, `password`, `database`). On Cloudflare those point a
//! database driver at Hyperdrive over a TCP socket (`connect()`); Workers
//! here have no sockets, so those fields only describe the binding (the
//! host is `<id>.hyperdrive.local`, the password a placeholder that opens
//! nothing) and the queries go through `env.<NAME>.query(sql, params)`,
//! which runs one statement on a pooled connection of the node and
//! returns node-postgres's result shape.
//!
//! The pieces: `wire` (the protocol's bytes), `scram` (the password
//! exchanges), `conn` (one connection), `pool` (the node's pools).
//!
//! Not done: query caching (a statement cannot be told read-only and
//! deterministic from its text: `SELECT nextval(...)` writes, `SELECT now()`
//! changes), so `caching` is kept and shown but every query reaches the
//! database; MySQL; transactions across queries (each query may get
//! another connection, and a connection left inside a transaction is
//! closed, not reused); `COPY`; client certificates (`mtls` takes only
//! `sslmode`).

pub mod conn;
pub mod pool;
pub mod scram;
pub mod wire;

use crate::store::{Store, StoreError};
use crate::sync::SyncMeta;
use conn::{Error, QueryResult, SslMode, Target};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::sync::Arc;
use std::time::Duration;

/// Configs in the account (Cloudflare's limit).
pub const MAX_CONFIGS: usize = 25;
/// Connections per config and node when the config names no limit.
pub const DEFAULT_CONNECTIONS: u32 = 5;
/// The most connections a config may have per node.
pub const MAX_CONNECTIONS: u32 = 20;
/// Characters in a config's name.
const MAX_NAME: usize = 64;
/// PostgreSQL's identifier length (`NAMEDATALEN - 1`), for user and database.
const MAX_IDENT: usize = 63;
const MAX_PASSWORD: usize = 1024;
/// Cloudflare's bounds on the caching times, in seconds.
const MAX_CACHE_SECS: u64 = 3600;
/// What a binding's `password` field holds: not the database's, which
/// never reaches a Worker.
pub const PLACEHOLDER_PASSWORD: &str = "fucf-hyperdrive-placeholder";

fn invalid<T>(msg: impl Into<String>) -> Result<T, StoreError> {
    Err(StoreError::Invalid(msg.into()))
}

fn postgresql() -> String {
    "postgresql".into()
}

fn require() -> String {
    "require".into()
}

fn default_port() -> u16 {
    5432
}

/// Where the database is and how to log in.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
    /// `postgres` or `postgresql`, as the config was given.
    #[serde(default = "postgresql")]
    pub scheme: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub database: String,
    #[serde(default)]
    pub user: String,
    /// The database password. Never answered by the API, never logged.
    #[serde(default)]
    pub password: String,
}

/// Written out by hand so that the password never lands in a log line.
impl std::fmt::Debug for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Origin")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Cloudflare's query caching settings: kept and shown, not acted on (see
/// the module notes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caching {
    #[serde(default)]
    pub disabled: bool,
    #[serde(default = "Caching::default_max_age")]
    pub max_age: u64,
    #[serde(default = "Caching::default_swr")]
    pub stale_while_revalidate: u64,
}

impl Caching {
    fn default_max_age() -> u64 {
        60
    }

    fn default_swr() -> u64 {
        15
    }
}

impl Default for Caching {
    fn default() -> Self {
        Caching { disabled: false, max_age: Caching::default_max_age(), stale_while_revalidate: Caching::default_swr() }
    }
}

/// A database a Worker can be bound to. A global object, replicated with
/// the configuration.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct HyperdriveConfig {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub origin: Origin,
    #[serde(default)]
    pub caching: Caching,
    /// `require` (TLS, certificate not checked), `verify-full`, or
    /// `disable` (private addresses only). Cloudflare's `mtls.sslmode`.
    #[serde(default = "require")]
    pub sslmode: String,
    /// Connections per node; unset is [`DEFAULT_CONNECTIONS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_connection_limit: Option<u32>,
    #[serde(default)]
    pub created_on: String,
    #[serde(default)]
    pub modified_on: String,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

/// Written out by hand (by way of [`Origin`]'s) so that the password never
/// lands in a log line.
impl std::fmt::Debug for HyperdriveConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HyperdriveConfig")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("origin", &self.origin)
            .field("caching", &self.caching)
            .field("sslmode", &self.sslmode)
            .field("origin_connection_limit", &self.origin_connection_limit)
            .finish()
    }
}

/// Is `host` a name or an address a config may point at? An address is
/// checked as a connection would check it; a name is checked again, once
/// resolved, at every connection. Lowercased, brackets of an IPv6 address
/// removed.
fn check_host(host: &str, allow_private: bool) -> Result<String, StoreError> {
    let host = host.trim().to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return invalid("origin.host must be a host name or an address (at most 253 characters)");
    }
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(&host);
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        conn::check_address(ip, allow_private, SslMode::Require).map_err(|e| StoreError::Invalid(format!("origin.host: {e}")))?;
        return Ok(ip.to_string());
    }
    let label_ok = |l: &str| {
        !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    };
    if !host.split('.').all(label_ok) {
        return invalid("origin.host must be a host name (letters, digits, '-' and '_' between dots) or an address, with no scheme, port or path");
    }
    if (host == "localhost" || host.ends_with(".localhost")) && !allow_private {
        return invalid("origin.host: localhost is a loopback address, and this node does not allow those (--hyperdrive-private-origins)");
    }
    Ok(host)
}

/// A user or database name: 1 to 63 bytes, no NUL or other control character.
fn check_ident(key: &str, value: &Value) -> Result<String, StoreError> {
    let Some(text) = value.as_str() else { return invalid(format!("origin.{key} must be a string")) };
    if text.is_empty() || text.len() > MAX_IDENT || text.chars().any(char::is_control) {
        return invalid(format!("origin.{key} must be 1 to {MAX_IDENT} bytes, with no control characters"));
    }
    Ok(text.to_string())
}

/// The `origin` of a request. The password may be left out of a change
/// that keeps host, port and scheme; a change of where the config points
/// needs it again, so a stored password never goes to a new server.
fn origin(value: &Value, old: Option<&Origin>, allow_private: bool) -> Result<Origin, StoreError> {
    let Value::Object(o) = value else { return invalid("origin must be an object") };
    let mut out = Origin { scheme: postgresql(), port: default_port(), ..Default::default() };
    let mut password = None;
    for (key, v) in o {
        match key.as_str() {
            "scheme" => match v.as_str() {
                Some(s @ ("postgres" | "postgresql")) => out.scheme = s.to_string(),
                Some("mysql") => return invalid("origin.scheme: only PostgreSQL is supported (postgres or postgresql)"),
                _ => return invalid("origin.scheme must be postgres or postgresql"),
            },
            "host" => out.host = check_host(v.as_str().ok_or_else(|| StoreError::Invalid("origin.host must be a string".into()))?, allow_private)?,
            "port" => out.port = v.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|&p| p > 0).ok_or_else(|| StoreError::Invalid("origin.port must be a number from 1 to 65535".into()))?,
            "database" => out.database = check_ident("database", v)?,
            "user" => out.user = check_ident("user", v)?,
            "password" => {
                let Some(text) = v.as_str() else { return invalid("origin.password must be a string") };
                // (no part of the password goes into the message)
                if text.is_empty() || text.len() > MAX_PASSWORD || text.contains('\0') {
                    return invalid(format!("origin.password must be 1 to {MAX_PASSWORD} bytes, with no NUL"));
                }
                password = Some(text.to_string());
            }
            "access_client_id" | "access_client_secret" => return invalid("origins behind Cloudflare Access (a Tunnel) are not supported: give the database's own host and port"),
            other => return invalid(format!("unknown field 'origin.{other}'")),
        }
    }
    for (name, missing) in [("host", out.host.is_empty()), ("database", out.database.is_empty()), ("user", out.user.is_empty())] {
        if missing {
            return invalid(format!("origin.{name} is required"));
        }
    }
    out.password = match (password, old) {
        (Some(p), _) => p,
        (None, Some(old)) if old.host == out.host && old.port == out.port && old.scheme == out.scheme => old.password.clone(),
        (None, Some(_)) => return invalid("origin.password is required again when the host, port or scheme changes"),
        (None, None) => return invalid("origin.password is required"),
    };
    Ok(out)
}

fn caching(value: &Value) -> Result<Caching, StoreError> {
    let Value::Object(o) = value else { return invalid("caching must be an object") };
    let mut out = Caching::default();
    let secs = |key: &str, v: &Value| v.as_u64().filter(|&s| s <= MAX_CACHE_SECS).ok_or_else(|| StoreError::Invalid(format!("caching.{key} must be a number of seconds from 0 to {MAX_CACHE_SECS}")));
    for (key, v) in o {
        match key.as_str() {
            "disabled" => out.disabled = v.as_bool().ok_or_else(|| StoreError::Invalid("caching.disabled must be true or false".into()))?,
            "max_age" => out.max_age = secs(key, v)?,
            "stale_while_revalidate" => out.stale_while_revalidate = secs(key, v)?,
            other => return invalid(format!("unknown field 'caching.{other}'")),
        }
    }
    Ok(out)
}

fn sslmode(value: &Value) -> Result<String, StoreError> {
    let o = match value {
        Value::Null => return Ok(require()),
        Value::Object(o) => o,
        _ => return invalid("mtls must be an object"),
    };
    let mut mode = require();
    for (key, v) in o {
        match key.as_str() {
            "sslmode" => match v.as_str().and_then(SslMode::parse) {
                Some(m) => mode = m.as_str().to_string(),
                None if v.as_str() == Some("verify-ca") => return invalid("mtls.sslmode: verify-ca is not supported (use verify-full, which also checks the name)"),
                None => return invalid("mtls.sslmode must be require, verify-full or disable"),
            },
            "ca_certificate_id" | "mtls_certificate_id" => return invalid(format!("mtls.{key}: certificates of your own are not supported (verify-full checks against the public roots)")),
            other => return invalid(format!("unknown field 'mtls.{other}'")),
        }
    }
    Ok(mode)
}

impl HyperdriveConfig {
    /// The config as the API shows it: never the password, no replication data.
    pub fn public(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "origin": {
                "scheme": self.origin.scheme,
                "host": self.origin.host,
                "port": self.origin.port,
                "database": self.origin.database,
                "user": self.origin.user,
            },
            "caching": self.caching,
            "mtls": { "sslmode": self.sslmode },
            "origin_connection_limit": self.connection_limit(),
            "created_on": self.created_on,
            "modified_on": self.modified_on,
        })
    }

    /// Connections per node.
    pub fn connection_limit(&self) -> u32 {
        self.origin_connection_limit.unwrap_or(DEFAULT_CONNECTIONS).clamp(1, MAX_CONNECTIONS)
    }

    /// A new config (`old` none), or a change of `old`: `replace` (PUT)
    /// needs `name` and `origin` and resets what it leaves out; otherwise
    /// (PATCH) what is left out stays. `allow_private`: whether this node
    /// lets origins be loopback or private addresses.
    pub fn build(old: Option<&HyperdriveConfig>, body: Value, replace: bool, count: usize, allow_private: bool) -> Result<HyperdriveConfig, StoreError> {
        let Value::Object(body) = body else { return invalid("request body must be a JSON object") };
        let mut c = match old {
            None if count >= MAX_CONFIGS => return invalid(format!("at most {MAX_CONFIGS} Hyperdrive configs")),
            None => HyperdriveConfig { sslmode: require(), ..Default::default() },
            Some(old) if replace => HyperdriveConfig { id: old.id.clone(), sslmode: require(), origin: old.origin.clone(), ..Default::default() },
            Some(old) => old.clone(),
        };
        if (old.is_none() || replace) && !(body.contains_key("name") && body.contains_key("origin")) {
            return invalid("name and origin are required");
        }
        for (key, value) in &body {
            match key.as_str() {
                "name" => {
                    let name = value.as_str().map(str::trim).unwrap_or_default();
                    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
                        return invalid(format!("name must be 1 to {MAX_NAME} characters, with no control characters"));
                    }
                    c.name = name.to_string();
                }
                "origin" => c.origin = origin(value, old.map(|o| &o.origin), allow_private)?,
                "caching" => c.caching = caching(value)?,
                "mtls" => c.sslmode = sslmode(value)?,
                "origin_connection_limit" => {
                    c.origin_connection_limit = match value {
                        Value::Null => None,
                        v => Some(v.as_u64().and_then(|n| u32::try_from(n).ok()).filter(|n| (1..=MAX_CONNECTIONS).contains(n)).ok_or_else(|| {
                            StoreError::Invalid(format!("origin_connection_limit must be a number from 1 to {MAX_CONNECTIONS} (connections per node)"))
                        })?),
                    }
                }
                // the server's own fields, sent back as they were shown
                "id" => match old {
                    Some(old) if value.as_str() == Some(old.id.as_str()) => {}
                    Some(_) => return invalid("id cannot be changed"),
                    None => return invalid("id is made by the server"),
                },
                "created_on" | "modified_on" => {}
                other => return invalid(format!("unknown field '{other}'")),
            }
        }
        // plaintext to an address that is plainly public would cross the internet
        if c.sslmode == "disable" {
            if let Ok(ip) = c.origin.host.parse::<std::net::IpAddr>() {
                conn::check_address(ip, true, SslMode::Disable).map_err(|e| StoreError::Invalid(format!("mtls.sslmode: {e}")))?;
            }
        }
        Ok(c)
    }

    /// Where a connection of this config goes.
    pub fn target(&self, allow_private: bool, connect_timeout: Duration) -> Target {
        Target {
            host: self.origin.host.clone(),
            port: self.origin.port,
            user: self.origin.user.clone(),
            database: self.origin.database.clone(),
            password: self.origin.password.clone(),
            sslmode: SslMode::parse(&self.sslmode).unwrap_or(SslMode::Require),
            allow_private,
            connect_timeout,
        }
    }

    /// A digest of everything a pool's connections depend on, so a pool
    /// made for an older version of the config is not used.
    pub fn fingerprint(&self) -> String {
        let o = &self.origin;
        let text = json!([o.host, o.port, o.database, o.user, o.password, self.sslmode, self.connection_limit()]).to_string();
        crate::release::sha256_hex(text.as_bytes())
    }
}

// --------------------------------------------------------------- API ----
// (routes in api.rs; only administrators reach them, see `permitted`)

/// `GET /hyperdrive/configs`.
pub fn list(store: &Store) -> Value {
    Value::Array(store.list_hyperdrive_configs().iter().map(HyperdriveConfig::public).collect())
}

/// `GET /hyperdrive/configs/{id}`, with how this node's pool for it stands.
pub fn get(store: &Store, pools: &pool::Pools, id: &str) -> Result<Value, StoreError> {
    let c = store.get_hyperdrive_config(id).ok_or(StoreError::NotFound)?;
    let mut v = c.public();
    if let Some((size, busy, idle)) = pools.usage(id) {
        v["pool"] = json!({ "size": size, "in_use": busy, "idle": idle });
    }
    Ok(v)
}

/// `POST`, `PUT` and `PATCH`.
pub async fn save(store: &Store, pools: &pool::Pools, id: Option<&str>, body: Value, replace: bool) -> Result<Value, StoreError> {
    Ok(store.save_hyperdrive_config_async(id, body, replace, pools.allow_private()).await?.public())
}

/// `DELETE /hyperdrive/configs/{id}`.
pub async fn delete(store: &Store, id: &str) -> Result<Value, StoreError> {
    store.delete_hyperdrive_config_async(id).await?;
    Ok(json!({ "id": id }))
}

/// Check a Worker's `hyperdrive_bindings` before they are kept: names a
/// script can use as a property, each config existing, no name shared with
/// the Worker's other bindings.
pub fn check_bindings(store: &Store, bindings: &std::collections::BTreeMap<String, String>, others: &[&str]) -> Result<(), String> {
    if bindings.len() > MAX_CONFIGS {
        return Err(format!("at most {MAX_CONFIGS} Hyperdrive bindings"));
    }
    for (name, id) in bindings {
        let ident = name.len() <= 64
            && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
        if !ident {
            return Err(format!("Hyperdrive binding '{name}': a name is a JavaScript identifier of at most 64 characters"));
        }
        if others.contains(&name.as_str()) {
            return Err(format!("Hyperdrive binding '{name}': the Worker already has a binding of that name"));
        }
        if store.get_hyperdrive_config(id).is_none() {
            return Err(format!("Hyperdrive binding '{name}': no Hyperdrive config '{id}'"));
        }
    }
    Ok(())
}

// ----------------------------------------------------------- binding ----

/// What `env.<NAME>` is built from (see the prelude's
/// `makeHyperdriveBinding`). A config that no longer exists still gives
/// the binding, whose queries then fail.
pub fn binding_env(id: &str, config: Option<&HyperdriveConfig>) -> Value {
    use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
    let host = format!("{id}.hyperdrive.local");
    let (user, database) = config.map(|c| (c.origin.user.clone(), c.origin.database.clone())).unwrap_or_default();
    let connection_string = format!(
        "postgresql://{}:{PLACEHOLDER_PASSWORD}@{host}:5432/{}?sslmode=disable",
        utf8_percent_encode(&user, NON_ALPHANUMERIC),
        utf8_percent_encode(&database, NON_ALPHANUMERIC)
    );
    json!({
        "id": id,
        "host": host,
        "port": 5432,
        "user": user,
        "password": PLACEHOLDER_PASSWORD,
        "database": database,
        "connectionString": connection_string,
    })
}

/// A Worker's `query(sql, params)`, as the prelude sends it: parameters
/// already in PostgreSQL's text form, `null` for NULL.
#[derive(Deserialize)]
pub struct QueryCall {
    pub id: String,
    pub sql: String,
    #[serde(default)]
    pub params: Vec<Option<String>>,
}

fn result_json(r: &QueryResult) -> Value {
    json!({
        "command": r.command,
        "rowCount": r.row_count,
        "fields": r.fields.iter().map(|f| json!({ "name": f.name, "dataTypeID": f.type_oid })).collect::<Vec<_>>(),
        "rows": r.rows,
    })
}

fn error_json(e: &Error) -> Value {
    let mut err = Map::new();
    err.insert("message".into(), json!(e.to_string()));
    if let Error::Server(pg) = e {
        err.insert("code".into(), json!(pg.code));
        err.insert("severity".into(), json!(pg.severity));
        for (k, v) in [("detail", &pg.detail), ("hint", &pg.hint), ("position", &pg.position)] {
            if let Some(v) = v {
                err.insert(k.into(), json!(v));
            }
        }
    }
    json!({ "error": err })
}

/// Run a Worker's query and give the prelude its answer: the result, or
/// `{"error": {...}}` (the database's own errors with their SQLSTATE
/// `code`), which the prelude turns into a rejected promise.
pub async fn run_query(store: &Store, pools: &Arc<pool::Pools>, call: &QueryCall) -> Value {
    let Some(config) = store.get_hyperdrive_config(&call.id) else {
        return error_json(&Error::Invalid(format!("the Hyperdrive config '{}' no longer exists", call.id)));
    };
    match pools.query(&config, &call.sql, &call.params).await {
        Ok(r) => result_json(&r),
        Err(e) => {
            // the database's own errors are the Worker's business (and may
            // quote its data); failures to reach it are the operator's
            if !matches!(e, Error::Server(_)) {
                tracing::warn!(hyperdrive = %config.name, "query not run: {e}");
            }
            error_json(&e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> Value {
        json!({
            "name": "shop-db",
            "origin": { "scheme": "postgres", "host": "DB.Example.com", "port": 6543, "database": "shop", "user": "app", "password": "test-only-password" },
        })
    }

    fn built() -> HyperdriveConfig {
        let mut c = HyperdriveConfig::build(None, body(), false, 0, false).unwrap();
        c.id = "0123456789abcdef0123456789abcdef".into();
        c
    }

    #[test]
    fn a_config_takes_cloudflares_shape_with_its_defaults() {
        let c = built();
        assert_eq!((c.origin.host.as_str(), c.origin.port, c.origin.scheme.as_str()), ("db.example.com", 6543, "postgres"));
        assert_eq!(c.caching, Caching { disabled: false, max_age: 60, stale_while_revalidate: 15 });
        assert_eq!((c.sslmode.as_str(), c.connection_limit()), ("require", DEFAULT_CONNECTIONS));
        let mut b = body();
        b["origin"].as_object_mut().unwrap().remove("port");
        b["origin"].as_object_mut().unwrap().remove("scheme");
        b["caching"] = json!({ "disabled": true, "max_age": 0 });
        b["mtls"] = json!({ "sslmode": "verify-full" });
        b["origin_connection_limit"] = json!(10);
        let c = HyperdriveConfig::build(None, b, false, 0, false).unwrap();
        assert_eq!((c.origin.port, c.origin.scheme.as_str(), c.caching.disabled, c.caching.max_age, c.caching.stale_while_revalidate), (5432, "postgresql", true, 0, 15));
        assert_eq!((c.sslmode.as_str(), c.connection_limit()), ("verify-full", 10));
    }

    #[test]
    fn the_password_is_in_no_answer_and_no_debug_output() {
        let c = built();
        let shown = c.public().to_string();
        assert!(!shown.contains("test-only-password"));
        assert!(!shown.contains("password"));
        assert!(!format!("{c:?}").contains("test-only-password"));
        assert!(format!("{c:?}").contains("<redacted>"));
        // the stored form (replication, backup) keeps it
        assert!(serde_json::to_string(&c).unwrap().contains("test-only-password"));
        let env = binding_env(&c.id, Some(&c)).to_string();
        assert!(!env.contains("test-only-password"));
        assert!(env.contains(PLACEHOLDER_PASSWORD));
    }

    #[test]
    fn malformed_configs_are_refused_without_echoing_the_password() {
        let cases: Vec<(Value, &str)> = vec![
            (json!([]), "JSON object"),
            (json!({ "name": "x" }), "required"),
            (json!({ "origin": body()["origin"] }), "required"),
            (json!({ "name": "", "origin": body()["origin"] }), "name"),
            (json!({ "name": "x".repeat(65), "origin": body()["origin"] }), "name"),
            (json!({ "name": "a\nb", "origin": body()["origin"] }), "name"),
            (json!({ "name": "x", "origin": "postgres://db.example.com" }), "object"),
            (json!({ "name": "x", "origin": { "host": "db.example.com", "database": "d", "user": "u" } }), "password is required"),
            (json!({ "name": "x", "origin": { "host": "db.example.com", "database": "d", "password": "p" } }), "user is required"),
            (json!({ "name": "x", "origin": { "host": "db.example.com", "user": "u", "password": "p" } }), "database is required"),
            (json!({ "name": "x", "origin": { "database": "d", "user": "u", "password": "p" } }), "host is required"),
            (json!({ "name": "x", "origin": { "scheme": "mysql", "host": "db.example.com", "database": "d", "user": "u", "password": "p" } }), "PostgreSQL"),
            (json!({ "name": "x", "origin": { "host": "db.example.com:5432", "database": "d", "user": "u", "password": "p" } }), "host"),
            (json!({ "name": "x", "origin": { "host": "postgres://db.example.com", "database": "d", "user": "u", "password": "p" } }), "host"),
            (json!({ "name": "x", "origin": { "host": "db.example.com", "port": 0, "database": "d", "user": "u", "password": "p" } }), "port"),
            (json!({ "name": "x", "origin": { "host": "db.example.com", "port": 70000, "database": "d", "user": "u", "password": "p" } }), "port"),
            (json!({ "name": "x", "origin": { "host": "db.example.com", "port": "5432", "database": "d", "user": "u", "password": "p" } }), "port"),
            (json!({ "name": "x", "origin": { "host": "db.example.com", "database": "d".repeat(64), "user": "u", "password": "p" } }), "database"),
            (json!({ "name": "x", "origin": { "host": "db.example.com", "database": "d", "user": "u\u{0}", "password": "p" } }), "user"),
            (json!({ "name": "x", "origin": { "host": "db.example.com", "database": "d", "user": "u", "password": "" } }), "password"),
            (json!({ "name": "x", "origin": { "host": "db.example.com", "database": "d", "user": "u", "password": "secret-a\u{0}b" } }), "password"),
            (json!({ "name": "x", "origin": { "host": "db.example.com", "database": "d", "user": "u", "password": "p", "access_client_id": "a" } }), "Access"),
            (json!({ "name": "x", "origin": { "host": "db.example.com", "database": "d", "user": "u", "password": "p", "extra": 1 } }), "unknown"),
            (json!({ "name": "x", "origin": body()["origin"], "caching": { "max_age": 3601 } }), "max_age"),
            (json!({ "name": "x", "origin": body()["origin"], "caching": { "disabled": "yes" } }), "disabled"),
            (json!({ "name": "x", "origin": body()["origin"], "caching": { "ttl": 1 } }), "unknown"),
            (json!({ "name": "x", "origin": body()["origin"], "mtls": { "sslmode": "verify-ca" } }), "verify-ca"),
            (json!({ "name": "x", "origin": body()["origin"], "mtls": { "sslmode": "prefer" } }), "sslmode"),
            (json!({ "name": "x", "origin": body()["origin"], "mtls": { "ca_certificate_id": "abc" } }), "certificates"),
            (json!({ "name": "x", "origin": body()["origin"], "origin_connection_limit": 0 }), "origin_connection_limit"),
            (json!({ "name": "x", "origin": body()["origin"], "origin_connection_limit": 21 }), "origin_connection_limit"),
            (json!({ "name": "x", "origin": body()["origin"], "id": "abc" }), "made by the server"),
            (json!({ "name": "x", "origin": body()["origin"], "whatever": 1 }), "unknown"),
            // plaintext to a public address
            (json!({ "name": "x", "origin": { "host": "203.0.113.5", "database": "d", "user": "u", "password": "p" }, "mtls": { "sslmode": "disable" } }), "public"),
        ];
        for (b, why) in cases {
            let err = match HyperdriveConfig::build(None, b.clone(), false, 0, false) {
                Err(StoreError::Invalid(e)) => e,
                other => panic!("{b} was not refused: {other:?}"),
            };
            assert!(err.contains(why), "{b}: {err}");
            assert!(!err.contains("secret-a"), "{err}");
        }
        assert!(matches!(HyperdriveConfig::build(None, body(), false, MAX_CONFIGS, false), Err(StoreError::Invalid(_))));
    }

    #[test]
    fn loopback_private_and_metadata_origins_are_refused_unless_the_node_allows_private_ones() {
        let with_host = |h: &str| {
            let mut b = body();
            b["origin"]["host"] = json!(h);
            b
        };
        for h in ["127.0.0.1", "10.1.2.3", "192.168.0.10", "[::1]", "fd00::5", "localhost", "db.localhost", "100.64.0.1"] {
            assert!(HyperdriveConfig::build(None, with_host(h), false, 0, false).is_err(), "{h}");
            assert!(HyperdriveConfig::build(None, with_host(h), false, 0, true).is_ok(), "{h} with the flag");
        }
        for h in ["169.254.169.254", "fe80::1", "0.0.0.0", "255.255.255.255", "224.0.0.5"] {
            assert!(HyperdriveConfig::build(None, with_host(h), false, 0, true).is_err(), "{h} even with the flag");
        }
        let c = HyperdriveConfig::build(None, with_host("[2001:db8::5]"), false, 0, false).unwrap();
        assert_eq!(c.origin.host, "2001:db8::5");
        assert!(HyperdriveConfig::build(None, with_host("198.51.100.20"), false, 0, false).is_ok());
        // plaintext to a private address is fine where private addresses are
        let mut b = with_host("10.0.0.8");
        b["mtls"] = json!({ "sslmode": "disable" });
        assert_eq!(HyperdriveConfig::build(None, b, false, 0, true).unwrap().sslmode, "disable");
    }

    #[test]
    fn a_change_keeps_the_password_only_while_the_config_points_at_the_same_server() {
        let old = built();
        // PATCH: only the name
        let c = HyperdriveConfig::build(Some(&old), json!({ "name": "renamed" }), false, 1, false).unwrap();
        assert_eq!((c.name.as_str(), c.origin.password.as_str()), ("renamed", "test-only-password"));
        // same server, another user: the password stays
        let same = json!({ "origin": { "scheme": "postgres", "host": "db.example.com", "port": 6543, "database": "shop", "user": "reporter" } });
        assert_eq!(HyperdriveConfig::build(Some(&old), same, false, 1, false).unwrap().origin.password, "test-only-password");
        // another host or port without a password: refused
        for moved in [
            json!({ "origin": { "host": "other.example.net", "port": 6543, "database": "shop", "user": "app" } }),
            json!({ "origin": { "scheme": "postgres", "host": "db.example.com", "port": 5432, "database": "shop", "user": "app" } }),
        ] {
            let Err(StoreError::Invalid(e)) = HyperdriveConfig::build(Some(&old), moved, false, 1, false) else { panic!("kept the password for another server") };
            assert!(e.contains("password is required again"), "{e}");
        }
        // PUT needs the whole config and resets what it leaves out
        let mut patched = old.clone();
        patched.caching.disabled = true;
        assert!(HyperdriveConfig::build(Some(&patched), json!({ "name": "x" }), true, 1, false).is_err());
        let put = HyperdriveConfig::build(Some(&patched), json!({ "name": "x", "origin": { "scheme": "postgres", "host": "db.example.com", "port": 6543, "database": "shop", "user": "app" } }), true, 1, false).unwrap();
        assert_eq!((put.caching.disabled, put.origin.password.as_str(), put.id.as_str()), (false, "test-only-password", old.id.as_str()));
        // the id may be sent back, not changed
        assert!(HyperdriveConfig::build(Some(&old), json!({ "id": old.id }), false, 1, false).is_ok());
        assert!(HyperdriveConfig::build(Some(&old), json!({ "id": "ffffffffffffffffffffffffffffffff" }), false, 1, false).is_err());
    }

    #[test]
    fn the_fingerprint_follows_everything_a_connection_depends_on() {
        let c = built();
        let mut other = c.clone();
        other.name = "renamed".into();
        other.caching.disabled = true;
        assert_eq!(c.fingerprint(), other.fingerprint());
        for change in [
            |c: &mut HyperdriveConfig| c.origin.password = "changed".into(),
            |c: &mut HyperdriveConfig| c.origin.host = "db2.example.com".into(),
            |c: &mut HyperdriveConfig| c.origin.user = "other".into(),
            |c: &mut HyperdriveConfig| c.sslmode = "verify-full".into(),
            |c: &mut HyperdriveConfig| c.origin_connection_limit = Some(9),
        ] {
            let mut x = c.clone();
            change(&mut x);
            assert_ne!(c.fingerprint(), x.fingerprint());
        }
    }

    #[test]
    fn a_binding_describes_the_config_like_cloudflare_and_hides_the_origin() {
        let c = built();
        let v = binding_env(&c.id, Some(&c));
        assert_eq!(v["host"], json!(format!("{}.hyperdrive.local", c.id)));
        assert_eq!((v["port"].clone(), v["user"].clone(), v["database"].clone()), (json!(5432), json!("app"), json!("shop")));
        assert_eq!(v["connectionString"], json!(format!("postgresql://app:{PLACEHOLDER_PASSWORD}@{}.hyperdrive.local:5432/shop?sslmode=disable", c.id)));
        assert!(!v.to_string().contains("db.example.com"));
        let mut odd = c.clone();
        odd.origin.user = "a@b:c".into();
        assert!(binding_env(&c.id, Some(&odd))["connectionString"].as_str().unwrap().starts_with("postgresql://a%40b%3Ac:"));
        assert_eq!(binding_env("gone", None)["user"], json!(""));
    }

    #[test]
    fn errors_reach_the_worker_with_their_sqlstate() {
        let pg = wire::PgError { severity: "ERROR".into(), code: "23505".into(), message: "duplicate key".into(), detail: Some("Key (id)=(1)".into()), ..Default::default() };
        let v = error_json(&Error::Server(pg));
        assert_eq!(v["error"]["code"], json!("23505"));
        assert_eq!(v["error"]["detail"], json!("Key (id)=(1)"));
        assert!(v["error"].get("hint").is_none());
        let v = error_json(&Error::Busy);
        assert!(v["error"].get("code").is_none());
        assert!(v["error"]["message"].as_str().unwrap().contains("in use"));
    }
}
