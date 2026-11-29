//! One connection to a PostgreSQL origin: the address checks (no private
//! or metadata addresses unless the node allows them), TLS by way of
//! `SSLRequest`, the startup and password exchanges, and running one
//! statement with the extended query protocol, text in and text out.
//!
//! A connection that ends up in a state it cannot be sure about (an I/O
//! error, a protocol surprise, a result cut off at the byte limit, a
//! `COPY`) is marked broken and never goes back to the pool.

use super::scram::{md5_password, Scram};
use super::wire::{self, Auth, Backend, Field, PgError};
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufStream};
use tokio::net::TcpStream;

/// What a connection runs over: TCP, or TLS over TCP (or, in tests, a pipe).
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// How a connection protects itself, after libpq's `sslmode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SslMode {
    /// No TLS: only to private addresses, and only on nodes that allow those.
    Disable,
    /// TLS, the certificate not checked (libpq's and Cloudflare's default).
    Require,
    /// TLS, the certificate checked against the public roots and the host name.
    VerifyFull,
}

impl SslMode {
    pub fn parse(text: &str) -> Option<SslMode> {
        match text {
            "disable" => Some(SslMode::Disable),
            "require" => Some(SslMode::Require),
            "verify-full" => Some(SslMode::VerifyFull),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SslMode::Disable => "disable",
            SslMode::Require => "require",
            SslMode::VerifyFull => "verify-full",
        }
    }
}

/// Where to connect and as whom.
#[derive(Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub database: String,
    pub password: String,
    pub sslmode: SslMode,
    /// Whether this node lets connections reach loopback and private addresses.
    pub allow_private: bool,
    pub connect_timeout: Duration,
}

/// Written out by hand so that the password never lands in a log line.
impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("database", &self.database)
            .field("password", &"<redacted>")
            .field("sslmode", &self.sslmode)
            .finish()
    }
}

/// Why a connection or a query failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// This node will not make the connection (an address it must not
    /// reach, TLS the database does not offer).
    Refused(String),
    Io(String),
    Protocol(String),
    /// Authentication this client cannot or will not complete.
    Auth(String),
    /// The database's own error.
    Server(PgError),
    TooManyRows(usize),
    TooManyBytes(usize),
    Unsupported(&'static str),
    Timeout(&'static str),
    /// No connection of the pool came free in time.
    Busy,
    /// A request this node does not send (too large, no such config).
    Invalid(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Refused(why) => write!(f, "connection refused by this node: {why}"),
            Error::Io(why) => write!(f, "database connection failed: {why}"),
            Error::Protocol(why) => write!(f, "database protocol error: {why}"),
            Error::Auth(why) => write!(f, "database authentication failed: {why}"),
            Error::Server(e) => write!(f, "{}", e.message),
            Error::TooManyRows(n) => write!(f, "the result has more than {n} rows"),
            Error::TooManyBytes(n) => write!(f, "the result is larger than {n} bytes"),
            Error::Unsupported(what) => write!(f, "{what} is not supported through Hyperdrive"),
            Error::Timeout(what) => write!(f, "{what} timed out"),
            Error::Busy => f.write_str("all connections of this Hyperdrive config on this node are in use"),
            Error::Invalid(why) => f.write_str(why),
        }
    }
}

impl From<wire::WireError> for Error {
    fn from(e: wire::WireError) -> Self {
        match e {
            wire::WireError::Malformed(_) => Error::Protocol(e.to_string()),
            _ => Error::Refused(e.to_string()),
        }
    }
}

/// What one statement returned: its command tag's verb and row count, the
/// columns, and the rows as text (`None` is SQL NULL).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryResult {
    pub command: String,
    pub row_count: Option<u64>,
    pub fields: Vec<Field>,
    pub rows: Vec<Vec<Option<String>>>,
}

/// May a connection go to this address? Link-local and metadata addresses
/// never; loopback, private and other reserved ones only where the node
/// allows them; multicast never. Plaintext (`disable`) only to addresses
/// that are private, so a query never crosses the internet unencrypted.
pub fn check_address(addr: std::net::IpAddr, allow_private: bool, sslmode: SslMode) -> Result<(), Error> {
    use crate::edge::upstream::{is_blocked_metadata_ip, is_private_or_reserved_ip};
    let ip = addr.to_canonical();
    if is_blocked_metadata_ip(ip) {
        return Err(Error::Refused(format!("{ip} is a link-local or metadata address")));
    }
    let broadcast = matches!(ip, std::net::IpAddr::V4(v4) if v4.is_broadcast());
    if ip.is_multicast() || broadcast || ip.is_unspecified() {
        return Err(Error::Refused(format!("{ip} is not a host address")));
    }
    let private = is_private_or_reserved_ip(ip);
    if private && !allow_private {
        return Err(Error::Refused(format!("{ip} is a loopback or private address, and this node does not allow those (--hyperdrive-private-origins)")));
    }
    if sslmode == SslMode::Disable && !private {
        return Err(Error::Refused(format!("{ip} is a public address: sslmode disable is only for private addresses")));
    }
    Ok(())
}

async fn resolve(t: &Target) -> Result<Vec<SocketAddr>, Error> {
    let host = t.host.clone();
    let found = tokio::time::timeout(t.connect_timeout, tokio::net::lookup_host((host.as_str(), t.port)))
        .await
        .map_err(|_| Error::Timeout("resolving the database host"))?
        .map_err(|e| Error::Io(format!("cannot resolve {host}: {e}")))?;
    let addrs: Vec<SocketAddr> = found.collect();
    if addrs.is_empty() {
        return Err(Error::Io(format!("cannot resolve {host}")));
    }
    // every address is checked, and only these are connected to: a name
    // that resolves to one public and one private address is refused whole
    for a in &addrs {
        check_address(a.ip(), t.allow_private, t.sslmode)?;
    }
    Ok(addrs)
}

/// The TLS client settings for a mode, made once: `require` checks
/// nothing (as libpq does), `verify-full` the public roots and the name.
/// Both come from the edge's one crypto provider.
fn tls_config(verify: bool) -> Result<Arc<rustls::ClientConfig>, Error> {
    static UNVERIFIED: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    static VERIFIED: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    let cell = if verify { &VERIFIED } else { &UNVERIFIED };
    if let Some(c) = cell.get() {
        return Ok(c.clone());
    }
    let made = crate::edge::tls::client_config_presenting(verify, None).map_err(|e| Error::Refused(format!("TLS settings: {e}")))?;
    Ok(cell.get_or_init(|| made).clone())
}

/// Open the byte stream to the database: TCP to an address that passes
/// [`check_address`], then TLS if the mode asks for it. Whether it is TLS.
pub async fn open(t: &Target) -> Result<(Box<dyn Io>, bool), Error> {
    let addrs = resolve(t).await?;
    let mut tcp = tokio::time::timeout(t.connect_timeout, TcpStream::connect(addrs.as_slice()))
        .await
        .map_err(|_| Error::Timeout("connecting to the database"))?
        .map_err(|e| Error::Io(e.to_string()))?;
    let _ = tcp.set_nodelay(true);
    if t.sslmode == SslMode::Disable {
        return Ok((Box::new(tcp), false));
    }
    let answer = tokio::time::timeout(t.connect_timeout, async {
        tcp.write_all(&wire::ssl_request()).await?;
        // exactly one byte, read straight from the socket: nothing the server
        // sends after it can slip past the TLS handshake (CVE-2021-23222)
        let mut b = [0u8; 1];
        tcp.read_exact(&mut b).await?;
        Ok::<u8, std::io::Error>(b[0])
    })
    .await
    .map_err(|_| Error::Timeout("asking the database for TLS"))?
    .map_err(|e| Error::Io(e.to_string()))?;
    match answer {
        b'S' => {}
        b'N' => return Err(Error::Refused(format!("the database does not offer TLS (sslmode {})", t.sslmode.as_str()))),
        _ => return Err(Error::Protocol("unexpected answer to the TLS request".into())),
    }
    let name = ServerName::try_from(t.host.clone()).map_err(|_| Error::Refused(format!("{} is not a name TLS can check", t.host)))?;
    let connector = tokio_rustls::TlsConnector::from(tls_config(t.sslmode == SslMode::VerifyFull)?);
    let tls = tokio::time::timeout(t.connect_timeout, connector.connect(name, tcp))
        .await
        .map_err(|_| Error::Timeout("the TLS handshake with the database"))?
        .map_err(|e| Error::Refused(format!("TLS handshake with the database failed: {e}")))?;
    Ok((Box::new(tls), true))
}

/// An open, authenticated connection.
pub struct Conn {
    io: BufStream<Box<dyn Io>>,
    tls: bool,
    pid: i32,
    key: i32,
    /// The transaction status of the last `ReadyForQuery`.
    status: u8,
    broken: bool,
    /// Messages larger than this are refused before they are read.
    max_message: usize,
    pub created: Instant,
    pub last_used: Instant,
}

impl Conn {
    /// Connect, negotiate TLS and authenticate.
    pub async fn connect(t: &Target, max_message: usize) -> Result<Conn, Error> {
        let (io, tls) = open(t).await?;
        tokio::time::timeout(t.connect_timeout, Conn::handshake(io, tls, t, max_message)).await.map_err(|_| Error::Timeout("logging in to the database"))?
    }

    /// The startup message and the password exchange over an open stream,
    /// up to the first `ReadyForQuery`.
    pub async fn handshake(io: Box<dyn Io>, tls: bool, t: &Target, max_message: usize) -> Result<Conn, Error> {
        let now = Instant::now();
        let mut conn = Conn { io: BufStream::new(io), tls, pid: 0, key: 0, status: b'I', broken: false, max_message, created: now, last_used: now };
        conn.send(&wire::startup(&t.user, &t.database, &[("client_encoding", "UTF8"), ("application_name", "fucf-hyperdrive")])?).await?;
        let mut scram: Option<Scram> = None;
        let mut scram_done = false;
        let mut authenticated = false;
        loop {
            match conn.recv().await? {
                Backend::Auth(Auth::Ok) => {
                    // a server that skips the final SCRAM step has not proven it knows the password
                    if scram.is_some() && !scram_done {
                        return Err(Error::Auth("the server accepted the login without proving it knows the password".into()));
                    }
                    authenticated = true;
                }
                Backend::Auth(Auth::Cleartext) => {
                    if !conn.tls {
                        return Err(Error::Auth("the server asks for the password in clear text on an unencrypted connection".into()));
                    }
                    conn.send(&wire::password(&t.password)?).await?;
                }
                Backend::Auth(Auth::Md5(salt)) => conn.send(&wire::password(&md5_password(&t.user, &t.password, salt))?).await?,
                Backend::Auth(Auth::Sasl(mechanisms)) => {
                    if scram.is_some() || !mechanisms.iter().any(|m| m == "SCRAM-SHA-256") {
                        return Err(Error::Auth(format!("none of the SASL mechanisms offered ({}) is supported", mechanisms.join(", "))));
                    }
                    let nonce = Scram::random_nonce().ok_or_else(|| Error::Auth("no randomness for a SCRAM nonce".into()))?;
                    let s = Scram::new("", &t.password, &nonce);
                    conn.send(&wire::sasl_initial("SCRAM-SHA-256", &s.client_first())?).await?;
                    scram = Some(s);
                }
                Backend::Auth(Auth::SaslContinue(data)) => {
                    let s = scram.as_mut().ok_or_else(|| Error::Protocol("SCRAM continued before it started".into()))?;
                    let fin = s.client_final(&data).map_err(Error::Auth)?;
                    conn.send(&wire::sasl_response(&fin)).await?;
                }
                Backend::Auth(Auth::SaslFinal(data)) => {
                    let s = scram.as_ref().ok_or_else(|| Error::Protocol("SCRAM ended before it started".into()))?;
                    s.verify_server(&data).map_err(Error::Auth)?;
                    scram_done = true;
                }
                Backend::Auth(Auth::Other(code)) => return Err(Error::Auth(format!("the server asks for authentication method {code} (Kerberos, GSSAPI or SSPI), which is not supported"))),
                Backend::BackendKey { pid, key } => (conn.pid, conn.key) = (pid, key),
                Backend::ParameterStatus(..) | Backend::Notice(_) | Backend::NegotiateProtocolVersion => {}
                Backend::Error(e) => return Err(Error::Server(e)),
                Backend::Ready(status) if authenticated => {
                    conn.status = status;
                    return Ok(conn);
                }
                other => return Err(Error::Protocol(format!("unexpected {other:?} during the login"))),
            }
        }
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let sent = async {
            self.io.write_all(bytes).await?;
            self.io.flush().await
        }
        .await;
        sent.map_err(|e| {
            self.broken = true;
            Error::Io(e.to_string())
        })
    }

    async fn recv(&mut self) -> Result<Backend, Error> {
        let (tag, body) = match wire::read_message(&mut self.io, self.max_message).await {
            Ok(m) => m,
            Err(e) => {
                self.broken = true;
                return Err(Error::Io(e.to_string()));
            }
        };
        wire::decode(tag, &body).map_err(|e| {
            self.broken = true;
            Error::from(e)
        })
    }

    /// The backend's process id and cancel key, for [`cancel`].
    pub fn cancel_key(&self) -> (i32, i32) {
        (self.pid, self.key)
    }

    /// May this connection serve another query? Not when it is broken,
    /// and not inside a transaction: one a Worker began and did not end
    /// would otherwise be carried into the next Worker's queries.
    pub fn reusable(&self) -> bool {
        !self.broken && self.status == b'I'
    }

    /// A round trip that proves the connection still works: `Sync` alone,
    /// answered by `ReadyForQuery`.
    pub async fn ping(&mut self) -> Result<(), Error> {
        self.send(&wire::sync()).await?;
        loop {
            match self.recv().await? {
                Backend::Ready(status) => {
                    self.status = status;
                    self.last_used = Instant::now();
                    return Ok(());
                }
                Backend::Notice(_) | Backend::ParameterStatus(..) | Backend::Notification => {}
                other => {
                    self.broken = true;
                    return Err(Error::Protocol(format!("unexpected {other:?} answering a health check")));
                }
            }
        }
    }

    /// Run one statement: `Parse`, `Bind` (text parameters), `Describe`,
    /// `Execute` (at most `max_rows` rows) and `Sync` in one write, then
    /// read up to `ReadyForQuery`. Only one statement: the extended
    /// protocol refuses several in one string, so a parameter can never
    /// end one statement and begin another.
    pub async fn query(&mut self, sql: &str, params: &[Option<String>], max_rows: usize, max_bytes: usize) -> Result<QueryResult, Error> {
        let mut out = wire::parse(sql, params.len())?;
        out.extend(wire::bind(params)?);
        out.extend(wire::describe_portal());
        out.extend(wire::execute(i32::try_from(max_rows).unwrap_or(i32::MAX)));
        out.extend(wire::sync());
        self.send(&out).await?;

        let mut result = QueryResult::default();
        let mut failed: Option<PgError> = None;
        let mut suspended = false;
        let mut bytes = 0usize;
        loop {
            match self.recv().await? {
                Backend::ParseComplete | Backend::BindComplete | Backend::NoData | Backend::ParameterDescription | Backend::EmptyQuery => {}
                Backend::Notice(_) | Backend::ParameterStatus(..) | Backend::Notification => {}
                Backend::RowDescription(fields) => {
                    bytes += fields.iter().map(|f| f.name.len() + 8).sum::<usize>();
                    result.fields = fields;
                }
                Backend::DataRow(values) => {
                    if values.len() != result.fields.len() {
                        self.broken = true;
                        return Err(Error::Protocol("a row with a different number of columns than its description".into()));
                    }
                    // NULLs count too, so a flood of them is bounded like any other
                    bytes += 2 + values.iter().map(|v| 4 + v.as_ref().map_or(0, String::len)).sum::<usize>();
                    if bytes > max_bytes {
                        // the rest is left unread: the connection is dropped, not drained
                        self.broken = true;
                        return Err(Error::TooManyBytes(max_bytes));
                    }
                    result.rows.push(values);
                }
                Backend::CommandComplete(tag) => {
                    result.row_count = wire::rows_of(&tag);
                    result.command = tag.split(' ').next().unwrap_or_default().to_string();
                }
                Backend::PortalSuspended => suspended = true,
                Backend::Error(e) => failed = Some(e),
                Backend::CopyIn | Backend::CopyOut | Backend::CopyBoth => {
                    self.broken = true;
                    return Err(Error::Unsupported("COPY"));
                }
                Backend::Ready(status) => {
                    self.status = status;
                    break;
                }
                other => {
                    self.broken = true;
                    return Err(Error::Protocol(format!("unexpected {other:?} answering a query")));
                }
            }
        }
        self.last_used = Instant::now();
        if let Some(e) = failed {
            return Err(Error::Server(e));
        }
        if suspended {
            return Err(Error::TooManyRows(max_rows));
        }
        Ok(result)
    }

    /// Say goodbye (`Terminate`) and close, without waiting long for either.
    pub async fn close(mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            let _ = self.io.write_all(&wire::terminate()).await;
            let _ = self.io.flush().await;
            let _ = self.io.shutdown().await;
        })
        .await;
    }
}

/// Ask the server to stop what a backend runs (a query that timed out on
/// this side would otherwise run on). Best effort: a new connection, the
/// same TLS rules, one packet; errors are ignored.
pub async fn cancel(t: &Target, pid: i32, key: i32) {
    let _ = tokio::time::timeout(t.connect_timeout * 2, async {
        if let Ok((mut io, _)) = open(t).await {
            let _ = io.write_all(&wire::cancel_request(pid, key)).await;
            let _ = io.flush().await;
            let _ = io.shutdown().await;
        }
    })
    .await;
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio::io::{duplex, DuplexStream};

    pub(crate) fn target(password: &str) -> Target {
        Target {
            host: "127.0.0.1".into(),
            port: 5432,
            user: "app".into(),
            database: "shop".into(),
            password: password.into(),
            sslmode: SslMode::Disable,
            allow_private: true,
            connect_timeout: Duration::from_secs(2),
        }
    }

    /// A backend message, framed.
    pub(crate) fn msg(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    pub(crate) fn ready() -> Vec<u8> {
        msg(b'Z', b"I")
    }

    pub(crate) fn auth_ok() -> Vec<u8> {
        msg(b'R', &[0, 0, 0, 0])
    }

    /// A row description of text columns.
    pub(crate) fn text_columns(names: &[&str], oids: &[i32]) -> Vec<u8> {
        let mut t = (names.len() as i16).to_be_bytes().to_vec();
        for (name, oid) in names.iter().zip(oids) {
            t.extend_from_slice(name.as_bytes());
            t.push(0);
            t.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            t.extend_from_slice(&oid.to_be_bytes());
            t.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0]);
        }
        msg(b'T', &t)
    }

    /// A data row.
    pub(crate) fn data_row(values: &[Option<&str>]) -> Vec<u8> {
        let mut d = (values.len() as i16).to_be_bytes().to_vec();
        for v in values {
            match v {
                None => d.extend_from_slice(&(-1i32).to_be_bytes()),
                Some(v) => {
                    d.extend_from_slice(&(v.len() as i32).to_be_bytes());
                    d.extend_from_slice(v.as_bytes());
                }
            }
        }
        msg(b'D', &d)
    }

    /// The parameters of a `Bind` body, as text.
    fn bind_params(body: &[u8]) -> Vec<Option<String>> {
        let mut pos = 2 + 2; // unnamed portal and statement, no format codes
        let n = i16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let mut out = Vec::new();
        for _ in 0..n {
            let len = i32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
            pos += 4;
            if len < 0 {
                out.push(None);
            } else {
                out.push(Some(String::from_utf8(body[pos..pos + len as usize].to_vec()).unwrap()));
                pos += len as usize;
            }
        }
        out
    }

    /// A PostgreSQL server on a local socket that logs everybody in (trust)
    /// and answers each query with what `respond` makes of its SQL and
    /// parameters (everything between `ParseComplete` and `ReadyForQuery`).
    pub(crate) async fn scripted_server(respond: fn(&str, &[Option<String>]) -> Vec<u8>) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut len = [0u8; 4];
                    if s.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut body = vec![0u8; i32::from_be_bytes(len) as usize - 4];
                    if s.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let mut out = auth_ok();
                    out.extend(ready());
                    if s.write_all(&out).await.is_err() {
                        return;
                    }
                    let (mut sql, mut params) = (String::new(), Vec::new());
                    while let Ok((tag, body)) = wire::read_message(&mut s, 1 << 20).await {
                        match tag {
                            b'P' => {
                                let end = body[1..].iter().position(|&b| b == 0).unwrap_or(0) + 1;
                                sql = String::from_utf8_lossy(&body[1..end]).into_owned();
                            }
                            b'B' => params = bind_params(&body),
                            b'S' => {
                                let mut out = msg(b'1', b"");
                                out.extend(msg(b'2', b""));
                                out.extend(respond(&sql, &params));
                                out.extend(ready());
                                if s.write_all(&out).await.is_err() {
                                    return;
                                }
                            }
                            b'X' => return,
                            _ => {}
                        }
                    }
                });
            }
        });
        port
    }

    /// Read one tagged frontend message from the pipe.
    async fn frontend(s: &mut DuplexStream) -> (u8, Vec<u8>) {
        wire::read_message(s, 1 << 20).await.unwrap()
    }

    /// Read the untagged startup message.
    async fn startup(s: &mut DuplexStream) -> Vec<u8> {
        let mut len = [0u8; 4];
        s.read_exact(&mut len).await.unwrap();
        let mut body = vec![0u8; i32::from_be_bytes(len) as usize - 4];
        s.read_exact(&mut body).await.unwrap();
        body
    }

    fn piped() -> (Box<dyn Io>, DuplexStream) {
        let (a, b) = duplex(1 << 16);
        (Box::new(a), b)
    }

    #[test]
    fn addresses_are_checked_before_any_connection() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        assert!(matches!(check_address(ip("169.254.169.254"), true, SslMode::Require), Err(Error::Refused(_))));
        assert!(matches!(check_address(ip("fe80::1"), true, SslMode::Require), Err(Error::Refused(_))));
        assert!(matches!(check_address(ip("127.0.0.1"), false, SslMode::Require), Err(Error::Refused(_))));
        assert!(matches!(check_address(ip("10.0.0.5"), false, SslMode::Require), Err(Error::Refused(_))));
        assert!(matches!(check_address(ip("::ffff:127.0.0.1"), false, SslMode::Require), Err(Error::Refused(_))));
        assert!(matches!(check_address(ip("0.0.0.0"), true, SslMode::Require), Err(Error::Refused(_))));
        assert!(matches!(check_address(ip("224.0.0.1"), true, SslMode::Require), Err(Error::Refused(_))));
        assert!(check_address(ip("127.0.0.1"), true, SslMode::Require).is_ok());
        assert!(check_address(ip("203.0.113.7"), false, SslMode::Require).is_ok());
        // plaintext only to private addresses
        assert!(matches!(check_address(ip("203.0.113.7"), true, SslMode::Disable), Err(Error::Refused(_))));
        assert!(check_address(ip("10.0.0.5"), true, SslMode::Disable).is_ok());
    }

    #[tokio::test]
    async fn a_name_that_resolves_to_loopback_is_refused_without_the_node_flag() {
        let mut t = target("pw");
        t.host = "localhost".into();
        t.allow_private = false;
        t.sslmode = SslMode::Require;
        assert!(matches!(Conn::connect(&t, 1 << 20).await, Err(Error::Refused(_))));
    }

    #[test]
    fn the_target_debug_output_has_no_password() {
        let shown = format!("{:?}", target("hunter2-test-only"));
        assert!(!shown.contains("hunter2"));
        assert!(shown.contains("<redacted>"));
    }

    #[test]
    fn ssl_modes_parse_and_print() {
        for m in ["disable", "require", "verify-full"] {
            assert_eq!(SslMode::parse(m).unwrap().as_str(), m);
        }
        assert_eq!(SslMode::parse("verify-ca"), None);
        assert_eq!(SslMode::parse("prefer"), None);
    }

    #[tokio::test]
    async fn a_trust_login_reads_the_key_and_waits_for_ready() {
        let (io, mut server) = piped();
        let srv = tokio::spawn(async move {
            let body = startup(&mut server).await;
            assert!(body.windows(9).any(|w| w == b"user\0app\0"));
            let mut out = auth_ok();
            out.extend(msg(b'S', b"server_version\x0016.2\0"));
            out.extend(msg(b'K', &[0, 0, 0, 9, 0, 0, 0, 42]));
            out.extend(ready());
            server.write_all(&out).await.unwrap();
            server
        });
        let conn = Conn::handshake(io, false, &target("pw"), 1 << 20).await.unwrap();
        assert_eq!(conn.cancel_key(), (9, 42));
        assert!(conn.reusable());
        drop(srv.await.unwrap());
    }

    #[tokio::test]
    async fn a_scram_login_sends_the_proof_and_checks_the_server_signature() {
        // a server playing the RFC 7677 exchange, with the client's random nonce in place
        let (io, mut server) = piped();
        let srv = tokio::spawn(async move {
            startup(&mut server).await;
            server.write_all(&msg(b'R', b"\0\0\0\x0aSCRAM-SHA-256\0\0")).await.unwrap();
            let (tag, body) = frontend(&mut server).await;
            assert_eq!(tag, b'p');
            assert!(body.starts_with(b"SCRAM-SHA-256\0"));
            let first = String::from_utf8(body[14 + 4..].to_vec()).unwrap();
            let cnonce = first.strip_prefix("n,,n=,r=").unwrap().to_string();
            // the server computes what it expects with the same code, from its own side
            let mut mirror = Scram::new("", "pencil", &cnonce);
            let server_first = format!("r={cnonce}srv,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096");
            let want = mirror.client_final(server_first.as_bytes()).unwrap();
            let mut cont = vec![0, 0, 0, 11];
            cont.extend_from_slice(server_first.as_bytes());
            server.write_all(&msg(b'R', &cont)).await.unwrap();
            let (_, proof) = frontend(&mut server).await;
            assert_eq!(proof, want);
            let mut fin = vec![0, 0, 0, 12];
            fin.extend_from_slice(&mirror.server_final());
            let mut out = msg(b'R', &fin);
            out.extend(auth_ok());
            out.extend(ready());
            server.write_all(&out).await.unwrap();
            server
        });
        Conn::handshake(io, false, &target("pencil"), 1 << 20).await.unwrap();
        drop(srv.await.unwrap());
    }

    #[tokio::test]
    async fn a_server_that_skips_the_scram_signature_is_not_believed() {
        let (io, mut server) = piped();
        let srv = tokio::spawn(async move {
            startup(&mut server).await;
            server.write_all(&msg(b'R', b"\0\0\0\x0aSCRAM-SHA-256\0\0")).await.unwrap();
            frontend(&mut server).await;
            let mut out = auth_ok();
            out.extend(ready());
            server.write_all(&out).await.unwrap();
            server
        });
        assert!(matches!(Conn::handshake(io, false, &target("pw"), 1 << 20).await, Err(Error::Auth(_))));
        drop(srv.await.unwrap());
    }

    #[tokio::test]
    async fn cleartext_passwords_are_never_sent_without_tls_and_md5_is_answered() {
        let (io, mut server) = piped();
        let srv = tokio::spawn(async move {
            startup(&mut server).await;
            server.write_all(&msg(b'R', &[0, 0, 0, 3])).await.unwrap();
            // nothing more may arrive: the client gives up instead of answering
            let mut buf = [0u8; 1];
            assert_eq!(server.read(&mut buf).await.unwrap(), 0);
        });
        assert!(matches!(Conn::handshake(io, false, &target("secret"), 1 << 20).await, Err(Error::Auth(_))));
        srv.await.unwrap();

        let (io, mut server) = piped();
        let srv = tokio::spawn(async move {
            startup(&mut server).await;
            server.write_all(&msg(b'R', &[0, 0, 0, 5, 1, 2, 3, 4])).await.unwrap();
            let (tag, body) = frontend(&mut server).await;
            assert_eq!(tag, b'p');
            let mut want = md5_password("app", "secret", [1, 2, 3, 4]).into_bytes();
            want.push(0);
            assert_eq!(body, want);
            let mut out = auth_ok();
            out.extend(ready());
            server.write_all(&out).await.unwrap();
            server
        });
        Conn::handshake(io, false, &target("secret"), 1 << 20).await.unwrap();
        drop(srv.await.unwrap());
    }

    #[tokio::test]
    async fn a_login_error_and_unknown_methods_end_the_handshake() {
        let (io, mut server) = piped();
        let srv = tokio::spawn(async move {
            startup(&mut server).await;
            server.write_all(&msg(b'E', b"SFATAL\0C28P01\0Mpassword authentication failed for user \"app\"\0\0")).await.unwrap();
            server
        });
        let Err(Error::Server(e)) = Conn::handshake(io, false, &target("bad"), 1 << 20).await else { panic!("not a server error") };
        assert_eq!(e.code, "28P01");
        drop(srv.await.unwrap());

        for request in [vec![0, 0, 0, 7], b"\0\0\0\x0aSCRAM-SHA-1\0\0".to_vec()] {
            let (io, mut server) = piped();
            let srv = tokio::spawn(async move {
                startup(&mut server).await;
                server.write_all(&msg(b'R', &request)).await.unwrap();
                server
            });
            assert!(matches!(Conn::handshake(io, false, &target("pw"), 1 << 20).await, Err(Error::Auth(_))));
            drop(srv.await.unwrap());
        }
        // ready before any authentication
        let (io, mut server) = piped();
        let srv = tokio::spawn(async move {
            startup(&mut server).await;
            server.write_all(&ready()).await.unwrap();
            server
        });
        assert!(matches!(Conn::handshake(io, false, &target("pw"), 1 << 20).await, Err(Error::Protocol(_))));
        drop(srv.await.unwrap());
    }

    /// A connection already logged in, and the server's end of the pipe.
    async fn logged_in() -> (Conn, DuplexStream) {
        let (io, mut server) = piped();
        let srv = tokio::spawn(async move {
            startup(&mut server).await;
            let mut out = auth_ok();
            out.extend(ready());
            server.write_all(&out).await.unwrap();
            server
        });
        let conn = Conn::handshake(io, false, &target("pw"), 1 << 20).await.unwrap();
        (conn, srv.await.unwrap())
    }

    /// Read the five messages of one query; the parameters the bind carried.
    async fn read_query(server: &mut DuplexStream) -> Vec<u8> {
        let mut bind = Vec::new();
        for want in [b'P', b'B', b'D', b'E', b'S'] {
            let (tag, body) = frontend(server).await;
            assert_eq!(tag, want);
            if tag == b'B' {
                bind = body;
            }
        }
        bind
    }

    fn row_description() -> Vec<u8> {
        let mut t = vec![0, 2];
        for (name, oid) in [("id", 23i32), ("name", 25)] {
            t.extend_from_slice(name.as_bytes());
            t.push(0);
            t.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            t.extend_from_slice(&oid.to_be_bytes());
            t.extend_from_slice(&[0, 4, 0xff, 0xff, 0xff, 0xff, 0, 0]);
        }
        msg(b'T', &t)
    }

    #[tokio::test]
    async fn a_query_sends_text_parameters_and_returns_rows_as_text() {
        let (mut conn, mut server) = logged_in().await;
        let srv = tokio::spawn(async move {
            let bind = read_query(&mut server).await;
            assert_eq!(bind, b"\0\0\0\0\0\x02\0\0\0\x017\xff\xff\xff\xff\0\0".to_vec());
            let mut out = msg(b'1', b"");
            out.extend(msg(b'2', b""));
            out.extend(row_description());
            out.extend(msg(b'D', b"\0\x02\0\0\0\x017\0\0\0\x03tea"));
            out.extend(msg(b'D', b"\0\x02\0\0\0\x018\xff\xff\xff\xff"));
            out.extend(msg(b'C', b"SELECT 2\0"));
            out.extend(ready());
            server.write_all(&out).await.unwrap();
            server
        });
        let r = conn.query("SELECT id, name FROM t WHERE id >= $1 OR $2", &[Some("7".into()), None], 100, 1 << 20).await.unwrap();
        assert_eq!((r.command.as_str(), r.row_count), ("SELECT", Some(2)));
        assert_eq!(r.fields.iter().map(|f| (f.name.as_str(), f.type_oid)).collect::<Vec<_>>(), vec![("id", 23), ("name", 25)]);
        assert_eq!(r.rows, vec![vec![Some("7".into()), Some("tea".into())], vec![Some("8".into()), None]]);
        assert!(conn.reusable());
        drop(srv.await.unwrap());
    }

    #[tokio::test]
    async fn a_database_error_is_returned_and_the_connection_stays_usable() {
        let (mut conn, mut server) = logged_in().await;
        let srv = tokio::spawn(async move {
            read_query(&mut server).await;
            let mut out = msg(b'E', b"SERROR\0VERROR\0C42601\0Msyntax error at or near \"SELEC\"\0P1\0\0");
            out.extend(ready());
            server.write_all(&out).await.unwrap();
            server
        });
        let Err(Error::Server(e)) = conn.query("SELEC 1", &[], 100, 1 << 20).await else { panic!("not a server error") };
        assert_eq!((e.code.as_str(), e.position.as_deref()), ("42601", Some("1")));
        assert!(conn.reusable());
        drop(srv.await.unwrap());
    }

    #[tokio::test]
    async fn too_many_rows_are_refused_and_too_many_bytes_break_the_connection() {
        let (mut conn, mut server) = logged_in().await;
        let srv = tokio::spawn(async move {
            read_query(&mut server).await;
            let mut out = row_description();
            out.extend(msg(b'D', b"\0\x02\0\0\0\x011\0\0\0\x01a"));
            out.extend(msg(b's', b""));
            out.extend(ready());
            server.write_all(&out).await.unwrap();
            server
        });
        assert_eq!(conn.query("SELECT 1", &[], 1, 1 << 20).await, Err(Error::TooManyRows(1)));
        assert!(conn.reusable(), "a suspended portal ends at Sync; the connection is fine");
        let mut server = srv.await.unwrap();

        let srv = tokio::spawn(async move {
            read_query(&mut server).await;
            let mut out = row_description();
            out.extend(msg(b'D', b"\0\x02\0\0\0\x011\0\0\0\x20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
            out.extend(msg(b'C', b"SELECT 1\0"));
            out.extend(ready());
            server.write_all(&out).await.unwrap();
            server
        });
        assert_eq!(conn.query("SELECT 1", &[], 10, 40).await, Err(Error::TooManyBytes(40)));
        assert!(!conn.reusable());
        drop(srv.await.unwrap());
    }

    #[tokio::test]
    async fn copy_a_transaction_left_open_and_protocol_surprises_retire_the_connection() {
        let (mut conn, mut server) = logged_in().await;
        let srv = tokio::spawn(async move {
            read_query(&mut server).await;
            server.write_all(&msg(b'G', &[0, 0, 0])).await.unwrap();
            server
        });
        assert_eq!(conn.query("COPY t FROM STDIN", &[], 10, 1 << 20).await, Err(Error::Unsupported("COPY")));
        assert!(!conn.reusable());
        drop(srv.await.unwrap());

        let (mut conn, mut server) = logged_in().await;
        let srv = tokio::spawn(async move {
            read_query(&mut server).await;
            let mut out = msg(b'n', b"");
            out.extend(msg(b'C', b"BEGIN\0"));
            out.extend(msg(b'Z', b"T"));
            server.write_all(&out).await.unwrap();
            server
        });
        let r = conn.query("BEGIN", &[], 10, 1 << 20).await.unwrap();
        assert_eq!((r.command.as_str(), r.row_count), ("BEGIN", None));
        assert!(!conn.reusable(), "a transaction must not reach the next worker");
        drop(srv.await.unwrap());

        let (mut conn, mut server) = logged_in().await;
        let srv = tokio::spawn(async move {
            read_query(&mut server).await;
            let mut out = row_description();
            out.extend(msg(b'D', b"\0\x01\0\0\0\x011"));
            server.write_all(&out).await.unwrap();
            server
        });
        assert!(matches!(conn.query("SELECT 1", &[], 10, 1 << 20).await, Err(Error::Protocol(_))));
        assert!(!conn.reusable());
        drop(srv.await.unwrap());
    }

    /// A local server that answers the TLS request with `answer` and, for
    /// `S`, shakes hands with a certificate made for the test, then asks
    /// for the password in clear text (which TLS makes acceptable) and
    /// checks it. The port, and the password it got (if any).
    async fn tls_server(answer: u8) -> (u16, tokio::task::JoinHandle<Option<Vec<u8>>>) {
        use rustls::pki_types::PrivateKeyDer;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cert = rcgen::generate_simple_self_signed(vec!["db.example.com".to_string()]).unwrap();
        let key = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        let config = rustls::ServerConfig::builder_with_provider(crate::edge::tls::crypto())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .unwrap();
        let handle = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 8];
            tcp.read_exact(&mut req).await.unwrap();
            assert_eq!(req, wire::ssl_request());
            tcp.write_all(&[answer]).await.unwrap();
            if answer != b'S' {
                return None;
            }
            let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(config)).accept(tcp).await.ok()?;
            let mut len = [0u8; 4];
            tls.read_exact(&mut len).await.unwrap();
            let mut body = vec![0u8; i32::from_be_bytes(len) as usize - 4];
            tls.read_exact(&mut body).await.unwrap();
            tls.write_all(&msg(b'R', &[0, 0, 0, 3])).await.unwrap();
            let (_, password) = wire::read_message(&mut tls, 1024).await.unwrap();
            let mut out = auth_ok();
            out.extend(ready());
            tls.write_all(&out).await.unwrap();
            let _ = tls.flush().await;
            // keep the connection up until the client is done with it
            let mut rest = Vec::new();
            let _ = tls.read_to_end(&mut rest).await;
            Some(password)
        });
        (port, handle)
    }

    #[tokio::test]
    async fn tls_is_negotiated_first_and_a_cleartext_password_then_goes_inside_it() {
        let (port, server) = tls_server(b'S').await;
        let t = Target { port, sslmode: SslMode::Require, ..target("tls-test-password") };
        let conn = Conn::connect(&t, 1 << 20).await.unwrap();
        assert!(conn.tls);
        conn.close().await;
        assert_eq!(server.await.unwrap(), Some(b"tls-test-password\0".to_vec()));
    }

    #[tokio::test]
    async fn verify_full_refuses_a_certificate_no_public_root_signed_and_require_refuses_no_tls() {
        let (port, server) = tls_server(b'S').await;
        let t = Target { port, sslmode: SslMode::VerifyFull, ..target("pw") };
        assert!(matches!(Conn::connect(&t, 1 << 20).await, Err(Error::Refused(_))));
        assert_eq!(server.await.unwrap(), None);

        let (port, server) = tls_server(b'N').await;
        let t = Target { port, sslmode: SslMode::Require, ..target("pw") };
        let Err(Error::Refused(why)) = Conn::connect(&t, 1 << 20).await else { panic!("connected without TLS") };
        assert!(why.contains("does not offer TLS"), "{why}");
        assert_eq!(server.await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_health_check_is_one_sync_round_trip() {
        let (mut conn, mut server) = logged_in().await;
        let srv = tokio::spawn(async move {
            let (tag, _) = frontend(&mut server).await;
            assert_eq!(tag, b'S');
            server.write_all(&ready()).await.unwrap();
            server
        });
        conn.ping().await.unwrap();
        let server = srv.await.unwrap();
        drop(server);
        // the server went away: the check fails and the connection is retired
        assert!(conn.ping().await.is_err());
        assert!(!conn.reusable());
    }
}
