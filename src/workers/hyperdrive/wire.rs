//! The PostgreSQL frontend/backend protocol (version 3.0), as far as a
//! Hyperdrive binding needs it: the startup and the authentication
//! exchanges, the extended query flow with text parameters and text
//! results, error and notice responses, cancel requests and terminate.
//!
//! Only byte-level encoding and decoding lives here, with no I/O beyond
//! reading one framed message, so every message can be checked against
//! bytes captured from the protocol documentation. The connection logic is
//! in `conn.rs`.
//!
//! Framing: every backend message is a one-byte tag, a big-endian `Int32`
//! length that counts itself but not the tag, and the payload. Frontend
//! messages are the same, except the startup packets (`SSLRequest`, the
//! startup message, `CancelRequest`), which have no tag.

use tokio::io::{AsyncRead, AsyncReadExt};

/// The protocol version a client asks for in its startup message (3.0).
pub const PROTOCOL_3_0: i32 = 196_608;
/// The code of the `SSLRequest` packet.
pub const SSL_REQUEST: i32 = 80_877_103;
/// The code of the `CancelRequest` packet.
pub const CANCEL_REQUEST: i32 = 80_877_102;

/// Why bytes could not be made into a message, or a message into bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// A message that does not have the shape its tag promises.
    Malformed(&'static str),
    /// A text the protocol sends as a C string holds a NUL byte, which would
    /// end it early on the server's side.
    Nul(&'static str),
    /// More than the protocol's 16-bit counts allow.
    TooMany(&'static str),
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WireError::Malformed(what) => write!(f, "malformed {what} message from the database"),
            WireError::Nul(what) => write!(f, "the {what} may not contain a NUL character"),
            WireError::TooMany(what) => write!(f, "too many {what}"),
        }
    }
}

// ----------------------------------------------------------- frontend ----

/// A tagged frontend message: the tag, the length (counting itself), the body.
fn frame(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(tag);
    out.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Append `text` and its terminating NUL, refusing a NUL inside it.
fn cstr(out: &mut Vec<u8>, text: &str, what: &'static str) -> Result<(), WireError> {
    if text.as_bytes().contains(&0) {
        return Err(WireError::Nul(what));
    }
    out.extend_from_slice(text.as_bytes());
    out.push(0);
    Ok(())
}

/// `SSLRequest`: asks the server whether it speaks TLS on this connection.
pub fn ssl_request() -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&8i32.to_be_bytes());
    out[4..].copy_from_slice(&SSL_REQUEST.to_be_bytes());
    out
}

/// `CancelRequest`: sent on a new connection, it asks the server to stop
/// what the backend `pid` (whose secret is `key`) is running.
pub fn cancel_request(pid: i32, key: i32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&16i32.to_be_bytes());
    out[4..8].copy_from_slice(&CANCEL_REQUEST.to_be_bytes());
    out[8..12].copy_from_slice(&pid.to_be_bytes());
    out[12..].copy_from_slice(&key.to_be_bytes());
    out
}

/// The startup message: protocol 3.0, then `user`, `database` and `params`
/// as name/value C strings, closed by an empty name.
pub fn startup(user: &str, database: &str, params: &[(&str, &str)]) -> Result<Vec<u8>, WireError> {
    let mut body = Vec::new();
    body.extend_from_slice(&PROTOCOL_3_0.to_be_bytes());
    for (name, value) in [("user", user), ("database", database)].into_iter().chain(params.iter().copied()) {
        cstr(&mut body, name, "startup parameter name")?;
        cstr(&mut body, value, "startup parameter")?;
    }
    body.push(0);
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// `PasswordMessage` for cleartext and MD5 authentication.
pub fn password(text: &str) -> Result<Vec<u8>, WireError> {
    let mut body = Vec::new();
    cstr(&mut body, text, "password")?;
    Ok(frame(b'p', &body))
}

/// `SASLInitialResponse`: the chosen mechanism and the client's first message.
pub fn sasl_initial(mechanism: &str, data: &[u8]) -> Result<Vec<u8>, WireError> {
    let mut body = Vec::new();
    cstr(&mut body, mechanism, "SASL mechanism")?;
    body.extend_from_slice(&(data.len() as i32).to_be_bytes());
    body.extend_from_slice(data);
    Ok(frame(b'p', &body))
}

/// `SASLResponse`: a later client message of the SASL exchange.
pub fn sasl_response(data: &[u8]) -> Vec<u8> {
    frame(b'p', data)
}

/// `Parse` of the unnamed statement, leaving every parameter's type to the
/// server (type OID 0), as drivers do for text parameters.
pub fn parse(sql: &str, params: usize) -> Result<Vec<u8>, WireError> {
    let count = i16::try_from(params).map_err(|_| WireError::TooMany("parameters"))?;
    let mut body = Vec::new();
    body.push(0); // unnamed statement
    cstr(&mut body, sql, "query")?;
    body.extend_from_slice(&count.to_be_bytes());
    for _ in 0..params {
        body.extend_from_slice(&0i32.to_be_bytes());
    }
    Ok(frame(b'P', &body))
}

/// `Bind` of the unnamed statement to the unnamed portal: every parameter
/// and every result column in text format (no format codes means text),
/// `None` as SQL NULL.
pub fn bind(params: &[Option<String>]) -> Result<Vec<u8>, WireError> {
    let count = i16::try_from(params.len()).map_err(|_| WireError::TooMany("parameters"))?;
    let mut body = vec![0, 0]; // unnamed portal, unnamed statement
    body.extend_from_slice(&0i16.to_be_bytes()); // parameter formats: all text
    body.extend_from_slice(&count.to_be_bytes());
    for p in params {
        match p {
            None => body.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(text) => {
                let len = i32::try_from(text.len()).map_err(|_| WireError::TooMany("bytes in a parameter"))?;
                body.extend_from_slice(&len.to_be_bytes());
                body.extend_from_slice(text.as_bytes());
            }
        }
    }
    body.extend_from_slice(&0i16.to_be_bytes()); // result formats: all text
    Ok(frame(b'B', &body))
}

/// `Describe` of the unnamed portal (its row description, or `NoData`).
pub fn describe_portal() -> Vec<u8> {
    frame(b'D', &[b'P', 0])
}

/// `Execute` of the unnamed portal, returning at most `max_rows` rows
/// before `PortalSuspended` (0 would mean no limit; never sent here).
pub fn execute(max_rows: i32) -> Vec<u8> {
    let mut body = vec![0];
    body.extend_from_slice(&max_rows.to_be_bytes());
    frame(b'E', &body)
}

/// `Sync`: ends the extended query; the server answers `ReadyForQuery`.
pub fn sync() -> Vec<u8> {
    frame(b'S', &[])
}

/// `Terminate`: the polite way to close a connection.
pub fn terminate() -> Vec<u8> {
    frame(b'X', &[])
}

// ------------------------------------------------------------ backend ----

/// One `Authentication*` request of the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Auth {
    Ok,
    Cleartext,
    Md5([u8; 4]),
    /// The SASL mechanisms the server offers.
    Sasl(Vec<String>),
    SaslContinue(Vec<u8>),
    SaslFinal(Vec<u8>),
    /// Kerberos, GSSAPI, SSPI and others this client does not do.
    Other(i32),
}

/// A column of a row description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub type_oid: u32,
}

/// The fields of an `ErrorResponse` or a `NoticeResponse` that a Worker
/// may want; the rest (file, line, routine, ...) are dropped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PgError {
    pub severity: String,
    pub code: String,
    pub message: String,
    pub detail: Option<String>,
    pub hint: Option<String>,
    pub position: Option<String>,
}

impl std::fmt::Display for PgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {} ({})", self.severity, self.message, self.code)
    }
}

/// A backend message, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Backend {
    Auth(Auth),
    ParameterStatus(String, String),
    BackendKey { pid: i32, key: i32 },
    /// `ReadyForQuery` and the transaction status: `I` idle, `T` in a
    /// transaction, `E` in a failed transaction.
    Ready(u8),
    RowDescription(Vec<Field>),
    /// One row; `None` is SQL NULL. Values are text (UTF-8, as the startup
    /// message asks for; anything else is replaced, not refused).
    DataRow(Vec<Option<String>>),
    CommandComplete(String),
    EmptyQuery,
    Error(PgError),
    Notice(PgError),
    ParseComplete,
    BindComplete,
    CloseComplete,
    NoData,
    PortalSuspended,
    ParameterDescription,
    Notification,
    NegotiateProtocolVersion,
    CopyIn,
    CopyOut,
    CopyBoth,
    CopyData,
    CopyDone,
    /// A tag this client does not know.
    Unknown(u8),
}

/// Reads the fixed-width and C-string parts of a payload.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
    what: &'static str,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8], what: &'static str) -> Self {
        Cursor { buf, pos: 0, what }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.buf.len()).ok_or(WireError::Malformed(self.what))?;
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    fn i16(&mut self) -> Result<i16, WireError> {
        let b = self.take(2)?;
        Ok(i16::from_be_bytes([b[0], b[1]]))
    }

    fn i32(&mut self) -> Result<i32, WireError> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn cstr(&mut self) -> Result<String, WireError> {
        let rest = &self.buf[self.pos..];
        let end = rest.iter().position(|&b| b == 0).ok_or(WireError::Malformed(self.what))?;
        self.pos += end + 1;
        Ok(String::from_utf8_lossy(&rest[..end]).into_owned())
    }

    fn rest(&mut self) -> &'a [u8] {
        let out = &self.buf[self.pos..];
        self.pos = self.buf.len();
        out
    }

    fn done(&self) -> Result<(), WireError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(WireError::Malformed(self.what))
        }
    }
}

/// The fields of an error or notice; each field text is cut at a length
/// that no real message reaches, so a hostile server cannot make a Worker
/// carry megabytes in an exception.
fn error_fields(body: &[u8], what: &'static str) -> Result<PgError, WireError> {
    const MAX_FIELD: usize = 4096;
    let cut = |s: String| if s.len() > MAX_FIELD { s.chars().take(MAX_FIELD).collect() } else { s };
    let mut c = Cursor::new(body, what);
    let mut e = PgError::default();
    loop {
        let code = c.u8()?;
        if code == 0 {
            break;
        }
        let value = cut(c.cstr()?);
        match code {
            // `V` is the severity that is never translated
            b'V' => e.severity = value,
            b'S' if e.severity.is_empty() => e.severity = value,
            b'C' => e.code = value,
            b'M' => e.message = value,
            b'D' => e.detail = Some(value),
            b'H' => e.hint = Some(value),
            b'P' => e.position = Some(value),
            _ => {}
        }
    }
    c.done()?;
    Ok(e)
}

/// Decode one backend message from its tag and payload.
pub fn decode(tag: u8, body: &[u8]) -> Result<Backend, WireError> {
    let empty = |m: Backend, what: &'static str| if body.is_empty() { Ok(m) } else { Err(WireError::Malformed(what)) };
    Ok(match tag {
        b'R' => {
            let mut c = Cursor::new(body, "authentication");
            let auth = match c.i32()? {
                0 => Auth::Ok,
                3 => Auth::Cleartext,
                5 => {
                    let s = c.take(4)?;
                    Auth::Md5([s[0], s[1], s[2], s[3]])
                }
                10 => {
                    let mut mechs = Vec::new();
                    loop {
                        let m = c.cstr()?;
                        if m.is_empty() {
                            break;
                        }
                        mechs.push(m);
                    }
                    Auth::Sasl(mechs)
                }
                11 => Auth::SaslContinue(c.rest().to_vec()),
                12 => Auth::SaslFinal(c.rest().to_vec()),
                other => {
                    c.rest();
                    Auth::Other(other)
                }
            };
            c.done()?;
            Backend::Auth(auth)
        }
        b'S' => {
            let mut c = Cursor::new(body, "parameter status");
            let (name, value) = (c.cstr()?, c.cstr()?);
            c.done()?;
            Backend::ParameterStatus(name, value)
        }
        b'K' => {
            let mut c = Cursor::new(body, "backend key data");
            let (pid, key) = (c.i32()?, c.i32()?);
            c.done()?;
            Backend::BackendKey { pid, key }
        }
        b'Z' => {
            let mut c = Cursor::new(body, "ready for query");
            let status = c.u8()?;
            c.done()?;
            if !matches!(status, b'I' | b'T' | b'E') {
                return Err(WireError::Malformed("ready for query"));
            }
            Backend::Ready(status)
        }
        b'T' => {
            let mut c = Cursor::new(body, "row description");
            let n = c.i16()?;
            if n < 0 {
                return Err(WireError::Malformed("row description"));
            }
            let mut fields = Vec::with_capacity(n as usize);
            for _ in 0..n {
                let name = c.cstr()?;
                c.take(4 + 2)?; // table OID, column number
                let type_oid = c.i32()? as u32;
                c.take(2 + 4 + 2)?; // type size, type modifier, format code
                fields.push(Field { name, type_oid });
            }
            c.done()?;
            Backend::RowDescription(fields)
        }
        b'D' => {
            let mut c = Cursor::new(body, "data row");
            let n = c.i16()?;
            if n < 0 {
                return Err(WireError::Malformed("data row"));
            }
            let mut values = Vec::with_capacity(n as usize);
            for _ in 0..n {
                let len = c.i32()?;
                values.push(match len {
                    -1 => None,
                    l if l < 0 => return Err(WireError::Malformed("data row")),
                    l => Some(String::from_utf8_lossy(c.take(l as usize)?).into_owned()),
                });
            }
            c.done()?;
            Backend::DataRow(values)
        }
        b'C' => {
            let mut c = Cursor::new(body, "command complete");
            let tag = c.cstr()?;
            c.done()?;
            Backend::CommandComplete(tag)
        }
        b'E' => Backend::Error(error_fields(body, "error response")?),
        b'N' => Backend::Notice(error_fields(body, "notice response")?),
        b'I' => empty(Backend::EmptyQuery, "empty query response")?,
        b'1' => empty(Backend::ParseComplete, "parse complete")?,
        b'2' => empty(Backend::BindComplete, "bind complete")?,
        b'3' => empty(Backend::CloseComplete, "close complete")?,
        b'n' => empty(Backend::NoData, "no data")?,
        b's' => empty(Backend::PortalSuspended, "portal suspended")?,
        b't' => Backend::ParameterDescription,
        b'A' => Backend::Notification,
        b'v' => Backend::NegotiateProtocolVersion,
        b'G' => Backend::CopyIn,
        b'H' => Backend::CopyOut,
        b'W' => Backend::CopyBoth,
        b'd' => Backend::CopyData,
        b'c' => Backend::CopyDone,
        other => Backend::Unknown(other),
    })
}

/// The number of rows a `CommandComplete` tag reports (`SELECT 3`,
/// `INSERT 0 3`, `UPDATE 3`, ...), or `None` for commands without one
/// (`CREATE TABLE`, `BEGIN`).
pub fn rows_of(tag: &str) -> Option<u64> {
    let mut words = tag.split(' ');
    let command = words.next()?;
    let last = words.next_back()?;
    match command {
        "SELECT" | "INSERT" | "UPDATE" | "DELETE" | "MERGE" | "FETCH" | "MOVE" | "COPY" => last.parse().ok(),
        _ => None,
    }
}

/// Read one framed backend message: its tag and payload. A length below
/// the frame's own four bytes or above `max` is refused before anything is
/// allocated for it.
pub async fn read_message<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> std::io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    r.read_exact(&mut head).await?;
    let len = i32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    let body_len = usize::try_from(len).ok().and_then(|l| l.checked_sub(4)).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "negative message length from the database"))?;
    if body_len > max {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "message from the database larger than the result limit"));
    }
    let mut body = vec![0u8; body_len];
    r.read_exact(&mut body).await?;
    Ok((head[0], body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ssl_and_cancel_packets_match_the_documented_bytes() {
        assert_eq!(ssl_request(), [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]);
        assert_eq!(cancel_request(1234, -2), [0, 0, 0, 16, 0x04, 0xd2, 0x16, 0x2e, 0, 0, 0x04, 0xd2, 0xff, 0xff, 0xff, 0xfe]);
    }

    #[test]
    fn a_startup_message_lists_user_database_and_parameters_and_ends_with_a_nul() {
        let bytes = startup("app", "shop", &[("client_encoding", "UTF8")]).unwrap();
        let mut want = Vec::new();
        want.extend_from_slice(&[0, 3, 0, 0]);
        want.extend_from_slice(b"user\0app\0database\0shop\0client_encoding\0UTF8\0\0");
        let mut framed = ((want.len() + 4) as i32).to_be_bytes().to_vec();
        framed.extend_from_slice(&want);
        assert_eq!(bytes, framed);
        assert_eq!(startup("a\0b", "shop", &[]), Err(WireError::Nul("startup parameter")));
    }

    #[test]
    fn the_extended_query_messages_match_hand_built_bytes() {
        assert_eq!(parse("SELECT $1", 1).unwrap(), b"P\0\0\0\x15\0SELECT $1\0\0\x01\0\0\0\0".to_vec());
        assert_eq!(
            bind(&[Some("42".into()), None]).unwrap(),
            b"B\0\0\0\x16\0\0\0\0\0\x02\0\0\0\x0242\xff\xff\xff\xff\0\0".to_vec()
        );
        assert_eq!(describe_portal(), b"D\0\0\0\x06P\0".to_vec());
        assert_eq!(execute(1001), b"E\0\0\0\x09\0\0\0\x03\xe9".to_vec());
        assert_eq!(sync(), b"S\0\0\0\x04".to_vec());
        assert_eq!(terminate(), b"X\0\0\0\x04".to_vec());
        assert_eq!(password("pw").unwrap(), b"p\0\0\0\x07pw\0".to_vec());
        assert_eq!(sasl_initial("SCRAM-SHA-256", b"n,,").unwrap(), b"p\0\0\0\x19SCRAM-SHA-256\0\0\0\0\x03n,,".to_vec());
        assert_eq!(sasl_response(b"c=biws"), b"p\0\0\0\x0ac=biws".to_vec());
    }

    #[test]
    fn a_query_with_a_nul_or_too_many_parameters_is_refused_before_sending() {
        assert_eq!(parse("SELECT 1\0; DROP TABLE t", 0), Err(WireError::Nul("query")));
        assert_eq!(parse("SELECT 1", 40_000), Err(WireError::TooMany("parameters")));
        assert_eq!(bind(&vec![None; 40_000]), Err(WireError::TooMany("parameters")));
        assert_eq!(password("a\0"), Err(WireError::Nul("password")));
    }

    #[test]
    fn authentication_requests_decode() {
        assert_eq!(decode(b'R', &[0, 0, 0, 0]), Ok(Backend::Auth(Auth::Ok)));
        assert_eq!(decode(b'R', &[0, 0, 0, 3]), Ok(Backend::Auth(Auth::Cleartext)));
        assert_eq!(decode(b'R', &[0, 0, 0, 5, 1, 2, 3, 4]), Ok(Backend::Auth(Auth::Md5([1, 2, 3, 4]))));
        assert_eq!(
            decode(b'R', b"\0\0\0\x0aSCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0"),
            Ok(Backend::Auth(Auth::Sasl(vec!["SCRAM-SHA-256-PLUS".into(), "SCRAM-SHA-256".into()])))
        );
        assert_eq!(decode(b'R', b"\0\0\0\x0br=abc"), Ok(Backend::Auth(Auth::SaslContinue(b"r=abc".to_vec()))));
        assert_eq!(decode(b'R', b"\0\0\0\x0cv=xyz"), Ok(Backend::Auth(Auth::SaslFinal(b"v=xyz".to_vec()))));
        assert_eq!(decode(b'R', &[0, 0, 0, 7]), Ok(Backend::Auth(Auth::Other(7))));
        // cut short: an MD5 request without its salt, a SASL list without its end
        assert!(decode(b'R', &[0, 0, 0, 5, 1]).is_err());
        assert!(decode(b'R', b"\0\0\0\x0aSCRAM-SHA-256").is_err());
        assert!(decode(b'R', &[0, 0]).is_err());
    }

    #[test]
    fn session_messages_decode_and_trailing_bytes_are_refused() {
        assert_eq!(decode(b'S', b"server_version\x0016.2\0"), Ok(Backend::ParameterStatus("server_version".into(), "16.2".into())));
        assert_eq!(decode(b'K', &[0, 0, 0x30, 0x39, 0, 0, 0, 7]), Ok(Backend::BackendKey { pid: 12345, key: 7 }));
        assert!(decode(b'K', &[0, 0, 0x30, 0x39, 0, 0, 0, 7, 9]).is_err());
        assert_eq!(decode(b'Z', b"I"), Ok(Backend::Ready(b'I')));
        assert_eq!(decode(b'Z', b"T"), Ok(Backend::Ready(b'T')));
        assert!(decode(b'Z', b"Q").is_err());
        assert!(decode(b'Z', b"").is_err());
        assert_eq!(decode(b'1', b""), Ok(Backend::ParseComplete));
        assert!(decode(b'1', b"x").is_err());
        assert_eq!(decode(b'n', b""), Ok(Backend::NoData));
        assert_eq!(decode(b's', b""), Ok(Backend::PortalSuspended));
        assert_eq!(decode(b'?', b"whatever"), Ok(Backend::Unknown(b'?')));
    }

    #[test]
    fn a_row_description_and_data_rows_decode_as_text_with_nulls() {
        // two columns: id int4 (23), name text (25)
        let mut t = vec![0, 2];
        for (name, oid) in [("id", 23i32), ("name", 25)] {
            t.extend_from_slice(name.as_bytes());
            t.push(0);
            t.extend_from_slice(&[0, 0, 0x40, 0x00, 0, 1]);
            t.extend_from_slice(&oid.to_be_bytes());
            t.extend_from_slice(&[0, 4, 0xff, 0xff, 0xff, 0xff, 0, 0]);
        }
        assert_eq!(
            decode(b'T', &t),
            Ok(Backend::RowDescription(vec![Field { name: "id".into(), type_oid: 23 }, Field { name: "name".into(), type_oid: 25 }]))
        );
        assert!(decode(b'T', &t[..t.len() - 1]).is_err());
        let row = b"\0\x02\0\0\0\x017\xff\xff\xff\xff";
        assert_eq!(decode(b'D', row), Ok(Backend::DataRow(vec![Some("7".into()), None])));
        // a length running past the message, a negative length other than -1
        assert!(decode(b'D', b"\0\x01\0\0\0\x09ab").is_err());
        assert!(decode(b'D', b"\0\x01\xff\xff\xff\xfe").is_err());
        assert!(decode(b'D', b"\xff\xff").is_err());
        assert_eq!(decode(b'C', b"SELECT 2\0"), Ok(Backend::CommandComplete("SELECT 2".into())));
    }

    #[test]
    fn an_error_response_keeps_the_fields_a_worker_needs() {
        let body = b"SERROR\0VERROR\0C42P01\0Mrelation \"nope\" does not exist\0P15\0Fparse_relation.c\0L1449\0\0";
        let Ok(Backend::Error(e)) = decode(b'E', body) else { panic!("not an error") };
        assert_eq!((e.severity.as_str(), e.code.as_str(), e.message.as_str(), e.position.as_deref()), ("ERROR", "42P01", "relation \"nope\" does not exist", Some("15")));
        assert_eq!((e.detail, e.hint), (None, None));
        // without the closing NUL
        assert!(decode(b'E', b"SERROR\0").is_err());
        // a huge field is cut
        let mut big = b"M".to_vec();
        big.extend(std::iter::repeat_n(b'x', 100_000));
        big.extend_from_slice(b"\0\0");
        let Ok(Backend::Notice(n)) = decode(b'N', &big) else { panic!("not a notice") };
        assert_eq!(n.message.len(), 4096);
    }

    #[test]
    fn command_tags_give_their_row_counts() {
        assert_eq!(rows_of("SELECT 3"), Some(3));
        assert_eq!(rows_of("INSERT 0 12"), Some(12));
        assert_eq!(rows_of("UPDATE 0"), Some(0));
        assert_eq!(rows_of("CREATE TABLE"), None);
        assert_eq!(rows_of("BEGIN"), None);
        assert_eq!(rows_of(""), None);
    }

    #[tokio::test]
    async fn framed_messages_are_read_and_oversized_or_broken_lengths_refused() {
        let mut ok: &[u8] = b"Z\0\0\0\x05IC\0\0\0\x0dSELECT 1\0";
        assert_eq!(read_message(&mut ok, 1024).await.unwrap(), (b'Z', b"I".to_vec()));
        assert_eq!(read_message(&mut ok, 1024).await.unwrap(), (b'C', b"SELECT 1\0".to_vec()));
        assert!(read_message(&mut ok, 1024).await.is_err());
        let mut short: &[u8] = b"Z\0\0\0\x03";
        assert!(read_message(&mut short, 1024).await.is_err());
        let mut negative: &[u8] = b"Z\xff\xff\xff\xff";
        assert!(read_message(&mut negative, 1024).await.is_err());
        let mut huge: &[u8] = b"D\x7f\xff\xff\xff";
        assert_eq!(read_message(&mut huge, 1 << 20).await.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }
}
