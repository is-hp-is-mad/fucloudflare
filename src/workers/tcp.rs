//! `connect()` of `cloudflare:sockets`: TCP connections a script opens, with
//! TLS or without, on `js/tcp.js`. The host holds each by number; what the
//! script reads and writes on one are ops (crate::workers::ops).
//!
//! Where one may go is what a `fetch()` may reach and less: no private
//! address, no node of this fleet, and not port 25, on which a node would be
//! taken for a mail server that sends spam (as at Cloudflare).

use super::ops::Answer;
use crate::edge::upstream::{Stream, Tls};
use bytes::Bytes;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Mutex, Semaphore};

/// Connections one invocation may have.
const MAX: usize = 64;
/// Bytes read at a time.
const PIECE: usize = 64 * 1024;
/// How long the other side may leave what is written unread.
const WRITE_WAIT: Duration = Duration::from_secs(100);

/// What the prelude says when a connection was not made, in Cloudflare's words.
const NOT_MADE: &str = "proxy request failed, cannot connect to the specified address";

#[derive(Deserialize)]
pub(super) struct Open {
    host: String,
    port: u16,
    tls: bool,
}

#[derive(Deserialize)]
pub(super) struct Of {
    pub(super) id: usize,
    /// The name the certificate has to be for (`startTls`).
    #[serde(default)]
    pub(super) host: String,
}

pub(super) struct Conn {
    from: Mutex<Option<ReadHalf<Stream>>>,
    to: Mutex<Option<WriteHalf<Stream>>>,
    /// Closed with the connection: a read under way ends then.
    over: Semaphore,
}

/// The connections of an invocation; they go with it.
#[derive(Default)]
pub(super) struct Conns(Vec<Arc<Conn>>);

impl Conns {
    /// One to be opened: its number.
    pub(super) fn add(&mut self) -> Result<(usize, Arc<Conn>), String> {
        // (one nobody uses any more has its place in the list, and nothing else)
        if self.0.iter().filter(|c| !c.over.is_closed()).count() >= MAX || self.0.len() >= 16 * MAX {
            return Err("too many connections in one invocation".into());
        }
        let conn = Arc::new(Conn { from: Mutex::default(), to: Mutex::default(), over: Semaphore::new(0) });
        self.0.push(conn.clone());
        Ok((self.0.len() - 1, conn))
    }

    pub(super) fn get(&self, id: usize) -> Result<Arc<Conn>, String> {
        self.0.get(id).cloned().ok_or_else(|| "unknown connection".into())
    }
}

impl Conn {
    pub(super) async fn open(self: Arc<Self>, edge: Arc<crate::edge::Edge>, call: Open, id: usize) -> Result<Answer, String> {
        let made = edge.worker_tcp(&call.host, call.port, if call.tls { Tls::Verify } else { Tls::Off }).await;
        let stream = match made {
            Ok(stream) => stream,
            Err(why) => {
                self.over.close();
                tracing::debug!(host = %call.host, port = call.port, "a Worker's connection was not made: {why}");
                return Err(NOT_MADE.into());
            }
        };
        let addr = stream.peer_addr().map(|a| a.to_string()).ok();
        self.hold(stream).await;
        Ok(Answer::Text(serde_json::json!({ "id": id, "remote": addr }).to_string()))
    }

    async fn hold(&self, stream: Stream) {
        let (from, to) = tokio::io::split(stream);
        *self.from.lock().await = Some(from);
        *self.to.lock().await = Some(to);
    }

    /// The next bytes; `Null` at their end.
    pub(super) async fn read(self: Arc<Self>) -> Result<Answer, String> {
        let mut from = self.from.lock().await;
        let Some(half) = from.as_mut() else { return Ok(Answer::Null) };
        let mut buf = bytes::BytesMut::with_capacity(PIECE);
        let got = tokio::select! {
            got = half.read_buf(&mut buf) => got,
            _ = self.over.acquire() => return Ok(Answer::Null),
        };
        Ok(match got {
            // (a connection that is cut is at its end, as at Cloudflare)
            Ok(0) | Err(_) => Answer::Null,
            Ok(_) => Answer::Bytes(buf.freeze()),
        })
    }

    pub(super) async fn write(self: Arc<Self>, data: Bytes) -> Result<Answer, String> {
        let lost = || "Network connection lost.".to_string();
        let mut to = self.to.lock().await;
        let half = to.as_mut().ok_or_else(lost)?;
        let work = async {
            half.write_all(&data).await?;
            half.flush().await
        };
        tokio::select! {
            done = tokio::time::timeout(WRITE_WAIT, work) => done.map_err(|_| lost())?.map_err(|_| lost())?,
            _ = self.over.acquire() => return Err(lost()),
        }
        Ok(Answer::Null)
    }

    /// Nothing more is written; the other side may go on.
    pub(super) async fn finish(self: Arc<Self>) -> Result<Answer, String> {
        if let Some(half) = self.to.lock().await.as_mut() {
            let _ = tokio::time::timeout(Duration::from_secs(5), half.shutdown()).await;
        }
        Ok(Answer::Null)
    }

    pub(super) async fn close(self: Arc<Self>) -> Result<Answer, String> {
        self.over.close();
        let (from, to) = (self.from.lock().await.take(), self.to.lock().await.take());
        if let Some(mut to) = to {
            let _ = tokio::time::timeout(Duration::from_secs(5), to.shutdown()).await;
        }
        drop(from);
        Ok(Answer::Null)
    }

    /// From here on TLS, on the same connection.
    pub(super) async fn start_tls(self: Arc<Self>, edge: Arc<crate::edge::Edge>, host: String) -> Result<Answer, String> {
        let (from, to) = (self.from.lock().await.take(), self.to.lock().await.take());
        let (Some(from), Some(to)) = (from, to) else { return Err("The connection was closed before startTls could be started.".into()) };
        match edge.upstream.shake_hands(from.unsplit(to), &host).await {
            Ok(stream) => {
                self.hold(stream).await;
                Ok(Answer::Null)
            }
            Err(e) => {
                self.over.close();
                Err(format!("TLS peer's certificate is not trusted, or it speaks no TLS; reason = {e}"))
            }
        }
    }
}
