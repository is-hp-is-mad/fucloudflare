//! The panel's live channel: a WebSocket on which the panel hears that
//! something changed, so that it fetches the page it shows again instead of
//! asking every few seconds. Nothing but "changed" goes down it: what the
//! panel then fetches goes through the API as any request, with its own
//! credentials and checks.
//!
//! What is told: `{"t":"changed","what":"config"}` when the configuration's
//! fingerprint moved (what a node keeps for itself alone, which changes all
//! the time, does not move it), `"what":"accounts"` when users, sessions or
//! tokens changed.
//!
//! The credential comes as the first message (`{"token": "..."}`), not in the
//! address, where logs would keep it. A session that ends closes the channel
//! with 4401, after which the panel stops calling.

use crate::api::ApiState;
use crate::auth::{Client, Via};
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response;
use axum::Extension;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// How long the panel has to say who it is.
const HELLO: Duration = Duration::from_secs(10);
/// A change is told after this long, so that a burst of them is told once.
const SETTLE: Duration = Duration::from_secs(1);
/// And at most this often.
const EVERY: Duration = Duration::from_secs(3);
/// Something goes down the channel at least this often, so that proxies and
/// NATs on the way keep it open.
const PING: Duration = Duration::from_secs(25);
/// The credential is checked again this often (it may have been signed out).
const RECHECK: Duration = Duration::from_secs(60);
/// Close code: the credential is not (or no longer) good.
pub const ENDED: u16 = 4401;

pub async fn live(State(st): State<Arc<ApiState>>, Extension(from): Extension<Client>, ws: WebSocketUpgrade) -> Response {
    ws.max_message_size(4096).max_frame_size(4096).on_upgrade(move |socket| run(st, from, socket))
}

fn valid(st: &ApiState, from: &Client, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    if crate::auth::ct_eq(token.as_bytes(), st.token.as_bytes()) {
        return true;
    }
    if token.starts_with("fucf_s_") {
        return st.accounts.session(token).is_some_and(|p| !p.must_change_password && !matches!(p.via, Via::Agent) && !crate::api::access_rules::stops(st, &p, &from.ip));
    }
    // an accelerate node's credential or an agent's grant has no panel to keep fresh
    if token.starts_with(crate::fleetkey::PREFIX) {
        return false;
    }
    matches!(st.accounts.token(token, from.ip.parse().ok()), Some(Ok(p)) if !matches!(p.via, Via::Agent))
}

async fn close(socket: &mut WebSocket, code: u16) {
    let _ = socket.send(Message::Close(Some(CloseFrame { code, reason: "".into() }))).await;
}

async fn run(st: Arc<ApiState>, from: Client, mut socket: WebSocket) {
    let token = match tokio::time::timeout(HELLO, socket.recv()).await {
        Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str::<serde_json::Value>(text.as_str())
            .ok()
            .and_then(|v| v.get("token")?.as_str().map(str::to_string))
            .unwrap_or_default(),
        _ => return,
    };
    if !valid(&st, &from, &token) {
        close(&mut socket, ENDED).await;
        return;
    }
    if socket.send(Message::Text(r#"{"t":"hello"}"#.into())).await.is_err() {
        return;
    }
    let mut store = st.store.subscribe();
    let mut accounts = st.accounts.subscribe();
    store.borrow_and_update();
    accounts.borrow_and_update();
    let mut ping = tokio::time::interval_at(Instant::now() + PING, PING);
    let mut recheck = tokio::time::interval_at(Instant::now() + RECHECK, RECHECK);
    let mut last = Instant::now() - EVERY;
    let mut due: Option<Instant> = None;
    let (mut config, mut users) = (false, false);
    let mut version = st.store.version();
    let later = |last: Instant| Some((Instant::now() + SETTLE).max(last + EVERY));
    loop {
        tokio::select! {
            r = store.changed() => {
                if r.is_err() { break }
                let now = st.store.version();
                if now != version {
                    version = now;
                    config = true;
                    due = due.or_else(|| later(last));
                }
            }
            r = accounts.changed() => {
                if r.is_err() { break }
                users = true;
                due = due.or_else(|| later(last));
            }
            _ = tokio::time::sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() => {
                due = None;
                last = Instant::now();
                // (what changed may be a sign-in rule that this session does not meet)
                if !valid(&st, &from, &token) {
                    close(&mut socket, ENDED).await;
                    break;
                }
                let mut sent = Ok(());
                for (yes, what) in [(&mut config, "config"), (&mut users, "accounts")] {
                    if std::mem::take(yes) {
                        sent = socket.send(Message::Text(format!(r#"{{"t":"changed","what":"{what}"}}"#).into())).await;
                        if sent.is_err() { break }
                    }
                }
                if sent.is_err() { break }
            }
            _ = ping.tick() => {
                if socket.send(Message::Ping(Default::default())).await.is_err() { break }
            }
            _ = recheck.tick() => {
                if !valid(&st, &from, &token) {
                    close(&mut socket, ENDED).await;
                    break;
                }
            }
            m = socket.recv() => match m {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                Some(Ok(_)) => {}
            },
        }
    }
}
