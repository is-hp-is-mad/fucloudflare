//! How an agent gets in to the MCP endpoint (crate::mcp): OAuth 2.1 with
//! PKCE, as MCP clients speak it, where the grant is given only by the
//! agent's owner signing in to the panel afresh, two-step verification
//! included, on a page of this node's own.
//!
//! 1. The endpoint answers an agent without a grant `401` with
//!    `WWW-Authenticate: Bearer resource_metadata=…`; the metadata
//!    (`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`)
//!    names the endpoints below.
//! 2. The agent registers itself (`POST /client/v4/mcp/register`, RFC 7591):
//!    its name and where to send the browser back. Nothing is kept: the
//!    client id is that registration, sealed with the fleet's own key.
//! 3. It sends its owner's browser to `GET /client/v4/mcp/authorize`. The page
//!    has them sign in again, whatever session the panel already has, with a
//!    password and the second step, a passkey, or single sign-on with
//!    `prompt=login`, then shows who asks and asks them to allow it.
//! 4. Allowing it (`POST /client/v4/mcp/authorize/approve`) takes a session
//!    opened in the last ten minutes, and gives a code good for two minutes
//!    and one use. The page signs that session out again.
//! 5. The agent trades the code and its PKCE verifier for its grant
//!    (`POST /client/v4/mcp/token`): an API token of its owner's, good for
//!    90 days, that is taken only by the MCP endpoint and the requests its
//!    tool calls make (crate::api::auth). It is never rolled or reshaped,
//!    only deleted; after it runs out the agent asks again the same way.

use std::{collections::HashMap, sync::Arc};

use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};

use crate::{
    api::ApiState,
    auth::{Client, Principal, Via},
};

/// How long an agent's grant lasts.
pub const GRANT_DAYS: i64 = 90;
/// How recently its owner must have signed in to allow it.
const FRESH_SECS: i64 = 600;
/// How long the code given to the agent lasts.
const CODE_SECS: i64 = 120;
/// How long a registration lasts (it is only a name and where to come back to).
const REGISTRATION_SECS: i64 = 10 * 365 * 86400;
const MCP_PATH: &str = "/client/v4/mcp";

type St = State<Arc<ApiState>>;

/// Where this node is reached: the panel's host if it has one, otherwise the
/// host the request was sent to (plain http only to the node itself).
pub fn base_url(headers: &HeaderMap, panel_host: Option<&str>) -> String {
    if let Some(ph) = panel_host.map(str::trim).filter(|s| !s.is_empty()) {
        return format!("https://{}", ph.trim_end_matches('.'));
    }
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()).unwrap_or("localhost");
    let host: String = host.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']')).collect();
    let local = host.starts_with("127.0.0.1") || host.starts_with("localhost") || host.starts_with("[::1]");
    format!("{}://{host}", if local { "http" } else { "https" })
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    (status, Json(json!({ "error": error, "error_description": description }))).into_response()
}

/// The MCP endpoint's answer to a request without an agent's grant.
pub fn unauthorized(headers: &HeaderMap, panel_host: Option<&str>) -> Response {
    let base = base_url(headers, panel_host);
    let body = json!({
        "success": false,
        "errors": [{ "code": 10000, "message": "Authentication error: the MCP endpoint takes an agent's grant, which its owner gives by signing in again (see the WWW-Authenticate header)" }],
        "messages": [],
        "result": null,
    });
    let mut resp = (StatusCode::UNAUTHORIZED, Json(body)).into_response();
    let challenge = format!("Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource{MCP_PATH}\"");
    if let Ok(v) = HeaderValue::from_str(&challenge) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    resp
}

/// `GET /.well-known/oauth-protected-resource[/client/v4/mcp]` (RFC 9728).
pub async fn protected_resource(State(st): St, headers: HeaderMap) -> Response {
    let base = base_url(&headers, st.panel_host.as_deref());
    Json(json!({
        "resource": format!("{base}{MCP_PATH}"),
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "resource_name": "fucf",
    }))
    .into_response()
}

/// `GET /.well-known/oauth-authorization-server` (RFC 8414).
pub async fn authorization_server(State(st): St, headers: HeaderMap) -> Response {
    let base = base_url(&headers, st.panel_host.as_deref());
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}{MCP_PATH}/authorize"),
        "token_endpoint": format!("{base}{MCP_PATH}/token"),
        "registration_endpoint": format!("{base}{MCP_PATH}/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
    }))
    .into_response()
}

// --------------------------------------------------------- registration ----

/// A place an agent may have the browser sent back to: https anywhere, or
/// http to this very computer (RFC 8252), with no user part or fragment.
fn usable_redirect(uri: &str) -> bool {
    if uri.len() > 500 || uri.chars().any(|c| c.is_control() || c.is_whitespace()) || uri.contains('#') {
        return false;
    }
    let (https, rest) = match (uri.strip_prefix("https://"), uri.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (_, Some(rest)) => (false, rest),
        _ => return false,
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    if https {
        return true;
    }
    let host = if authority.starts_with("[::1]") { "[::1]" } else { authority.split(':').next().unwrap_or_default() };
    let port = &authority[host.len()..];
    matches!(host, "localhost" | "127.0.0.1" | "[::1]") && (port.is_empty() || port.strip_prefix(':').is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())))
}

/// The same place, for a loopback address whatever its port (RFC 8252 §7.3).
fn same_redirect(registered: &str, asked: &str) -> bool {
    if registered == asked {
        return true;
    }
    let loopback = |u: &str| -> Option<(String, String)> {
        let rest = u.strip_prefix("http://")?;
        let (authority, path) = rest.find(['/', '?']).map(|i| rest.split_at(i)).unwrap_or((rest, ""));
        let host = if authority.starts_with("[::1]") { "[::1]" } else { authority.split(':').next()? };
        matches!(host, "localhost" | "127.0.0.1" | "[::1]").then(|| (host.to_string(), path.to_string()))
    };
    matches!((loopback(registered), loopback(asked)), (Some(a), Some(b)) if a == b)
}

/// `POST /client/v4/mcp/register` (RFC 7591).
pub async fn register(State(st): St, bytes: Bytes) -> Response {
    let Ok(b) = serde_json::from_slice::<Value>(&bytes) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata", "the body is not JSON");
    };
    let uris: Vec<String> = b["redirect_uris"].as_array().map(|a| a.iter().filter_map(|u| u.as_str().map(String::from)).collect()).unwrap_or_default();
    if uris.is_empty() || uris.len() > 5 {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", "give one to five redirect_uris");
    }
    if let Some(bad) = uris.iter().find(|u| !usable_redirect(u)) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", &format!("{bad}: only https://, or http:// to localhost, 127.0.0.1 or [::1]"));
    }
    if b["grant_types"].as_array().is_some_and(|g| g.iter().any(|g| g.as_str() != Some("authorization_code") && g.as_str() != Some("refresh_token"))) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata", "only the authorization_code grant is given here");
    }
    let name: String = b["client_name"].as_str().unwrap_or("an MCP client").chars().filter(|c| !c.is_control()).take(80).collect();
    let name = if name.trim().is_empty() { "an MCP client".to_string() } else { name.trim().to_string() };
    let client_id = st.accounts.seal_agent('r', &json!({ "n": name, "u": uris }), REGISTRATION_SECS);
    (
        StatusCode::CREATED,
        Json(json!({
            "client_id": client_id,
            "client_id_issued_at": crate::auth::unix_now(),
            "client_name": name,
            "redirect_uris": uris,
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        })),
    )
        .into_response()
}

/// A request to be allowed in, as the authorize page and its approval send it.
struct Ask {
    client_id: String,
    name: String,
    redirect_uri: String,
    challenge: String,
    state: Option<String>,
}

/// Check what an agent asks for against its registration. Nothing goes
/// back to `redirect_uri` until this has passed.
fn ask(st: &ApiState, q: &HashMap<String, String>) -> Result<Ask, String> {
    let get = |k: &str| q.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let client_id = get("client_id").ok_or("no client_id")?;
    let reg = st.accounts.open_agent('r', &client_id).ok_or("this client is not registered here (or the registration is not this fleet's)")?;
    let redirect_uri = get("redirect_uri").ok_or("no redirect_uri")?;
    let known = reg["u"].as_array().into_iter().flatten().filter_map(Value::as_str).any(|u| same_redirect(u, &redirect_uri));
    if !known || !usable_redirect(&redirect_uri) {
        return Err("redirect_uri is not one the client registered".into());
    }
    if get("response_type").as_deref() != Some("code") {
        return Err("response_type must be code".into());
    }
    let challenge = get("code_challenge").ok_or("no code_challenge: PKCE (S256) is required")?;
    if get("code_challenge_method").as_deref() != Some("S256") || challenge.len() != 43 || !challenge.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err("code_challenge must be S256 (43 base64url characters)".into());
    }
    let state = get("state");
    if state.as_ref().is_some_and(|s| s.len() > 500) {
        return Err("state is too long".into());
    }
    Ok(Ask { client_id, name: reg["n"].as_str().unwrap_or("an MCP client").to_string(), redirect_uri, challenge, state })
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

fn page(status: StatusCode, body: String) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<meta name=\"referrer\" content=\"no-referrer\"><title>允许 agent 连接 fucf</title><style>{STYLE}</style></head><body><main>{body}</main></body></html>"
    );
    let mut resp = (status, axum::response::Html(html)).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// `GET /client/v4/mcp/authorize`: the page where the owner signs in afresh and allows the agent.
pub async fn authorize_page(State(st): St, Query(q): Query<HashMap<String, String>>) -> Response {
    let a = match ask(&st, &q) {
        Ok(a) => a,
        Err(why) => return page(StatusCode::BAD_REQUEST, format!("<h1>无法授权</h1><p class=\"err\">{}</p><p>请回到 agent 重新发起连接。</p>", esc(&why))),
    };
    let back = a.redirect_uri.split(['?']).next().unwrap_or_default();
    page(
        StatusCode::OK,
        format!(
            "<h1>允许 agent 连接 fucf</h1>\
<p><b>{name}</b> 想用你的身份通过 MCP 管理 fucf，授权后会回到 <code>{back}</code>。</p>\
<p class=\"sub\">要先重新登录一次面板，开了两步验证的也要完成。授权有效 {GRANT_DAYS} 天，只能用于 MCP，可以在面板的 API 令牌里删掉。</p>\
<div id=\"app\" data-ok=\"1\"></div><noscript>这个页面需要 JavaScript。</noscript>\
<script src=\"/client/v4/mcp/authorize.js\"></script>",
            name = esc(&a.name),
            back = esc(back),
        ),
    )
}

/// `GET /client/v4/mcp/authorize.js`: the page's script (kept apart, so the page runs no inline script).
pub async fn authorize_js() -> Response {
    let mut resp = ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], SCRIPT).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// `POST /client/v4/mcp/authorize/approve`: with a session just opened, the
/// owner allows (or turns away) the agent; the answer is where to send the
/// browser.
pub async fn approve(State(st): St, axum::Extension(who): axum::Extension<Principal>, bytes: Bytes) -> Response {
    let refuse = |status: StatusCode, code: u32, msg: &str| {
        (status, Json(json!({ "success": false, "errors": [{ "code": code, "message": msg }], "messages": [], "result": null }))).into_response()
    };
    let (Via::Session, Some(session), Some(user_id)) = (who.via, who.session_id.as_deref(), who.user_id.clone()) else {
        return refuse(StatusCode::FORBIDDEN, 2010, "an agent is allowed in only from a panel sign-in made for it");
    };
    let opened = st.accounts.session_opened(session).unwrap_or(0);
    if crate::auth::unix_now() - opened > FRESH_SECS {
        return refuse(StatusCode::FORBIDDEN, 2004, "sign in again to allow an agent: the sign-in must be fresh");
    }
    let q: HashMap<String, String> = match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(m)) => m.into_iter().filter_map(|(k, v)| v.as_str().map(|v| (k, v.to_string()))).collect(),
        _ => return refuse(StatusCode::BAD_REQUEST, 1000, "send the authorize parameters as a JSON object"),
    };
    let a = match ask(&st, &q) {
        Ok(a) => a,
        Err(why) => return refuse(StatusCode::BAD_REQUEST, 1000, &why),
    };
    let enc = |s: &str| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string();
    let sep = if a.redirect_uri.contains('?') { '&' } else { '?' };
    let state = a.state.as_deref().map(|s| format!("&state={}", enc(s))).unwrap_or_default();
    let redirect = if q.get("decision").map(String::as_str) == Some("allow") {
        let code = st.accounts.seal_agent(
            'c',
            &json!({ "u": user_id, "cid": crate::auth::digest_hex(a.client_id.as_bytes()), "ru": a.redirect_uri, "ch": a.challenge, "n": a.name }),
            CODE_SECS,
        );
        format!("{}{sep}code={}{state}", a.redirect_uri, enc(&code))
    } else {
        format!("{}{sep}error=access_denied{state}", a.redirect_uri)
    };
    Json(json!({ "success": true, "errors": [], "messages": [], "result": { "redirect": redirect } })).into_response()
}

/// An `application/x-www-form-urlencoded` body (or JSON, which some clients send).
fn form(headers: &HeaderMap, bytes: &[u8]) -> HashMap<String, String> {
    let json = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|c| c.trim_start().starts_with("application/json"));
    if json {
        return match serde_json::from_slice::<Value>(bytes) {
            Ok(Value::Object(m)) => m.into_iter().filter_map(|(k, v)| v.as_str().map(|v| (k, v.to_string()))).collect(),
            _ => HashMap::new(),
        };
    }
    let text = String::from_utf8_lossy(bytes).replace('+', " ");
    text.split('&')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let dec = |s: &str| percent_encoding::percent_decode_str(s).decode_utf8().ok().map(|s| s.into_owned());
            Some((dec(k)?, dec(v)?))
        })
        .collect()
}

/// `POST /client/v4/mcp/token`: the code and its PKCE verifier for the agent's grant.
pub async fn token(State(st): St, axum::Extension(from): axum::Extension<Client>, headers: HeaderMap, bytes: Bytes) -> Response {
    let f = form(&headers, &bytes);
    let get = |k: &str| f.get(k).map(String::as_str).unwrap_or_default();
    if get("grant_type") != "authorization_code" {
        return oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", "only authorization_code: when the grant runs out, the agent asks again");
    }
    let (code, verifier, client_id, redirect_uri) = (get("code").to_string(), get("code_verifier"), get("client_id"), get("redirect_uri"));
    if verifier.len() < 43 || verifier.len() > 128 {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "code_verifier is required (43 to 128 characters)");
    }
    let accounts = st.accounts.clone();
    let Ok(Some(c)) = tokio::task::spawn_blocking(move || accounts.open_agent('c', &code)).await else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "the code is unknown, used or expired");
    };
    let challenge = {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref())
    };
    let matches = crate::auth::ct_eq(challenge.as_bytes(), c["ch"].as_str().unwrap_or_default().as_bytes())
        && c["cid"].as_str() == Some(crate::auth::digest_hex(client_id.as_bytes()).as_str())
        && c["ru"].as_str() == Some(redirect_uri);
    if !matches {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "the code was not given to this client, this redirect_uri or this verifier");
    }
    let (user_id, name) = (c["u"].as_str().unwrap_or_default().to_string(), c["n"].as_str().unwrap_or("an MCP client").to_string());
    let accounts = st.accounts.clone();
    let made = tokio::task::spawn_blocking(move || accounts.create_agent_token(&user_id, &name, GRANT_DAYS, &from)).await;
    let (_, value) = match made {
        Ok(Ok(made)) => made,
        Ok(Err(e)) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", &e.message),
        Err(_) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "try again"),
    };
    // the grant works on every node the agent may reach
    if let Some(sync) = &st.sync {
        sync.push_now_bounded(std::time::Duration::from_millis(400)).await;
    }
    let mut resp = Json(json!({ "access_token": value, "token_type": "Bearer", "expires_in": GRANT_DAYS * 86400 })).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

const STYLE: &str = "body{font:15px/1.6 system-ui,sans-serif;margin:0;background:#f6f7f9;color:#1d2330}\
main{max-width:440px;margin:8vh auto;padding:28px;background:#fff;border-radius:12px;box-shadow:0 2px 12px #0001}\
h1{font-size:20px;margin:0 0 12px}.sub{color:#5b6475;font-size:13px}.err{color:#b42318}\
input{display:block;width:100%;box-sizing:border-box;margin:6px 0 12px;padding:9px;border:1px solid #c9ced8;border-radius:8px;font:inherit}\
button,a.btn{display:inline-block;margin:6px 8px 0 0;padding:9px 16px;border-radius:8px;border:1px solid #c9ced8;background:#fff;font:inherit;cursor:pointer;color:inherit;text-decoration:none}\
button.pri{background:#2456d6;border-color:#2456d6;color:#fff}code{word-break:break-all}\
@media (prefers-color-scheme:dark){body{background:#14171c;color:#e6e9ef}main{background:#1d2128}.sub{color:#9aa3b2}input,button,a.btn{background:#14171c;border-color:#3a414d;color:#e6e9ef}}";

const SCRIPT: &str = include_str!("mcp_authorize.js");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_or_this_computer_is_a_place_to_send_the_browser_back_to() {
        for ok in ["https://claude.ai/api/mcp/auth_callback", "http://localhost:33418/callback", "http://127.0.0.1/cb", "http://[::1]:9/x?y=1"] {
            assert!(usable_redirect(ok), "{ok}");
        }
        for bad in [
            "http://evil.example/cb",
            "http://localhost.evil.example/cb",
            "http://127.0.0.1.evil.example/",
            "https://a@evil.example/",
            "https://x/#frag",
            "javascript:alert(1)",
            "https:///nohost",
            "http://localhost:/x",
            "https://ok/ x",
        ] {
            assert!(!usable_redirect(bad), "{bad}");
        }
        assert!(same_redirect("http://127.0.0.1:1/cb", "http://127.0.0.1:5555/cb"));
        assert!(!same_redirect("http://127.0.0.1:1/cb", "http://127.0.0.1:5555/other"));
        assert!(!same_redirect("https://a.example/cb", "https://a.example/cb2"));
        assert!(!same_redirect("http://localhost/cb", "http://127.0.0.1/cb"));
    }
}
