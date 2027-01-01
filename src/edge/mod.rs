//! The edge data plane: HTTP/HTTPS listeners and the per-request pipeline
//! (host lookup -> WAF -> worker -> cache -> origin).

pub mod access;
pub mod accesslog;
pub mod aibots;
pub mod cache;
pub mod cacheanalysis;
pub mod cacheapi;
pub mod cachekey;
pub mod chunked;
pub mod certdir;
pub mod cgi;
pub mod apishield;
pub mod autofw;
pub mod banset;
pub mod ddos;
pub mod botfight;
pub mod botscore;
pub mod challenge;
pub mod check;
pub mod credcheck;
pub mod dial;
pub mod docker;
pub mod errpages;
pub mod origins;
pub mod reputation;
pub mod files;
pub mod filling;
pub mod fleetrate;
pub mod compress;
pub mod earlyhints;
pub mod images;
pub mod front;
pub mod h3;
pub mod ja4;
pub mod managedheaders;
pub mod mtls;
pub mod openapi;
pub mod passes;
pub mod reopen;
pub mod pageshield;
pub mod pentestguard;
pub mod passthrough;
pub mod prefetch;
pub mod probe;
pub mod poly;
pub mod proxy;
pub mod proxy_auth;
pub mod proxy_match;
pub mod quic_hello;
pub mod quic_mux;
pub mod reqlog;
pub mod reserve;
pub mod scrape;
pub mod scrapelimit;
pub mod secstats;
pub mod signin;
pub mod signedurl;
pub mod stats;
pub mod tls;
pub mod tierfetch;
pub mod tunnel;
pub mod upstream;
pub mod vary;
pub mod waf;
pub mod wafscore;
pub mod waiting;
pub mod warp;
pub mod websocket;
pub mod webanalytics;
pub mod widget;
pub mod workercache;

use crate::workers::room::{Reading, Whose, NO_ROOM};
use crate::expr::ReqInfo;
use crate::store::{Snapshot, Store, ZoneSnap};
use bytes::Bytes;
use cache::{Cache, Decision};
use http_body_util::{combinators::BoxBody, BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::upgrade::OnUpgrade;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use upstream::{Target, Tls, Upstream, UpstreamError};
use tierfetch::Leg;
use waf::{Verdict, Waf};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = BoxBody<Bytes, BoxError>;

const MAX_CONNECTIONS: usize = 20_000;
/// Of these, kept for the other nodes of the fleet (and addresses the L3/4
/// protection spares): a listener full of visitors still takes their relays.
const FLEET_PLACES: usize = 500;
/// An HTTP/2 connection that asks for nothing for this long is told to go
/// (its client opens another when it has something to ask); what is under way
/// on it is finished first.
const HTTP2_IDLE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 180 });
/// How long a visitor may leave what it is sent unread before its connection
/// is given up.
const UNREAD_FOR: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 300 });
/// Request bodies up to this size are buffered so the WAF can inspect them.
const INSPECT_LIMIT: u64 = 1024 * 1024;
/// How long the part of a request body held for inspection may take to arrive.
const INSPECT_WITHIN: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 30 });
/// The same for the first [`INSPECT_LIMIT`] bytes of a body that says it is
/// longer: an upload (a photo from a phone on a weak link) may come slowly.
const INSPECT_DECLARED_WITHIN: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 300 });

/// A timeout before this is one in connecting (an answer is waited for longer):
/// the request was not sent.
const CONNECTING: Duration = Duration::from_secs(45);

fn slow_body() -> EdgeError {
    EdgeError::new(408, "Request timeout", "the request body came too slowly")
}
/// Largest body a worker may read or produce.
pub const WORKER_BODY_LIMIT: usize = 16 * 1024 * 1024;
const LOOP_TOKEN: &str = "fucf";
/// How long a purge may take to reach every node: for that long after one of
/// the zone, misses go to the origin and not to the zone's upper tier.
const PURGE_REACHES_ALL: Duration = Duration::from_secs(60);
/// Copies answered stale that are fetched anew at the same time.
const REFRESHING_AT_ONCE: usize = 16;
/// How long an origin address that failed is tried last.
const ORIGIN_COOLDOWN: Duration = Duration::from_secs(10);

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    // h2c's (RFC 7540 3.2.1), hop-by-hop whether or not `Connection` names it
    "http2-settings",
];

/// Whether a request's `Content-Length` says one thing: values that are
/// all digits and all the same (several are made one). HTTP/1.1's parser
/// refuses the others; HTTP/2 and HTTP/3 leave them to the server, and an
/// origin, or a server after it, that reads another length than the edge
/// did can be made to take the rest of a body for a request of its own.
/// A `Transfer-Encoding` means nothing over HTTP/2 and HTTP/3 and goes.
fn framing_ok(headers: &mut HeaderMap, version: hyper::Version) -> bool {
    if version >= hyper::Version::HTTP_2 {
        headers.remove(header::TRANSFER_ENCODING);
    }
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(first) = values.next().map(|v| v.as_bytes().trim_ascii().to_vec()) else { return true };
    let digits = |v: &[u8]| !v.is_empty() && v.len() <= 19 && v.iter().all(u8::is_ascii_digit);
    if !digits(&first) || !values.all(|v| v.as_bytes().trim_ascii() == first.as_slice()) {
        return false;
    }
    if let Ok(one) = HeaderValue::from_bytes(&first) {
        headers.insert(header::CONTENT_LENGTH, one);
    }
    true
}

/// Whether a request path has `.` or `..` segments, read as an origin, a
/// Worker's URL parser or another server behind the edge may read it (`%2e`
/// for a dot, `%2f`, `%5c` and a backslash for a slash). The edge matches its rules,
/// Access applications and routes against the path as written, while those
/// resolve it to another one: `/cdn-cgi/../admin` is `/admin` to them.
fn has_dot_segments(path: &str) -> bool {
    let read = path.to_ascii_lowercase().replace("%2e", ".").replace("%2f", "/").replace("%5c", "/").replace('\\', "/");
    read.split('/').any(|segment| segment == "." || segment == "..")
}

/// The Worker a zone's route sends a `/cdn-cgi/` path to: only a route
/// written for `/cdn-cgi/` (its pattern names it), never one that covers
/// the whole host, which leaves the edge's own endpoints to the edge. Not on
/// a Worker custom domain, whose `/cdn-cgi/` stays the edge's too.
fn cdn_cgi_worker<'a>(zone: &'a ZoneSnap, host: &str, path: &str) -> Option<&'a str> {
    if zone.is_worker_domain(host) {
        return None;
    }
    zone.routes.iter().filter(|r| r.pattern.contains("/cdn-cgi/")).find(|r| r.matches(host, path)).and_then(|r| r.script.as_deref())
}

/// Whether a request asks to switch to WebSocket, the one protocol the edge
/// switches to: any other (`h2c` above all) would have the origin speak a
/// protocol of its choosing on a connection the edge then only copies, past
/// every rule (request smuggling). Their `Upgrade` is dropped as hop-by-hop.
pub(crate) fn wants_websocket(headers: &HeaderMap) -> bool {
    headers.get(header::UPGRADE).is_some_and(|v| v.as_bytes().trim_ascii().eq_ignore_ascii_case(b"websocket"))
}

pub fn full(data: impl Into<Bytes>) -> Body {
    Full::new(data.into()).map_err(|e| match e {}).boxed()
}

/// Bytes (in KiB) of origin answers that may be held in memory at once
/// while they are read to be cached and handed to their visitors. Without
/// a bound, visitors asking for many large objects (a different query
/// string each) and never reading the answers held them all.
const FILL_BUDGET_KIB: u32 = 128 * 1024;

fn fill_permit(bytes: u64) -> Option<tokio::sync::OwnedSemaphorePermit> {
    static BUDGET: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    let budget = BUDGET.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(FILL_BUDGET_KIB as usize)));
    let kib = u32::try_from(bytes.div_ceil(1024).max(1)).unwrap_or(u32::MAX);
    budget.clone().try_acquire_many_owned(kib).ok()
}

/// A body that holds a share of a budget (that of the fills, of the images)
/// until it is dropped.
struct Holding<P = tokio::sync::OwnedSemaphorePermit> {
    inner: Body,
    _permit: P,
}

impl<P: Unpin> hyper::body::Body for Holding<P> {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        std::pin::Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

fn streaming(body: Incoming) -> Body {
    body.map_err(BoxError::from).boxed()
}

/// An origin's answer that sends nothing for this long while it is read is
/// given up on (as Cloudflare does): a stalled origin would otherwise hold
/// the visitor, the connection to it and what was set aside to store it.
const ORIGIN_IDLE: Duration = Duration::from_secs(100);

/// How long the body of an origin's answer with these headers may be quiet:
/// [`ORIGIN_IDLE`] for an answer that says how long it is (one that stops
/// before its end is broken); without limit for one that does not, which
/// is how streams are sent (events, logs that are followed, watches,
/// long polls), and for the kinds that are quiet by nature (server-sent
/// events, gRPC) whatever they say.
fn origin_idle(headers: &HeaderMap) -> Option<Duration> {
    let ctype = headers.get(header::CONTENT_TYPE).map_or(&b""[..], |v| v.as_bytes()).trim_ascii_start();
    let starts = |p: &[u8]| ctype.get(..p.len()).is_some_and(|t| t.eq_ignore_ascii_case(p));
    let sized = headers.contains_key(header::CONTENT_LENGTH);
    (sized && !(starts(b"text/event-stream") || starts(b"application/grpc"))).then_some(ORIGIN_IDLE)
}

/// [`streaming`], held to [`origin_idle`].
fn streaming_idle(body: Incoming, headers: &HeaderMap) -> Body {
    IdleTimeout::new(body, origin_idle(headers)).boxed()
}

/// A body that fails when its source sends nothing for `idle` while it is
/// read (a reader that does not read is not timed).
struct IdleTimeout<B> {
    inner: B,
    idle: Option<Duration>,
    timer: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    armed: bool,
    /// Its place among the relays over HTTP/2, given back with the body.
    _slot: Option<upstream::RelaySlot>,
}

impl<B> IdleTimeout<B> {
    fn new(inner: B, idle: Option<Duration>) -> Self {
        IdleTimeout { inner, idle, timer: None, armed: false, _slot: None }
    }
}

impl<B> hyper::body::Body for IdleTimeout<B>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        use std::future::Future;
        let this = &mut *self;
        if let std::task::Poll::Ready(frame) = std::pin::Pin::new(&mut this.inner).poll_frame(cx) {
            this.armed = false;
            return std::task::Poll::Ready(frame.map(|f| f.map_err(Into::into)));
        }
        let Some(idle) = this.idle else { return std::task::Poll::Pending };
        if !this.armed {
            let deadline = tokio::time::Instant::now() + idle;
            match this.timer.as_mut() {
                Some(timer) => timer.as_mut().reset(deadline),
                None => this.timer = Some(Box::pin(tokio::time::sleep_until(deadline))),
            }
            this.armed = true;
        }
        match this.timer.as_mut().map(|t| t.as_mut().poll(cx)) {
            Some(std::task::Poll::Ready(())) => {
                this.armed = false;
                std::task::Poll::Ready(Some(Err(format!("the origin sent nothing for {} s", idle.as_secs()).into())))
            }
            _ => std::task::Poll::Pending,
        }
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// An error answered with a Cloudflare-style error page.
#[derive(Debug)]
pub struct EdgeError {
    pub status: u16,
    pub title: &'static str,
    /// What went wrong, in full. For origin errors this may name origin
    /// addresses: it goes to the log, never to the visitor.
    pub detail: String,
    /// Set for errors in reaching the origin, see [`OriginFault`].
    pub origin: Option<OriginFault>,
    /// The response headers the local proxy rule that failed strips from its
    /// answers: its error page must not show them either.
    pub strip: Vec<HeaderName>,
}

/// Why the origin could not be reached, told without naming it.
#[derive(Clone, Copy, Debug)]
pub struct OriginFault {
    /// What visitors see: the kind of failure, nothing about the origin itself.
    pub reason: Reason,
    /// For the site's admins only (dashboard): how this comes about and how to fix it.
    pub hint: Option<&'static str>,
}

/// A kind of origin failure, in the visitor's terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reason {
    pub zh: &'static str,
    pub en: &'static str,
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}（{}）。", self.zh, self.en)
    }
}

/// The title of every error page about the origin.
pub const ORIGIN_ERROR: &str = "回源错误 Origin error";

/// Every response says whether it came from the cache: `fcf-cache-status`
/// (Cloudflare's labels, under a name of our own -- nothing the edge sends
/// starts with `cf-`, and what an origin behind Cloudflare sends that does
/// is dropped; `NONE` for what the edge answered by itself:
/// error pages, challenges, the panel, `/cdn-cgi`), and `x-cache`
/// (`HIT from <colo>` or `MISS from <colo>`), the short form most tools read.
fn mark_cache(resp: &mut Response<Body>, colo: &str) {
    let foreign: Vec<HeaderName> = resp.headers().keys().filter(|k| k.as_str().starts_with("cf-")).cloned().collect();
    for name in foreign {
        resp.headers_mut().remove(name);
    }
    let label = match resp.headers().get("fcf-cache-status").and_then(|v| v.to_str().ok()) {
        Some(label) => label.to_string(),
        None => {
            resp.headers_mut().insert("fcf-cache-status", HeaderValue::from_static("NONE"));
            "NONE".to_string()
        }
    };
    let hit = if stats::served_from_cache(&label) { "HIT" } else { "MISS" };
    if let Ok(v) = HeaderValue::from_str(&format!("{hit} from {colo}")) {
        resp.headers_mut().insert("x-cache", v);
    }
}

/// Set on panel requests a node passes on to the node that runs the panel.
const PANEL_HOP: &str = "fucf-panel-hop";
/// A panel request goes to this node's own API: what shows that the edge sent it.
fn for_own_api(headers: &mut HeaderMap) {
    headers.remove(PANEL_HOP);
    headers.insert(crate::api::OWN_EDGE, crate::api::own_edge().clone());
}
/// Set (with the same seal) on sync requests a node sends to another node by
/// its address: that node answers them itself instead of passing them on.
pub const SYNC_DIRECT: &str = "fucf-sync-direct";
/// Panel requests bodies up to this size are kept, to be answered here should
/// the panel's node not be reached.
const PANEL_RETRY_BODY: usize = 1 << 20;

/// Where a node that does not run the panel sends the panel's requests:
/// `origin` (`ip[:port]`, port 443 by default) over HTTPS, under the panel
/// host name, with its certificate checked.
pub fn panel_origin(origin: &str, panel_host: &str) -> anyhow::Result<Target> {
    let origin = origin.trim().trim_start_matches("https://").trim_end_matches('/');
    let (ip, port) = match origin.parse::<SocketAddr>() {
        Ok(addr) => (addr.ip(), addr.port()),
        Err(_) => (origin.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().map_err(|_| anyhow::anyhow!("--panel-origin '{origin}' is not ip[:port]"))?, 443),
    };
    Ok(Target {
        host: ip.to_string(),
        alternates: Vec::new(),
        twin: None,
        port,
        tls: Tls::Verify,
        sni: panel_host.to_string(),
        host_header: panel_host.to_string(),
        h2: false,
        h2_offer: false,
        block_private_ips: false,
        block_fleet: false,
        relay: Vec::new(),
        upper_tier: false,
    })
}

/// Status of [`EdgeError::hang_up`] (nginx's convention): nothing is answered.
const HANG_UP: u16 = 444;

impl EdgeError {
    pub fn new(status: u16, title: &'static str, detail: impl Into<String>) -> Self {
        EdgeError { status, title, detail: detail.into(), origin: None, strip: Vec::new() }
    }

    /// Answer nothing at all: the connection is closed (decoy names).
    pub fn hang_up(detail: impl Into<String>) -> Self {
        EdgeError::new(HANG_UP, "Hung up", detail)
    }

    /// The origin could not be reached or answered badly. `reason` is what the
    /// visitor is told; `detail` is only logged.
    pub fn origin(status: u16, reason: Reason, detail: impl Into<String>) -> Self {
        EdgeError { status, title: ORIGIN_ERROR, detail: detail.into(), origin: Some(OriginFault { reason, hint: None }), strip: Vec::new() }
    }

    /// Add a note for the dashboard on how to fix this (never shown to visitors).
    pub fn hint(mut self, hint: &'static str) -> Self {
        if let Some(fault) = self.origin.as_mut() {
            fault.hint = Some(hint);
        }
        self
    }

    /// The text the visitor gets.
    pub fn public_detail(&self) -> String {
        match &self.origin {
            Some(fault) => format!("{} 边缘节点工作正常，但没能从源站得到有效的响应。", fault.reason),
            None => self.detail.clone(),
        }
    }

    /// Which part of the path failed.
    pub fn hop(&self) -> Hop {
        match (self.origin.is_some(), self.status) {
            (true, _) => Hop::Origin,
            (false, 400 | 411 | 413 | 414 | 431) => Hop::Browser,
            _ => Hop::Edge,
        }
    }

    /// One line for clients that cannot read a page (gRPC): ASCII, nothing about the origin.
    pub fn public_line(&self) -> String {
        match &self.origin {
            Some(fault) => format!("Origin error: {}", fault.reason.en),
            None => format!("{}: {}", self.title, self.detail),
        }
    }
}

/// The three stops of a request, as an error page draws them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hop {
    /// The request itself is malformed or too large.
    Browser,
    /// The edge answered by itself (unknown host, `/cdn-cgi/*`, security
    /// rules, limits): the origin was not involved.
    Edge,
    /// The edge could not get a usable answer from the origin.
    Origin,
}

/// What an error page tells about where it comes from.
pub struct PageCtx {
    pub hop: Hop,
    /// The host name the visitor asked for (never the origin's address).
    pub host: String,
    pub here: cgi::Here,
    /// For origin errors: the kind of failure, told in the visitor's language.
    pub reason: Option<Reason>,
    /// The language shown first (both are on the page, a button switches).
    pub lang: Lang,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Zh,
    En,
}

impl Lang {
    /// From `Accept-Language`: Chinese if the visitor prefers it (or says nothing), else English.
    pub fn from_headers(headers: &HeaderMap) -> Lang {
        let Some(value) = headers.get(header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok()) else { return Lang::Zh };
        let mut best = (Lang::Zh, -1.0f32);
        for part in value.split(',') {
            let mut it = part.split(';');
            let tag = it.next().unwrap_or("").trim().to_ascii_lowercase();
            let q = it.find_map(|p| p.trim().strip_prefix("q=").and_then(|q| q.parse::<f32>().ok())).unwrap_or(1.0);
            let lang = if tag.starts_with("zh") { Lang::Zh } else if tag.starts_with("en") || tag == "*" { Lang::En } else { continue };
            if q > best.1 {
                best = (lang, q);
            }
        }
        if best.1 < 0.0 && !value.trim().is_empty() {
            return Lang::En; // some other language: English is the closer guess
        }
        best.0
    }
}

/// Chinese for the titles and details the edge uses (English is the source).
fn zh(en: &str) -> Option<&'static str> {
    Some(match en {
        "Bad request" => "请求无效",
        "Forbidden" => "禁止访问",
        "Not found" => "未找到",
        "Unknown host" => "未知的主机名",
        "Not active yet" => "还没有启用",
        "Payload too large" => "请求体过大",
        "Misdirected request" => "请求发错了地方",
        "Worker threw exception" => "Worker 运行出错",
        "Worker busy" => "Worker 繁忙",
        "Worker unavailable" => "Worker 暂不可用",
        "Loop detected" => "检测到循环",
        "Traffic limit reached" => "流量已用尽",
        "Not here" => "不在这个节点",
        "this node hands requests for this name to a full node" => "这个节点把这个名字的请求交给完整节点处理",
        "Access denied" => "访问被拒绝",
        "Too many requests" => "请求过于频繁",
        "Upgrade required" => "需要升级连接",
        "Bad gateway" => "网关错误",
        "Request timeout" => "请求超时",
        "Method not allowed" => "请求方法不允许",
        "Worker not found" => "找不到 Worker",
        "Worker unavailable here" => "这里不能运行 Worker",
        "Bad forward_auth uri" => "forward_auth 地址无效",
        "Snippet failed" => "Snippet 运行出错",
        "Snippet busy" => "Snippet 繁忙",
        "the request body came too slowly" => "请求体传得太慢。",
        "the path has . or .. segments" | "the rewritten path has . or .. segments" => "路径里有 . 或 .. 段。",
        "invalid Host header" => "Host 头无效。",
        "the panel request went from node to node" => "面板请求在节点之间来回转发。",
        "reading the request body failed" => "无法读取请求体。",
        "the request cannot be described to the sign-in service" => "无法把这个请求转述给登录服务。",
        "the Worker of this custom domain is not on this node" => "这个自定义域名的 Worker 不在本节点上。",
        "this Worker runs on the fleet's full nodes only" => "这个 Worker 只在机群的完整节点上运行。",
        "this site takes only visitors with a valid client certificate" => "这个站点只接受带有效客户端证书的访客。",
        "the forward_auth uri is not a valid path" => "forward_auth 的地址不是有效的路径。",
        "images are fetched with GET or HEAD" => "图片只能用 GET 或 HEAD 获取。",
        "invalid image path" => "图片路径无效。",
        "no image path after the options" => "选项后面没有图片路径。",
        "only images of this host can be resized" => "只能缩放本主机名下的图片。",
        "the image cannot be one of the edge's own paths" => "图片不能是边缘自身的路径。",
        "The images of this site may only be shown on its own pages (hotlink protection)." => "这个网站的图片只能在它自己的页面上显示（防盗链）。",
        "this link has expired" => "这个链接已过期。",
        "this URL needs a valid signature" => "这个地址需要有效的签名。",
        "too many snippets running" => "同时运行的 Snippet 太多。",
        "Invalid cron expression" => "Cron 表达式无效",
        "Scheduled worker failed" => "定时 Worker 运行失败",
        "could not read the request body" | "reading request body failed" => "无法读取请求体。",
        "invalid method" => "请求方法无效。",
        "invalid path for warp upstream" | "invalid request URI" => "请求地址无效。",
        "missing Host header" => "请求缺少 Host 头。",
        "conflicting Content-Length" => "请求的 Content-Length 自相矛盾。",
        "the body is not as long as its Content-Length" => "请求体的长度与 Content-Length 不符。",
        "host is not in this accelerate node's allowlist" => "这个主机名不在本加速节点的允许列表中。",
        "there is no such endpoint on this edge" => "边缘节点上没有这个地址。",
        "this host name is not proxied by this edge" => "这个主机名没有接入本边缘节点。",
        "this domain was added here but is not verified yet: it is served once its name servers are the ones shown in the panel" => {
            "这个域名已经在这里添加，但还没有通过验证：到注册商把名称服务器改成面板里写的，查到以后会自动启用。"
        },
        "request body too large or interrupted" => "请求体过大或传输中断。",
        "HTTP/3 is not enabled for this site" => "这个站点没有启用 HTTP/3。",
        front::NAMELESS => "这个节点前面的 HTTP/3 服务没有说明访客是谁，请不用 HTTP/3 再访问一次（一般刷新一下就好）。",
        "the worker script for this route failed" => "这条路由的 Worker 脚本运行出错。",
        "the Worker answered with a WebSocket, and none was asked for" => "这个 Worker 回的是 WebSocket 连接，而这次访问没有要求建立 WebSocket。",
        "too many concurrent worker executions" => "同时运行的 Worker 太多。",
        "too many Workers calling one another" => "Worker 之间互相调用的层数太多。",
        NO_ROOM => "这个节点现在没有内存存放这个请求体，请稍后再试。",
        "maximum internal forwarding hops exceeded" | "this request already passed through this edge" => "请求在边缘节点之间形成了循环。",
        "this edge node has used up its traffic allowance" => "这个边缘节点本期的流量额度已用完。",
        "You are being rate limited." => "你的请求过于频繁，已被限速。",
        _ => return None,
    })
}

/// The Chinese of a detail, also of the ones that carry a value; the
/// English as it is where there is none.
fn zh_detail(en: &str) -> String {
    if let Some(rule) = en.strip_prefix("This request was blocked by the security rules of this site (rule ").and_then(|r| r.strip_suffix(").")) {
        return format!("这个请求被本站的安全规则拦截（规则 {rule}）。");
    }
    zh(en).unwrap_or(en).to_string()
}

/// Both languages of a text; CSS shows the one chosen (escaped here).
fn bi(zh: &str, en: &str) -> String {
    if zh == en {
        return escape(en);
    }
    format!("<span data-l=\"zh\">{}</span><span data-l=\"en\">{}</span>", escape(zh), escape(en))
}

/// Origin-side failures as visitors are told about them.
pub const ORIGIN_DOWN: Reason = Reason { zh: "源站拒绝连接或无法连通", en: "connection refused or unreachable" };
pub const ORIGIN_TIMEOUT: Reason = Reason { zh: "连接源站超时", en: "connection timed out" };
pub const ORIGIN_TLS: Reason = Reason { zh: "与源站的 TLS 握手失败", en: "SSL handshake failed" };
pub const ORIGIN_BAD_RESPONSE: Reason = Reason { zh: "源站的响应无效或中途断开", en: "bad gateway" };
pub const ORIGIN_NOT_CONFIGURED: Reason = Reason { zh: "这个主机名没有配置源站", en: "no origin configured" };
pub const ORIGIN_UNRESOLVED: Reason = Reason { zh: "源站地址无法解析", en: "origin DNS error" };
pub const ORIGIN_NO_H2: Reason = Reason { zh: "源站不支持 gRPC 所需的 HTTP/2", en: "the origin does not offer HTTP/2, which gRPC needs" };
pub const ORIGIN_MISCONFIGURED: Reason = Reason { zh: "源站配置有误", en: "origin misconfigured" };

/// Dashboard note for an origin that is this very edge node.
pub const HINT_ORIGIN_IS_EDGE: &str = "这条记录的源站地址是处理请求的边缘节点自己的公网 IP（在 FUCF_EDGE_IPS 里），\
fucf 会把它当作回环而拒绝回源。修复：在该记录的回源设置里把“回源节点”(origin_node) 设为这个节点，\
同一节点上会改为回源 127.0.0.1，其余节点回源到它的 IP；或者把源站改成真实的源站地址。";

impl From<UpstreamError> for EdgeError {
    fn from(e: UpstreamError) -> Self {
        match e {
            UpstreamError::Down(d) => EdgeError::origin(521, ORIGIN_DOWN, d),
            UpstreamError::Timeout => EdgeError::origin(522, ORIGIN_TIMEOUT, "the origin did not respond in time"),
            UpstreamError::Tls(d) => EdgeError::origin(525, ORIGIN_TLS, d),
            UpstreamError::Lost(d) => EdgeError::origin(502, ORIGIN_BAD_RESPONSE, d),
            UpstreamError::Other(d) if d.contains("does not offer HTTP/2") => EdgeError::origin(502, ORIGIN_NO_H2, d),
            UpstreamError::Other(d) => EdgeError::origin(502, ORIGIN_BAD_RESPONSE, d),
        }
    }
}

/// HTML-escape text for an element or an attribute in either kind of
/// quotes: the one escaper of the pages the edge, Access and the API write.
pub(crate) fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// The look of the edge's own pages (errors, the browser check): warm
/// neutrals, a serif headline and buttons that give a little when pressed.
const PAGE_CSS: &str = "\
:root{color-scheme:light dark;--bg:#faf9f5;--fg:#141413;--sub:#5e5d59;--faint:#87867f;--line:#e8e6dc;--chip:#f0eee6;--btn:#141413;--btnfg:#faf9f5;--clay:#d97757}\
@media (prefers-color-scheme:dark){:root{--bg:#262624;--fg:#faf9f5;--sub:#b0aea5;--faint:#87867f;--line:#3d3d3a;--chip:#30302e;--btn:#faf9f5;--btnfg:#141413}}\
*{box-sizing:border-box}html{height:100%}\
body{margin:0;min-height:100%;display:grid;place-items:center;background:var(--bg);color:var(--fg);\
font:16px/1.65 ui-sans-serif,system-ui,-apple-system,'Segoe UI','PingFang SC','Noto Sans SC','Microsoft YaHei',sans-serif;-webkit-font-smoothing:antialiased}\
main{width:min(36rem,100%);padding:3rem 1.5rem}\
.mark{display:block;width:40px;height:40px;margin-bottom:1.75rem;color:var(--clay)}\
.code{display:inline-block;font:500 13px/1 ui-monospace,'SF Mono',Consolas,monospace;color:var(--sub);background:var(--chip);border-radius:999px;padding:6px 10px;margin-bottom:1rem}\
h1{font:500 clamp(1.75rem,4vw,2.25rem)/1.2 ui-serif,'Iowan Old Style',Georgia,'Songti SC','Noto Serif SC',serif;letter-spacing:-.015em;margin:0 0 .75rem}\
p{margin:0 0 1rem;color:var(--sub)}\
.acts{display:flex;gap:12px;margin-top:1.75rem;flex-wrap:wrap}\
button{position:relative;overflow:hidden;display:inline-flex;align-items:center;justify-content:center;min-height:44px;padding:8px 20px;border:0;border-radius:.6rem;\
background:var(--btn);color:var(--btnfg);font-family:inherit;font-size:15px;font-weight:500;line-height:1.5;cursor:pointer;-webkit-user-select:none;user-select:none;backface-visibility:hidden;will-change:transform;\
transition:transform .15s cubic-bezier(.165,.85,.45,1)}\
button::after{content:'';position:absolute;inset:0;opacity:0;transform:translateY(8px);background:radial-gradient(at bottom,rgba(255,255,255,.2),transparent);transition:opacity .2s,transform .2s}\
button:hover{transform:scaleY(1.015) scaleX(1.005)}button:hover::after{opacity:1;transform:none}button:active{transform:scale(.985)}\
button:focus-visible{outline:2px solid #c46849;outline-offset:2px}\
footer{margin-top:2.5rem;padding-top:1rem;border-top:1px solid var(--line);font-size:13px;color:var(--faint);display:flex;gap:6px 16px;flex-wrap:wrap}\
footer code{font:12.5px ui-monospace,'SF Mono',Consolas,monospace;color:var(--sub)}\
.spin{width:28px;height:28px;border-radius:50%;border:2.5px solid var(--line);border-top-color:var(--clay);animation:r 0.9s linear infinite;margin-bottom:1.75rem}\
@keyframes r{to{transform:rotate(360deg)}}\
.path{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:2rem 0 1.5rem;padding:1.25rem .5rem;border:1px solid var(--line);border-radius:1rem}\
.hop{position:relative;text-align:center;min-width:0}\
.hop:not(:last-child)::after{content:'';position:absolute;top:22px;left:calc(50% + 30px);right:calc(-50% + 22px);border-top:2px dashed var(--line)}\
.hop i{display:grid;place-items:center;width:44px;height:44px;margin:0 auto .6rem;border-radius:50%;background:var(--chip);color:var(--sub)}\
.hop i svg{width:22px;height:22px}\
.hop b{display:block;font-size:14px;font-weight:500;line-height:1.35}\
.hop small{display:block;font:12px/1.4 ui-monospace,'SF Mono',Consolas,monospace;color:var(--faint);overflow-wrap:anywhere}\
.hop em{display:inline-block;margin-top:.5rem;padding:3px 9px;border-radius:999px;font:500 12px/1.4 inherit;font-style:normal;background:var(--chip);color:var(--faint)}\
.hop.ok i,.hop.ok em{background:rgba(74,155,110,.14);color:#2f7a52}\
.hop.bad i,.hop.bad em{background:rgba(217,119,87,.16);color:#b5462a}\
.hop.warn i,.hop.warn em{background:rgba(201,150,40,.16);color:#8a6410}\
@media (prefers-color-scheme:dark){.hop.ok i,.hop.ok em{color:#7cc49b}.hop.bad i,.hop.bad em{color:#f0a283}.hop.warn i,.hop.warn em{color:#e3c06a}}\
.hop em{white-space:nowrap}\
html[data-lang=zh] [data-l=en],html[data-lang=en] [data-l=zh]{display:none}\
main{position:relative}.lang{position:absolute;top:3rem;right:1.5rem;min-height:32px;padding:4px 12px;font-size:13px;background:var(--chip);color:var(--sub)}\
.what h2{font-size:15px;font-weight:600;margin:1.25rem 0 .25rem}.what p{font-size:15px;margin:0}\
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}";

/// A small mark for the edge's pages (an open sector: the edge between visitor and origin).
const PAGE_MARK: &str = "<svg class=\"mark\" viewBox=\"0 0 40 40\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.5\" stroke-linecap=\"round\" aria-hidden=\"true\"><path d=\"M6 28a14 14 0 0 1 28 0\"/><path d=\"M20 28l8-10\"/><circle cx=\"20\" cy=\"28\" r=\"2\" fill=\"currentColor\"/></svg>";

const ICON_BROWSER: &str = "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.7\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><rect x=\"3.5\" y=\"4.5\" width=\"17\" height=\"15\" rx=\"2\"/><path d=\"M3.5 9h17M7 6.8h.01M9.5 6.8h.01\"/></svg>";
const ICON_EDGE: &str = "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.9\" stroke-linecap=\"round\"><path d=\"M4 17a8 8 0 0 1 16 0\"/><path d=\"M12 17l4.5-5.5\"/><circle cx=\"12\" cy=\"17\" r=\"1.3\" fill=\"currentColor\"/></svg>";
const ICON_ORIGIN: &str = "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.7\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><rect x=\"4\" y=\"4.5\" width=\"16\" height=\"6\" rx=\"1.5\"/><rect x=\"4\" y=\"13.5\" width=\"16\" height=\"6\" rx=\"1.5\"/><path d=\"M7.5 7.5h.01M7.5 16.5h.01\"/></svg>";

/// The path of the request and where it broke, like Cloudflare's 5xx pages.
fn path_html(ctx: &PageCtx, updating: bool) -> String {
    let state = |hop: Hop| -> (&str, String) {
        match (ctx.hop, hop) {
            (Hop::Edge, Hop::Edge) if updating => ("warn", bi("更新中", "Updating")),
            (failed, h) if failed == h => ("bad", bi("出错", "Error")),
            (Hop::Browser, _) | (Hop::Edge, Hop::Origin) => ("", bi("未涉及", "Not involved")),
            _ => ("ok", bi("正常", "Working")),
        }
    };
    let stop = |hop: Hop, icon: &str, name: String, sub: &str| {
        let (class, text) = state(hop);
        format!("<div class=\"hop {class}\"><i aria-hidden=\"true\">{icon}</i><b>{name}</b><small>{}</small><em>{text}</em></div>", escape(sub))
    };
    let host = if ctx.host.is_empty() { "-" } else { ctx.host.as_str() };
    format!(
        "<div class=\"path\">{}{}{}</div>",
        stop(Hop::Browser, ICON_BROWSER, bi("你的浏览器", "You"), "Browser"),
        stop(Hop::Edge, ICON_EDGE, bi("边缘节点", "Edge"), &format!("fucf · {}", ctx.here.colo)),
        stop(Hop::Origin, ICON_ORIGIN, bi("源站", "Origin"), host),
    )
}

/// What happened and what to do, by where it broke: `(zh, en)` each.
fn advice(status: u16, ctx: &PageCtx) -> ((String, String), (&'static str, &'static str)) {
    let colo = &ctx.here.colo;
    match ctx.hop {
        Hop::Origin => (
            (
                format!("请求已到达边缘节点 {colo}，但回源失败：问题在源站或回源配置，与你的浏览器和网络无关。"),
                format!("Your request reached the edge in {colo}, but the edge could not get an answer from the origin. The problem is with the origin or its configuration, not with your browser or network."),
            ),
            (
                "访客：几分钟后重新加载即可。站点管理员：凭下方 Ray ID 在面板「分析 → 回源错误」查看原因与修复方法。",
                "Visitors: try again in a few minutes. Site owners: look up the Ray ID below under Analytics → Origin errors in the dashboard for the cause and the fix.",
            ),
        ),
        Hop::Browser => (
            (
                format!("这次请求的格式或大小不被接受，边缘节点 {colo} 没有处理它，也没有转发到源站。"),
                format!("The form or size of this request was not accepted. The edge in {colo} did not handle it, nor pass it on to the origin."),
            ),
            ("请检查网址，或清除这个站点的 Cookie 后再试。", "Check the address, or clear this site's cookies and try again."),
        ),
        Hop::Edge => (
            (
                format!("这次请求由边缘节点 {colo} 直接作答，没有转发到源站，与源站无关。"),
                format!("The edge in {colo} answered this request by itself. It was not passed on to the origin, which has nothing to do with this error."),
            ),
            match status {
                404 => (
                    "请检查网址是否正确；如果这个地址本应可用，请联系站点管理员核对 fucf 中的域名与规则配置。",
                    "Check the address. If it should work, ask the site owner to check the domain and rules configured in fucf.",
                ),
                403 => ("如果你认为不该被拦截，请把下方 Ray ID 告诉站点管理员。", "If you think this is a mistake, send the Ray ID below to the site owner."),
                429 => ("请求太频繁了，请稍等片刻再试。", "Too many requests: wait a moment and try again."),
                _ if status >= 500 => (
                    "这通常是暂时的，请稍后重新加载；持续出现时请把 Ray ID 告诉站点管理员。",
                    "This is usually temporary: reload in a little while. If it persists, send the Ray ID to the site owner.",
                ),
                _ => ("请检查网址；持续出现时请把 Ray ID 告诉站点管理员。", "Check the address. If it persists, send the Ray ID to the site owner."),
            },
        ),
    }
}

/// Switches the language; remembers the choice for this site.
const LANG_SCRIPT: &str = "<script>(function(){var d=document.documentElement,k='fucf_lang';\
try{var s=localStorage.getItem(k);if(s==='zh'||s==='en')d.setAttribute('data-lang',s)}catch(e){}\
d.lang=d.getAttribute('data-lang')==='en'?'en':'zh-CN';\
document.getElementById('lang').onclick=function(){var n=d.getAttribute('data-lang')==='en'?'zh':'en';\
d.setAttribute('data-lang',n);d.lang=n==='en'?'en':'zh-CN';try{localStorage.setItem(k,n)}catch(e){}}})()</script>";

fn page(status: u16, title: &str, detail: &str, ray: &str, ctx: &PageCtx) -> Response<Body> {
    page_with(status, title, detail, ray, ctx, None)
}

/// Seconds after which the "node updating" page reloads itself.
const UPDATING_REFRESH: u32 = 30;

/// What visitors get while this node is going away for an update (or a
/// restart): nothing is wrong with the site, the page reloads itself, and
/// by then the visitor is answered by this node again or by another one.
pub fn updating_page(ray: &str, ctx: &PageCtx) -> Response<Body> {
    let colo = &ctx.here.colo;
    let special = Special {
        title: ("边缘节点正在更新", "This edge node is updating"),
        detail: (
            format!("边缘节点 {colo} 正在更新，马上就回来。本页 {UPDATING_REFRESH} 秒后自动刷新。"),
            format!("The edge in {colo} is being updated and will be back in a moment. This page reloads itself in {UPDATING_REFRESH} seconds."),
        ),
        what: (
            format!("你的请求到达了边缘节点 {colo}，它正在换用新版本，这几秒内不接新请求。站点和源站都正常。"),
            format!("Your request reached the edge in {colo} while it was switching to a new version, which takes a few seconds. The site and its origin are fine."),
        ),
        todo: ("稍等即可：页面会自动刷新，届时由更新好的节点或其他节点为你服务。", "Just wait: the page reloads by itself, and you will be served by the updated node or another one."),
    };
    let mut resp = page_with(503, "Edge node updating", "", ray, ctx, Some(special));
    resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(UPDATING_REFRESH));
    resp
}

/// Texts of a page that is not about an error (see [`updating_page`]).
struct Special {
    title: (&'static str, &'static str),
    detail: (String, String),
    what: (String, String),
    todo: (&'static str, &'static str),
}

fn page_with(status: u16, title: &str, detail: &str, ray: &str, ctx: &PageCtx, special: Option<Special>) -> Response<Body> {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let updating = special.is_some();
    let (title_zh, title_en, detail_zh, detail_en) = match (&special, ctx.reason) {
        (Some(sp), _) => (sp.title.0.to_string(), sp.title.1.to_string(), sp.detail.0.clone(), sp.detail.1.clone()),
        (None, reason) => match reason {
        Some(r) => (
            "回源错误".to_string(),
            "Origin error".to_string(),
            format!("{}。边缘节点工作正常，但没能从源站得到有效的响应。", r.zh),
            format!("{}: the edge is working, but could not get a valid response from the origin.", capitalized(r.en)),
        ),
        None => (zh(title).unwrap_or(title).to_string(), title.to_string(), zh_detail(detail), detail.to_string()),
        },
    };
    // a retry helps with what is temporary; a 4xx will not change by itself
    let retry = if updating {
        format!(
            "<div class=\"acts\"><button type=\"button\" onclick=\"location.reload()\">{}</button></div>\
             <script>(function(){{var n={UPDATING_REFRESH},c=document.querySelectorAll('.cd');setInterval(function(){{n--;for(var i=0;i<c.length;i++)c[i].textContent=Math.max(n,0);if(n<=0)location.reload()}},1000)}})()</script>",
            format!(
                "<span data-l=\"zh\">立即刷新（<span class=\"cd\">{UPDATING_REFRESH}</span> 秒）</span><span data-l=\"en\">Reload now (<span class=\"cd\">{UPDATING_REFRESH}</span> s)</span>"
            ),
        )
    } else if status >= 500 {
        format!("<div class=\"acts\"><button type=\"button\" onclick=\"location.reload()\">{}</button></div>", bi("重新加载", "Reload"))
    } else {
        String::new()
    };
    let when = crate::store::now();
    let ((what_zh, what_en), (todo_zh, todo_en)) = match special {
        Some(sp) => (sp.what, sp.todo),
        None => advice(status, ctx),
    };
    let refresh = if updating { format!("<meta http-equiv=\"refresh\" content=\"{UPDATING_REFRESH}\">") } else { String::new() };
    let code_line = if updating { bi("维护中", "Maintenance") } else { format!("Error {status}") };
    let (colo, fl) = (escape(&ctx.here.colo), escape(&ctx.here.fl));
    let (lang, head_title) = match ctx.lang {
        Lang::Zh => ("zh", &title_zh),
        Lang::En => ("en", &title_en),
    };
    let html = format!(
        "<!doctype html><html lang=\"{html_lang}\" data-lang=\"{lang}\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\">{refresh}\
         <title>{status} · {}</title><style>{PAGE_CSS}</style></head><body><main>\
         <button type=\"button\" id=\"lang\" class=\"lang\" aria-label=\"Language / 语言\"><span data-l=\"zh\">English</span><span data-l=\"en\">中文</span></button>\
         {PAGE_MARK}<span class=\"code\">{code_line}</span><h1>{}</h1><p>{}</p>{path}\
         <div class=\"what\"><h2>{}</h2><p>{}</p><h2>{}</h2><p>{}</p></div>{retry}\
         <footer><span>Ray ID <code>{ray}</code></span><span>{} <code>{colo}</code> · <code>fl={fl}</code></span><span>{when}</span><span>fucf</span></footer>\
         </main>{LANG_SCRIPT}</body></html>",
        escape(head_title),
        bi(&title_zh, &title_en),
        bi(&detail_zh, &detail_en),
        bi("发生了什么", "What happened?"),
        bi(&what_zh, &what_en),
        bi("可以怎么做", "What can I do?"),
        bi(todo_zh, todo_en),
        bi("节点", "Node"),
        html_lang = if ctx.lang == Lang::En { "en" } else { "zh-CN" },
        path = path_html(ctx, updating),
    );
    let mut resp = Response::new(full(html));
    *resp.status_mut() = code;
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(header::VARY, HeaderValue::from_static("Accept-Language"));
    // what Cloudflare's own pages carry: no other site frames them, nothing reads them as another type
    resp.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp.headers_mut().insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
    resp.headers_mut().insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    resp
}

fn capitalized(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

/// One `Cookie` field for the cookies a browser sent as several: over
/// HTTP/2 and HTTP/3 a browser may send each cookie in a field of its own
/// (Firefox does), and those join back into one with `; ` (RFC 9113
/// section 8.2.3, RFC 9114 section 4.2.1). Everything after the edge reads
/// one field (Workers, rules, clearances, an HTTP/1.1 origin), and saw only
/// the first cookie.
fn join_cookie_crumbs(headers: &mut HeaderMap) {
    if headers.get_all(header::COOKIE).iter().nth(1).is_none() {
        return;
    }
    let mut joined: Vec<u8> = Vec::new();
    for v in headers.get_all(header::COOKIE) {
        let v = v.as_bytes().trim_ascii();
        if v.is_empty() {
            continue;
        }
        if !joined.is_empty() {
            joined.extend_from_slice(b"; ");
        }
        joined.extend_from_slice(v);
    }
    match HeaderValue::from_bytes(&joined) {
        Ok(v) => {
            headers.insert(header::COOKIE, v);
        }
        Err(_) => {
            headers.remove(header::COOKIE);
        }
    }
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    // Headers named by `Connection` are hop-by-hop too.
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| HeaderName::from_bytes(n.trim().as_bytes()).ok())
        .collect();
    for n in named {
        headers.remove(n);
    }
    for n in HOP_BY_HOP {
        headers.remove(*n);
    }
}

/// Request headers that frameworks build a page's links, redirects or
/// method from (Rails, Symfony, Laravel, Django, Express behind a proxy),
/// and that no browser sends. On a request whose answer may be kept, they
/// would make a page for every visitor out of one visitor's headers that
/// are not part of its key (cache poisoning: `X-Forwarded-Host: evil` and
/// the cached page's script links point elsewhere).
const UNKEYED_OVERRIDES: &[&str] = &[
    "x-forwarded-host",
    "x-forwarded-server",
    "x-forwarded-scheme",
    "x-forwarded-port",
    "x-forwarded-prefix",
    "x-forwarded-ssl",
    "x-host",
    "x-original-host",
    "x-original-url",
    "x-rewrite-url",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "forwarded",
];

/// The visitor's [`UNKEYED_OVERRIDES`], except those a cache rule of the
/// zone keys on.
fn unkeyed_overrides(headers: &HeaderMap, zone: &ZoneSnap) -> Vec<(&'static str, HeaderValue)> {
    let keyed = |name: &str| zone.cache_rules.iter().any(|(r, _)| r.cache_key_headers.iter().any(|k| k == name));
    UNKEYED_OVERRIDES.iter().filter_map(|name| Some((*name, headers.get(*name)?.clone()))).filter(|(name, _)| !keyed(name)).collect()
}

/// Take them off a request the cache may answer or keep: before the zone's
/// rules and Worker (which may still set them for the origin), and again
/// after the rules when it is only they that let the cache have a part in it
/// (one that takes `Authorization` off). What a rule set itself stays.
fn strip_overrides(headers: &mut HeaderMap, theirs: &[(&'static str, HeaderValue)]) {
    for (name, value) in theirs {
        if headers.get(*name) == Some(value) {
            headers.remove(*name);
        }
    }
}

/// Has the node used up its traffic allowance (it then serves only a notice)?
fn limits_state(edge: &Edge) -> bool {
    edge.limits.state() == crate::limits::State::Limited
}

/// Does the method only ask, so that sending the request twice does no harm?
fn repeatable(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Read a whole body, failing once it exceeds `limit` bytes.
/// A body read whole, up to `limit` bytes. A body in one piece (what the
/// cache and most small answers send) is handed back as it is, not copied:
/// the same allocation, which is what crate::edge::compress knows a cached
/// copy by.
async fn collect_limited(body: Body, limit: usize) -> Result<Bytes, String> {
    collect_within(body, limit, None).await
}

/// The same for a Worker, out of the memory there is for those
/// ([`crate::workers::room`]).
async fn collect_within(mut body: Body, limit: usize, reading: Option<Reading>) -> Result<Bytes, String> {
    let mut first: Option<Bytes> = None;
    let mut buf = bytes::BytesMut::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.map_err(|e| e.to_string())?.into_data() {
            let held = first.as_ref().map_or(0, Bytes::len) + buf.len();
            if held + data.len() > limit {
                return Err("body too large".into());
            }
            if let Some(reading) = &reading {
                reading.more(data.len()).await?;
            }
            match first.take() {
                None if buf.is_empty() => first = Some(data),
                None => buf.extend_from_slice(&data),
                Some(head) => {
                    buf.extend_from_slice(&head);
                    buf.extend_from_slice(&data);
                }
            }
        }
    }
    let all = first.unwrap_or_else(|| buf.freeze());
    Ok(match reading {
        Some(reading) => reading.done(all),
        None => all,
    })
}

/// What is known of the TLS session a request came in on.
#[derive(Clone)]
pub struct TlsInfo {
    /// `TLSv1.3` or `TLSv1.2`.
    pub version: &'static str,
    /// Did the client name the server it wanted?
    pub sni: bool,
    /// Key exchange group, as far as known.
    pub kex: String,
    /// The JA4 fingerprint of the ClientHello (see [`ja4`]), as far as known.
    pub ja4: String,
    /// The visitor presented a client certificate that `--mtls-ca` verified
    /// (see [`mtls`]); false wherever that is not known.
    pub client_cert_verified: bool,
    /// The server name the client asked for (lower case), empty when none
    /// or not known (`{http.request.tls.server_name}`).
    pub server_name: String,
}

/// Is this a gRPC request? (gRPC-Web is not: that one is plain HTTP.)
fn is_grpc(headers: &HeaderMap) -> bool {
    let content_type = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or_default();
    content_type.strip_prefix("application/grpc").is_some_and(|rest| rest.is_empty() || rest.starts_with(['+', ';']))
}

/// What a gRPC client gets instead of an error page: a response that
/// consists of a status only, derived from the HTTP status the usual way.
fn grpc_error(http: StatusCode, message: &str) -> Response<Body> {
    use percent_encoding::{utf8_percent_encode, CONTROLS};
    let code = match http.as_u16() {
        400 => 13,                             // INTERNAL
        401 => 16,                             // UNAUTHENTICATED
        403 => 7,                              // PERMISSION_DENIED
        404 => 12,                             // UNIMPLEMENTED
        509 => 8,                              // RESOURCE_EXHAUSTED
        429 | 502 | 503 | 504 | 520..=530 => 14, // UNAVAILABLE
        _ => 2,                                // UNKNOWN
    };
    let mut resp = Response::new(full(Bytes::new()));
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    resp.headers_mut().insert("grpc-status", HeaderValue::from(code as u16));
    const ESCAPED: &percent_encoding::AsciiSet = &CONTROLS.add(b'%');
    let message = utf8_percent_encode(message, ESCAPED).to_string();
    if let Ok(v) = HeaderValue::from_str(&message) {
        resp.headers_mut().insert("grpc-message", v);
    }
    resp
}

/// Marks a response produced by the WAF (for analytics).
#[derive(Clone)]
struct WafHit;

/// On a response for a host name that belongs to no zone but is ours all the
/// same (the management panel): HTTP/3 is on offer for it like for a site.
#[derive(Clone)]
struct OffersHttp3(String);

/// The host a request is for, from its URI or `Host` header: without the
/// port, the brackets of an IPv6 literal and a trailing dot, lowercase, IP
/// addresses in their canonical form (so rules match `2001:db8::1` however
/// the client wrote it).
pub(crate) fn request_host(raw: &str) -> String {
    let raw = raw.trim();
    let host = match raw.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(rest),
        None => match raw.rsplit_once(':') {
            Some((h, port)) if !h.is_empty() && !h.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => raw,
        },
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host.parse::<IpAddr>().map(|ip| ip.to_string()).unwrap_or(host)
}

/// Is `host` (as [`request_host`] gives it) a name or an address at all?
/// The `Host` header of HTTP/1 is not checked by the parser: a value such
/// as `victim.example/?a=.mine.example` would find the zone `mine.example`
/// by its last labels and still make the same cache key as a page of
/// `victim.example`.
pub(crate) fn host_is_valid(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && (host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')) || host.parse::<IpAddr>().is_ok())
}

/// May an `accelerate` node serve `host`? It serves the hosts on its
/// allowlist (`accel_hosts`) and its own sites: proxy rules scoped to this
/// node by name. Rules for every node do not count -- the allowlist is what
/// keeps the fleet's sites off an accelerate node.
fn accelerate_allows(edge: &Edge, snap: &crate::store::Snapshot, host: &str, path: &str, listener: Option<&proxy::ListenerInfo>) -> bool {
    let me = crate::fleet::self_name(&edge.store, &edge.edge_ips, edge.node_name.get().map(String::as_str));
    if snap.nodes.iter().find(|n| n.name == me).is_some_and(|n| crate::items::accel_host_matches(&n.accel_hosts, host)) {
        return true;
    }
    node_rule_serves(snap, &me, host, path, listener)
}

/// A proxy rule made for this node (`nodes` names it) answers this host and path.
fn node_rule_serves(snap: &crate::store::Snapshot, me: &str, host: &str, path: &str, listener: Option<&proxy::ListenerInfo>) -> bool {
    proxy::match_rule(&snap.local_proxy_rules, Some(me), listener, host, path)
        .or_else(|| proxy::match_fallback(&snap.local_proxy_rules, Some(me), listener, host, path))
        .is_some_and(|rule| rule.nodes.iter().any(|n| n.eq_ignore_ascii_case(me)))
}

/// What the pipeline learned about a request before it finished or failed:
/// enough for analytics and for the edge's own response headers.
struct Seen {
    zone_id: String,
    http3: bool,
    host: String,
    path: String,
    country: String,
    /// For the request log (crate::edge::reqlog).
    method: Method,
    asn: u32,
    user_agent: String,
    /// A page in the answer gets it (crate::edge::pentestguard).
    notice: Option<pentestguard::Notice>,
}

/// Counts the body bytes handed to the client and books them every
/// [`METER_EVERY`] and once the response is over, however it ends.
struct Metered {
    inner: Body,
    sent: u64,
    stats: Arc<stats::Stats>,
    limits: Option<Arc<crate::limits::Limits>>,
    zone_id: String,
}

/// Holds a response body back to the node's speed limit. The limit is one
/// bucket for the whole node; large pieces are cut up so that they cannot
/// rush through at once.
struct Throttled {
    inner: Body,
    limits: Arc<crate::limits::Limits>,
    /// Read from `inner`, not passed on yet.
    held: Bytes,
    wait: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl hyper::body::Body for Throttled {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        use std::task::Poll;
        const PIECE: usize = 16 * 1024;
        loop {
            if let Some(wait) = self.wait.as_mut() {
                std::task::ready!(std::future::Future::poll(wait.as_mut(), cx));
                self.wait = None;
            }
            if !self.held.is_empty() {
                let n = self.held.len().min(PIECE);
                let piece = self.held.split_to(n);
                // what was sent is paid for by the wait before the next piece
                let pause = self.limits.throttle(n);
                if !pause.is_zero() {
                    self.wait = Some(Box::pin(tokio::time::sleep(pause)));
                }
                return Poll::Ready(Some(Ok(hyper::body::Frame::data(piece))));
            }
            match std::task::ready!(std::pin::Pin::new(&mut self.inner).poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => self.held = data,
                    Err(other) => return Poll::Ready(Some(Ok(other))),
                },
                other => return Poll::Ready(other),
            }
        }
    }
    fn is_end_stream(&self) -> bool {
        self.held.is_empty() && self.inner.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        let (inner, held) = (self.inner.size_hint(), self.held.len() as u64);
        let mut hint = hyper::body::SizeHint::new();
        hint.set_lower(inner.lower() + held);
        if let Some(upper) = inner.upper() {
            hint.set_upper(upper + held);
        }
        hint
    }
}

impl hyper::body::Body for Metered {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_frame(cx);
        if let std::task::Poll::Ready(Some(Ok(frame))) = &polled {
            self.sent += frame.data_ref().map_or(0, |d| d.len() as u64);
            // a long download counts as it goes, not only once it is over
            if self.sent >= METER_EVERY {
                self.book();
            }
        }
        polled
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// What a response body sends between two bookings of it (see [`Metered`]).
const METER_EVERY: u64 = 1 << 20;

impl Metered {
    /// Book what was sent since the last time.
    fn book(&mut self) {
        let sent = std::mem::take(&mut self.sent);
        if sent > 0 {
            self.stats.add_bytes(&self.zone_id, sent);
            if let Some(limits) = &self.limits {
                limits.add(sent);
            }
        }
    }
}

impl Drop for Metered {
    fn drop(&mut self) {
        self.book();
    }
}

fn set_headers(headers: &mut HeaderMap, values: &std::collections::BTreeMap<String, String>) {
    for (name, value) in values {
        if let (Ok(n), Ok(v)) = (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(value)) {
            headers.insert(n, v);
        }
    }
}

/// The client's own cache validators, and the part it asks for.
struct Conditional {
    none_match: Option<HeaderValue>,
    modified_since: Option<HeaderValue>,
    range: Option<HeaderValue>,
    /// The version (entity tag or date) the range refers to.
    if_range: Option<HeaderValue>,
}

impl Conditional {
    /// Does the client have the version these headers (of a `200`) describe?
    /// `If-None-Match` against the entity tag, else `If-Modified-Since`
    /// against the date of the last change.
    fn has_version(&self, headers: &HeaderMap) -> bool {
        match (&self.none_match, &self.modified_since) {
            (Some(inm), _) => headers.get(header::ETAG).is_some_and(|etag| etag_matches(inm, etag)),
            (None, Some(since)) => headers.get(header::LAST_MODIFIED).is_some_and(|modified| unchanged_since(modified, since)),
            _ => false,
        }
    }

    fn of(headers: &HeaderMap) -> Self {
        let get = |name| headers.get(name).cloned();
        Conditional {
            none_match: get(header::IF_NONE_MATCH),
            modified_since: get(header::IF_MODIFIED_SINCE),
            range: get(header::RANGE),
            if_range: get(header::IF_RANGE),
        }
    }
}

/// Has the client's copy (as of `since`) seen the last change?
fn unchanged_since(modified: &HeaderValue, since: &HeaderValue) -> bool {
    match (cache::http_date(modified), cache::http_date(since)) {
        (Some(modified), Some(since)) => modified <= since,
        _ => modified == since,
    }
}

/// A body whose beginning was already read.
struct Prefixed<B> {
    head: std::collections::VecDeque<Bytes>,
    rest: B,
}

impl<B> hyper::body::Body for Prefixed<B>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        if let Some(chunk) = self.head.pop_front() {
            return std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(chunk))));
        }
        std::pin::Pin::new(&mut self.rest).poll_frame(cx).map_err(Into::into)
    }
    fn is_end_stream(&self) -> bool {
        self.head.is_empty() && self.rest.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        let (rest, head) = (self.rest.size_hint(), self.head.iter().map(|c| c.len() as u64).sum::<u64>());
        let mut hint = hyper::body::SizeHint::new();
        hint.set_lower(rest.lower() + head);
        if let Some(upper) = rest.upper() {
            hint.set_upper(upper + head);
        }
        hint
    }
}

/// The body of a gRPC call: messages that each start with a byte saying
/// whether it is compressed (0 or 1) and its length. They are passed on
/// without a look at them, so what is no such message (a form that only says
/// it is gRPC) ends the call.
struct GrpcMessages<B> {
    inner: B,
    begun: bool,
}

impl<B> hyper::body::Body for GrpcMessages<B>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_frame(cx);
        if let std::task::Poll::Ready(Some(Ok(frame))) = &polled {
            if let Some(first) = frame.data_ref().and_then(|d| d.first()).filter(|_| !self.begun) {
                if *first > 1 {
                    return std::task::Poll::Ready(Some(Err("the body is no gRPC message".into())));
                }
                self.begun = true;
            }
        }
        polled.map_err(Into::into)
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// Read a body of unknown length: all of it if it stays within `limit`
/// (then the second value is `None`), else what was read and the rest.
async fn read_up_to<B>(mut body: B, limit: usize) -> Result<(Vec<Bytes>, Option<B>), BoxError>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    let (mut chunks, mut size) = (Vec::new(), 0);
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.map_err(Into::into)?.into_data() {
            size += data.len();
            chunks.push(data);
            if size > limit {
                return Ok((chunks, Some(body)));
            }
        }
    }
    Ok((chunks, None))
}

/// The end of a body that broke off.
struct BrokenOff(Option<BoxError>);

impl hyper::body::Body for BrokenOff {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(mut self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        std::task::Poll::Ready(self.0.take().map(Err))
    }
}

/// How far [`read_page`] got.
enum Read {
    All,
    /// It is longer than the limit, or was not there in time: the rest of it.
    More(Body),
    Broken(BoxError),
}

/// What there is of a body within `limit` bytes and the time given, and what comes after it.
async fn read_page(mut body: Body, limit: usize, within: Option<Duration>) -> (Vec<Bytes>, Read) {
    let until = within.map(|w| tokio::time::Instant::now() + w);
    let (mut chunks, mut size) = (Vec::new(), 0);
    loop {
        let frame = match until {
            Some(until) => match tokio::time::timeout_at(until, body.frame()).await {
                Ok(frame) => frame,
                Err(_) => return (chunks, Read::More(body)),
            },
            None => body.frame().await,
        };
        match frame {
            None => return (chunks, Read::All),
            Some(Err(e)) => return (chunks, Read::Broken(e)),
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    size += data.len();
                    chunks.push(data);
                    if size > limit {
                        return (chunks, Read::More(body));
                    }
                }
            }
        }
    }
}

/// A body read up to `limit` bytes: all of it, or the body as it was before.
pub(crate) async fn whole_or_rest(body: Body, limit: usize) -> Result<Result<Bytes, Body>, BoxError> {
    let (chunks, rest) = read_up_to(body, limit).await?;
    Ok(match rest {
        None => Ok(joined(chunks)),
        Some(rest) => Err(Prefixed { head: chunks.into(), rest }.boxed()),
    })
}

fn joined(chunks: Vec<Bytes>) -> Bytes {
    if chunks.len() == 1 {
        return chunks.into_iter().next().expect("one");
    }
    chunks.concat().into()
}

/// The same, of what is there within the time given; one that breaks off
/// does so where it is read, after what came of it.
pub(crate) async fn whole_or_coming(body: Body, limit: usize, within: Option<Duration>) -> Result<Bytes, Body> {
    match read_page(body, limit, within).await {
        (chunks, Read::All) => Ok(joined(chunks)),
        (chunks, Read::More(rest)) => Err(Prefixed { head: chunks.into(), rest }.boxed()),
        (chunks, Read::Broken(e)) => Err(Prefixed { head: chunks.into(), rest: BrokenOff(Some(e)) }.boxed()),
    }
}

/// Does `If-Range` name the version these headers describe? Only by strong
/// comparison (RFC 9110 section 13.1.5): a weak entity tag never matches,
/// whether the client's or the copy's; a date has to be the copy's
/// `Last-Modified` as it was sent.
fn if_range_holds(if_range: &HeaderValue, headers: &HeaderMap) -> bool {
    let v = if_range.as_bytes();
    if v.starts_with(b"W/") {
        return false;
    }
    if v.starts_with(b"\"") {
        // (equal to a value that is not weak, the copy's is not weak either)
        return headers.get(header::ETAG) == Some(if_range);
    }
    headers.get(header::LAST_MODIFIED) == Some(if_range)
}

/// Weak comparison of an `If-None-Match` list against an entity tag.
fn etag_matches(none_match: &HeaderValue, etag: &HeaderValue) -> bool {
    let strip = |t: &str| t.trim().trim_start_matches("W/").to_string();
    let (Ok(list), Ok(etag)) = (none_match.to_str(), etag.to_str()) else { return false };
    list.split(',').any(|t| t.trim() == "*" || strip(t) == strip(etag))
}

/// Answer from a cache entry: the body or the part of it that was asked
/// for, or `304` if the client has it already.
fn cached_response(entry: &cache::Entry, method: &Method, cond: &Conditional, label: &'static str) -> Response<Body> {
    let validator_hit = cond.has_version(&entry.headers);
    let (mut status, mut body, mut headers) = (entry.status, entry.body.clone(), entry.headers.clone());
    if validator_hit && entry.status == StatusCode::OK {
        (status, body) = (StatusCode::NOT_MODIFIED, Bytes::new());
        headers.remove(header::CONTENT_LENGTH);
    } else if entry.status == StatusCode::OK {
        headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        let len = entry.body.len() as u64;
        // A range only applies to the version the client has a part of.
        let same_version = cond.if_range.as_ref().is_none_or(|v| if_range_holds(v, &entry.headers));
        let range = cond.range.as_ref().filter(|_| same_version).and_then(|v| v.to_str().ok());
        let content_range = match range.map(|r| cache::parse_range(r, len)) {
            Some(cache::Range::Part(first, last)) => {
                (status, body) = (StatusCode::PARTIAL_CONTENT, entry.body.slice(first as usize..=last as usize));
                Some(format!("bytes {first}-{last}/{len}"))
            }
            Some(cache::Range::Unsatisfiable) => {
                (status, body) = (StatusCode::RANGE_NOT_SATISFIABLE, Bytes::new());
                Some(format!("bytes */{len}"))
            }
            _ => None,
        };
        if let Some(value) = content_range.and_then(|v| HeaderValue::from_str(&v).ok()) {
            headers.insert(header::CONTENT_RANGE, value);
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
        }
    }
    let mut resp = Response::new(full(if method == Method::HEAD { Bytes::new() } else { body }));
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    resp.headers_mut().insert(header::AGE, HeaderValue::from(entry.age()));
    resp.headers_mut().insert("fcf-cache-status", HeaderValue::from_static(label));
    resp
}

/// An answer the origin gave to a plain GET for the whole object (see
/// `fill_whole` in [`Edge::fetch`]), cut to what the visitor asked for:
/// `304` when the visitor's validators match it, all of it as `206` for
/// `Range: bytes=0-`, no body for HEAD.
fn as_asked(resp: Response<Body>, method: &Method, cond: &Conditional) -> Response<Body> {
    let (mut parts, body) = resp.into_parts();
    let mut body = Some(body);
    if parts.status == StatusCode::OK {
        if cond.has_version(&parts.headers) {
            parts.status = StatusCode::NOT_MODIFIED;
            parts.headers.remove(header::CONTENT_LENGTH);
            body = None;
        } else if cond.range.is_some() {
            let len = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<u64>().ok()).filter(|n| *n > 0);
            if let Some(range) = len.and_then(|n| HeaderValue::from_str(&format!("bytes 0-{}/{n}", n - 1)).ok()) {
                parts.status = StatusCode::PARTIAL_CONTENT;
                parts.headers.insert(header::CONTENT_RANGE, range);
                parts.headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            }
        }
    }
    if *method == Method::HEAD {
        body = None;
    }
    Response::from_parts(parts, body.unwrap_or_else(|| full(Bytes::new())))
}

/// Does an answer set a cookie that the request came with already? It may
/// then be for that visitor alone: a session that is kept alive, say.
fn renews_a_cookie(request: &HeaderMap, answer: &HeaderMap) -> bool {
    let name = |pair: &str| pair.split('=').next().unwrap_or("").trim().to_string();
    let theirs: std::collections::HashSet<String> = request.get_all(header::COOKIE).iter().flat_map(|v| String::from_utf8_lossy(v.as_bytes()).split(';').map(name).collect::<Vec<_>>()).collect();
    answer.get_all(header::SET_COOKIE).iter().any(|v| theirs.contains(&name(&String::from_utf8_lossy(v.as_bytes()))))
}

/// An expired copy of which the origin just said, with these headers, that it
/// did not change: as it is kept from now on, or why it is not to be kept
/// any more (it still answers this request).
fn renewed(entry: &cache::Entry, confirmed: &HeaderMap, path: &str, policy: &cache::Policy<'_>) -> (cache::Entry, Option<&'static str>) {
    let mut headers = entry.headers.clone();
    cache::renew(&mut headers, confirmed);
    let (mut decision, not_kept) = cache::judge(path, entry.status, &headers, policy);
    // a 304 that says nothing of lifetimes, for a copy whose `Expires` is over: as long as the first time
    if not_kept == "expired" && !cache::states_freshness(confirmed) {
        decision = Decision::Store(entry.ttl);
    }
    let ttl = if let Decision::Store(ttl) = decision { Some(ttl) } else { None };
    let renewed = cache::Entry {
        status: entry.status,
        headers,
        body: entry.body.clone(),
        stored: Instant::now(),
        ttl: ttl.unwrap_or(Duration::ZERO),
        zone_id: entry.zone_id.clone(),
        url: entry.url.clone(),
        piece: entry.piece.clone(),
    };
    (renewed, ttl.is_none().then_some(not_kept))
}

/// Label for a response that was not stored: a cache rule's BYPASS survives,
/// MISS/EXPIRED (nothing ended up cached) reads as DYNAMIC.
fn status_label_for_uncached(label: &'static str) -> &'static str {
    if label == "BYPASS" { "BYPASS" } else { "DYNAMIC" }
}

/// A request body that is either fully buffered or still on the wire.
pub enum ReqBody {
    Buffered(Bytes),
    Stream(Body),
}

impl ReqBody {
    fn into_body(self) -> Body {
        match self {
            ReqBody::Buffered(b) => full(b),
            ReqBody::Stream(s) => s,
        }
    }
    /// What a Worker is given of a visitor's request.
    async fn collect_for(self, script: &crate::items::WorkerScript) -> Result<Bytes, EdgeError> {
        let whose = Whose::of(&script.name, script.owner.as_deref());
        match self {
            ReqBody::Buffered(b) => Ok(b),
            ReqBody::Stream(s) => collect_within(s, WORKER_BODY_LIMIT, Some(Reading::new(&whose))).await.map_err(|why| match why.as_str() {
                NO_ROOM => EdgeError::new(503, "Worker busy", NO_ROOM),
                _ => EdgeError::new(413, "Payload too large", "request body too large or interrupted"),
            }),
        }
    }

    async fn collect(self, limit: usize) -> Result<Bytes, EdgeError> {
        match self {
            ReqBody::Buffered(b) => Ok(b),
            ReqBody::Stream(s) => collect_limited(s, limit)
                .await
                .map_err(|_| EdgeError::new(413, "Payload too large", "request body too large or interrupted")),
        }
    }
}

/// The Worker making a subrequest (see [`Edge::subrequest_stream`]): its name
/// (empty for none: the node itself), the account it belongs to (`None`: the
/// administrators') and how many Workers ran it through `fetch()`.
#[derive(Debug, Clone, Copy)]
pub struct Caller<'a> {
    pub script: &'a str,
    pub owner: Option<&'a str>,
    pub depth: u8,
}

impl Caller<'_> {
    /// Is `zone` another account's than this Worker?
    fn is_a_stranger_to(&self, zone: &ZoneSnap) -> bool {
        !self.script.is_empty() && self.owner != zone.zone.owner.as_deref()
    }

    /// The address an account's Workers have at another account's site: one
    /// of their own, the same each time, so that its limits count them
    /// together. Not the visitor's: whom a site lets in by address is not for
    /// somebody else's Worker to borrow.
    fn address(&self) -> IpAddr {
        let digest = ring::digest::digest(&ring::digest::SHA256, format!("worker of {}", self.owner.unwrap_or_default()).as_bytes());
        let mut at = [0u8; 16];
        at[0] = 0xfd;
        at[1..8].copy_from_slice(&digest.as_ref()[..7]);
        at[15] = 1;
        IpAddr::from(at)
    }
}

/// On a request that a Worker makes at the front door ([`Edge::at_the_front_door`]): how many Workers ran before it.
#[derive(Clone, Copy)]
struct ByWorker(u8);

/// A request on its way to the cache / origin.
pub struct Outgoing {
    pub info: ReqInfo,
    pub headers: HeaderMap,
    pub body: ReqBody,
    /// The visitor's side of an upgrade (HTTP/1.1, or a WebSocket over HTTP/2 or HTTP/3).
    pub on_upgrade: Option<websocket::ClientSide>,
    /// A gRPC call: goes to the origin over HTTP/2, trailers and all.
    pub grpc: bool,
    /// Fetching anew what was just answered stale: not answered stale again.
    pub refresh: bool,
    /// Where what the cache does not have comes from (crate::edge::tierfetch).
    pub leg: Leg,
}

/// A copy to fetch anew in the background (stale-while-revalidate).
struct Refresh {
    key: String,
    zone_id: String,
    info: ReqInfo,
    headers: HeaderMap,
    leg: Leg,
    /// The Worker whose answer it is, not the origin's (crate::edge::workercache).
    worker: Option<String>,
}

pub struct Edge {
    pub store: Arc<Store>,
    pub cache: Arc<Cache>,
    pub waf: Arc<Waf>,
    pub upstream: Upstream,
    pub edge_ips: Vec<IpAddr>,
    /// `Alt-Svc` value advertising HTTP/3, once the QUIC listener is up.
    pub alt_svc: std::sync::OnceLock<HeaderValue>,
    /// Another QUIC server on this node that passes HTTP/3 visitors on to us.
    pub front: std::sync::OnceLock<Arc<front::Front>>,
    /// Host name under which the management panel/API is published, and
    /// the local API address it is forwarded to.
    pub panel: std::sync::OnceLock<(String, SocketAddr)>,
    /// The node that runs the panel, when it is not this one (see [`panel_origin`]).
    pub panel_origin: std::sync::OnceLock<Target>,
    /// What a node that passes a panel request on sets [`PANEL_HOP`] to
    /// (derived from the fleet's API token, which all nodes share).
    pub panel_seal: std::sync::OnceLock<String>,
    /// The other seal [`PANEL_HOP`] and [`SYNC_DIRECT`] are taken with: a
    /// full node sends the token's form (what nodes before the edge secret
    /// know) and takes the edge secret's too, which accelerate nodes started
    /// with a credential send (crate::fleetkey).
    pub panel_seal_also: std::sync::OnceLock<String>,
    /// This node's own API: what answers another node that asks this very
    /// node by its address ([`SYNC_DIRECT`]), with or without a panel host
    /// here (see [`Edge::asked_directly`]).
    pub own_api: std::sync::OnceLock<SocketAddr>,
    /// Internal loopback listeners of this node (API, HTTP/3 front) that
    /// worker subrequests must not reach directly.
    pub internal_listeners: std::sync::OnceLock<Vec<SocketAddr>>,
    /// Visitor geolocation for the `ip.geoip.*` rule fields.
    pub geo: std::sync::OnceLock<Arc<crate::geo::Geo>>,
    /// How bad visitors' addresses look (threat scores).
    pub reputation: std::sync::OnceLock<Arc<reputation::Reputation>>,
    /// Hashes of leaked passwords (`--leaked-passwords`, see [`credcheck`]).
    pub leaked_passwords: std::sync::OnceLock<Arc<credcheck::LeakedPasswords>>,
    pub stats: Arc<stats::Stats>,
    /// The newest requests this node answered, for the API and the log jobs.
    pub reqlog: reqlog::RequestLog,
    /// This node's sessions and lines of the zones' waiting rooms.
    pub waiting: waiting::WaitingRooms,
    /// This node's traffic allowance and speed limit.
    pub limits: Arc<crate::limits::Limits>,
    /// This node's mainland-China (GFW) reachability status.
    pub gfw: Arc<crate::gfw::GfwMonitor>,
    /// Host name from which the over-limit notice loads its resources.
    pub assets_host: std::sync::OnceLock<String>,
    /// Optional local webroot for external ACME HTTP-01 challenges (e.g. `/var/www/acme`),
    /// allowing fucf to replace Caddy/nginx on port 80 cleanly.
    pub acme_webroot: std::sync::OnceLock<std::path::PathBuf>,
    /// Optional local streaming backend for `/cdn-cgi/fucf-warp` (e.g. Xray xhttp).
    pub warp_upstream: std::sync::OnceLock<warp::WarpUpstream>,
    pub kv: std::sync::OnceLock<Arc<crate::workers::kv::KvStore>>,
    pub d1: std::sync::OnceLock<Arc<crate::workers::db::D1Store>>,
    /// This node's connection pools for the Workers' Hyperdrive bindings.
    pub hyperdrive: Arc<crate::workers::hyperdrive::pool::Pools>,
    /// This node's Workers Analytics Engine points (off until main turns it on).
    pub analytics_engine: Arc<crate::workers::analytics_engine::AnalyticsEngine>,
    /// Configured node name (for `LocalProxyRule.nodes` matching).
    pub node_name: std::sync::OnceLock<String>,
    /// How long the visitors' handshakes with this node take, per network (see crate::rtt).
    pub rtt: Arc<crate::rtt::Rtt>,
    /// Which origin addresses pass this node's health checks.
    pub origins: Arc<origins::Health>,
    /// The scripts the zones' pages load, as their CSP reports tell (see [`pageshield`]).
    pub page_shield: Arc<pageshield::PageShield>,
    /// The zones' page views, as the beacons of their pages tell (see [`webanalytics`]).
    pub web_analytics: Arc<webanalytics::WebAnalytics>,
    /// Tunnel clients connected to this node, and which other nodes hold which tunnels (see [`tunnel`]).
    pub tunnels: tunnel::Tunnels,
    /// Copies answered stale, waiting to be fetched anew (see [`Edge::refresh_stale`]), and the keys of those under way.
    refresh_tx: tokio::sync::mpsc::Sender<Refresh>,
    refresh_rx: std::sync::Mutex<Option<tokio::sync::mpsc::Receiver<Refresh>>>,
    refreshing: std::sync::Mutex<std::collections::HashSet<String>>,
    worker_digests: workercache::Digests,
    /// True when this node runs in `--role accelerate` mode.
    pub accelerate: std::sync::atomic::AtomicBool,
    /// An accelerate node started with its credential: its configuration
    /// lacks the secrets (crate::withheld), and what needs one goes to a
    /// full node (see `Edge::hand_to_full_node`).
    pub secrets_elsewhere: std::sync::atomic::AtomicBool,
    /// Explicitly trust `X-Forwarded-Host` from the local HTTP/3 front.
    pub trust_forwarded_host: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub allow_subrequest_loopback: std::sync::atomic::AtomicBool,
    /// Origin addresses that recently refused connections or timed out.
    down: std::sync::Mutex<std::collections::HashMap<String, Instant>>,
    rr: AtomicUsize,
    /// This process is about to go (see [`Edge::leave`]): visitors get the
    /// "node updating" page.
    pub leaving: std::sync::atomic::AtomicBool,
    /// Set when the listeners are being handed to the next binary: they
    /// accept nothing more here (connections wait for the next process).
    handing_over: tokio::sync::watch::Sender<bool>,
    /// Requests being answered right now.
    busy: AtomicUsize,
    /// `Some(close code)` once open WebSockets are to end (see [`Edge::leave`]).
    ws_stop: tokio::sync::watch::Sender<Option<u16>>,
    /// WebSockets open right now.
    ws_live: Arc<AtomicUsize>,
    /// Until when (unix seconds) the panel's node is taken as unreachable:
    /// panel requests are answered by this node's own API meanwhile.
    panel_down_until: std::sync::atomic::AtomicU64,
    /// What the sign-in rules decided here lately (crate::edge::access::rules).
    pub access_log: Arc<std::sync::Mutex<access::rules::Log>>,
}

/// Counts a request as under way for as long as it lives.
struct Busy(Arc<Edge>);

impl Busy {
    fn new(edge: Arc<Edge>) -> Self {
        edge.busy.fetch_add(1, Ordering::SeqCst);
        Busy(edge)
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.busy.fetch_sub(1, Ordering::SeqCst);
    }
}

struct IdleTimeoutIo<S> {
    inner: S,
    deadline: std::pin::Pin<Box<tokio::time::Sleep>>,
    timeout: Duration,
}

impl<S> IdleTimeoutIo<S> {
    fn new(inner: S, timeout: Duration) -> Self {
        Self {
            inner,
            deadline: Box::pin(tokio::time::sleep(timeout)),
            timeout,
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for IdleTimeoutIo<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
            std::task::Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    let next = tokio::time::Instant::now() + self.timeout;
                    self.deadline.as_mut().reset(next);
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => {
                if std::future::Future::poll(self.deadline.as_mut(), cx).is_ready() {
                    std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "websocket idle timeout",
                    )))
                } else {
                    std::task::Poll::Pending
                }
            }
        }
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for IdleTimeoutIo<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match std::pin::Pin::new(&mut self.inner).poll_write(cx, buf) {
            std::task::Poll::Ready(Ok(n)) => {
                if n > 0 {
                    let next = tokio::time::Instant::now() + self.timeout;
                    self.deadline.as_mut().reset(next);
                }
                std::task::Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) async fn copy_bidirectional_idle<A, B>(
    a: &mut A,
    b: &mut B,
    timeout: Duration,
) -> std::io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut a_idle = IdleTimeoutIo::new(a, timeout);
    let mut b_idle = IdleTimeoutIo::new(b, timeout);
    tokio::io::copy_bidirectional(&mut a_idle, &mut b_idle).await
}

pub(crate) fn header_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers.iter().map(|(n, v)| (n.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect()
}

/// A header as text, spelled as in [`header_pairs`]; empty when it is not there.
fn header_text<'a>(headers: &'a HeaderMap, name: &HeaderName) -> std::borrow::Cow<'a, str> {
    headers.get(name).map(|v| String::from_utf8_lossy(v.as_bytes())).unwrap_or_default()
}

/// Every value of the cookie `name`, spaces around it trimmed (HTTP/2 may
/// send several fields). Each cookie is read by itself, as bytes: a site's
/// own cookies may hold anything, and say nothing about the one asked for.
pub(crate) fn cookie_bytes<'a>(headers: &'a HeaderMap, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
    headers.get_all(header::COOKIE).iter().flat_map(|v| v.as_bytes().split(|b| *b == b';')).filter_map(move |pair| {
        let at = pair.iter().position(|b| *b == b'=')?;
        (pair[..at].trim_ascii() == name.as_bytes()).then(|| pair[at + 1..].trim_ascii())
    })
}

/// The same for a cookie of the edge's own, whose values are all ASCII.
pub(crate) fn cookie_values<'a>(headers: &'a HeaderMap, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    cookie_bytes(headers, name).filter(|v| v.is_ascii()).filter_map(|v| std::str::from_utf8(v).ok())
}

// A Worker has header values as text, but some are not UTF-8 (a GBK site's
// cookies): what it hands on, or answers with, unchanged has to be the bytes
// that came. So a byte that is no UTF-8 is a character of its own there,
// U+EF80 to U+EFFF (private use) for 0x80 to 0xFF, and turned back
// afterwards. Those characters themselves, should a value hold them, are
// taken for bytes too, so that every value comes back as it was.

const BYTE_CHARS: std::ops::RangeInclusive<char> = '\u{ef80}'..='\u{efff}';

/// Headers as a Worker gets them; [`header_map`] turns them back.
pub(crate) fn worker_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    let text = |v: &HeaderValue| {
        let mut out = String::with_capacity(v.len());
        let byte = |out: &mut String, b: u8| out.extend(char::from_u32(0xef00 + u32::from(b)));
        for chunk in v.as_bytes().utf8_chunks() {
            for c in chunk.valid().chars() {
                if BYTE_CHARS.contains(&c) {
                    c.encode_utf8(&mut [0; 4]).bytes().for_each(|b| byte(&mut out, b));
                } else {
                    out.push(c);
                }
            }
            chunk.invalid().iter().for_each(|b| byte(&mut out, *b));
        }
        out
    };
    headers.iter().map(|(n, v)| (n.as_str().to_string(), text(v))).collect()
}

/// A header a Worker made or handed on (see [`worker_pairs`]), if it is one.
pub(crate) fn worker_header(name: &str, value: &str) -> Option<(HeaderName, HeaderValue)> {
    let value = if value.contains(|c| BYTE_CHARS.contains(&c)) {
        let mut bytes = Vec::with_capacity(value.len());
        for c in value.chars() {
            if BYTE_CHARS.contains(&c) {
                bytes.push((u32::from(c) & 0xff) as u8);
            } else {
                bytes.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
        }
        HeaderValue::from_bytes(&bytes)
    } else {
        HeaderValue::from_str(value)
    };
    Some((HeaderName::from_bytes(name.as_bytes()).ok()?, value.ok()?))
}

pub(crate) fn header_map(pairs: &[(String, String)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (n, v) in pairs.iter().filter_map(|(n, v)| worker_header(n, v)) {
        // (a map takes no more than 32768)
        if map.try_append(n, v).is_err() {
            break;
        }
    }
    map
}

fn is_addr(rtype: &str) -> bool {
    rtype == "A" || rtype == "AAAA"
}

impl Edge {
    pub fn new(store: Arc<Store>, cache: Arc<Cache>, waf: Arc<Waf>, edge_ips: Vec<IpAddr>) -> anyhow::Result<Self> {
        let (refresh_tx, refresh_rx) = tokio::sync::mpsc::channel(256);
        // where the zones of users who are not administrators may not send their visitors:
        // this node and every node of the fleet (see `Edge::resolve_target`)
        let in_fleet: upstream::FleetCheck = {
            let (store, mine) = (store.clone(), edge_ips.clone());
            Arc::new(move |ip: IpAddr| mine.iter().any(|m| m.to_canonical() == ip) || cgi::is_fucf_node(ip, &store.snapshot().nodes))
        };
        Ok(Edge {
            store,
            cache,
            waf,
            upstream: Upstream::new()?.refusing_fleet(in_fleet),
            edge_ips,
            alt_svc: Default::default(),
            front: Default::default(),
            panel: Default::default(),
            panel_origin: Default::default(),
            panel_seal: Default::default(),
            panel_seal_also: Default::default(),
            own_api: Default::default(),
            internal_listeners: Default::default(),
            geo: Default::default(),
            reputation: Default::default(),
            leaked_passwords: Default::default(),
            stats: Default::default(),
            reqlog: Default::default(),
            waiting: Default::default(),
            limits: Default::default(),
            gfw: Default::default(),
            assets_host: Default::default(),
            acme_webroot: Default::default(),
            warp_upstream: Default::default(),
            kv: Default::default(),
            d1: Default::default(),
            hyperdrive: Default::default(),
            analytics_engine: Default::default(),
            node_name: Default::default(),
            rtt: Default::default(),
            origins: Default::default(),
            page_shield: Default::default(),
            web_analytics: Default::default(),
            tunnels: Default::default(),
            refresh_tx,
            refresh_rx: std::sync::Mutex::new(Some(refresh_rx)),
            refreshing: Default::default(),
            worker_digests: Default::default(),
            accelerate: std::sync::atomic::AtomicBool::new(false),
            secrets_elsewhere: std::sync::atomic::AtomicBool::new(false),
            trust_forwarded_host: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            allow_subrequest_loopback: std::sync::atomic::AtomicBool::new(false),
            down: Default::default(),
            rr: AtomicUsize::new(0),
            leaving: std::sync::atomic::AtomicBool::new(false),
            handing_over: tokio::sync::watch::channel(false).0,
            ws_stop: tokio::sync::watch::channel(None).0,
            ws_live: Arc::new(AtomicUsize::new(0)),
            busy: AtomicUsize::new(0),
            panel_down_until: Default::default(),
            access_log: Default::default(),
        })
    }

    /// This process is about to go: from now on visitors get the "node
    /// updating" page, and the requests under way get up to `grace` to be
    /// answered. With `handover` (the next binary takes over the
    /// listeners), nothing more is accepted: new connections wait in the
    /// kernel's queue for the next process instead.
    pub async fn leave(&self, handover: bool, grace: Duration) {
        self.leaving.store(true, Ordering::SeqCst);
        if handover {
            self.handing_over.send_replace(true);
        }
        // open WebSockets end with a Close frame instead of a broken connection:
        // "come back" (1012) when the next binary takes over, "going away" else
        self.ws_stop.send_replace(Some(if handover { websocket::SERVICE_RESTART } else { websocket::GOING_AWAY }));
        let until = Instant::now() + grace;
        while (self.busy.load(Ordering::SeqCst) > 0 || self.ws_live.load(Ordering::SeqCst) > 0) && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// How a WebSocket relay of this node lives: `front` for the visitor's end
    /// (it pings quiet sides), else a node in between.
    pub(crate) fn ws_opts(&self, front: bool) -> websocket::Opts {
        websocket::Opts {
            keepalive: front.then_some(websocket::KEEPALIVE),
            idle: websocket::IDLE,
            stop: Some(self.ws_stop.subscribe()),
            live: Some(self.ws_live.clone()),
            meter: None,
            node_behind: false,
        }
    }

    /// The handover did not happen: serve as before.
    pub fn resume(&self) {
        self.handing_over.send_replace(false);
        self.ws_stop.send_replace(None);
        self.leaving.store(false, Ordering::SeqCst);
    }

    /// Completes once the listeners are being handed over.
    async fn handed_over(&self) {
        let mut over = self.handing_over.subscribe();
        let _ = over.wait_for(|on| *on).await;
    }

    /// Completes when a handover did not happen after all (see [`Edge::resume`]).
    async fn taken_back(&self) {
        let mut over = self.handing_over.subscribe();
        let _ = over.wait_for(|on| !*on).await;
    }

    /// Is `host` a proxied name of this zone?
    fn serves(zone: &ZoneSnap, host: &str) -> bool {
        zone.records_for(host).iter().any(|r| r.proxied)
    }

    /// Decide where a request goes: DNS record, then origin rule overrides.
    pub fn resolve_target(&self, snap: &Snapshot, zone: &ZoneSnap, info: &ReqInfo) -> Result<Target, EdgeError> {
        self.resolve_target_via(snap, zone, info, true)
    }

    /// Where the next request like this one will go, without taking its turn
    /// among the origin's addresses.
    fn next_target(&self, snap: &Snapshot, zone: &ZoneSnap, info: &ReqInfo) -> Result<Target, EdgeError> {
        self.resolve_target_as(snap, zone, info, true, true)
    }

    /// The same; through the zone's upper tier (`cache_tier_node`) only with
    /// `upper_tier` (never for an accelerate node's tier fetch, see
    /// crate::edge::tierfetch: that node may be the upper tier itself).
    fn resolve_target_via(&self, snap: &Snapshot, zone: &ZoneSnap, info: &ReqInfo, upper_tier: bool) -> Result<Target, EdgeError> {
        self.resolve_target_as(snap, zone, info, upper_tier, false)
    }

    fn resolve_target_as(&self, snap: &Snapshot, zone: &ZoneSnap, info: &ReqInfo, upper_tier: bool, looking: bool) -> Result<Target, EdgeError> {
        let (mut host_header, mut sni, mut origin_host, mut origin_node, mut port, mut scheme) =
            (None, None, None, None, None, None);
        for (rule, expr) in &zone.origin_rules {
            if expr.matches(info) {
                // rules are in priority order: the first one to set a field wins
                host_header = host_header.or(rule.host_header.clone());
                sni = sni.or(rule.sni.clone());
                origin_host = origin_host.or(rule.origin_host.clone());
                origin_node = origin_node.or(rule.origin_node.clone());
                port = port.or(rule.origin_port);
                scheme = scheme.or(rule.origin_scheme.clone());
            }
        }

        // Rotate through the addresses by their weights (with session affinity, the same visitor
        // starts with the same one); ones that fail their health check or failed recently go last.
        let order = |addrs: Vec<(&str, u32)>| -> Vec<String> {
            if addrs.len() < 2 {
                return addrs.iter().map(|(a, _)| a.to_string()).collect();
            }
            let turn = match info.ip.filter(|_| zone.zone.settings.session_affinity) {
                Some(ip) => origins::turn_of(ip),
                None if looking => self.rr.load(Ordering::Relaxed),
                None => self.rr.fetch_add(1, Ordering::Relaxed),
            };
            let start = origins::pick(&addrs.iter().map(|(_, weight)| *weight).collect::<Vec<_>>(), turn);
            let (down, now) = (self.down.lock().unwrap(), Instant::now());
            let mut list: Vec<String> = (0..addrs.len()).map(|i| addrs[(start + i) % addrs.len()].0.to_string()).collect();
            list.sort_by_cached_key(|h| (self.origins.is_down(&zone.zone.id, &info.host, h), down.get(h).is_some_and(|until| *until > now)));
            list
        };
        fn weighed<'a>(r: &&'a crate::store::Record) -> (&'a str, u32) {
            (r.content.as_str(), r.origin.as_ref().and_then(|o| o.weight).unwrap_or(1))
        }
        let records: Vec<&crate::store::Record> = zone.records_for(&info.host).iter().filter(|r| r.proxied).collect();
        // A zone of somebody who is not an administrator: no origin inside
        // the fleet, none on a private network (crate::store::Zone::restricted_origins).
        let restricted = zone.zone.restricted_origins;
        let refused = |what: &str| {
            EdgeError::origin(530, ORIGIN_MISCONFIGURED, format!("{what}: this zone belongs to a user who is not an administrator"))
                .hint("这个域名的所有者不是管理员：回源到 CDN 节点内部（NODE 记录、回源节点）只给管理员的域名用。请管理员改，或者改成公网的源站。")
        };
        // NODE records: the origin is on a node of the fleet (see node_target)
        let fleet_origins: Vec<&crate::store::Record> = records.iter().filter(|r| r.rtype == crate::store::NODE).copied().collect();
        if !fleet_origins.is_empty() && origin_node.is_none() && origin_host.is_none() {
            if restricted {
                return Err(refused("NODE record"));
            }
            return self.node_target(snap, info, &fleet_origins, (host_header, sni, port, scheme), order);
        }
        // The origin options of the record the origin is taken from. A rule
        // that names another origin leaves them behind: they describe how to
        // talk to what the record points at.
        let mut options: Option<&crate::store::RecordOrigin> = None;
        if origin_node.is_none() && origin_host.is_none() {
            options = records.iter().find_map(|r| r.origin.as_ref());
            origin_node = options.and_then(|o| o.node.clone());
        }
        // Tiered cache: what may be cached is fetched through the zone's upper-tier node, whose
        // copy then serves every node and spares the origin. That node is asked as a visitor
        // would ask it (it applies the origin's own options and rules); when it just failed,
        // the origin is asked directly.
        let upper = zone.zone.settings.cache_tier_node.trim();
        let mut tiered = false;
        if upper_tier && !upper.is_empty() && origin_node.is_none() && origin_host.is_none() && matches!(info.method.as_str(), "GET" | "HEAD") {
            let me = crate::fleet::self_name(&self.store, &self.edge_ips, self.node_name.get().map(String::as_str));
            let node = snap.nodes.iter().find(|n| n.name.eq_ignore_ascii_case(upper)).filter(|n| !n.name.eq_ignore_ascii_case(&me));
            let failed = |n: &crate::items::EdgeNode| {
                let (down, now) = (self.down.lock().unwrap(), Instant::now());
                [n.ipv4.map(|a| a.to_string()), n.ipv6.map(|a| a.to_string())].into_iter().flatten().any(|a| down.get(&a).is_some_and(|until| *until > now))
            };
            if let Some(node) = node.filter(|n| !failed(n)) {
                origin_node = Some(node.name.clone());
                (options, host_header, sni, port, scheme) = (None, None, None, None, Some("https".to_string()));
                tiered = true;
            }
        }
        if restricted && origin_node.is_some() && !tiered {
            return Err(refused("origin_node"));
        }

        let on_node = origin_node.is_some();
        let (host, candidates) = if let Some(target_node) = origin_node {
            let me = crate::fleet::self_name(&self.store, &self.edge_ips, self.node_name.get().map(String::as_str));
            if target_node.eq_ignore_ascii_case(&me) {
                ("127.0.0.1".to_string(), Vec::new())
            } else {
                let node = snap
                    .nodes
                    .iter()
                    .find(|n| n.name.eq_ignore_ascii_case(&target_node))
                    .ok_or_else(|| {
                        EdgeError::origin(530, ORIGIN_MISCONFIGURED, format!("origin_node '{target_node}' not found"))
                            .hint("记录指定的回源节点不在节点列表里：在回源设置里改成存在的节点，或清空回源节点。")
                    })?;
                let mut ips = Vec::new();
                if let Some(v4) = node.ipv4 {
                    ips.push(v4.to_string());
                }
                if let Some(v6) = node.ipv6 {
                    ips.push(v6.to_string());
                }
                if ips.is_empty() {
                    return Err(EdgeError::origin(530, ORIGIN_MISCONFIGURED, format!("origin_node '{target_node}' has no IP"))
                        .hint("记录指定的回源节点没有登记 IPv4/IPv6 地址：在“节点”里补上它的地址。"));
                }
                let primary = ips.remove(0);
                (primary, ips)
            }
        } else {
            let mut candidates = match origin_host {
                Some(h) => vec![h],
                None => {
                    let addrs: Vec<(&str, u32)> = records.iter().filter(|r| is_addr(&r.rtype)).map(weighed).collect();
                    if !addrs.is_empty() {
                        let mut list = order(addrs);
                        let of = |addr: &str| records.iter().find(|r| is_addr(&r.rtype) && r.content == addr).and_then(|r| r.origin.as_ref());
                        options = of(&list[0]);
                        // an address that is reached differently is no stand-in for this one
                        let way = crate::store::RecordOrigin::way(options);
                        list.retain(|addr| crate::store::RecordOrigin::way(of(addr)) == way);
                        list
                    } else {
                        // CNAME: follow it through zones we host of the same owner, else leave it to system DNS.
                        let cname = records
                            .iter()
                            .find(|r| r.rtype == "CNAME")
                            .ok_or_else(|| EdgeError::origin(530, ORIGIN_NOT_CONFIGURED, "no origin configured for this host"))?;
                        options = cname.origin.as_ref();
                        let mut name = cname.content.clone();
                        let mut resolved = None;
                        for _ in 0..8 {
                            let Some(z) = snap.find_zone(&name) else { break };
                            // Another account's records are not this zone's to borrow: through
                            // them its origin would be reached past its own rules and Access.
                            // Its name is then any other name, to look up in DNS, unless DNS
                            // answers this fleet for it (proxied): that would only come back here.
                            if z.zone.owner != zone.zone.owner {
                                if snap.edge_zone(&name).is_some() {
                                    return Err(EdgeError::origin(
                                        530,
                                        ORIGIN_MISCONFIGURED,
                                        format!("CNAME target {name} is a site of another account on this edge"),
                                    )
                                    .hint("CNAME 指向的是本 CDN 上另一个账户的站点：只能指向同一账户的域名，或者改成源站自己的地址。"));
                                }
                                break;
                            }
                            let recs = z.records_for(&name);
                            let addrs: Vec<(&str, u32)> = recs.iter().filter(|r| is_addr(&r.rtype)).map(|r| (r.content.as_str(), 1)).collect();
                            if !addrs.is_empty() {
                                resolved = Some(order(addrs));
                                break;
                            }
                            match recs.iter().find(|r| r.rtype == "CNAME") {
                                Some(c) => name = c.content.clone(),
                                None => {
                                    return Err(EdgeError::origin(
                                        530,
                                        ORIGIN_UNRESOLVED,
                                        format!("CNAME target {name} has no address"),
                                    ))
                                }
                            }
                        }
                        resolved.unwrap_or_else(|| vec![name])
                    }
                }
            };
            // Whichever of the addresses comes first, or is tried next: none may be this
            // node's own, and for a zone of somebody who is not an administrator none may
            // be any node's. (Names are looked up when connecting, where `block_fleet`
            // refuses the same addresses.)
            for addr in candidates.iter().filter_map(|c| c.parse::<IpAddr>().ok()).map(|ip| ip.to_canonical()) {
                if self.edge_ips.iter().any(|mine| mine.to_canonical() == addr) {
                    return Err(EdgeError::origin(530, ORIGIN_MISCONFIGURED, format!("the origin {addr} is this edge node's own address"))
                        .hint(HINT_ORIGIN_IS_EDGE));
                }
                if restricted && cgi::is_fucf_node(addr, &snap.nodes) {
                    return Err(refused(&format!("the origin {addr} is a node of the fleet")));
                }
            }
            let host = candidates.remove(0);
            (host, candidates)
        };

        // An A and an AAAA record of one name are one server's two addresses, as a rule: a
        // connection may be made to either, whichever answers first (crate::edge::dial). Not
        // where the zone tells them apart: by weights, by keeping a visitor at one of them, or
        // because the other one fails its checks.
        let twin = {
            let told_apart = !on_node && (zone.zone.settings.session_affinity || records.iter().any(|r| r.origin.as_ref().is_some_and(|o| o.weight.is_some())));
            let ours = host.parse::<IpAddr>().ok().filter(|_| !told_apart);
            let (down, now) = (self.down.lock().unwrap(), Instant::now());
            let up = |c: &&String| !self.origins.is_down(&zone.zone.id, &info.host, c) && !down.get(*c).is_some_and(|until| *until > now);
            ours.and_then(|ours| candidates.iter().filter(up).filter_map(|c| c.parse::<IpAddr>().ok()).find(|ip| ip.is_ipv4() != ours.is_ipv4()))
        };

        // What the rules did not decide, the record may: a server name to
        // present means TLS, unless the record says otherwise.
        if let Some(options) = options {
            host_header = host_header.or(options.host_header.clone());
            sni = sni.or(options.sni.clone());
            port = port.or(options.port);
            scheme = scheme.or(options.scheme.clone()).or(options.sni.as_ref().map(|_| "https".to_string()));
        }
        let ssl_mode = zone.zone.settings.ssl.as_str();
        let https = match scheme.as_deref() {
            Some(s) => s == "https",
            None => ssl_mode != "flexible",
        };
        let host_header = host_header.unwrap_or_else(|| info.host.clone());
        Ok(Target {
            host,
            alternates: candidates,
            twin,
            port: port.unwrap_or(if https { 443 } else { 80 }),
            tls: match (https, ssl_mode) {
                (false, _) => Tls::Off,
                (true, "strict") => Tls::Verify,
                (true, _) => Tls::NoVerify,
            },
            sni: sni.unwrap_or_else(|| host_header.clone()),
            host_header,
            h2: false,
            h2_offer: false,
            // (the upper tier is a node of the fleet, asked as a visitor would ask it)
            block_private_ips: restricted && !tiered,
            block_fleet: restricted && !tiered,
            relay: Vec::new(),
            upper_tier: tiered,
        })
    }

    /// Where a request for a name with `NODE` records goes: one of the
    /// nodes they name (by their weights), which sends it to an address of
    /// its own: this node straight away, another one through
    /// [`Edge::node_relay_target`]. `rules`: host header, server name, port
    /// and scheme the origin rules set. Plain HTTP unless the record or a
    /// rule says otherwise (what listens on a node's loopback rarely has a
    /// certificate); an HTTPS origin's certificate is not checked.
    fn node_target(
        &self,
        snap: &Snapshot,
        info: &ReqInfo,
        records: &[&crate::store::Record],
        rules: (Option<String>, Option<String>, Option<u16>, Option<String>),
        order: impl Fn(Vec<(&str, u32)>) -> Vec<String>,
    ) -> Result<Target, EdgeError> {
        let (host_header, sni, port, scheme) = rules;
        let weights: Vec<(&str, u32)> = records.iter().map(|r| (r.content.as_str(), r.origin.as_ref().and_then(|o| o.weight).unwrap_or(1))).collect();
        let mut names = order(weights);
        // a node that just failed goes last
        let failed = |name: &str| {
            let (down, now) = (self.down.lock().unwrap(), Instant::now());
            snap.nodes.iter().filter(|n| n.name.eq_ignore_ascii_case(name)).any(|n| {
                [n.ipv4.map(|a| a.to_string()), n.ipv6.map(|a| a.to_string())].into_iter().flatten().any(|a| down.get(&a).is_some_and(|until| *until > now))
            })
        };
        names.sort_by_key(|n| failed(n));
        let node = names.first().cloned().unwrap_or_default();
        let options = records.iter().find(|r| r.content == node).and_then(|r| r.origin.as_ref());
        let pick = |rule: Option<String>, record: Option<&String>| rule.or(record.cloned()).filter(|v| !v.is_empty());
        let sni = pick(sni, options.and_then(|o| o.sni.as_ref()));
        let scheme = pick(scheme, options.and_then(|o| o.scheme.as_ref())).unwrap_or_else(|| if sni.is_some() { "https".into() } else { "http".into() });
        let https = scheme == "https";
        let origin = tunnel::NodeOrigin {
            address: options.and_then(|o| o.address.clone()).unwrap_or_else(|| "127.0.0.1".into()),
            port: port.or(options.and_then(|o| o.port)).unwrap_or(if https { 443 } else { 80 }),
            sni: if https { sni.unwrap_or_default() } else { String::new() },
            host_header: pick(host_header, options.and_then(|o| o.host_header.as_ref())).unwrap_or_else(|| info.host.clone()),
            scheme,
        };
        let me = crate::fleet::self_name(&self.store, &self.edge_ips, self.node_name.get().map(String::as_str));
        if node.eq_ignore_ascii_case(&me) {
            return Ok(origin.local_target(false));
        }
        self.node_relay_target(&node, &info.host, &origin)
    }

    /// Serve from cache or pull from the origin (no WAF, no workers).
    pub async fn fetch(&self, snap: &Snapshot, zone: &ZoneSnap, out: Outgoing) -> Result<Response<Body>, EdgeError> {
        let Outgoing { info, mut headers, body, on_upgrade, grpc, refresh, leg } = out;
        let method = Method::from_bytes(info.method.as_bytes())
            .map_err(|_| EdgeError::new(400, "Bad request", "invalid method"))?;
        let uri = info.uri();
        // A body sent with a GET is no part of the cache's key, and an origin may well read
        // it: the answer is this visitor's alone. (Over HTTP/3, and chunked, whether there
        // is one is known only once its first piece or its end is there.)
        let asks = matches!(method, Method::GET | Method::HEAD) && on_upgrade.is_none() && !grpc;
        let body = match body {
            ReqBody::Stream(s) if asks && !hyper::body::Body::is_end_stream(&s) => {
                match tokio::time::timeout(INSPECT_WITHIN, read_up_to(s, 0)).await.map_err(|_| slow_body())? {
                    Ok((chunks, None)) => ReqBody::Buffered(Bytes::from(chunks.concat())),
                    Ok((chunks, Some(rest))) => ReqBody::Stream(Prefixed { head: chunks.into(), rest }.boxed()),
                    Err(_) => return Err(EdgeError::new(400, "Bad request", "reading request body failed")),
                }
            }
            other => other,
        };
        let with_body = asks
            && match &body {
                ReqBody::Buffered(b) => !b.is_empty(),
                ReqBody::Stream(s) => !hyper::body::Body::is_end_stream(s),
            };
        let settings = &zone.zone.settings;
        let rule = zone.cache_rules.iter().find(|(_, e)| e.matches(&info)).map(|(r, _)| r);
        let (force, ttl_override) = (rule.is_some_and(|r| r.cache), rule.and_then(|r| r.edge_ttl).map(u64::from));
        let armor = settings.cache_deception_armor != "off";
        let policy = cache::Policy {
            force,
            ttl: ttl_override,
            by_status: rule.map_or(&[], |r| &r.status_code_ttl),
            stated_only: rule.is_some_and(|r| r.bypass_by_default),
            keyed: rule.map_or(&[], |r| &r.cache_key_headers),
            varies: &settings.cache_vary_headers,
            armor,
        };
        // why the cache has no part in this request, whatever the origin answers
        // (a tier fetch is cached by the accelerate node that asked, not here)
        let mut why = match cache::not_cacheable(&method, &headers) {
            _ if leg == Leg::ForNode => Some("for_node"),
            _ if zone.zone.paused || settings.development_mode => Some("dev_mode"),
            None if with_body => Some("method"),
            other => other,
        };
        let eligible = why.is_none();
        // a rule may keep one copy whatever the query string, and one per
        // value of the headers and cookies it names
        let custom = rule.map(|r| cachekey::part(&r.cache_key_headers, &r.cache_key_cookies, &headers)).unwrap_or_default();
        let path = if rule.is_some_and(|r| r.ignore_query) {
            std::borrow::Cow::Borrowed(info.path.as_str())
        } else if settings.cache_ignore_tracking_params {
            cache::without_tracking(&uri)
        } else {
            std::borrow::Cow::Borrowed(uri.as_str())
        };
        let shared = cache::cache_key(info.ssl, &info.host, &path, &custom, &headers);
        let mut key = shared.clone();
        // a key the visitor's values made too long is neither looked up nor stored
        let use_cache = eligible && rule.is_none_or(|r| r.cache) && (custom.is_empty() || cachekey::fits(&key));
        if eligible && !use_cache {
            why = Some(if rule.is_none_or(|r| r.cache) { "long_key" } else { "rule_bypass" });
        }
        // How long past its expiry a copy may still go out, while a new one is
        // fetched and while the origin fails: as the rule says, else the origin.
        // (read when a copy is found: a changed rule counts for what is kept already)
        let secs = |s: u32| Duration::from_secs(s.into());
        // (the origin's `must-revalidate` stands against the rule, unless that replaces its lifetimes anyway)
        let ruled = |s: Option<u32>, e: &cache::Entry| s.map(|s| if ttl_override.is_none() && cache::must_revalidate(&e.headers) { Duration::ZERO } else { secs(s) });
        let updating = |e: &cache::Entry| e.stale_within(ruled(rule.and_then(|r| r.stale_while_revalidate), e).unwrap_or_else(|| cache::stale_while_revalidate(&e.headers)));
        let failing = |e: &cache::Entry| e.stale_within(ruled(rule.and_then(|r| r.stale_if_error), e).unwrap_or_else(|| cache::stale_if_error(&e.headers)));
        // what a purge from here on takes is not to come back with this request's answer
        let mut moment = self.cache.moment();
        let conditional = Conditional::of(&headers);
        // `Range: bytes=0-` (all of it, as browsers ask for media) is the whole object.
        let open_range = conditional.range.as_ref().is_some_and(|r| r.as_bytes().eq_ignore_ascii_case(b"bytes=0-")) && conditional.if_range.is_none();
        let ranged = conditional.range.is_some() && !open_range;
        // A miss the cache is likely to keep (a rule caches it, or its path is a
        // file's) that asks for less than the object: HEAD, all of it as a range,
        // or only if it changed. The origin is asked for the object whole, as a
        // plain GET, so that it is kept for the next visitor, and the visitor
        // gets what it asked for cut from it (see `as_asked`). Otherwise each
        // revalidating browser would go to the origin for a 304 nothing keeps.
        let fill_whole = use_cache
            && !ranged
            && on_upgrade.is_none()
            && !grpc
            && (force || cache::static_path(&info.path, armor))
            && (method == Method::HEAD || open_range || conditional.none_match.is_some() || conditional.modified_since.is_some());

        let mut status_label = if eligible && !use_cache { "BYPASS" } else { "DYNAMIC" };
        // `stale`: our expired copy, to revalidate. `fallback`: served if the origin fails.
        let (mut stale, mut fallback) = (None, None);
        // May what the origin answers be stored?
        let mut storable = use_cache;
        // An object kept in chunks (see chunked): its entry when some chunks it needs are
        // gone, its expired entry with what the request needs of it (to serve if the origin
        // says it did not change, or fails), and whether what the origin answers this time
        // must be stored whole (the chunks could not be had).
        let (mut chunk_refill, mut chunk_expired, mut no_chunk) = (None, None, false);
        // This request's fetch from the origin, which others missing the same key wait for.
        let mut fill = None;
        let mut waited = 0;
        // Copies by the request headers answers under this key vary on (see vary), as far as the zone has any.
        let by_vary = use_cache && !settings.cache_vary_headers.is_empty();
        let asked_by = vary::Asked::of(&settings.cache_vary_headers, &headers);
        let mut varies = Vec::new();
        while use_cache {
            if by_vary {
                varies = vary::known(&self.cache, &shared, &zone.zone.id, &settings.cache_vary_headers).await;
                key = vary::key_for(&shared, &varies, &asked_by);
            }
            // a copy is only ever this zone's: one kept for another zone under
            // the same key is no copy at all (and is replaced by this one)
            let mine = self.cache.lookup(&key).await.filter(|e| e.zone_id == zone.zone.id);
            let mine = mine.filter(|e| vary::serves(&e.headers, policy.keyed, policy.varies, &varies, &asked_by));
            let (found, chunked_meta) = chunked::split(mine, settings.cache_chunking > 0);
            // Missed (or only an expired copy, not to be answered stale): when another
            // request is fetching this from the origin, wait for it and look again,
            // rather than all going to the origin at once.
            let answered_stale = |e: &cache::Entry| !refresh && updating(e);
            let collapsible = fill.is_none()
                && waited < 3
                && !refresh
                && (method == Method::GET || fill_whole)
                && !ranged
                && chunked_meta.as_ref().is_none_or(|m| !m.fresh() && !answered_stale(m))
                && found.as_ref().is_none_or(|e| !e.fresh() && !answered_stale(e));
            if collapsible {
                match self.cache.join_fill(&key) {
                    cache::Join::Lead(guard) => fill = Some(guard),
                    cache::Join::Wait(mut told) => {
                        waited += 1;
                        let heard = tokio::time::timeout(cache::FILL_WAIT, told.wait_for(Option::is_some)).await;
                        match heard.map(|told| told.ok().and_then(|filling| filling.clone())) {
                            // what it fetches is passed on as it comes: to this visitor too, as a copy would be
                            Ok(Some(filling)) => {
                                if filling.good_for(&self.cache, &zone.zone.id) && vary::serves(filling.headers(), policy.keyed, policy.varies, &varies, &asked_by) {
                                    if let Some(resp) = filling.answer() {
                                        return Ok(as_asked(resp, &method, &conditional));
                                    }
                                }
                                moment = self.cache.moment();
                            }
                            Ok(None) => {
                                moment = self.cache.moment();
                                continue;
                            }
                            // the other fetch takes too long: on to the origin without it
                            Err(_) => moment = self.cache.moment(),
                        }
                    }
                    cache::Join::Alone => {}
                }
            }
            match found {
                Some(entry) if entry.fresh() => return Ok(cached_response(&entry, &method, &conditional, "HIT")),
                // stale-while-revalidate: the visitor gets the copy at once, a new one is fetched behind its back
                Some(entry)
                    if !refresh
                        && updating(&entry)
                        && self.refresh_later(&key, &zone.zone.id, &info, &headers, &leg) =>
                {
                    return Ok(cached_response(&entry, &method, &conditional, "UPDATING"));
                }
                // A part is cut from what we have (once the origin says that an expired
                // copy did not change); otherwise its partial answer is not kept.
                found if ranged => {
                    (storable, why) = (false, Some("range"));
                    if let Some(entry) = found {
                        fallback = Some(entry.clone()).filter(|e| failing(e));
                        stale = Some(entry).filter(|e| e.has_validator());
                    }
                }
                Some(entry) => {
                    status_label = "EXPIRED";
                    fallback = Some(entry.clone()).filter(|e| failing(e));
                    stale = Some(entry).filter(|e| e.has_validator());
                }
                None => status_label = "MISS",
            }
            // the same, for an object kept in chunks
            if let Some(meta) = chunked_meta {
                let held = chunked::hold(&self.cache, &key, &meta, &method, &conditional).await;
                match held {
                    Some(held) if meta.fresh() => return Ok(held.answer(&meta, &method, "HIT")),
                    Some(held) if !refresh && updating(&meta) && self.refresh_later(&key, &zone.zone.id, &info, &headers, &leg) => {
                        return Ok(held.answer(&meta, &method, "UPDATING"));
                    }
                    Some(held) => {
                        status_label = "EXPIRED";
                        chunk_expired = Some((meta, held));
                    }
                    // (of an expired one too: they come only if the object is still that version)
                    None => {
                        if !meta.fresh() {
                            status_label = "EXPIRED";
                        }
                        chunk_refill = Some(meta);
                    }
                }
            }
            break;
        }

        // A record that reaches its origin through a tunnel (crate::tunnel):
        // always (`only`), or after the origin failed (`fallback`), and then
        // for a while on this node (the breaker) before the origin is tried again.
        // (through a full node for a tier fetch: it knows the way to the origin)
        let tunnel_route = if matches!(leg, Leg::FullNode(_)) { None } else { self.tunnel_route(snap, zone, &info) };
        let breaker = format!("{}|{}", zone.zone.id, info.host);
        let mut tunnel_now = tunnel_route.as_ref().is_some_and(|r| r.only || self.tunnels.tripped(&breaker));
        // (just after a purge the upper tier may not have heard of it yet, and would answer with what it was to take)
        let upper_tier = leg != Leg::ForNode && !self.cache.purged_lately(&zone.zone.id, &format!("{}{uri}", info.host), PURGE_REACHES_ALL);
        // A tier fetch (crate::edge::tierfetch): the full node a hand-over would go to
        // stands in for the origin. When there is none, an expired copy may still do.
        let (mut tier_node, mut no_tier) = (None, None);
        let mut target = match (&leg, tunnel_route.as_ref()) {
            (Leg::FullNode(rules), _) => match self.tier_target(zone, &info, rules, &uri) {
                Ok((node, target)) => {
                    tier_node = Some(node);
                    Some(target)
                }
                Err(e) => {
                    no_tier = Some(e);
                    None
                }
            },
            _ if tunnel_now => None,
            (_, Some(_)) => match self.resolve_target_via(snap, zone, &info, upper_tier) {
                Ok(t) => Some(t),
                // no address for the origin (DNS): as good as unreachable
                Err(e) if e.status == 530 => {
                    tracing::warn!(host = %info.host, "origin unresolved ({}): through the tunnel", e.detail);
                    self.tunnels.trip(&breaker);
                    tunnel_now = true;
                    None
                }
                Err(e) => return Err(e),
            },
            (_, None) => match self.resolve_target_via(snap, zone, &info, upper_tier) {
                Ok(t) => Some(t),
                // (an expired copy may still do)
                Err(e) if fallback.is_some() || chunk_expired.as_ref().is_some_and(|(meta, _)| failing(meta)) => {
                    no_tier = Some(e);
                    None
                }
                Err(e) => return Err(e),
            },
        };
        if let Some(t) = target.as_mut() {
            t.h2 = grpc;
        }
        // The origin may fail and the request then go through the tunnel: a
        // body that is not too large is read first, so that it can be sent twice.
        let body = match body {
            // a WebSocket's opening request has no body: as good as read, so that
            // a fallback record's WebSocket too goes through the tunnel when the origin fails
            ReqBody::Stream(_) if tunnel_route.is_some() && !tunnel_now && on_upgrade.is_some() => ReqBody::Buffered(Bytes::new()),
            ReqBody::Stream(s) if tunnel_route.is_some() && !tunnel_now && on_upgrade.is_none() => match read_up_to(s, tunnel::FALLBACK_BODY).await {
                Ok((chunks, None)) => ReqBody::Buffered(Bytes::from(chunks.concat())),
                Ok((chunks, Some(rest))) => ReqBody::Stream(Prefixed { head: chunks.into(), rest }.boxed()),
                Err(_) => return Err(EdgeError::new(400, "Bad request", "could not read the request body")),
            },
            other => other,
        };

        // Build the origin request (`on_upgrade`: only ever a WebSocket's, see `wants_websocket`).
        let upgrade = on_upgrade.is_some().then(|| HeaderValue::from_static("websocket"));
        strip_hop_by_hop(&mut headers);
        headers.remove(header::HOST);
        if grpc {
            // "I can take trailers": where a gRPC server puts the status of a call
            headers.insert(header::TE, HeaderValue::from_static("trailers"));
        }
        if let Some(proto) = &upgrade {
            headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            headers.insert(header::UPGRADE, proto.clone());
        }
        // (for a tier fetch, the accelerate node that asked set the edge's own headers)
        let for_node = leg == Leg::ForNode;
        if let Some(ip) = info.ip.filter(|_| !for_node) {
            let ip = ip.to_string();
            let xff = match headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()).filter(|v| !v.trim().is_empty()) {
                Some(prev) => format!("{prev}, {ip}"),
                None => ip.clone(),
            };
            // fcf-*: our own name; cf-*: for origins written for Cloudflare
            for (name, value) in [("x-forwarded-for", xff), ("fcf-connecting-ip", ip.clone()), ("cf-connecting-ip", ip)] {
                if let Ok(v) = HeaderValue::from_str(&value) {
                    headers.insert(name, v);
                }
            }
        }
        let hops: u8 = headers
            .get("fucf-loop")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        if let Ok(v) = HeaderValue::from_str(&(hops.saturating_add(1)).to_string()) {
            headers.insert("fucf-loop", v);
        }
        if !for_node {
            // The visitor's country as the edge sees it, never as the client claims.
            headers.remove("cf-ipcountry");
            headers.remove("fcf-ipcountry");
            if let Some(country) = HeaderValue::from_str(&info.country).ok().filter(|v| !v.is_empty()) {
                headers.insert("fcf-ipcountry", country.clone());
                headers.insert("cf-ipcountry", country);
            }
            // Managed Transforms: after the rules and the Worker, so neither can set the edge's headers
            managedheaders::request(&mut headers, &settings.managed_headers, &info);
            // (an origin written for Cloudflare believes these: they are the edge's to say, never the visitor's)
            for name in ["cf-ray", "cf-connecting-ipv6", "cf-pseudo-ipv4"] {
                headers.remove(name);
            }
            headers.insert("cf-visitor", HeaderValue::from_static(if info.ssl { r#"{"scheme":"https"}"# } else { r#"{"scheme":"http"}"# }));
            headers.insert("x-forwarded-proto", HeaderValue::from_static(if info.ssl { "https" } else { "http" }));
            // (not to the zone's upper tier, a node of this fleet, which would take it for a loop)
            if !target.as_ref().is_some_and(|t| t.upper_tier) {
                headers.append("cdn-loop", HeaderValue::from_static(LOOP_TOKEN));
            }
        }
        let origin_uri: hyper::Uri =
            uri.parse().map_err(|_| EdgeError::new(400, "Bad request", "invalid request URI"))?;
        // Chunks of a cached object are missing: ask the origin for just those.
        let mut ready = None;
        if let (Some(meta), Some(target)) = (chunk_refill, target.as_ref()) {
            match self.refill(&key, &meta, &method, &conditional, target, &headers, &origin_uri, moment).await {
                chunked::Refill::Served(held, label, None) => return Ok(held.answer(&meta, &method, label)),
                chunked::Refill::Served(held, label, Some(confirmed)) => {
                    let (renewed, not_kept) = renewed(&meta, &confirmed, &info.path, &policy);
                    let mut resp = held.answer(&renewed, &method, if not_kept.is_some() { "BYPASS" } else { label });
                    self.keep_renewed(&key, renewed, not_kept, moment, fill.as_mut(), &mut resp).await;
                    return Ok(resp);
                }
                chunked::Refill::Refetch => {}
                // (another version of the object may well be had in chunks)
                chunked::Refill::Unchunked(whole) => {
                    no_chunk = whole.as_ref().is_none_or(|resp| chunked::same_version(&meta.headers, resp.headers()));
                    ready = whole;
                }
            }
        }
        if fill_whole {
            for name in [header::IF_NONE_MATCH, header::IF_MODIFIED_SINCE, header::RANGE] {
                headers.remove(name);
            }
        }
        let origin_method = if fill_whole { Method::GET } else { method.clone() };
        let expired = stale.as_ref().or(chunk_expired.as_ref().map(|(meta, _)| meta).filter(|m| m.has_validator()));
        if let Some(entry) = expired {
            // Revalidate our stale copy instead of downloading it again.
            headers.remove(header::IF_NONE_MATCH);
            headers.remove(header::IF_MODIFIED_SINCE);
            if let Some(etag) = entry.headers.get(header::ETAG) {
                headers.insert(header::IF_NONE_MATCH, etag.clone());
            } else if let Some(modified) = entry.headers.get(header::LAST_MODIFIED) {
                headers.insert(header::IF_MODIFIED_SINCE, modified.clone());
            }
        }
        // Try the origin's addresses in turn. A request is only re-sent when its
        // body is still available and either nothing was listening (so it cannot
        // have been processed) or it changes nothing (a GET): then also once to
        // the same address, whose kept connection may just have been closed.
        let mut hosts: Vec<String> = target.iter().flat_map(|t| std::iter::once(&t.host).chain(&t.alternates)).take(3).cloned().collect();
        hosts.reverse();
        let mut body = Some(match body {
            ReqBody::Stream(s) if on_upgrade.is_none() && hyper::body::Body::is_end_stream(&s) => ReqBody::Buffered(Bytes::new()),
            other => other,
        });
        let repeat = repeatable(&origin_method) && on_upgrade.is_none();
        let mut asked_again = false;
        // the origin failed in a way that sends a fallback record's request through the tunnel
        let mut fall_back = false;
        let outcome = loop {
            if let Some(resp) = ready.take() {
                break Ok(resp);
            }
            let Some(target) = target.as_ref().filter(|_| !tunnel_now) else {
                break Err(no_tier.take().unwrap_or_else(|| EdgeError::origin(530, ORIGIN_NOT_CONFIGURED, "no origin available")));
            };
            let Some(host) = hosts.pop() else {
                break Err(EdgeError::origin(530, ORIGIN_NOT_CONFIGURED, "no origin available"));
            };
            let replayable = matches!(body, Some(ReqBody::Buffered(_)));
            let attempt_body = if let Some(ReqBody::Buffered(b)) = &body {
                full(b.clone())
            } else {
                body.take().map(ReqBody::into_body).unwrap_or_else(|| full(Bytes::new()))
            };
            let mut req = Request::new(attempt_body);
            *req.method_mut() = origin_method.clone();
            *req.uri_mut() = origin_uri.clone();
            *req.headers_mut() = headers.clone();
            let attempt = Target { twin: target.twin.filter(|_| host == target.host), host: host.clone(), ..target.clone() };
            let last = hosts.is_empty();
            let asked = Instant::now();
            match self.upstream.send(&attempt, req).await {
                Ok(resp) => break Ok(resp),
                Err(e) => {
                    if matches!(e, UpstreamError::Down(_) | UpstreamError::Timeout) {
                        self.down.lock().unwrap().insert(host, Instant::now() + ORIGIN_COOLDOWN);
                    }
                    let lost = matches!(e, UpstreamError::Lost(_));
                    if replayable && !last && (matches!(e, UpstreamError::Down(_)) || (lost && repeat)) {
                        continue;
                    }
                    if replayable && lost && repeat && !asked_again {
                        asked_again = true;
                        hosts.push(attempt.host);
                        continue;
                    }
                    // (a timeout well before the answer's limit is one in connecting)
                    // (a WebSocket is not opened twice at the origin, but may be through the tunnel)
                    fall_back = replayable && tunnel::falls_back(&e, asked.elapsed() < CONNECTING, repeatable(&origin_method));
                    if lost && replayable && !fall_back && tunnel_route.is_some() {
                        // not sent twice, but the next one goes through the tunnel
                        self.tunnels.trip(&breaker);
                    }
                    break Err(EdgeError::from(e));
                }
            }
        };
        // What a full node answered a tier fetch: the origin's answer, or the
        // edge's error in reaching it there, or a word to hand the request over whole.
        let mut outcome = match (outcome, tier_node.as_deref()) {
            (Ok(resp), Some(node)) => match self.tier_answer(node, resp).await {
                Err(e) if tierfetch::is_declined(&e) => return Err(e),
                other => other,
            },
            // the full node is not reached: as for a hand-over (and the next request goes to the next one)
            (Err(e), Some(node)) => {
                self.full_node_missed(node);
                Err(EdgeError::origin(502, ORIGIN_BAD_RESPONSE, format!("fetching through the full node {node}: {}", e.detail))
                    .hint("这个域名的改写规则给源站设了加速节点没有的请求头，要经完整节点回源；现在连不上完整节点。"))
            }
            (other, _) => other,
        };
        // Through the tunnel: the record's way, or the origin failed (or
        // answered a status the record names) and the request can be sent again.
        if let Some(route) = tunnel_route.as_ref() {
            let replayable = matches!(body, Some(ReqBody::Buffered(_))) && on_upgrade.is_none();
            let by_status = matches!(&outcome, Ok(resp) if route.statuses.contains(&resp.status().as_u16())) && replayable;
            if !tunnel_now && (fall_back || by_status) {
                let why = match &outcome {
                    Ok(resp) => format!("answered {}", resp.status().as_u16()),
                    Err(e) => e.detail.clone(),
                };
                tracing::warn!(host = %info.host, tunnel = %route.tunnel, "origin failed ({why}): through the tunnel for {}s", tunnel::BREAKER.as_secs());
                self.tunnels.trip(&breaker);
            }
            if tunnel_now || fall_back || by_status {
                let fallback = !route.only;
                let scheme = if info.ssl { "https" } else { "http" };
                let tunnel_uri: hyper::Uri = format!("{scheme}://{}{uri}", info.host).parse().map_err(|_| EdgeError::new(400, "Bad request", "invalid request URI"))?;
                outcome = if !route.allowed {
                    Err(tunnel::offline(&route.tunnel))
                } else if upgrade.as_ref().is_some_and(|p| p.as_bytes().eq_ignore_ascii_case(b"websocket")) {
                    self.tunnel_websocket(&route.tunnel, fallback, tunnel_uri, headers.clone()).await
                } else {
                    let mut req = Request::new(body.take().map(ReqBody::into_body).unwrap_or_else(|| full(Bytes::new())));
                    *req.method_mut() = origin_method.clone();
                    *req.uri_mut() = tunnel_uri;
                    *req.headers_mut() = headers.clone();
                    self.through_tunnel(&route.tunnel, fallback, req).await
                };
                if let Ok(resp) = outcome.as_mut() {
                    resp.extensions_mut().insert(tunnel::ViaTunnel(if fallback { "tunnel_fallback" } else { "tunnel" }));
                }
            }
        }
        // The origin is unreachable or broken: an expired copy beats an error page.
        let failed = match &outcome {
            Ok(resp) => matches!(resp.status().as_u16(), 500 | 502 | 503 | 504),
            Err(_) => true,
        };
        if let Some(entry) = fallback.filter(|_| failed) {
            return Ok(cached_response(&entry, &method, &conditional, "STALE"));
        }
        if failed && chunk_expired.as_ref().is_some_and(|(meta, _)| failing(meta)) {
            if let Some((meta, held)) = chunk_expired {
                return Ok(held.answer(&meta, &method, "STALE"));
            }
        }
        let mut resp = outcome?;
        // (the request log says how the origin was reached: straight, when not through the tunnel or another node)
        if resp.extensions().get::<tunnel::ViaTunnel>().is_none() && tier_node.is_none() && target.as_ref().is_some_and(|t| !t.upper_tier) {
            resp.extensions_mut().insert(tunnel::ViaTunnel("direct"));
        }

        // A WebSocket (the one upgrade passed on): splice the two connections.
        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let Some(client_side) = on_upgrade else {
                return Err(EdgeError::origin(502, ORIGIN_BAD_RESPONSE, "unexpected protocol switch by the origin"));
            };
            let origin_side = hyper::upgrade::on(&mut resp);
            let ws = upgrade.as_ref().is_some_and(|p| p.as_bytes().eq_ignore_ascii_case(b"websocket"));
            // the visitor's end of a WebSocket: this node keeps it alive (from another
            // node of the fleet, that one does)
            let front = info.ip.is_none_or(|ip| !cgi::is_fucf_node(ip, &snap.nodes));
            let mut opts = self.ws_opts(front);
            // what goes to a visitor counts toward the node's allowance, as a body does
            opts.meter = front.then(|| self.limits.clone());
            // (it may come back when it breaks, where the rule that let it in says so)
            let let_in = if front && ws { self.let_in(zone, &info) } else { None };
            let (open, cookies) = let_in.map_or((None, Vec::new()), |(open, cookies)| (Some(open), cookies));
            let host = info.host.clone();
            tokio::spawn(async move {
                let began = Instant::now();
                let end = join_upgraded(client_side, origin_side, ws, opts).await;
                if let Some(open) = open {
                    tracing::info!(host, seconds = began.elapsed().as_secs(), "websocket ended: {end}");
                    open.ended(end == websocket::End::ClosedByVisitor);
                }
            });
            let (mut parts, _) = resp.into_parts();
            for cookie in cookies {
                parts.headers.append(header::SET_COOKIE, cookie);
            }
            let mut out = Response::new(full(Bytes::new()));
            *out.status_mut() = parts.status;
            *out.headers_mut() = parts.headers;
            return Ok(out);
        }

        // The origin confirmed our stale copy: renew it and serve it.
        if resp.status() == StatusCode::NOT_MODIFIED {
            if let Some((meta, held)) = chunk_expired.filter(|(meta, _)| meta.has_validator()) {
                let (renewed, not_kept) = renewed(&meta, resp.headers(), &info.path, &policy);
                let mut out = held.answer(&renewed, &method, if not_kept.is_some() { "BYPASS" } else { "REVALIDATED" });
                self.keep_renewed(&key, renewed, not_kept, moment, fill.as_mut(), &mut out).await;
                return Ok(out);
            }
        }
        if let (StatusCode::NOT_MODIFIED, Some(entry)) = (resp.status(), &stale) {
            let (renewed, not_kept) = renewed(entry, resp.headers(), &info.path, &policy);
            if let Some(not_kept) = not_kept {
                // the same version, but the origin no longer lets it be kept (it says
                // `private` now, say): this visitor gets it, the copy goes
                self.cache.remove_copies(&key);
                let mut out = cached_response(&renewed, &method, &conditional, "BYPASS");
                out.extensions_mut().insert(cache::Why(not_kept));
                return Ok(out);
            }
            let mut out = cached_response(&renewed, &method, &conditional, "REVALIDATED");
            let kept = self.cache.put_since(key, renewed, moment);
            if let Some(why) = kept.why() {
                out.extensions_mut().insert(cache::Why(why));
            }
            if let Some(fill) = fill.as_mut().filter(|_| kept.look_again()) {
                fill.kept();
            }
            return Ok(out);
        }

        let (mut parts, body) = resp.into_parts();
        strip_hop_by_hop(&mut parts.headers);
        let mut body = IdleTimeout::new(body, origin_idle(&parts.headers));
        body._slot = parts.extensions.remove::<upstream::RelaySlot>();
        let mut cookies = None;
        let decision = if storable {
            let (mut decision, mut not_kept) = cache::judge(&info.path, parts.status, &parts.headers, &policy);
            // the rule has the cookie taken off rather than the answer not kept for it: only off one that
            // is kept then, and only one that a visitor without that cookie would get too
            if not_kept == "set_cookie" && rule.is_some_and(|r| r.strip_set_cookie) && !renews_a_cookie(&headers, &parts.headers) {
                let mut bare = parts.headers.clone();
                bare.remove(header::SET_COOKIE);
                let without = cache::judge(&info.path, parts.status, &bare, &policy);
                if matches!(without.0, Decision::Store(_)) {
                    (decision, not_kept) = without;
                    cookies = Some(std::mem::replace(&mut parts.headers, bare));
                }
            }
            why = Some(not_kept).filter(|w| !w.is_empty());
            decision
        } else {
            Decision::Dynamic
        };
        // a compressed copy goes to whoever takes its coding: a cache after the edge is told so too
        if matches!(decision, Decision::Store(_)) && parts.headers.contains_key(header::CONTENT_ENCODING) {
            let varies = parts.headers.get_all(header::VARY).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).any(|v| v.trim().eq_ignore_ascii_case("accept-encoding"));
            if !varies {
                parts.headers.append(header::VARY, HeaderValue::from_static("accept-encoding"));
            }
        }
        // it goes where requests with the same values of the headers it varies on look for it
        let varying = if by_vary && matches!(decision, Decision::Store(_)) { vary::varies_on(&parts.headers, policy.keyed, &varies, &asked_by) } else { Vec::new() };
        if !varying.is_empty() {
            key = vary::key_for(&shared, &varying, &asked_by);
        }
        let url = format!("{}{}", info.host, uri);
        let length = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
        let unreadable = |e: BoxError| EdgeError::origin(502, ORIGIN_BAD_RESPONSE, format!("reading origin response: {e}"));
        // What is read whole to be stored is held in memory until the visitor
        // has it: room for it comes out of the node's fill budget, and with
        // none left the answer is passed on as it comes, not stored.
        let budget = match (&decision, length) {
            (Decision::Store(_), Some(len)) if origin_method == Method::GET && len <= cache::MAX_OBJECT => Some(fill_permit(len)),
            (Decision::Store(_), None) if origin_method == Method::GET => Some(fill_permit(cache::MAX_UNSIZED as u64)),
            _ => None,
        };
        let (decision, mut budget) = match budget {
            Some(None) => {
                tracing::debug!("cache fill budget used up: {key} is passed on without being stored");
                why = Some("memory");
                (Decision::Dynamic, None)
            }
            Some(Some(permit)) => (decision, Some(permit)),
            None => (decision, None),
        };

        // Read what is to be stored: a body of announced length entirely, one
        // of unknown length (chunked) as far as the limit allows.
        let in_chunks = |len: u64| !no_chunk && chunked::applies(settings.cache_chunking, len, parts.status, &parts.headers);
        // Passed on while it is read, where the zone says so and this visitor wants the body
        // (one that a HEAD or a 304 answers has nobody to read it: it is read here, to be stored).
        let nobody_reads = fill_whole && (method == Method::HEAD || (parts.status == StatusCode::OK && conditional.has_version(&parts.headers)));
        let passes_on = |len: u64| settings.cache_stream_miss && !refresh && !nobody_reads && len >= filling::FROM && len <= cache::MAX_OBJECT && Cache::takes_coding(&key, &parts.headers);
        let (whole, body) = match (&decision, length) {
            (Decision::Store(ttl), Some(len)) if origin_method == Method::GET && passes_on(len) && budget.is_some() => {
                let chunks = in_chunks(len);
                let keep = filling::Keep {
                    cache: self.cache.clone(),
                    key: key.clone(),
                    ttl: *ttl,
                    chunks,
                    varies: (!varying.is_empty()).then(|| (shared.clone(), varying.clone(), asked_by.clone())),
                };
                let filling = budget.take().map(|permit| filling::Filling::new(parts.status, parts.headers.clone(), len, chunks, &zone.zone.id, &url, moment, permit));
                let reader = filling.as_ref().and_then(|f| f.read());
                if let Some(filling) = filling {
                    // (one that varies may not be for those waiting under this key)
                    if let Some(fill) = fill.as_ref().filter(|_| varying.is_empty()) {
                        fill.publish(filling.clone());
                    }
                    tokio::spawn(filling.run(body, keep, fill.take()));
                }
                (None, reader)
            }
            // a large object is kept in chunks, cut as it is read
            (Decision::Store(ttl), Some(len)) if origin_method == Method::GET && in_chunks(len) => {
                let object = chunked::Object { key: &key, status: parts.status, headers: &parts.headers, ttl: *ttl, zone_id: &zone.zone.id, url: url.clone(), moment };
                let (body, kept) = chunked::fill(&self.cache, object, body, len).await.map_err(unreadable)?;
                why = kept.why();
                if !varying.is_empty() && kept.why().is_none() {
                    vary::learned(&self.cache, &shared, &varying, &asked_by, &zone.zone.id, &url, moment).await;
                }
                if let Some(fill) = fill.as_mut().filter(|_| kept.look_again()) {
                    fill.kept();
                }
                (None, Some(body))
            }
            (Decision::Store(_), Some(len)) if origin_method == Method::GET && len <= cache::MAX_OBJECT => {
                (Some(Limited::new(body, len as usize).collect().await.map_err(unreadable)?.to_bytes()), None)
            }
            (Decision::Store(_), None) if origin_method == Method::GET => match read_up_to(body, cache::MAX_UNSIZED).await.map_err(unreadable)? {
                (chunks, None) => (Some(Bytes::from(chunks.concat())), None),
                (chunks, Some(rest)) => {
                    why = Some("too_large");
                    (None, Some(Prefixed { head: chunks.into(), rest }.boxed()))
                }
            },
            (Decision::Store(_), len) => {
                why = Some(if len.is_some_and(|len| len > cache::MAX_OBJECT) { "too_large" } else { "method" });
                (None, Some(body.boxed()))
            }
            _ => (None, Some(body.boxed())),
        };
        let body = match (whole, &decision) {
            (Some(data), Decision::Store(ttl)) => {
                parts.headers.insert(header::CONTENT_LENGTH, HeaderValue::from(data.len()));
                let kept = self.cache.put_since(
                    key.clone(),
                    cache::Entry {
                        status: parts.status,
                        headers: parts.headers.clone(),
                        body: data.clone(),
                        stored: Instant::now(),
                        ttl: *ttl,
                        zone_id: zone.zone.id.clone(),
                        url: url.clone(),
                        piece: None,
                    },
                    moment,
                );
                why = kept.why();
                if !varying.is_empty() && kept.why().is_none() {
                    vary::learned(&self.cache, &shared, &varying, &asked_by, &zone.zone.id, &url, moment).await;
                }
                if let Some(fill) = fill.as_mut().filter(|_| kept.look_again()) {
                    fill.kept();
                }
                full(data)
            }
            (_, _) => body.unwrap_or_else(|| full(Bytes::new())),
        };
        let body = match budget {
            Some(permit) => Holding { inner: body, _permit: permit }.boxed(),
            None => body,
        };
        let label = match decision {
            // read, but not kept
            Decision::Store(_) if why.is_some_and(|w| w != "method") => "BYPASS",
            Decision::Store(_) => status_label,
            Decision::Bypass => "BYPASS",
            Decision::Dynamic => status_label_for_uncached(status_label),
        };
        // it is not kept after all (too large, say): nobody else gets it, and this visitor gets its cookies
        if let Some(with) = cookies.filter(|_| why.is_some()) {
            for value in with.get_all(header::SET_COOKIE) {
                parts.headers.append(header::SET_COOKIE, value.clone());
            }
        }
        let mut out = Response::from_parts(parts, body);
        out.headers_mut().insert("fcf-cache-status", HeaderValue::from_static(label));
        if let Some(why) = why {
            out.extensions_mut().insert(cache::Why(why));
        }
        if fill_whole {
            out = as_asked(out, &method, &conditional);
        }
        Ok(out)
    }

    /// [`Edge::subrequest_stream`] of no Worker in particular, its answer read whole.
    #[cfg(test)]
    pub async fn subrequest(
        self: &Arc<Self>,
        snap: &Arc<Snapshot>,
        parent: &ReqInfo,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Bytes,
    ) -> Result<(u16, Vec<(String, String)>, Bytes), String> {
        let resp = self.subrequest_stream(snap, parent, Caller { script: "", owner: None, depth: 0 }, method, url, headers, ReqBody::Buffered(body)).await?;
        let (parts, body) = resp.into_parts();
        let data = collect_limited(body, WORKER_BODY_LIMIT).await.map_err(|e| format!("reading response body: {e}"))?;
        Ok((parts.status.as_u16(), worker_pairs(&parts.headers), data))
    }

    /// `fetch()` as the Worker `caller` makes it: hosts served by this edge go
    /// through cache and origin selection, anything else is fetched directly;
    /// the answer's body is still coming in. No redirect is followed here
    /// (crate::workers' ops.rs does). A host of this edge
    /// that is another Worker's runs that Worker, as a visitor would reach
    /// it: a Worker custom domain always (as on Cloudflare, where one Worker
    /// may call another's custom domain), a route when its Worker is not the
    /// caller (a Worker fetching its own route reaches the origin behind it,
    /// the usual way a Worker passes a request on). Without this, a Worker
    /// signing its visitors in at an OAuth site that is a Worker of the same
    /// fleet (`workers/mail` at `workers/auth`) got the origin behind the
    /// OAuth site's host, which a custom domain does not even have.
    #[allow(clippy::too_many_arguments)]
    pub async fn subrequest_stream(
        self: &Arc<Self>,
        snap: &Arc<Snapshot>,
        parent: &ReqInfo,
        caller: Caller<'_>,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: ReqBody,
    ) -> Result<Response<Body>, String> {
        self.subrequest_with(snap, parent, caller, method, url, headers, body, None).await
    }

    /// Does Access stand before this address of this edge? What is behind it
    /// is for the one who asks.
    pub(crate) fn guards(&self, snap: &Snapshot, url: &str) -> bool {
        let Ok(uri) = url.parse::<hyper::Uri>() else { return true };
        let host = uri.host().unwrap_or_default().trim_end_matches('.').to_ascii_lowercase();
        snap.edge_zone(&host).is_some_and(|zone| access::guards(zone, &host, uri.path()))
    }

    /// [`Edge::subrequest_stream`]; `on_upgrade`: the end of a pipe to join a WebSocket with.
    #[allow(clippy::too_many_arguments)]
    async fn subrequest_with(
        self: &Arc<Self>,
        snap: &Arc<Snapshot>,
        parent: &ReqInfo,
        caller: Caller<'_>,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        mut body: ReqBody,
        mut on_upgrade: Option<websocket::ClientSide>,
    ) -> Result<Response<Body>, String> {
        let uri: hyper::Uri = url.parse().map_err(|e| format!("invalid URL '{url}': {e}"))?;
        let https = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(format!("unsupported URL '{url}': only http(s) is allowed")),
        };
        // (`example.com.` is `example.com`)
        let host = uri.host().unwrap_or_default().trim_end_matches('.').to_ascii_lowercase();
        let mut map = header_map(&headers);
        map.remove(header::CONTENT_LENGTH);
        let info = ReqInfo {
            ip: parent.ip,
            ssl: https,
            method: method.to_ascii_uppercase(),
            host: host.clone(),
            path: uri.path().to_string(),
            query: uri.query().unwrap_or("").to_string(),
            headers: headers.clone(),
            country: parent.country.clone(),
            continent: parent.continent.clone(),
            region: parent.region.clone(),
            asn: parent.asn,
            as_org: parent.as_org.clone(),
            ray: parent.ray.clone(),
            ..Default::default()
        };

        // a Worker checking a widget token: answered here, see `widget::for_worker`
        if info.path == widget::SITEVERIFY_PATH {
            let whole = body.collect(WORKER_BODY_LIMIT).await.map_err(|e| e.detail.to_string())?;
            body = ReqBody::Buffered(whole.clone());
            if let Some((status, headers, data)) = widget::for_worker(self, &host, &info.method, &headers, &whole) {
                let mut answer = Response::new(full(data));
                *answer.status_mut() = StatusCode::from_u16(status).map_err(|e| e.to_string())?;
                *answer.headers_mut() = header_map(&headers);
                return Ok(answer);
            }
        }
        let zone = snap.edge_zone(&host);
        if zone.is_some_and(|zone| caller.is_a_stranger_to(zone)) {
            return self.at_the_front_door(caller, info, map, body, on_upgrade).await;
        }
        // Access holds here as at the front door: a Worker of any zone reaches
        // what an application guards only with its own visitor's session, and
        // the identity it would claim to the origin is the one Access found
        let mut info = info;
        let mut stopped = None;
        if let Some(zone) = zone {
            let parent_headers = header_map(&parent.headers);
            match access::gate_subrequest(snap, zone, &host, &info.path, &map, &parent_headers, &parent.access, access::From { ip: parent.ip, country: &parent.country }) {
                access::Gate::Stop(resp) => stopped = Some(resp),
                access::Gate::Signed(who) => {
                    access::to_origin(&mut map, Some(&who));
                    info.access = who.session.clone();
                    on_upgrade = on_upgrade.map(|c| access::hold(self, c, &who));
                }
                access::Gate::Open => access::to_origin(&mut map, None),
            }
            info.headers = header_pairs(&map);
        }
        let worker = if stopped.is_some() { None } else { zone.and_then(|zone| Self::worker_of_subrequest(snap, zone, &info, &caller)) };
        let resp = match zone {
            _ if stopped.is_some() => stopped.expect("checked"),
            _ if worker.is_some() => {
                let script = worker.expect("checked");
                if caller.depth + 1 > crate::workers::MAX_WORKER_DEPTH {
                    return Err(format!("{url}: too many Workers calling one another"));
                }
                if self.secrets_elsewhere() && crate::withheld::worker_needs_full_node(&script) {
                    return Err(format!("{url}: its Worker runs on the fleet's full nodes only"));
                }
                info.headers = worker_pairs(&map);
                let body = body.collect_for(&script).await.map_err(|e| e.detail.to_string())?;
                crate::workers::run_at(self.clone(), snap.clone(), script, info, body, caller.depth + 1)
                    .await
                    .map_err(|e| format!("{} {}: {}", e.status, e.title, e.detail))?
            }
            Some(zone) => {
                let out = Outgoing { info, headers: map, body, on_upgrade, grpc: false, refresh: false, leg: Leg::Origin };
                self.fetch(snap, zone, out).await.map_err(|e| format!("{} {}: {}", e.status, e.title, e.detail))?
            }
            None => {
                let authority = uri.authority().map(|a| a.as_str().to_string()).unwrap_or_default();
                let target_host = host.trim_start_matches('[').trim_end_matches(']').to_string();
                let target_port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
                let is_local = target_host == "localhost"
                    || target_host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified());
                if is_local
                    && self
                        .internal_listeners
                        .get()
                        .is_some_and(|list| list.iter().any(|a| a.port() == target_port))
                {
                    return Err("refusing to fetch this node's internal management or front listener".into());
                }
                #[cfg(test)]
                let block_private_ips = !self.allow_subrequest_loopback.load(std::sync::atomic::Ordering::Relaxed);
                #[cfg(not(test))]
                let block_private_ips = true;
                let target = Target {
                    host: target_host,
                    alternates: Vec::new(),
                    twin: None,
                    port: target_port,
                    tls: if https { Tls::Verify } else { Tls::Off },
                    sni: host.clone(),
                    host_header: authority,
                    h2: false,
                    h2_offer: false,
                    block_private_ips,
                    // (what runs on the fleet's own machines beside the sites is the administrators')
                    block_fleet: caller.owner.is_some(),
                    relay: Vec::new(),
                    upper_tier: false,
                };
                strip_hop_by_hop(&mut map);
                // Who the visitor is stays here, when the Worker hands their
                // whole request on to somebody else's server (as Cloudflare
                // puts its own address there). An `x-real-ip` a Worker sets
                // by itself goes out.
                if map.get("cf-connecting-ip").and_then(|v| v.to_str().ok()).is_some_and(|v| parent.ip.is_some_and(|ip| ip.to_string() == v)) {
                    for name in crate::workers::CLIENT_CLAIMS {
                        map.remove(*name);
                    }
                }
                if on_upgrade.is_some() {
                    map.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
                    map.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
                }
                map.append("cdn-loop", HeaderValue::from_static(LOOP_TOKEN));
                let mut req = Request::new(body.into_body());
                *req.method_mut() =
                    Method::from_bytes(info.method.as_bytes()).map_err(|_| "invalid method".to_string())?;
                *req.uri_mut() = info.uri().parse().map_err(|_| "invalid URL path".to_string())?;
                *req.headers_mut() = map;
                let mut resp = self.upstream.send(&target, req).await.map_err(|e| match e {
                    UpstreamError::Timeout => "Network connection lost. (the server did not answer in time)".to_string(),
                    UpstreamError::Tls(why) => format!("Network connection lost. (TLS: {why})"),
                    UpstreamError::Down(why) | UpstreamError::Lost(why) | UpstreamError::Other(why) => format!("Network connection lost. ({why})"),
                })?;
                if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                    let client = on_upgrade.ok_or("the server switched protocols without being asked to")?;
                    let origin = hyper::upgrade::on(&mut resp);
                    // (as it comes, so that the Worker sees how it ended)
                    tokio::spawn(join_upgraded(client, origin, false, self.ws_opts(false)));
                    let (parts, _) = resp.into_parts();
                    return Ok(Response::from_parts(parts, full(Bytes::new())));
                }
                let (mut parts, body) = resp.into_parts();
                let body = streaming_idle(body, &parts.headers);
                strip_hop_by_hop(&mut parts.headers);
                Response::from_parts(parts, body)
            }
        };
        Ok(resp)
    }

    /// What a Worker's `fetch()` of another account's site gets: what any
    /// client on the internet would, through all that the site's owner put
    /// before it (firewall rules, limits, the human check, client
    /// certificates, Access), and with no say in what its cache keeps.
    /// Boxed: that site may be a Worker that fetches in turn.
    fn at_the_front_door<'a>(
        self: &Arc<Self>,
        caller: Caller<'a>,
        info: ReqInfo,
        mut headers: HeaderMap,
        body: ReqBody,
        on_upgrade: Option<websocket::ClientSide>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Response<Body>, String>> + Send + 'a>> {
        let edge = self.clone();
        let (ip, depth) = (caller.address(), caller.depth + 1);
        Box::pin(async move {
            let started = Instant::now();
            for name in crate::workers::CLIENT_CLAIMS {
                headers.remove(*name);
            }
            if on_upgrade.is_none() {
                strip_hop_by_hop(&mut headers);
            }
            headers.insert(header::HOST, HeaderValue::from_str(&info.host).map_err(|e| e.to_string())?);
            if let ReqBody::Buffered(b) = &body {
                if !b.is_empty() {
                    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(b.len()));
                }
            }
            let mut req = Request::new(body.into_body());
            *req.method_mut() = Method::from_bytes(info.method.as_bytes()).map_err(|_| "invalid method".to_string())?;
            *req.uri_mut() = info.uri().parse().map_err(|_| "invalid URL path".to_string())?;
            *req.headers_mut() = headers;
            req.extensions_mut().insert(ByWorker(depth));
            if let Some(side) = on_upgrade {
                websocket::joined_by(&mut req, side)?;
            }
            let (lang, ray) = (Lang::from_headers(req.headers()), uuid::Uuid::new_v4().simple().to_string()[..16].to_string());
            let mut seen = None;
            let mut resp = match edge.clone().process(ip, info.ssl, req, &ray, &mut seen).await {
                Ok(resp) => resp,
                Err(e) if e.status == HANG_UP => return Err("Network connection lost.".into()),
                Err(e) => {
                    let ctx = PageCtx { hop: e.hop(), host: info.host.clone(), here: edge.here(), reason: e.origin.map(|f| f.reason), lang };
                    errpages::mark(page(e.status, e.title, &e.public_detail(), &ray, &ctx), errpages::Kind::of(&e))
                }
            };
            if let Some(seen) = &seen {
                reqlog::record(&edge, seen, &ray, ip, hyper::Version::HTTP_11, &resp, started.elapsed());
            }
            resp.headers_mut().remove("cache-tag");
            proxy::strip_stamped(&mut resp);
            Ok(resp)
        })
    }

    /// A TCP connection for a Worker's `connect()` (crate::workers::tcp): not
    /// to a private address or a node of the fleet, and not to port 25.
    pub(crate) async fn worker_tcp(&self, host: &str, port: u16, tls: Tls) -> std::io::Result<upstream::Stream> {
        if port == 25 || port == 0 {
            return Err(std::io::Error::other("this port is not open to Workers"));
        }
        #[cfg(test)]
        let guarded = !self.allow_subrequest_loopback.load(std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(test))]
        let guarded = true;
        let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
        let target = Target {
            sni: host.clone(),
            host,
            alternates: Vec::new(),
            twin: None,
            port,
            tls,
            host_header: String::new(),
            h2: false,
            h2_offer: false,
            block_private_ips: guarded,
            block_fleet: true,
            relay: Vec::new(),
            upper_tier: false,
        };
        self.upstream.open(&target).await
    }

    /// A Worker's answer that is a WebSocket: joined with the visitor's connection.
    fn worker_websocket(&self, mut resp: Response<Body>, asked: &HeaderMap, on_upgrade: Option<websocket::ClientSide>, internal: bool) -> Result<Response<Body>, EdgeError> {
        let end = resp.extensions_mut().remove::<crate::workers::sockets::Answered>().and_then(|a| a.take());
        let (Some(client), Some(end)) = (on_upgrade, end) else {
            return Err(EdgeError::new(426, "Upgrade required", "the Worker answered with a WebSocket, and none was asked for"));
        };
        let mut opts = self.ws_opts(!internal);
        opts.meter = (!internal).then(|| self.limits.clone());
        tokio::spawn(async move {
            if let Some(client) = client.ready().await {
                websocket::relay(client, end, opts).await;
            }
        });
        let accept = tunnel::websocket_accept(asked.get("sec-websocket-key").map(|v| v.as_bytes()).unwrap_or_default());
        let headers = resp.headers_mut();
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        if let Ok(v) = HeaderValue::from_str(&accept) {
            headers.insert("sec-websocket-accept", v);
        }
        Ok(resp)
    }

    /// [`Edge::subrequest_stream`] for a WebSocket: the answer, and with a
    /// `101` the Worker's end of the connection. A host of this edge that is
    /// another Worker's gives that Worker's own.
    pub async fn subrequest_socket(self: &Arc<Self>, snap: &Arc<Snapshot>, parent: &ReqInfo, caller: Caller<'_>, url: &str, mut headers: Vec<(String, String)>) -> Result<(Response<Body>, Option<tokio::io::DuplexStream>), String> {
        // (compression would be agreed on by two sides that a Worker may stand between: none)
        headers.retain(|(n, _)| !matches!(n.as_str(), "connection" | "upgrade" | "sec-websocket-key" | "sec-websocket-extensions" | "sec-websocket-accept"));
        headers.push(("upgrade".into(), "websocket".into()));
        headers.push(("connection".into(), "Upgrade".into()));
        headers.push(("sec-websocket-key".into(), websocket::new_key()));
        if !headers.iter().any(|(n, _)| n == "sec-websocket-version") {
            headers.push(("sec-websocket-version".into(), "13".into()));
        }
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let mut resp = self.subrequest_with(snap, parent, caller, "GET", url, headers, ReqBody::Buffered(Bytes::new()), Some(websocket::ClientSide::Pipe(theirs))).await?;
        if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            return Ok((resp, None));
        }
        let end = match resp.extensions_mut().remove::<crate::workers::sockets::Answered>() {
            Some(answered) => answered.take().ok_or("the WebSocket is gone")?,
            None => ours,
        };
        Ok((resp, Some(end)))
    }

    /// A request the node makes for itself (an OpenID Connect provider's
    /// discovery, keys, token and user info, see crate::oauth::send) to a
    /// host that is a Worker of this fleet, such as the built-in auth
    /// service: run here, as a Worker's `fetch()` to it runs
    /// ([`Edge::subrequest_stream`]). Sent over the network instead, the
    /// request came back in through a node's front door as a visitor with no
    /// browser, from a data-centre address, and the zone's security level,
    /// bot fight mode or firewall rules could challenge or refuse it (the
    /// "discovery: answered 403" of the Access settings' test). `None`: not
    /// such a host (another port, no Worker, a paused zone), or its Worker
    /// runs on the fleet's full nodes only and this is not one; the caller
    /// goes over the network then.
    pub async fn fleet_worker_answer(
        self: &Arc<Self>,
        method: &Method,
        url: &str,
        headers: &[(&str, String)],
        body: &Bytes,
    ) -> Option<Result<(StatusCode, Bytes), String>> {
        let uri: hyper::Uri = url.parse().ok()?;
        let https = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return None,
        };
        if uri.port_u16().is_some_and(|p| p != if https { 443 } else { 80 }) {
            return None;
        }
        let host = uri.host()?.trim_end_matches('.').to_ascii_lowercase();
        let snap = self.store.snapshot();
        let zone = snap.edge_zone(&host)?;
        let mut pairs: Vec<(String, String)> = headers.iter().map(|(n, v)| (n.to_ascii_lowercase(), v.clone())).collect();
        pairs.push(("host".into(), host.clone()));
        if !body.is_empty() {
            pairs.push(("content-length".into(), body.len().to_string()));
        }
        let info = ReqInfo {
            // the node itself: no visitor's address to hand on
            ip: Some(IpAddr::from([127, 0, 0, 1])),
            ssl: https,
            method: method.as_str().to_string(),
            host: host.clone(),
            path: uri.path().to_string(),
            query: uri.query().unwrap_or("").to_string(),
            headers: pairs,
            ..Default::default()
        };
        let script = Self::worker_of_subrequest(&snap, zone, &info, &Caller { script: "", owner: None, depth: 0 })?;
        if self.secrets_elsewhere() && crate::withheld::worker_needs_full_node(&script) {
            return None;
        }
        let ran = crate::workers::run(self.clone(), snap.clone(), script, info, body.clone()).await;
        Some(match ran {
            Ok(resp) => {
                let (parts, body) = resp.into_parts();
                collect_limited(body, WORKER_BODY_LIMIT).await.map(|b| (parts.status, b)).map_err(|e| format!("reading the Worker's answer: {e}"))
            }
            Err(e) => Err(format!("{} {}: {}", e.status, e.title, e.detail)),
        })
    }

    /// What the origin says to a request whose Worker threw after
    /// `ctx.passThroughOnException()`: fetched as if no Worker had been in the
    /// way. `None` where there is no origin behind the Worker: its custom
    /// domains, a host of no zone, and the edge's own `/cdn-cgi/`.
    pub(crate) async fn past_the_worker(self: &Arc<Self>, snap: &Arc<Snapshot>, info: ReqInfo, body: Bytes) -> Option<Result<Response<Body>, EdgeError>> {
        let zone = snap.edge_zone(&info.host)?;
        if zone.is_worker_domain(&info.host) || info.path.starts_with("/cdn-cgi/") {
            return None;
        }
        let headers = header_map(&info.headers);
        let mut answer = self.fetch(snap, zone, Outgoing { info, headers, body: ReqBody::Buffered(body), on_upgrade: None, grpc: false, refresh: false, leg: Leg::Origin }).await;
        if let Ok(resp) = &mut answer {
            resp.extensions_mut().insert(workercache::PassedThrough);
        }
        Some(answer)
    }

    /// The Worker a subrequest to a host of `zone` runs, see
    /// [`Edge::subrequest_stream`]; `None`: the request goes to the origin.
    fn worker_of_subrequest(snap: &Snapshot, zone: &ZoneSnap, info: &ReqInfo, caller: &Caller<'_>) -> Option<Arc<crate::items::WorkerScript>> {
        // a paused zone runs no Worker; a `/cdn-cgi/` path is left as it was
        if zone.zone.paused || info.path.starts_with("/cdn-cgi/") {
            return None;
        }
        let name = zone.worker_for(&info.host, &info.path)?;
        if !zone.is_worker_domain(&info.host) && name == caller.script {
            return None;
        }
        snap.workers
            .get(name)
            .filter(|script| crate::tenancy::may_reference(script.owner.as_deref(), zone.zone.owner.as_deref()))
            .cloned()
    }

    /// The full pipeline for one client request.
    async fn process(
        self: Arc<Self>,
        ip: IpAddr,
        ssl: bool,
        mut req: Request<Body>,
        ray: &str,
        seen: &mut Option<Seen>,
    ) -> Result<Response<Body>, EdgeError> {
        let host = req
            .uri()
            .host()
            .map(str::to_string)
            .or_else(|| req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).map(str::to_string))
            .ok_or_else(|| EdgeError::new(400, "Bad request", "missing Host header"))?;
        let host = request_host(&host);
        // before anything is matched against the path (see `has_dot_segments`)
        if has_dot_segments(req.uri().path()) {
            return Err(EdgeError::new(400, "Bad request", "the path has . or .. segments"));
        }
        if !host_is_valid(&host) {
            return Err(EdgeError::new(400, "Bad request", "invalid Host header"));
        }
        let version = req.version();
        if !framing_ok(req.headers_mut(), version) {
            return Err(EdgeError::new(400, "Bad request", "conflicting Content-Length"));
        }

        // Through an HTTP/3 front that does not say who its visitors are (see `front`): this
        // one's address is not known, and no rule, limit or ban could be held against it.
        if req.extensions().get::<front::Nameless>().is_some() && !self.is_only_the_fronts(&req, ip, &host) {
            return Err(EdgeError::new(421, "Misdirected request", front::NAMELESS));
        }

        // This node proving a name of its own (automatic HTTPS): whatever the
        // node's role or rules, the CA has to get its answer.
        if let Some(answer) = req.uri().path().strip_prefix("/.well-known/acme-challenge/").and_then(crate::site_acme::http01) {
            let mut resp = Response::new(full(answer));
            resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
            return Ok(resp);
        }

        // Tunnels (see [`tunnel`]): a request another node of the fleet relayed
        // for a tunnel client connected here goes straight down its connection;
        // a tunnel client opening a connection, a node telling which tunnels
        // it holds. Whatever does not prove to be one of these goes on as any
        // other request (an unknown `/cdn-cgi/` path, for the last two), and
        // the protocol's headers are never taken from a visitor.
        if req.headers().contains_key(tunnel::RELAY2_HEADER) || req.headers().contains_key(tunnel::RELAY_HEADER) {
            if let Some(resp) = self.clone().tunnel_relayed(ip, &mut req).await {
                return Ok(resp);
            }
        }
        // the same for a NODE record (an origin inside the fleet) that names this node
        if req.headers().contains_key(tunnel::NODE_RELAY2_HEADER) || req.headers().contains_key(tunnel::NODE_RELAY_HEADER) {
            if let Some(resp) = self.clone().node_relayed(ip, &mut req).await {
                return Ok(resp);
            }
        }
        let (connect, presence) = (req.uri().path() == tunnel::CONNECT_PATH, req.uri().path() == tunnel::PRESENCE_PATH);
        if connect {
            if let Some(resp) = self.clone().tunnel_connect(ip, ssl, &mut req).await {
                return Ok(resp);
            }
        }
        if presence {
            if let Some(resp) = self.tunnel_presence(ip, &mut req).await {
                return Ok(resp);
            }
        }
        if req.uri().path() == tunnel::PROBE_PATH {
            if let Some(resp) = self.tunnel_probe(ip, ssl, &req) {
                return Ok(resp);
            }
        }
        if req.uri().path().starts_with(tunnel::RELEASE_PATH) {
            if let Some(resp) = self.tunnel_release(ip, ssl, &req).await {
                return Ok(resp);
            }
        }
        tunnel::strip_protocol_headers(req.headers_mut());

        let looped = req.headers().get_all("cdn-loop").iter().any(|v| v.to_str().is_ok_and(|v| v.contains(LOOP_TOKEN)));
        // A zone's origin may be a name this node serves with a proxy rule of
        // its own (a backend that used to sit behind Caddy here): that second
        // pass ends at the backend, not back at a zone. The hop count below
        // still bounds a rule that points at the edge again.
        let backend_here = || {
            let me = crate::fleet::self_name(&self.store, &self.edge_ips, self.node_name.get().map(String::as_str));
            node_rule_serves(&self.store.snapshot(), &me, &host, req.uri().path(), req.extensions().get::<proxy::ListenerInfo>())
        };
        if looped && !backend_here() {
            return Err(EdgeError::new(508, "Loop detected", "this request already passed through this edge"));
        }
        const MAX_FUCF_HOPS: u8 = 4;
        let hops: u8 = req
            .headers()
            .get("fucf-loop")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        if hops >= MAX_FUCF_HOPS {
            return Err(EdgeError::new(508, "Loop detected", "maximum internal forwarding hops exceeded"));
        }

        // A CA validating an ACME HTTP-01 challenge, for whatever host: before
        // an accelerate node's allowlist, which would refuse a certificate for
        // a name (or an address) it serves outside the fleet's rules.
        if let Some(token) = req.uri().path().strip_prefix("/.well-known/acme-challenge/") {
            if let Some(key_authorization) = self.store.snapshot().acme_http.get(token) {
                let mut resp = Response::new(full(key_authorization.clone()));
                resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                return Ok(resp);
            }
            let safe_token = !token.is_empty()
                && token.len() <= 128
                && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if safe_token {
                if let Some(root) = self.acme_webroot.get() {
                    let path = root.join(".well-known").join("acme-challenge").join(token);
                    if let Ok(meta) = tokio::fs::metadata(&path).await {
                        if meta.is_file() && meta.len() <= 4096 {
                            if let Ok(body) = tokio::fs::read(&path).await {
                                let mut resp = Response::new(full(body));
                                resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                                return Ok(resp);
                            }
                        }
                    }
                }
            }
        }

        // Another node of the fleet asking this very node for what it keeps
        // (sync, and what is gathered on read: `/replication/...`): its own
        // API answers below, on an accelerate node too, whose allowlist
        // does not hold the panel's name the node is asked under.
        let direct = self.asked_directly(ip, &req, &host);
        if self.accelerate.load(Ordering::Relaxed)
            && !direct
            && !accelerate_allows(&self, &self.store.snapshot(), &host, req.uri().path(), req.extensions().get::<proxy::ListenerInfo>())
        {
            return Err(EdgeError::new(403, "Forbidden", "host is not in this accelerate node's allowlist"));
        }

        // A zone that takes only visitors with a verified client certificate:
        // before anything of it (its `/cdn-cgi/`, proxy rules, origin) is reached.
        mtls::check(&self, &host, req.extensions())?;

        // The edge's own `/cdn-cgi/*` endpoints: allow explicit LocalProxyRule
        // (per-node or global) or WorkerRoute overrides before built-in fallback.
        let cdn_cgi = cgi::endpoint(req.uri().path()).is_some();
        if let Some(endpoint) = cgi::endpoint(req.uri().path()).map(str::to_string) {
            // Access sign-ins (crate::edge::access) are the edge's alone: a Worker
            // routed on the team host (the identity provider itself, often) never sees them
            if access::handles(&endpoint) {
                // a sign-in seals and signs with the private keys, which only full nodes hold
                if access::signs(&endpoint) && self.secrets_elsewhere() {
                    return self.clone().hand_to_full_node(ip, ssl, req).await;
                }
                let country = self.country_of(ip);
                return Ok(access::serve(self.clone(), endpoint, req, host, access::From { ip: Some(ip), country: &country }).await);
            }
            let snap_cgi = self.store.snapshot();
            let listener_cgi = req.extensions().get::<proxy::ListenerInfo>().cloned();
            let node_name_cgi = self.node_name.get().map(String::as_str);
            let view = proxy_match::ReqView::of(&req, ip, &host);
            if let Some(rule) = proxy::match_request(
                &snap_cgi.local_proxy_rules,
                node_name_cgi,
                listener_cgi.as_ref(),
                &host,
                req.uri().path(),
                &view,
            ) {
                return proxy::forward(&self, rule, ip, ssl, &host, req).await;
            }
            // A Worker route written for this path answers it instead (`cdn_cgi_worker`),
            // after the zone's rules, Access and the rest, as any other request (below)
            let routed = snap_cgi
                .edge_zone(&host)
                .and_then(|z| cdn_cgi_worker(z, &host, req.uri().path()))
                .is_some_and(|name| snap_cgi.workers.contains_key(name));
            if !routed {
                return self.cdn_cgi(&endpoint, ip, ssl, req, &host, ray).await;
            }
        }

        let panel_api = match self.panel.get() {
            Some((panel_host, api)) if *panel_host == host => Some(*api),
            // a node started without the panel's name still answers what another node asks it directly
            None if direct => self.own_api.get().copied(),
            _ => None,
        };
        if let Some(api) = panel_api {
            // The management panel and API: always over HTTPS (except loopback),
            // forwarded as-is to the local API.
            if !ssl && !ip.is_loopback() {
                let path = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
                let mut resp = Response::new(full(Bytes::new()));
                *resp.status_mut() = StatusCode::MOVED_PERMANENTLY;
                if let Ok(loc) = HeaderValue::from_str(&format!("https://{host}{path}")) {
                    resp.headers_mut().insert(header::LOCATION, loc);
                }
                return Ok(resp);
            }
            // passed on by another node of the fleet: it proves that with a value derived from the fleet's token or edge secret
            // (a node's address alone is not enough: other programs on that host can connect from it too)
            let seal = self.panel_seal.get();
            let seals = [seal, self.panel_seal_also.get()];
            let sealed = |name: &str| req.headers().get(name).is_some_and(|v| seals.iter().flatten().any(|seal| crate::auth::ct_eq(v.as_bytes(), seal.as_bytes())));
            let hopped = sealed(PANEL_HOP);
            // (an accelerate node passes on the panel only where it may serve it)
            let now = self.store.snapshot();
            let from_node = hopped && tunnel::sender(&now, ip).is_some_and(|s| s.serves(&now, &host, req.uri().path()));
            // a sign-in with a password, where a rule of the panel's zone asks for the human check:
            // asked for once, by the node the visitor came to
            let mut notice = None;
            if !direct && !from_node {
                let snap = self.store.snapshot();
                if let Some(zone) = snap.host_zone(&host).filter(|z| !z.zone.paused) {
                    notice = pentestguard::Notice::of(&zone.zone.settings, &host, req.method(), req.headers());
                    if let Some(mut resp) = self.panel_guard(zone, &req, ip, ssl, &host, ray) {
                        resp.extensions_mut().extend(notice.map(|n| { let mut e = hyper::http::Extensions::new(); e.insert(n); e }).unwrap_or_default());
                        return Ok(resp);
                    }
                }
                if let Some(resp) = self.panel_sign_in(&req, ip, ssl, &host, ray).await {
                    return Ok(resp);
                }
            }
            let local = Target {
                host: api.ip().to_string(),
                alternates: Vec::new(),
                twin: None,
                port: api.port(),
                tls: Tls::Off,
                sni: String::new(),
                host_header: host.clone(),
                h2: false,
                h2_offer: false,
                block_private_ips: false,
                block_fleet: false,
                relay: Vec::new(),
                upper_tier: false,
            };
            let target = match self.panel_origin.get() {
                _ if direct => local.clone(),
                // another node runs the panel; never send on what a node already sent on
                Some(origin) if !hopped => origin.clone(),
                Some(_) => return Err(EdgeError::new(508, "Loop detected", "the panel request went from node to node")),
                None => local.clone(),
            };
            let forwarding = !direct && self.panel_origin.get().is_some();
            // the visitor's address: as the node that passed the request on names it
            let visitor = from_node
                .then(|| req.headers().get("x-forwarded-for")?.to_str().ok()?.rsplit(',').next()?.trim().parse::<IpAddr>().ok())
                .flatten()
                .unwrap_or(ip);
            // the panel's live channel (a WebSocket): passed on as one, straight to the panel's node
            let ws_client = if websocket::is_websocket(req.headers()) { websocket::client_side(&mut req) } else { None };
            strip_hop_by_hop(req.headers_mut());
            if ws_client.is_some() {
                req.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
                req.headers_mut().insert(header::UPGRADE, HeaderValue::from_static("websocket"));
            }
            if let Ok(v) = HeaderValue::from_str(&visitor.to_string()) {
                req.headers_mut().insert("x-forwarded-for", v);
            }
            req.headers_mut().remove(SYNC_DIRECT);
            // a message handed to this sending node is answered once it is delivered (crate::mail_out)
            if direct && req.uri().path() == "/client/v4/replication/mail" {
                req.extensions_mut().insert(upstream::ResponseWait(crate::mail_out::HANDED_WAIT + std::time::Duration::from_secs(15)));
            }
            req.headers_mut().remove(crate::api::OWN_EDGE);
            if !forwarding {
                for_own_api(req.headers_mut());
            } else if let Some(seal) = seal.and_then(|s| HeaderValue::from_str(s).ok()) {
                req.headers_mut().insert(PANEL_HOP, seal);
            } else {
                req.headers_mut().remove(PANEL_HOP);
            }
            if let Some(client) = ws_client {
                // (the panel's node not reached lately: this node answers, as for any panel request, see `to_panel`)
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                let target = if forwarding && self.panel_down_until.load(Ordering::Relaxed) > now && !self.accelerate.load(Ordering::Relaxed) {
                    for_own_api(req.headers_mut());
                    &local
                } else {
                    &target
                };
                let mut answer = self.upstream.send(target, req).await?;
                if answer.status() != StatusCode::SWITCHING_PROTOCOLS {
                    let (mut parts, body) = answer.into_parts();
                    strip_hop_by_hop(&mut parts.headers);
                    return Ok(Response::from_parts(parts, streaming(body)));
                }
                let origin_side = hyper::upgrade::on(&mut answer);
                tokio::spawn(join_upgraded(client, origin_side, true, self.ws_opts(!from_node)));
                let mut out = Response::new(full(Bytes::new()));
                *out.status_mut() = answer.status();
                *out.headers_mut() = answer.headers().clone();
                return Ok(out);
            }
            let answer = if forwarding { self.clone().to_panel(&target, &local, req).await? } else { self.upstream.send(&target, req).await? };
            let (mut parts, body) = answer.into_parts();
            strip_hop_by_hop(&mut parts.headers);
            if ssl {
                parts.headers.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000"));
            }
            parts.extensions.insert(OffersHttp3(host));
            if let Some(notice) = notice {
                parts.extensions.insert(notice);
            }
            return Ok(Response::from_parts(parts, streaming(body)));
        }

        let snap = self.store.snapshot();
        let internal = cgi::is_fucf_node(ip, &snap.nodes);

        // Over its traffic allowance this node serves nothing but a notice
        // (whose resources come from other nodes, see `cgi`), except for
        // internal traffic coming from our own fucf edge nodes (`warp=fucf`).
        if !internal && self.limits.state() == crate::limits::State::Limited {
            if req.version() >= hyper::Version::HTTP_2 && is_grpc(req.headers()) {
                return Err(EdgeError::new(509, "Traffic limit reached", "this edge node has used up its traffic allowance"));
            }
            let resp = crate::limits::notice(self.assets_host.get().map(String::as_str), ray);
            self.limits.add(hyper::body::Body::size_hint(resp.body()).exact().unwrap_or(0));
            return Ok(resp);
        }

        let listener = req.extensions().get::<proxy::ListenerInfo>().cloned();
        let node_name = self.node_name.get().map(String::as_str);
        let view = proxy_match::ReqView::of(&req, ip, &host);
        if let Some(rule) = proxy::match_request(&snap.local_proxy_rules, node_name, listener.as_ref(), &host, req.uri().path(), &view) {
            return proxy::forward(&self, rule, ip, ssl, &host, req).await;
        }

        let Some(zone) = snap.edge_zone(&host) else {
            if snap.find_zone(&host).is_some_and(|z| z.is_decoy(&host)) {
                return Err(EdgeError::hang_up(format!("{host} is a decoy name")));
            }
            let view = proxy_match::ReqView::of(&req, ip, &host);
            if let Some(rule) = proxy::match_fallback_request(&snap.local_proxy_rules, node_name, listener.as_ref(), &host, req.uri().path(), &view) {
                return proxy::forward(&self, rule, ip, ssl, &host, req).await;
            }
            crate::custom_hostnames::saw(&self.store, &snap, &host);
            if let Some(waiting) = snap.waiting_zone(&host) {
                crate::zonecheck::asked(&waiting.zone.id);
                return Err(EdgeError::new(404, "Not active yet", "this domain was added here but is not verified yet: it is served once its name servers are the ones shown in the panel"));
            }
            return Err(EdgeError::new(404, "Unknown host", "this host name is not proxied by this edge"));
        };
        let settings = &zone.zone.settings;

        // what needs a secret this node was not sent is served by a full node, whole; the
        // origin's request headers it was not sent, by a full node asked in place of the
        // origin (crate::edge::tierfetch), and the request as it came is kept in case that
        // node does not take it after all
        let mut whole_later = match self.needs_full_node(&snap, zone, &host, ip, &req) {
            // (what a full node answers for this one is not kept here)
            FullNode::Whole if req.extensions().get::<prefetch::Prefetch>().is_some() => {
                return Err(EdgeError::new(503, "Not here", "this node hands requests for this name to a full node"));
            }
            FullNode::Whole => return self.clone().hand_to_full_node(ip, ssl, req).await,
            FullNode::Tier => Some(tierfetch::Head::of(&req)),
            FullNode::No => None,
        };
        let mut leg = Leg::Origin;

        // made here to fill the cache (crate::edge::prefetch): no visitor to keep in check
        let prefetching = req.extensions().get::<prefetch::Prefetch>().is_some();
        let mut info = self.visitor_info(&req, ip, ssl, host);
        *seen = Some(Seen {
            zone_id: zone.zone.id.clone(),
            http3: settings.http3,
            host: info.host.clone(),
            path: info.path.clone(),
            country: info.country.clone(),
            method: req.method().clone(),
            asn: u32::try_from(info.asn).unwrap_or(0),
            user_agent: reqlog::clip(info.header("user-agent"), reqlog::UA_MAX).to_string(),
            // (a node that asks for its cache keeps the site's page and puts it in itself)
            notice: if zone.zone.paused || internal { None } else { pentestguard::Notice::of(settings, &info.host, req.method(), req.headers()) },
        });
        info.sign_in = signin::at_the_site(&snap, zone, &info);
        if let Some(wait) = info.ip.filter(|_| signin::begins(zone, &info)).and_then(|ip| self.waf.sign_in_begun(ip)) {
            let lang = Lang::from_headers(req.headers());
            let ctx = PageCtx { hop: Hop::Edge, host: info.host.clone(), here: self.here(), reason: None, lang };
            let mut resp = errpages::mark(page(429, "Too many requests", "You are being rate limited.", ray, &ctx), errpages::Kind::RateLimit);
            resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(wait));
            return Ok(resp);
        }
        // the query as the visitor sent it: where an Access sign-in returns to
        let asked_query = info.query.clone();
        // a signed URL (crate::edge::signedurl), checked on the URL as the visitor
        // sent it: a path that needs one is refused here, before any rule
        let signature = signedurl::check(&zone.zone, &info.path, &info.query, signedurl::unix_now())?;
        info.signed_url = signature.outcome;
        if req.version() == hyper::Version::HTTP_3 && !settings.http3 {
            return Err(EdgeError::new(421, "Misdirected request", "HTTP/3 is not enabled for this site"));
        }

        // (a zone that has it from the start, unchosen, is not sent to a certificate no browser takes)
        if settings.always_use_https && !ssl && !zone.zone.paused && (!zone.zone.https_when_ready || tls::certified(&snap, &info.host)) {
            let mut resp = Response::new(full(Bytes::new()));
            *resp.status_mut() = StatusCode::FOUND;
            if let Ok(loc) = HeaderValue::from_str(&format!("https://{}{}", info.host, info.uri())) {
                resp.headers_mut().insert(header::LOCATION, loc);
            }
            return Ok(resp);
        }
        // its `verify` comes off before the rules, the cache key and the origin
        if let Some(query) = signature.query {
            info.query = query;
        }

        let is_upgrade = websocket::is_upgrade(&req);
        let mut on_upgrade = websocket::client_side(&mut req);
        let grpc = settings.grpc && req.version() >= hyper::Version::HTTP_2 && is_grpc(req.headers());
        let (parts, incoming) = req.into_parts();
        let page_lang = Lang::from_headers(&parts.headers);
        let declared = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
        let (body, inspect_prefix) = match declared {
            _ if is_upgrade => (ReqBody::Stream(incoming), None),
            // messages of a gRPC call are passed on as they come, in both directions (and nothing
            // but such messages: see `GrpcMessages`)
            _ if grpc => (ReqBody::Stream(GrpcMessages { inner: incoming, begun: false }.boxed()), None),
            _ if hyper::body::Body::is_end_stream(&incoming) => (ReqBody::Buffered(Bytes::new()), None),
            Some(0) => (ReqBody::Buffered(Bytes::new()), None),
            // what is held for inspection has to arrive soon: a body sent a
            // byte at a time would otherwise hold its memory and its
            // connection for as long as the sender likes
            Some(n) if n <= INSPECT_LIMIT => {
                let read = tokio::time::timeout(INSPECT_WITHIN, ReqBody::Stream(incoming).collect(INSPECT_LIMIT as usize));
                let body = read.await.map_err(|_| slow_body())??;
                // (HTTP/3 does not hold a body to its length: what was inspected is what the origin gets)
                if body.len() as u64 != n {
                    return Err(EdgeError::new(400, "Bad request", "the body is not as long as its Content-Length"));
                }
                (ReqBody::Buffered(body), None)
            }
            // Chunked / unknown-length bodies, and declared ones over the limit, still get
            // WAF inspection of their first INSPECT_LIMIT bytes; the rest streams on
            // (a declared length stays the framing to the origin: `Prefixed` passes it on).
            // Whatever the method: an origin reads the body of a DELETE as it does a POST's
            _ if !zone.zone.paused => {
                let within = if declared.is_some() { INSPECT_DECLARED_WITHIN } else { INSPECT_WITHIN };
                match tokio::time::timeout(within, read_up_to(incoming, INSPECT_LIMIT as usize)).await.map_err(|_| slow_body())? {
                    // (a declared length over the limit cannot have ended within it)
                    Ok((_, None)) if declared.is_some() => {
                        return Err(EdgeError::new(400, "Bad request", "the body is not as long as its Content-Length"));
                    }
                    Ok((chunks, None)) => (ReqBody::Buffered(Bytes::from(chunks.concat())), None),
                    Ok((chunks, Some(rest))) => {
                        let prefix = Bytes::from(chunks.concat());
                        (ReqBody::Stream(Prefixed { head: chunks.into(), rest }.boxed()), Some(prefix))
                    }
                    Err(_) => return Err(EdgeError::new(400, "Bad request", "reading request body failed")),
                }
            }
            _ => (ReqBody::Stream(incoming), None),
        };

        // the fcf script goes into the site's pages where the zone can challenge at all
        let can_challenge = challenge::Level::of(&settings.security_level) != challenge::Level::Off
            || botfight::MODES[1..].contains(&settings.bot_fight_mode.as_str())
            || settings.scrape_limit == "on"
            || zone.firewall.iter().any(|(r, _)| r.action == "js_challenge" || r.action == "managed_challenge");
        let wants_script = settings.challenge_script && can_challenge && parts.method == Method::GET && !zone.zone.paused;
        // the Web Analytics beacon goes into the zone's pages (crate::edge::webanalytics)
        let wants_beacon = webanalytics::wanted(settings, zone.zone.paused, &parts.method);
        let mut headers = parts.headers;
        let mut overrides = if zone.zone.paused || settings.development_mode { Vec::new() } else { unkeyed_overrides(&headers, zone) };
        if cache::may_be_cacheable(&parts.method, &headers) {
            strip_overrides(&mut headers, &std::mem::take(&mut overrides));
        }
        // Access (crate::edge::access): after the firewall rules (where they run: a paused
        // zone has none), before the waiting room, the cache, snippets, Workers and the origin
        let access_host = info.host.clone();
        let (asked_ip, asked_country) = (info.ip, info.country.clone());
        let gate_access = |headers: &HeaderMap, path: &str| {
            let edge = self.clone();
            let (host, path, method, headers) = (access_host.clone(), path.to_string(), parts.method.clone(), headers.clone());
            let (query, country) = (asked_query.clone(), asked_country.clone());
            async move {
                let from = access::From { ip: asked_ip, country: &country };
                let asked = access::Asked { host: &host, path: &path, query: &query, method: &method, headers: &headers, from };
                access::gate(&edge, zone, &asked).await
            }
        };
        if zone.zone.paused {
            match gate_access(&headers, &info.path).await {
                access::Gate::Stop(resp) => return Ok(resp),
                access::Gate::Signed(who) => {
                    access::to_origin(&mut headers, Some(&who));
                    info.access = who.session.clone();
                    on_upgrade = on_upgrade.map(|c| access::hold(&self, c, &who));
                }
                access::Gate::Open => access::to_origin(&mut headers, None),
            }
            info.headers = header_pairs(&headers);
        }
        let mut response_rules = Vec::new();
        let mut snippets = None;
        let mut worker = None;
        let mut admitted = Vec::new();
        // a page counts for the scraping limit once it is there (crate::edge::scrapelimit), and a client
        // held back gets this instead of it
        let mut watched = None;
        // the Referer is another site's and the path no image by its name: the answer's type decides
        let mut hotlinked = false;
        // the visitor's /robots.txt, answered with the AI crawler entries below the origin's (crate::edge::aibots)
        let robots = aibots::robots_wanted(settings, zone.zone.paused, &info);
        if !zone.zone.paused {
            // cf.waf.credential_check.password_leaked, from the body held whole only
            info.password_leaked = credcheck::assess(self.leaked_passwords.get().map(|t| &**t), &settings.leaked_credential_checks, &info, &headers, &body);
            // API Shield's findings, for the rules and its own actions in waf.check
            if !zone.api_shield.is_empty() {
                let seen = apishield::Body::of(&body, &headers, declared, &info.method);
                info.api_gateway = apishield::assess(zone, &info, &headers, seen);
            }
            let inspect = match (&body, &inspect_prefix) {
                (ReqBody::Buffered(b), _) if !b.is_empty() => Some(b.clone()),
                (_, Some(p)) if !p.is_empty() => Some(p.clone()),
                _ => None,
            };
            // (compressed, or in UTF-16: as the origin reads it)
            let inspect = inspect.map(|b| match wafscore::readable(info.header("content-type"), info.header("content-encoding"), &b, INSPECT_LIMIT as usize) {
                Some(read) => Bytes::from(read),
                None => b,
            });
            let verdict = if prefetching {
                Verdict::Skipped
            } else {
                // stopped for want of a pass that it does carry, one that another node has to be
                // asked about (crate::edge::passes): the rules once more, for each such rule
                let mut looks = 0;
                let most = MOST_PASSES + zone.firewall.iter().filter(|(r, _)| r.challenge_every_time).count();
                loop {
                    let checked = self.waf.look(zone, &info, inspect.as_deref(), ray, snap.vuln_patches.as_deref());
                    looks += 1;
                    if looks > most || !self.has_pass(zone, &mut info, &checked.verdict).await {
                        break self.waf.settle(checked);
                    }
                }
            };
            let skipped = verdict == Verdict::Skipped;
            // a risky visitor confirms first that they are not testing the site for holes
            // (crate::edge::pentestguard), on the page of the check where one waits for them
            let confirm = (!internal && matches!(verdict, Verdict::Pass | Verdict::Challenge { .. }))
                .then(|| pentestguard::asks(&self.waf, &zone.zone.id, settings, &info, waf::unix_now()))
                .flatten()
                .map(|risk| {
                    self.waf.log(zone, &info, ray, pentestguard::SOURCE, (risk.rule(), &risk.explain(&info)), "confirm");
                    // (the address as the visitor asked for it, a signed one's signature too)
                    pentestguard::Ask::new(&self.waf, &zone.zone.id, &info, &asked_query, waf::unix_now())
                });
            // what a request stopped by the rules gets
            let refusal = |verdict: Verdict| match verdict {
                Verdict::Pass | Verdict::Skipped => None,
                Verdict::Block { rule_id } => {
                    let detail = format!("This request was blocked by the security rules of this site (rule {rule_id}).");
                    let ctx = PageCtx { hop: Hop::Edge, host: info.host.clone(), here: self.here(), reason: None, lang: page_lang };
                    Some(errpages::mark(page(403, "Access denied", &detail, ray, &ctx), errpages::Kind::Block))
                }
                Verdict::RateLimited { retry_after } => {
                    let ctx = PageCtx { hop: Hop::Edge, host: info.host.clone(), here: self.here(), reason: None, lang: page_lang };
                    let mut resp = errpages::mark(page(429, "Too many requests", "You are being rate limited.", ray, &ctx), errpages::Kind::RateLimit);
                    resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
                    Some(resp)
                }
                Verdict::Challenge { click, once } => {
                    let ip = info.ip.unwrap_or(IpAddr::from([0, 0, 0, 0]));
                    let (ua, colo, ray) = (info.header("user-agent").to_string(), self.here().colo, ray.to_string());
                    let level = challenge::Level::of(&settings.security_level);
                    let once = once.as_deref();
                    // a page load gets the page; fetch / XHR / API clients a JSON answer the injected script settles
                    let page = if challenge::is_navigation(&headers) {
                        challenge::page_at(&self.waf, &zone.zone.id, ip, &ua, click, &ray, page_lang, &colo, level, once, None, confirm.as_ref())
                    } else {
                        let back = if info.query.is_empty() { info.path.clone() } else { format!("{}?{}", info.path, info.query) };
                        challenge::for_script(&self.waf, &zone.zone.id, ip, &ua, click, level, &ray, once, &back)
                    };
                    Some(page)
                }
            };
            let mut stopped = match (&verdict, &confirm) {
                (Verdict::Pass, Some(ask)) => Some(pentestguard::page(ask, ray, page_lang, &self.here().colo)),
                _ => refusal(verdict),
            };
            // who read too many pages (crate::edge::scrapelimit): stopped where there are only pages to
            // be had, else kept from the answer if it is one
            if stopped.is_none() && !skipped && !internal {
                watched = self.waf.watch(zone, &info).map(|w| (w, None));
            }
            if let Some((watch, kept)) = &mut watched {
                let mut held = self.waf.scraper(zone, watch);
                // (held back, but passed the check over the other address family: see crate::edge::passes)
                if let Some(click) = held.as_ref().filter(|_| watch.can_show_check()).map(|h| h.click) {
                    if self.other_address(zone, &info, click).await {
                        if let Some(again) = self.waf.watch(zone, &info) {
                            *watch = again;
                        }
                        held = self.waf.scraper(zone, watch);
                    }
                }
                if let Some(held) = held {
                    let instead = refusal(held.verdict.clone());
                    if held.certain {
                        self.waf.scraper_stopped(zone, watch, &held, ray);
                        stopped = instead;
                    } else {
                        *kept = instead.map(|resp| (held, resp));
                    }
                }
            }
            if let Some(mut resp) = stopped {
                resp.extensions_mut().insert(WafHit);
                return Ok(resp);
            }
            // hotlink protection (crate::edge::scrape): before the cache, so a cached image is refused too
            hotlinked = scrape::hotlink(settings, &zone.zone.name, &info)?;

            // Access: a sign-in, a 401 or a 403 here; the origin hears who signed in
            match gate_access(&headers, &info.path).await {
                access::Gate::Stop(resp) => return Ok(resp),
                access::Gate::Signed(who) => {
                    access::to_origin(&mut headers, Some(&who));
                    info.access = who.session.clone();
                    on_upgrade = on_upgrade.map(|c| access::hold(&self, c, &who));
                }
                access::Gate::Open => access::to_origin(&mut headers, None),
            }
            info.headers = header_pairs(&headers);

            if let Some((rule, _)) = zone.redirects.iter().find(|(_, e)| e.matches(&info)) {
                let mut location = rule.target_url.clone();
                if rule.preserve_query_string && !info.query.is_empty() {
                    location.push(if location.contains('?') { '&' } else { '?' });
                    location.push_str(&info.query);
                }
                let mut resp = Response::new(full(Bytes::new()));
                *resp.status_mut() = StatusCode::from_u16(rule.status_code).unwrap_or(StatusCode::FOUND);
                if let Ok(v) = HeaderValue::from_str(&location) {
                    resp.headers_mut().insert(header::LOCATION, v);
                }
                return Ok(resp);
            }

            // a page load over the limits of a waiting room waits here (crate::edge::waiting)
            let visit = waiting::Visit { info: &info, headers: &headers, ssl, skipped, ray, lang: page_lang };
            match waiting::gate(&self, zone, &visit) {
                waiting::Gate::Queue(resp) => return Ok(resp),
                waiting::Gate::Pass(cookies) => admitted = cookies,
            }

            // Every matching transform rule applies; all are matched against
            // the request as the client sent it.
            let matching: Vec<_> = zone.transforms.iter().filter(|(_, e)| e.matches(&info)).map(|(r, _)| r).collect();
            for rule in &matching {
                if let Some(path) = &rule.rewrite_path {
                    info.path = path.clone();
                }
                for name in &rule.remove_request_headers {
                    headers.remove(name.as_str());
                }
                set_headers(&mut headers, &rule.set_request_headers);
            }
            if !matching.is_empty() {
                info.headers = header_pairs(&headers);
            }
            if whole_later.is_some() {
                let rules = Self::tier_rules(zone, &matching);
                if !rules.is_empty() {
                    leg = Leg::FullNode(rules);
                }
            }
            response_rules = matching;
            // snippets: after the transform rules, before the route to a Worker (crate::workers::snippets)
            snippets = crate::workers::snippets::on_request(zone, snap.worker_limits.snippet_cpu_ms, &mut info, &mut headers).await?;
            if !overrides.is_empty() && Method::from_bytes(info.method.as_bytes()).is_ok_and(|m| cache::may_be_cacheable(&m, &headers)) {
                strip_overrides(&mut headers, &overrides);
                info.headers = header_pairs(&headers);
            }

            // the Worker custom domain of the host, else the most specific route (crate::workers::domains);
            // for a `/cdn-cgi/` path, a route written for it
            let name = if cdn_cgi { cdn_cgi_worker(zone, &info.host, &info.path) } else { zone.worker_for(&info.host, &info.path) };
            // a user's Worker runs only in that user's zones (crate::tenancy::may_reference)
            worker = name
                .and_then(|name| snap.workers.get(name))
                .filter(|script| crate::tenancy::may_reference(script.owner.as_deref(), zone.zone.owner.as_deref()));
            if worker.is_none() && zone.is_worker_domain(&info.host) {
                // a custom domain has no origin to fall back on
                return Err(EdgeError::new(500, "Worker not found", "the Worker of this custom domain is not on this node"));
            }
        }

        // a `/cdn-cgi/` path is the edge's or a Worker's, never the origin's (a paused zone runs no Worker)
        if cdn_cgi && worker.is_none() {
            return Err(EdgeError::new(404, "Not found", "there is no such endpoint on this edge"));
        }
        // the managed robots.txt needs the origin's whole file, uncompressed (a HEAD is fetched as a GET)
        let robots_head = robots.then(|| {
            let head = aibots::ask_whole(&mut headers, &mut info.method);
            info.headers = header_pairs(&headers);
            head
        });
        // how long browsers may keep the answer, where a cache rule says so
        let browser_rule = Some(zone)
            .filter(|z| worker.is_none() && !internal && z.cache_rules.iter().any(|(r, _)| r.browser_ttl.is_some()))
            .and_then(|z| z.cache_rules.iter().find(|(_, e)| e.matches(&info)))
            .and_then(|(r, _)| r.browser_ttl);
        // rate limits that count answers by their status need the request once the answer is there
        let counted = zone.rate_limits.iter().any(|(r, _)| !prefetching && !r.status_codes.is_empty()).then(|| info.clone());
        // what Scrape Shield does to the zone's pages for this visitor (crate::edge::scrape)
        let pages = scrape::Pages::of(settings, zone.zone.paused, info.threat);
        // a Worker reached only after a rule rewrote the request would see the headers
        // without their values: the request goes to a full node whole after all
        if let (Some(_), Leg::FullNode(_)) = (worker, &leg) {
            if let Some(mut head) = whole_later.take() {
                self.renew_passes(&zone.zone.id, &info, head.headers_mut());
                return self.clone().hand_to_full_node(ip, ssl, head.request()).await;
            }
        }
        // (with the passes used up here, should it go to a full node whole after all)
        if let Some(head) = &mut whole_later {
            self.renew_passes(&zone.zone.id, &info, head.headers_mut());
        }
        let (visitor, backs) = (info.ip, info.backs.clone());
        let mut resp = match worker {
            // (a visitor never runs a Worker's scheduled handler: the authenticated
            // API's `POST /workers/scripts/{name}/scheduled` does, for the panel's "run now")
            Some(script) => {
                // one the request reached only after the rules changed it (the
                // others went to a full node before anything ran, see `needs_full_node`)
                if prefetching && !workercache::on(script) {
                    // (nothing to keep: the script is not run for nothing)
                    let mut resp = Response::new(full(Bytes::new()));
                    *resp.status_mut() = StatusCode::NO_CONTENT;
                    resp.extensions_mut().insert(cache::Why("worker"));
                    return Ok(resp);
                }
                if self.secrets_elsewhere() && crate::withheld::worker_needs_full_node(script) {
                    return Err(EdgeError::new(502, "Worker unavailable here", "this Worker runs on the fleet's full nodes only"));
                }
                let body = body.collect_for(script).await?;
                info.headers = worker_pairs(&headers);
                info.ray = ray.to_string();
                if workercache::on(script) && !cdn_cgi && robots_head.is_none() && on_upgrade.is_none() {
                    workercache::answer(&self, &snap, zone, script, info, &headers, body, false).await?
                } else {
                    let mut resp = crate::workers::run(self.clone(), snap.clone(), script.clone(), info, body).await?;
                    resp.extensions_mut().insert(cache::Why("worker"));
                    if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                        return self.worker_websocket(resp, &headers, on_upgrade, internal);
                    }
                    resp
                }
            }
            None => match self.fetch(&snap, zone, Outgoing { info, headers, body, on_upgrade, grpc, refresh: false, leg }).await {
                Ok(resp) if resp.status() == StatusCode::SWITCHING_PROTOCOLS => {
                    self.came_back(zone, visitor, backs);
                    resp
                }
                // the full node did not take the tier fetch: it gets the request whole
                Err(e) if tierfetch::is_declined(&e) => match whole_later.take() {
                    Some(head) => return self.clone().hand_to_full_node(ip, ssl, head.request()).await,
                    None => return Err(e),
                },
                other => other?,
            },
        };
        scrape::hotlink_answer(hotlinked, resp.headers())?;
        if let Some(head) = robots_head {
            resp = aibots::robots_answer(resp, settings, head).await;
        }
        waiting::stamp(&mut resp, admitted);
        if let Some(info) = &counted {
            self.waf.answered(zone, info, resp.status().as_u16(), ray);
        }
        if let Some((watch, kept)) = watched {
            let kind = resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
            let status = resp.status().as_u16();
            self.waf.page_read(zone, &watch, status, kind, kept.is_some(), ray);
            if let Some((held, mut instead)) = kept.filter(|_| watch.got_a_page(status, kind)) {
                self.waf.scraper_stopped(zone, &watch, &held, ray);
                instead.extensions_mut().insert(WafHit);
                return Ok(instead);
            }
        }
        // What the zone's settings add to an answer (rules may still change it).
        if ssl && settings.hsts_max_age > 0 {
            let subdomains = if settings.hsts_include_subdomains { "; includeSubDomains" } else { "" };
            if let Ok(v) = HeaderValue::from_str(&format!("max-age={}{subdomains}", settings.hsts_max_age)) {
                resp.headers_mut().insert(header::STRICT_TRANSPORT_SECURITY, v);
            }
        }
        let browser_ttl = u64::from(settings.browser_cache_ttl);
        // (what may be kept, though this one time it was not, counts too)
        let may_be_kept = resp.extensions().get::<cache::Why>().is_some_and(|w| matches!(w.0, "too_large" | "encoding" | "purged"));
        let cacheable = may_be_kept || resp.headers().get("fcf-cache-status").is_some_and(|label| label != "DYNAMIC" && label != "BYPASS" && label != "NONE");
        // not to another node of the fleet, which would keep the answer by it (it tells its own visitors), nor for a
        // Worker whose cache is on: its answers say themselves what a browser may do
        let cacheable = cacheable && !internal && !worker.is_some_and(|w| workercache::on(w));
        let told = match browser_rule {
            Some(0) => Some("public, max-age=0, must-revalidate".to_string()),
            Some(ttl) => Some(format!("public, max-age={ttl}")),
            // (an origin that tells caches something of their own means what it tells browsers)
            None if browser_ttl > 0 && !cache::targeted(resp.headers()) && cache::max_age(resp.headers()).is_none_or(|given| given < browser_ttl) => Some(format!("public, max-age={browser_ttl}")),
            None => None,
        };
        let status = resp.status().as_u16();
        if let Some(v) = told.filter(|_| cacheable && (matches!(status, 200 | 206 | 304) || (browser_rule.is_some() && matches!(status, 301 | 308)))) {
            if let Ok(v) = HeaderValue::from_str(&v) {
                resp.headers_mut().insert(header::CACHE_CONTROL, v);
                resp.headers_mut().remove(header::EXPIRES);
                // (counted from now: with the copy's age a browser would take it for expired)
                resp.headers_mut().remove(header::AGE);
            }
        }
        if !internal {
            cache::for_visitor(resp.headers_mut());
        }
        earlyhints::apply(&mut resp, &settings.early_hints_links);
        pageshield::apply(&mut resp, &settings.page_shield, ssl);
        // Managed Transforms before the response rules, which can still change what they add
        managedheaders::response(resp.headers_mut(), &settings.managed_headers);
        for rule in response_rules {
            for name in &rule.remove_response_headers {
                resp.headers_mut().remove(name.as_str());
            }
            set_headers(resp.headers_mut(), &rule.set_response_headers);
        }
        if let Some(matched) = &snippets {
            crate::workers::snippets::on_response(matched, &mut resp).await?;
        }
        // the page as it leaves: addresses hidden and blocks cut (after the cache, which keeps the origin's page),
        // the analytics beacon before </body> where the decoder goes, then the script
        let inject = wants_script && resp.status() == StatusCode::OK;
        let scraped = pages.takes(resp.status());
        let beacon = webanalytics::takes(wants_beacon, &resp);
        if inject || scraped || beacon {
            resp = rewrite_page(resp, |page| {
                let extra: &[&str] = if beacon { webanalytics::tags(page) } else { &[] };
                let cut = if scraped || !extra.is_empty() { pages.rewrite_with(page, extra) } else { None };
                let base = cut.as_deref().unwrap_or(page);
                if inject { with_script(base).or(cut) } else { cut }
            })
            .await;
        }
        Ok(resp)
    }
}

impl Edge {
    /// The visitor's country, two letters; empty: not known.
    pub(crate) fn country_of(&self, ip: IpAddr) -> String {
        self.geo.get().and_then(|geo| geo.locate(ip).country).unwrap_or_default()
    }

    /// What the rules see of a request: the visitor's place, network,
    /// threat and bot scores, its TLS fingerprint and headers.
    pub(super) fn visitor_info<B>(&self, req: &Request<B>, ip: IpAddr, ssl: bool, host: String) -> ReqInfo {
        let mut info = ReqInfo {
            ip: Some(ip),
            ssl,
            method: req.method().as_str().to_string(),
            host,
            path: req.uri().path().to_string(),
            query: req.uri().query().unwrap_or("").to_string(),
            headers: header_pairs(req.headers()),
            ja4: req.extensions().get::<TlsInfo>().map(|t| t.ja4.clone()).unwrap_or_default(),
            workers_before: req.extensions().get::<ByWorker>().map_or(0, |by| by.0),
            client_cert_verified: mtls::verified(req.extensions()),
            protocol: match req.version() {
                hyper::Version::HTTP_3 => "HTTP/3",
                hyper::Version::HTTP_2 => "HTTP/2",
                hyper::Version::HTTP_10 => "HTTP/1.0",
                _ => "HTTP/1.1",
            },
            ..Default::default()
        };
        if let Some(geo) = self.geo.get() {
            let loc = geo.locate(ip);
            info.country = loc.country.unwrap_or_default();
            info.continent = loc.continent.unwrap_or_default();
            info.region = loc.region.unwrap_or_default();
            info.asn = loc.asn.unwrap_or(0) as i64;
            info.as_org = loc.as_org.unwrap_or_default();
        }
        let mut verified_crawler = false;
        if let Some(rep) = self.reputation.get() {
            let assessment = rep.assess(ip, info.asn, &info.as_org, info.header("user-agent"));
            (info.threat, verified_crawler) = (assessment.score as i64, assessment.verified_crawler());
            if info.threat > 0 {
                info.threat_reasons = assessment.reasons;
            }
        }
        let signals = botscore::Signals::of(req, &info, verified_crawler);
        (info.bot_score, info.bot_transport) = (botscore::score(&signals), botscore::transport(&signals));
        // fcf.bot.ai_crawler (crate::edge::aibots): by the User-Agent, never a search engine at home
        info.ai_crawler = aibots::detect(info.header("user-agent"), info.asn, verified_crawler);
        info.verified_crawler = verified_crawler;
        info
    }
}

/// The tag that brings the fcf script into a page.
pub const SCRIPT_TAG: &str = "<script src=\"/cdn-cgi/challenge-platform/fcf.js?v=5\" async></script>";
/// How many passes of the human check are looked up for one request (see [`passes`]),
/// besides one for each rule that challenges every time.
const MOST_PASSES: usize = 4;
/// Pages larger than this are passed on as they are.
const INJECT_LIMIT: usize = 4 << 20;

/// Rewrite an HTML page with `change` (nothing: leave it as it came):
/// plain or gzip / deflate / brotli / zstd bodies of at most
/// [`INJECT_LIMIT`] bytes, sent on uncompressed with a weakened entity tag.
/// What goes in: [`SCRIPT_TAG`] (see [`with_script`]), Scrape Shield's
/// changes and the Web Analytics beacon ([`scrape::Pages::rewrite_with`]).
async fn rewrite_page(resp: Response<Body>, change: impl FnOnce(&[u8]) -> Option<Vec<u8>>) -> Response<Body> {
    rewrite_page_within(resp, None, change).await
}

/// The same, for a page that is there `within` that time: one that takes
/// longer (it is sent as it is made, or never ends) goes on as it comes, unchanged.
async fn rewrite_page_within(resp: Response<Body>, within: Option<Duration>, change: impl FnOnce(&[u8]) -> Option<Vec<u8>>) -> Response<Body> {
    let html = resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|t| t.trim_start().to_ascii_lowercase().starts_with("text/html"));
    let encoding = resp.headers().get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()).map(|e| e.trim().to_ascii_lowercase()).unwrap_or_default();
    if !html || !matches!(encoding.as_str(), "" | "identity" | "gzip" | "x-gzip" | "deflate" | "br" | "zstd") {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    let chunks = match read_page(body, INJECT_LIMIT, within).await {
        (chunks, Read::All) => chunks,
        (chunks, Read::More(rest)) => return Response::from_parts(parts, Prefixed { head: chunks.into(), rest }.boxed()),
        (chunks, Read::Broken(e)) => {
            tracing::debug!("reading a page to rewrite: {e}");
            // as far as it came, then broken off as it was: never passed off as the whole page
            return Response::from_parts(parts, Prefixed { head: chunks.into(), rest: BrokenOff(Some(e)) }.boxed());
        }
    };
    let raw: Vec<u8> = chunks.concat();
    // (a page of more than four times the limit, or a bomb, is left as it came, never cut short)
    let decoded = decoded_body(&encoding, &raw, INJECT_LIMIT * 4);
    let Some(page) = decoded.and_then(|d| change(&d)) else {
        return Response::from_parts(parts, full(Bytes::from(raw)));
    };
    parts.headers.remove(header::CONTENT_ENCODING);
    parts.headers.remove(header::CONTENT_LENGTH);
    // the page is not the origin's byte for byte any more
    if let Some(tag) = parts.headers.get(header::ETAG).and_then(|v| v.to_str().ok()).filter(|t| !t.starts_with("W/")).map(|t| format!("W/{t}")) {
        if let Ok(v) = HeaderValue::from_str(&tag) {
            parts.headers.insert(header::ETAG, v);
        }
    }
    Response::from_parts(parts, full(Bytes::from(page)))
}

/// `raw` with the `Content-Encoding` `coding` (lower case) taken off; `None`
/// for one not known here, a body that is not what it says, and one of more
/// than `limit` bytes.
pub(crate) fn decoded_body(coding: &str, raw: &[u8], limit: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    fn read(mut r: impl Read, limit: usize) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        r.by_ref().take(limit as u64 + 1).read_to_end(&mut out).ok()?;
        (out.len() <= limit).then_some(out)
    }
    match coding {
        "" | "identity" => (raw.len() <= limit).then(|| raw.to_vec()),
        "gzip" | "x-gzip" => read(flate2::read::MultiGzDecoder::new(raw), limit),
        "deflate" => read(flate2::read::ZlibDecoder::new(raw), limit),
        "br" => read(brotli::Decompressor::new(raw, 4096), limit),
        // windows past 8 MiB are refused, as browsers do (RFC 9659), so a page cannot ask for more memory
        "zstd" => zstd::stream::read::Decoder::new(raw).ok().and_then(|mut d| d.window_log_max(23).ok().map(|_| d)).and_then(|d| read(d, limit)),
        _ => None,
    }
}

/// The page with the script tag in it; nothing if it already has it or has
/// no place for it.
pub fn with_script(page: &[u8]) -> Option<Vec<u8>> {
    let lower: Vec<u8> = page[..page.len().min(512 * 1024)].iter().map(u8::to_ascii_lowercase).collect();
    let find = |needle: &[u8], from: usize| lower.get(from..)?.windows(needle.len()).position(|w| w == needle).map(|p| p + from);
    if find(b"/cdn-cgi/challenge-platform/fcf.js", 0).is_some() {
        return None;
    }
    let at = find(b"</head>", 0).or_else(|| find(b"<body", 0).and_then(|b| find(b">", b).map(|e| e + 1)))?;
    let mut out = Vec::with_capacity(page.len() + SCRIPT_TAG.len());
    out.extend_from_slice(&page[..at]);
    out.extend_from_slice(SCRIPT_TAG.as_bytes());
    out.extend_from_slice(&page[at..]);
    Some(out)
}

impl Edge {
    /// Is this another node of the fleet asking this very node, by its
    /// address, for what the node keeps (`/client/v4/replication/...`: sync,
    /// and what is gathered on read)? It proves itself with the fleet's seal
    /// ([`SYNC_DIRECT`]: derived from the token or the edge secret) and comes
    /// from a node's address; the API then checks its credential as for any
    /// request. Asked under the panel's name where this node knows it (a
    /// node started without one cannot tell, and goes by the seal).
    fn asked_directly(&self, ip: IpAddr, req: &Request<Body>, host: &str) -> bool {
        if !req.uri().path().starts_with("/client/v4/replication/") || self.panel.get().is_some_and(|(panel_host, _)| panel_host != host) {
            return false;
        }
        let seals = [self.panel_seal.get(), self.panel_seal_also.get()];
        let sealed = req.headers().get(SYNC_DIRECT).is_some_and(|v| seals.iter().flatten().any(|seal| crate::auth::ct_eq(v.as_bytes(), seal.as_bytes())));
        sealed && tunnel::sender(&self.store.snapshot(), ip).is_some()
    }

    /// Is a request through the HTTP/3 front for nothing of the edge's own: neither the panel, a
    /// site, a proxy rule nor a `/cdn-cgi/` path? What answers it is the front's catch-all rule
    /// (or "unknown host"), for which it does not matter who asks.
    fn is_only_the_fronts(&self, req: &Request<Body>, ip: IpAddr, host: &str) -> bool {
        let path = req.uri().path();
        if path.starts_with("/cdn-cgi/") || req.headers().contains_key(SYNC_DIRECT) || self.panel.get().is_some_and(|(panel, _)| panel == host) {
            return false;
        }
        let snap = self.store.snapshot();
        let listener = req.extensions().get::<proxy::ListenerInfo>();
        let view = proxy_match::ReqView::of(req, ip, host);
        snap.edge_zone(host).is_none() && proxy::match_request(&snap.local_proxy_rules, self.node_name.get().map(String::as_str), listener, host, path, &view).is_none()
    }

    /// A risky visitor who opens the panel confirms first, as on any site of its zone
    /// (crate::edge::pentestguard). `None`: go on.
    fn panel_guard(&self, zone: &ZoneSnap, req: &Request<Body>, ip: IpAddr, ssl: bool, host: &str, ray: &str) -> Option<Response<Body>> {
        if req.method() != Method::GET || !challenge::is_navigation(req.headers()) || cgi::is_fucf_node(ip, &self.store.snapshot().nodes) {
            return None;
        }
        let info = self.visitor_info(req, ip, ssl, host.to_string());
        let risk = pentestguard::asks(&self.waf, &zone.zone.id, &zone.zone.settings, &info, waf::unix_now())?;
        self.waf.log(zone, &info, ray, pentestguard::SOURCE, (risk.rule(), &risk.explain(&info)), "confirm");
        let ask = pentestguard::Ask::new(&self.waf, &zone.zone.id, &info, &info.query, waf::unix_now());
        Some(pentestguard::page(&ask, ray, Lang::from_headers(req.headers()), &self.here().colo))
    }

    /// The human check before a sign-in with a password at the panel, by a rule of the zone or
    /// without one (crate::edge::signin). The panel's name is no
    /// site of a zone: the zone's rules do not see its requests, so that none of them can lock
    /// its owner out. This one endpoint is the exception, and only for rules that challenge
    /// (a passkey, single sign-on and an API token never meet them). `None`: go on.
    async fn panel_sign_in(&self, req: &Request<Body>, ip: IpAddr, ssl: bool, host: &str, ray: &str) -> Option<Response<Body>> {
        const SIGN_IN: &str = "/client/v4/auth/login";
        // however it is written: what the API would take for this path must not get past
        let path = percent_encoding::percent_decode_str(req.uri().path()).decode_utf8_lossy();
        let mut names = path.split('/').filter(|n| !n.is_empty() && *n != ".").rev();
        if !(names.next().is_some_and(|n| n.eq_ignore_ascii_case("login")) && names.next().is_some_and(|n| n.eq_ignore_ascii_case("auth"))) {
            return None;
        }
        let snap = self.store.snapshot();
        let zone = snap.host_zone(host).filter(|z| !z.zone.paused)?;
        let mut info = self.visitor_info(req, ip, ssl, host.to_string());
        info.path = SIGN_IN.to_string();
        // the check that is there without a rule (crate::edge::signin)
        info.sign_in = info.method.eq_ignore_ascii_case("POST") && !snap.deployment.sign_in_check_off;
        let mut looks = 0;
        let verdict = loop {
            let checked = self.waf.look_challenges(zone, &info, ray);
            looks += 1;
            if looks > MOST_PASSES + zone.firewall.len() || !self.has_pass(zone, &mut info, &checked.verdict).await {
                break self.waf.settle(checked);
            }
        };
        let Verdict::Challenge { click, once } = verdict else { return None };
        let ua = info.header("user-agent").to_string();
        let level = challenge::Level::of(&zone.zone.settings.security_level);
        Some(challenge::for_script(&self.waf, &zone.zone.id, ip, &ua, click, level, ray, once.as_deref(), "/"))
    }

    /// A panel request for the panel's node. When that node cannot be reached
    /// (gone, or cut off from here), this node's own API answers instead for
    /// a minute: every peer holds the accounts and the configuration, and
    /// what is changed here reaches the others by sync. (Not on accelerate
    /// nodes: they hold no accounts.)
    async fn to_panel(self: Arc<Self>, origin: &Target, local: &Target, req: Request<Body>) -> Result<Response<hyper::body::Incoming>, EdgeError> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        if self.accelerate.load(Ordering::Relaxed) {
            return Ok(self.upstream.send(origin, req).await?);
        }
        let (mut parts, body) = req.into_parts();
        if self.panel_down_until.load(Ordering::Relaxed) > now {
            for_own_api(&mut parts.headers);
            return Ok(self.upstream.send(local, Request::from_parts(parts, body)).await?);
        }
        let (chunks, rest) = read_up_to(body, PANEL_RETRY_BODY).await.map_err(|_| EdgeError::new(400, "Bad request", "reading the request body failed"))?;
        if let Some(rest) = rest {
            // too big to keep (a release upload): the panel's node or nothing
            return Ok(self.upstream.send(origin, Request::from_parts(parts, Prefixed { head: chunks.into(), rest }.boxed())).await?);
        }
        let bytes = Bytes::from(chunks.concat());
        let copy = |parts: &hyper::http::request::Parts, hop: bool, body: Bytes| {
            let mut b = Request::builder().method(parts.method.clone()).uri(parts.uri.clone()).version(parts.version);
            if let Some(h) = b.headers_mut() {
                *h = parts.headers.clone();
                if !hop {
                    for_own_api(h);
                }
            }
            b.body(full(body)).map_err(|e| EdgeError::new(400, "Bad request", e.to_string()))
        };
        match self.upstream.send(origin, copy(&parts, true, bytes.clone())?).await {
            Ok(resp) => Ok(resp),
            Err(e) => {
                tracing::warn!("the panel's node is not reached ({e:?}): this node answers panel requests for a minute");
                self.panel_down_until.store(now + 60, Ordering::Relaxed);
                Ok(self.upstream.send(local, copy(&parts, false, bytes)?).await?)
            }
        }
    }
}

impl Edge {
    /// The origin confirmed an expired object kept in chunks: keep its
    /// `renewed` entry, or let the object go where it is `not_kept` any more;
    /// `resp`, the answer to the visitor, says why.
    async fn keep_renewed(&self, key: &str, renewed: cache::Entry, not_kept: Option<&'static str>, moment: cache::Moment, fill: Option<&mut cache::FillGuard>, resp: &mut Response<Body>) {
        let why = if not_kept.is_some() {
            self.cache.remove_copies(key);
            not_kept
        } else {
            let kept = chunked::renew(&self.cache, key, renewed, moment).await;
            if let Some(fill) = fill.filter(|_| kept.look_again()) {
                fill.kept();
            }
            kept.why()
        };
        if let Some(why) = why {
            resp.extensions_mut().insert(cache::Why(why));
        }
    }

    /// Have the copy under `key` fetched anew in the background. False when
    /// that cannot be queued: the request then asks the origin itself.
    fn refresh_later(&self, key: &str, zone_id: &str, info: &ReqInfo, headers: &HeaderMap, leg: &Leg) -> bool {
        let mut headers = headers.clone();
        // (fetched whole, whatever part of it this visitor asked for)
        headers.remove(header::RANGE);
        headers.remove(header::IF_RANGE);
        // (and without a body, whatever length this one stated)
        headers.remove(header::CONTENT_LENGTH);
        self.queue_refresh(Refresh { key: key.to_string(), zone_id: zone_id.to_string(), info: info.clone(), headers, leg: leg.clone(), worker: None })
    }

    fn queue_refresh(&self, job: Refresh) -> bool {
        let mut busy = self.refreshing.lock().unwrap();
        if busy.contains(&job.key) {
            return true;
        }
        let key = job.key.clone();
        let queued = self.refresh_tx.try_send(job).is_ok();
        if queued {
            busy.insert(key);
        }
        queued
    }

    /// Fetch anew the copies that were answered stale, for as long as the process runs
    /// ([`REFRESHING_AT_ONCE`] at a time).
    pub async fn refresh_stale(self: Arc<Self>) {
        let Some(mut queue) = self.refresh_rx.lock().unwrap().take() else { return };
        // a few at a time: a burst of stale hits does not become a burst at the origins
        let running = Arc::new(Semaphore::new(REFRESHING_AT_ONCE));
        while let Some(job) = queue.recv().await {
            // with all of them busy (slow origins), the job is let go rather than the queue
            // held up: the copy stays marked stale and the next hit asks again, so serving
            // it stale goes on, for this zone and every other
            let Ok(permit) = running.clone().try_acquire_owned() else {
                self.refreshing.lock().unwrap().remove(&job.key);
                continue;
            };
            let edge = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let snap = edge.store.snapshot();
                let zone = snap.zones.values().find(|z| z.zone.id == job.zone_id);
                if let (Some(zone), Some(name)) = (zone, &job.worker) {
                    // (still allowed in the zone, and still the one with a cache)
                    let script = snap.workers.get(name).filter(|s| workercache::on(s) && crate::tenancy::may_reference(s.owner.as_deref(), zone.zone.owner.as_deref()));
                    if let Some(script) = script {
                        let _ = workercache::answer(&edge, &snap, zone, script, job.info, &job.headers, Bytes::new(), true).await;
                    }
                } else if let Some(zone) = zone {
                    let out = Outgoing { info: job.info, headers: job.headers, body: ReqBody::Buffered(Bytes::new()), on_upgrade: None, grpc: false, refresh: true, leg: job.leg };
                    let _ = edge.fetch(&snap, zone, out).await;
                }
                edge.refreshing.lock().unwrap().remove(&job.key);
            });
        }
    }

    /// Whether a request for `zone` needs a secret this node was not sent
    /// (crate::withheld), and so goes to a full node before anything here
    /// runs (`Whole`): a Worker that needs one, an Access sign-in, a signed
    /// URL. For a zone whose rules set headers on the way to the origin
    /// whose values this node lacks (they may be the origin's credentials),
    /// a full node stands in for the origin (`Tier`, crate::edge::tierfetch)
    /// where the request is a `GET` or `HEAD` without a body that no Worker,
    /// snippet or Access application of the zone sees, and that node did not
    /// lately refuse; otherwise it too goes there whole.
    fn needs_full_node(&self, snap: &Snapshot, zone: &ZoneSnap, host: &str, ip: IpAddr, req: &Request<Body>) -> FullNode {
        if !self.secrets_elsewhere() {
            return FullNode::No;
        }
        let (path, query) = (req.uri().path(), req.uri().query().unwrap_or(""));
        let name = if cgi::endpoint(path).is_some() { cdn_cgi_worker(zone, host, path) } else { zone.worker_for(host, path) };
        let worker = name
            .and_then(|name| snap.workers.get(name))
            .filter(|script| crate::tenancy::may_reference(script.owner.as_deref(), zone.zone.owner.as_deref()));
        if worker.is_some_and(|w| crate::withheld::worker_needs_full_node(w)) {
            return FullNode::Whole;
        }
        if access::sign_in_needed(snap, zone, host, path, req.method(), req.headers(), access::From { ip: Some(ip), country: &self.country_of(ip) }) || signedurl::needs_key(&zone.zone, path, query) {
            return FullNode::Whole;
        }
        if !crate::withheld::withheld_origin_headers(&zone.transforms, &zone.zone.settings.non_secret_request_headers) {
            return FullNode::No;
        }
        let here = tierfetch::bodiless_read(req.method(), req.headers())
            && worker.is_none()
            && zone.snippets.is_empty()
            && matches!(access::app::pick(&zone.access, host, path), access::app::Pick::None)
            && self.full_node().is_none_or(|(node, _)| !self.tier_declined_by(&node));
        if here {
            FullNode::Tier
        } else {
            FullNode::Whole
        }
    }

    /// A visitor at `ip` just began a TLS handshake for `host`: in a zone
    /// with `origin_preconnect` the connection to the origin is made now, for
    /// the request that comes once the handshake is over (crate::edge::dial).
    /// The rules that choose the origin are asked for the site's front page.
    pub fn expect_visitor(&self, host: &str, ip: IpAddr) {
        let snap = self.store.snapshot();
        let Some(zone) = snap.edge_zone(host).filter(|z| z.zone.settings.origin_preconnect && !z.zone.paused) else { return };
        if !Self::serves(zone, host) || self.limits.is_other_node(ip, &snap.nodes) {
            return;
        }
        let Ok(req) = Request::get("/").header(header::HOST, host).body(full(Bytes::new())) else { return };
        if !matches!(self.needs_full_node(&snap, zone, host, ip, &req), FullNode::No) {
            return;
        }
        let info = self.visitor_info(&req, ip, true, host.to_string());
        if self.tunnel_route(&snap, zone, &info).is_some_and(|r| r.only || self.tunnels.tripped(&format!("{}|{}", zone.zone.id, info.host))) {
            return;
        }
        if let Ok(target) = self.next_target(&snap, zone, &info) {
            self.upstream.connect_early(&target);
        }
    }

    /// One round trip with the visitor at `ip`, as its handshake with this node
    /// showed it: what the DNS steers by (see crate::rtt). Not the nodes of the
    /// fleet among themselves, nor this host.
    pub fn measured(&self, ip: IpAddr, rtt: Duration) {
        let ip = ip.to_canonical();
        if ip.is_loopback() || cgi::is_fucf_node(ip, &self.store.snapshot().nodes) {
            return;
        }
        // how slow the network is now sets how long a human check waits (see challenge::Pace)
        challenge::pace().note_rtt(rtt);
        let Some(geo) = self.geo.get() else { return };
        self.rtt.sample(&geo.locate(ip), rtt);
    }
}

/// Where a request goes that needs a secret this node was not sent (see `Edge::needs_full_node`).
enum FullNode {
    /// Nowhere: served here.
    No,
    /// To a full node, whole.
    Whole,
    /// Served here, with a full node in place of the origin (crate::edge::tierfetch).
    Tier,
}

/// Run the pipeline and stamp the edge's own response headers.
pub async fn respond(edge: Arc<Edge>, peer: SocketAddr, ssl: bool, mut req: Request<Body>) -> Response<Body> {
    join_cookie_crumbs(req.headers_mut());
    // an accelerate node's fetch in place of the origin: answered as an origin would,
    // without the visitor's pipeline, which ran there (crate::edge::tierfetch)
    if req.headers().contains_key(tierfetch::EDGE_TIER2_HEADER) {
        let _busy = Busy::new(edge.clone());
        if let Some(resp) = edge.clone().tier_fetched(peer.ip(), &mut req).await {
            return resp;
        }
    }
    // another node asks about a WebSocket that broke and was let in here (crate::edge::reopen), or
    // about a human check's pass that this one made (crate::edge::passes)
    if req.headers().contains_key(reopen::REOPEN_HEADER) {
        if let Some(resp) = edge.reopen_asked(peer.ip(), &mut req) {
            return resp;
        }
    }
    if req.headers().contains_key(passes::ASK_HEADER) {
        if let Some(resp) = edge.pass_asked(peer.ip(), &mut req) {
            return resp;
        }
    }
    // a visitor's request an accelerate node handed over: served as the visitor's (crate::withheld)
    let (peer, ssl) = match req.headers().contains_key(tunnel::EDGE_RELAY2_HEADER).then(|| edge.handed_to_me(peer.ip(), &mut req)).flatten() {
        Some((visitor, over_tls)) => (SocketAddr::new(visitor, 0), over_tls),
        None => (peer, ssl),
    };
    // a WebSocket over HTTP/2 or HTTP/3 goes the way of an HTTP/1.1 one (see websocket)
    let extended_connect = websocket::from_extended_connect(&mut req);
    let ray = uuid::Uuid::new_v4().simple().to_string()[..16].to_string();
    let started = Instant::now();
    let line = format!("{:?} {} {}", req.version(), req.method(), req.uri());
    // through the HTTP/3 front, HTTP/3 is what the visitor spoke
    let version = if req.extensions().get::<front::ViaFront>().is_some() { hyper::Version::HTTP_3 } else { req.version() };
    let head = req.method() == Method::HEAD;
    let accept = req.headers().get(header::ACCEPT_ENCODING).and_then(|v| v.to_str().ok()).map(String::from);
    let grpc = req.version() >= hyper::Version::HTTP_2 && is_grpc(req.headers());
    // only a page load gets the zone's own error pages (see errpages)
    let browser = !grpc && challenge::is_navigation(req.headers());
    // for the error page: the name the visitor asked for, if it is a sane one
    let asked_host = req
        .uri()
        .host()
        .map(str::to_string)
        .or_else(|| req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).map(str::to_string))
        .map(|h| request_host(&h))
        .filter(|h| h.len() <= 253 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.:".contains(&b)))
        .unwrap_or_default();
    let lang = Lang::from_headers(req.headers());
    if edge.leaving.load(Ordering::SeqCst) {
        let ctx = PageCtx { hop: Hop::Edge, host: asked_host, here: edge.here(), reason: None, lang };
        let mut resp = updating_page(&ray, &ctx);
        resp.headers_mut().insert(header::SERVER, HeaderValue::from_static("fucf"));
        mark_cache(&mut resp, &edge.here().colo);
        return resp;
    }
    let _busy = Busy::new(edge.clone());
    let mut seen = None;
    // `/cdn-cgi/image/...` of a zone that resizes: the pipeline runs for the original, whose answer is then transformed
    let (req, image) = images::take(&edge, req);
    let processed = match image {
        Some(Err(e)) => Err(e),
        image => {
            let answer = edge.clone().process(peer.ip().to_canonical(), ssl, req, &ray, &mut seen).await;
            match image {
                Some(Ok(job)) => images::finish(&edge, job, answer).await,
                _ => answer,
            }
        }
    };
    // `refusal`: why the edge answered by itself instead of passing on the origin's answer
    let (resp, refusal) = match processed {
        Ok(r) => {
            let by_waf = r.extensions().get::<WafHit>().map(|_| match r.status() {
                StatusCode::TOO_MANY_REQUESTS => "rate limited by the edge".to_string(),
                _ => "refused by the security rules of this site".to_string(),
            });
            (r, by_waf)
        }
        Err(e) if e.status == HANG_UP => {
            tracing::debug!(%ray, client = %peer.ip(), "{line}: {}", e.detail);
            return Response::new(HangUp.boxed());
        }
        Err(e) => {
            let public = e.public_detail();
            if let Some(fault) = e.origin {
                // the whole story (origin addresses included) is for the log and the dashboard only
                let host = seen.as_ref().map(|s| s.host.as_str()).unwrap_or("-");
                tracing::warn!(%ray, host, status = e.status, client = %peer.ip(), "origin error: {}", e.detail);
                if let Some(s) = &seen {
                    edge.waf.origin_error(&s.zone_id, &ray, e.status, fault.reason, fault.hint, &s.host, &line, peer.ip().to_canonical(), &s.country);
                }
            }
            let host = seen.as_ref().map(|s| s.host.clone()).unwrap_or(asked_host);
            let ctx = PageCtx { hop: e.hop(), host, here: edge.here(), reason: e.origin.map(|f| f.reason), lang };
            let mut r = errpages::mark(page(e.status, e.title, &public, &ray, &ctx), errpages::Kind::of(&e));
            if !e.strip.is_empty() {
                r.extensions_mut().insert(proxy::StripStamped(e.strip.clone()));
            }
            (r, Some(e.public_line()))
        }
    };
    let zone_of = seen.as_ref().map(|s| (s.zone_id.as_str(), s.host.as_str()));
    let resp = errpages::apply(&edge, resp, browser, zone_of, peer.ip().to_canonical(), &ray).await;
    // the last thing done to a page: the notice for who tests sites for holes (the panel's comes with its answer)
    let notice = seen.as_ref().and_then(|s| s.notice.clone()).or_else(|| resp.extensions().get::<pentestguard::Notice>().cloned());
    let resp = match notice {
        Some(notice) => pentestguard::put(resp, &notice).await,
        None => resp,
    };
    // HTTP/3 is on offer where it works: through the front for the names its
    // certificate covers, else on our own QUIC listener. For the sites of a
    // zone that has it switched on, and for the panel.
    let offered = match &seen {
        Some(s) => Some(s.host.clone()).filter(|_| s.http3),
        None => resp.extensions().get::<OffersHttp3>().map(|panel| panel.0.clone()),
    };
    let is_v6 = peer.ip().to_canonical().is_ipv6();
    let cn_udp_blocked = seen.as_ref().is_some_and(|s| s.country == "CN") && edge.gfw.get().is_blocked(is_v6, true);
    let front = edge.front.get();
    let mut alt_svc = offered.filter(|_| ssl && !cn_udp_blocked).and_then(|host| {
        front.and_then(|front| front.alt_svc(&host)).or_else(|| edge.alt_svc.get().cloned()).or_else(|| {
            // it was on offer before the front stopped naming its visitors: browsers remember that for a day
            front.filter(|front| front.covers(&host)).map(|_| HeaderValue::from_static("clear"))
        })
    });
    // refused because it came over HTTP/3: not to be tried again
    if version == hyper::Version::HTTP_3 && refusal.is_some() && resp.status() == StatusCode::MISDIRECTED_REQUEST {
        alt_svc = Some(HeaderValue::from_static("clear"));
    }
    let page_host = seen.as_ref().map(|s| s.host.clone()).unwrap_or_default();
    let mut resp = compress::apply(accept, head, resp, || PageCtx { hop: Hop::Origin, host: page_host, here: edge.here(), reason: Some(ORIGIN_BAD_RESPONSE), lang }).await;
    let internal = cgi::is_fucf_node(peer.ip().to_canonical(), &edge.store.snapshot().nodes);
    let is_cdn = seen.is_some();
    if let Some(seen) = seen {
        reqlog::record(&edge, &seen, &ray, peer.ip().to_canonical(), version, &resp, started.elapsed());
        edge.stats.record(stats::Sample {
            zone_id: &seen.zone_id,
            version,
            status: resp.status().as_u16(),
            cache: resp.headers().get("fcf-cache-status").and_then(|v| v.to_str().ok()),
            threat: resp.extensions().get::<WafHit>().is_some(),
            bytes: 0, // booked by `Metered` as the body is actually sent
            country: &seen.country,
            host: &seen.host,
            path: &seen.path,
        });
        let limits = (!internal).then(|| edge.limits.clone());
        resp = resp.map(|inner| Metered { inner, sent: 0, stats: edge.stats.clone(), limits, zone_id: seen.zone_id }.boxed());
    }
    tracing::debug!(%ray, client = %peer.ip(), status = resp.status().as_u16(), ms = started.elapsed().as_millis() as u64, "{line}");
    if let Some(reason) = refusal.filter(|_| grpc) {
        // a gRPC client cannot read an error page: tell it in its own terms
        resp = grpc_error(resp.status(), &reason);
    }
    if is_cdn && !internal && edge.limits.throttled() {
        let limits = edge.limits.clone();
        resp = resp.map(|inner| Throttled { inner, limits, held: Bytes::new(), wait: None }.boxed());
    }
    resp.headers_mut().insert(header::SERVER, HeaderValue::from_static("fucf"));
    mark_cache(&mut resp, &edge.here().colo);
    if let Ok(v) = HeaderValue::from_str(&ray) {
        // the origin's tags are for purging here, not for visitors
        resp.headers_mut().remove("cache-tag");
        resp.headers_mut().insert("fucf-ray", v);
    }
    // An origin's Alt-Svc is about the origin's own endpoints (it may sit
    // behind another CDN): visitors must not be sent looking for those here.
    resp.headers_mut().remove(header::ALT_SVC);
    if let Some(alt) = alt_svc {
        resp.headers_mut().insert(header::ALT_SVC, alt);
    }
    proxy::strip_stamped(&mut resp);
    if extended_connect {
        resp = websocket::finish(resp);
    }
    resp
}

/// Join the visitor's side of an upgrade and the origin's, once both are there.
async fn join_upgraded(client: websocket::ClientSide, origin: OnUpgrade, ws: bool, opts: websocket::Opts) -> websocket::End {
    let (c, o) = tokio::join!(client.ready(), origin);
    let (Some(c), Ok(o)) = (c, o) else { return websocket::End::Broken };
    if ws {
        return websocket::relay(c, TokioIo::new(o), opts).await;
    }
    let _ = copy_bidirectional_idle(&mut { c }, &mut TokioIo::new(o), opts.idle).await;
    websocket::End::Broken
}

async fn handle(
    edge: Arc<Edge>,
    peer: SocketAddr,
    tls: Option<TlsInfo>,
    listener_info: Option<proxy::ListenerInfo>,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    let (ssl, mut req) = (tls.is_some(), req.map(streaming));
    if let Some(tls) = tls {
        req.extensions_mut().insert(tls);
    }
    if let Some(info) = listener_info {
        req.extensions_mut().insert(info);
    }
    Ok(respond(edge, peer, ssl, req).await)
}

/// A response body that fails before its first byte: hyper then closes
/// the connection without writing anything (the head is still in its
/// buffer), and HTTP/2 or HTTP/3 reset the stream.
struct HangUp;

impl hyper::body::Body for HangUp {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        std::task::Poll::Ready(Some(Err("hung up".into())))
    }
}

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Bounds initial `ReadVersion` / HTTP/2 preface reads so slowloris TCP or TLS
/// clients cannot hold connection semaphore permits indefinitely; and gives a
/// connection up whose other end takes nothing of what it is sent for
/// [`UNREAD_FOR`].
struct InitialTimeoutIo<IO> {
    inner: IO,
    /// Running while the other end takes nothing.
    unread: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
    armed: bool,
    pos: usize,
}

impl<IO> InitialTimeoutIo<IO> {
    fn new(inner: IO, timeout: Duration) -> Self {
        InitialTimeoutIo {
            inner,
            unread: None,
            sleep: Box::pin(tokio::time::sleep(timeout)),
            armed: true,
            pos: 0,
        }
    }

    /// `polled`, or an error once writing has waited for too long.
    fn unless_unread<T>(&mut self, cx: &mut std::task::Context<'_>, polled: std::task::Poll<std::io::Result<T>>) -> std::task::Poll<std::io::Result<T>> {
        use std::future::Future;
        if polled.is_ready() {
            self.unread = None;
            return polled;
        }
        let waiting = self.unread.get_or_insert_with(|| Box::pin(tokio::time::sleep(UNREAD_FOR)));
        if waiting.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "the other end reads nothing")));
        }
        std::task::Poll::Pending
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for InitialTimeoutIo<IO> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::future::Future;
        use std::task::Poll;
        let before = buf.filled().len();
        match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let newly = &buf.filled()[before..];
                if self.armed && !newly.is_empty() {
                    for &b in newly {
                        if self.pos < H2_PREFACE.len() && b == H2_PREFACE[self.pos] {
                            self.pos += 1;
                            if self.pos >= H2_PREFACE.len() {
                                self.armed = false;
                                break;
                            }
                        } else {
                            // Not HTTP/2 preface: http1 header_read_timeout takes over.
                            self.armed = false;
                            break;
                        }
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                if self.armed && self.sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "initial HTTP version/preface read timed out",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for InitialTimeoutIo<IO> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        self.unless_unread(cx, polled)
    }

    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_flush(cx);
        self.unless_unread(cx, polled)
    }

    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// How long a connection from another node of the fleet may sit idle
/// between requests: longer than that node keeps it in its pool.
const FLEET_IDLE: Duration = Duration::from_secs(90);
const _: () = assert!(FLEET_IDLE.as_secs() > upstream::POOL_IDLE.as_secs());

async fn serve_conn<IO>(
    io: IO,
    peer: SocketAddr,
    tls: Option<TlsInfo>,
    alpn_h2: bool,
    listener_info: Option<proxy::ListenerInfo>,
    edge: Arc<Edge>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_conn_with_timeout(io, peer, tls, alpn_h2, listener_info, edge, Duration::from_secs(15)).await;
}

async fn serve_conn_with_timeout<IO>(
    io: IO,
    peer: SocketAddr,
    tls: Option<TlsInfo>,
    alpn_h2: bool,
    listener_info: Option<proxy::ListenerInfo>,
    edge: Arc<Edge>,
    initial_timeout: Duration,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // a connection from another node of the fleet: what it is sent is this node's traffic (crate::limits)
    let fleet_peer = edge.limits.is_other_node(peer.ip(), &edge.store.snapshot().nodes);
    let counted = fleet_peer.then(|| edge.limits.clone());
    let mut builder = auto::Builder::new(TokioExecutor::new());
    // The header read timeout is also how long an idle keep-alive connection
    // is kept. Another node keeps its connections to this one in a pool for
    // up to 60 s (crate::edge::upstream) and pulls every 15 s at most when
    // idle (crate::sync): closing first here would race its next request on
    // that connection, so for the fleet it waits longer than the pool does.
    builder.http1().timer(TokioTimer::new()).header_read_timeout(if fleet_peer { FLEET_IDLE } else { initial_timeout });
    builder
        .http2()
        .timer(TokioTimer::new())
        .enable_connect_protocol()
        .max_concurrent_streams(200)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(10))
        .max_header_list_size(64 * 1024);
    if fleet_peer {
        // one connection of another node carries the requests of all its visitors for a
        // host (tls::RELAY_H2_ALPN): long answers and slow or fickle visitors among them
        // must hold up nobody else
        builder
            .http2()
            .max_concurrent_streams(10_000)
            .max_pending_accept_reset_streams(1000)
            .max_local_error_reset_streams(None)
            .max_header_list_size(upstream::RELAY_HEADERS)
            .initial_stream_window_size(upstream::RELAY_STREAM_WINDOW)
            .initial_connection_window_size(upstream::RELAY_CONNECTION_WINDOW);
    }
    let builder = if alpn_h2 { builder.http2_only() } else { builder };
    // a connection that says nothing until it is given up on counts as half-open (crate::edge::ddos)
    let asked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // when the last HTTP/2 request came, in milliseconds since the start; `None`: HTTP/1.1,
    // whose quiet connections `header_read_timeout` ends
    let started = std::time::Instant::now();
    let last = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (seen, latest) = (asked.clone(), last.clone());
    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
        seen.store(true, std::sync::atomic::Ordering::Relaxed);
        let at = if req.version() == hyper::Version::HTTP_2 { started.elapsed().as_millis() as u64 } else { u64::MAX };
        latest.store(at, std::sync::atomic::Ordering::Relaxed);
        handle(edge.clone(), peer, tls.clone(), listener_info.clone(), req)
    });
    let io = InitialTimeoutIo::new(crate::limits::FleetIo::new(io, counted), initial_timeout);
    let mut conn = std::pin::pin!(builder.serve_connection_with_upgrades(TokioIo::new(io), service));
    let mut going = fleet_peer;
    loop {
        tokio::select! {
            _ = conn.as_mut() => break,
            _ = tokio::time::sleep(HTTP2_IDLE / 2), if !going => {
                let at = last.load(std::sync::atomic::Ordering::Relaxed);
                if at != u64::MAX && started.elapsed() >= Duration::from_millis(at) + HTTP2_IDLE {
                    going = true;
                    conn.as_mut().graceful_shutdown();
                }
            }
        }
    }
    if !asked.load(std::sync::atomic::Ordering::Relaxed) && started.elapsed() >= initial_timeout {
        ddos::half_open(peer.ip());
    }
}

/// Consume a PROXY protocol v1 line (`PROXY TCP4 src dst sport dport\r\n`)
/// and return the client address it carries.
/// The visitor a PROXY v1 header names, and the address they connected to.
async fn read_proxy_header(stream: &mut tokio::net::TcpStream) -> Option<(SocketAddr, Option<SocketAddr>)> {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 108];
    let line_len = loop {
        let got = stream.peek(&mut buf).await.ok()?;
        if got == 0 {
            return None;
        }
        if let Some(pos) = buf[..got].windows(2).position(|w| w == b"\r\n") {
            break pos + 2;
        }
        if got >= 107 {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    stream.read_exact(&mut buf[..line_len]).await.ok()?;
    let line = std::str::from_utf8(&buf[..line_len - 2]).ok()?;
    let mut fields = line.split(' ');
    if fields.next()? != "PROXY" || !matches!(fields.next()?, "TCP4" | "TCP6") {
        return None;
    }
    let source: IpAddr = fields.next()?.parse().ok()?;
    let destination: Option<IpAddr> = fields.next()?.parse().ok();
    let source_port: u16 = fields.next()?.parse().ok()?;
    let destination_port: Option<u16> = fields.next().and_then(|p| p.parse().ok());
    let local = destination.zip(destination_port).map(|(ip, port)| SocketAddr::new(ip, port));
    Some((SocketAddr::new(source, source_port), local))
}

/// Accept loop for plain HTTP (`tls` = None) or HTTPS. With `proxy_protocol`
/// every connection must start with a PROXY v1 header naming the real client
/// (only enable this behind a trusted TCP load balancer).
pub async fn serve(
    listener: TcpListener,
    edge: Arc<Edge>,
    tls: Option<Arc<rustls::ServerConfig>>,
    proxy_protocol: bool,
) {
    serve_with_resolver(listener, edge, tls.map(|c| (c, None)), proxy_protocol).await;
}

pub async fn serve_with_resolver(
    listener: TcpListener,
    edge: Arc<Edge>,
    tls: Option<(Arc<rustls::ServerConfig>, Option<Arc<tls::CertResolver>>)>,
    proxy_protocol: bool,
) {
    serve_with_options(listener, edge, tls, proxy_protocol, false).await;
}

pub async fn serve_proxy_with_resolver(
    listener: TcpListener,
    edge: Arc<Edge>,
    tls: Option<(Arc<rustls::ServerConfig>, Option<Arc<tls::CertResolver>>)>,
    proxy_protocol: bool,
) {
    serve_with_options(listener, edge, tls, proxy_protocol, true).await;
}

async fn serve_with_options(
    listener: TcpListener,
    edge: Arc<Edge>,
    tls: Option<(Arc<rustls::ServerConfig>, Option<Arc<tls::CertResolver>>)>,
    proxy_protocol: bool,
    is_proxy: bool,
) {
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let listener_info = Some(proxy::ListenerInfo { port, is_proxy, is_front: false });
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let open = Arc::new(ddos::Open::default());
    // one more connection of this source: not where it holds its share already, nor
    // on a place kept for the fleet
    let place = {
        let (limit, open) = (limit.clone(), open.clone());
        move |ip: IpAddr| match ddos::hold(&open, ip, limit.available_permits() < MAX_CONNECTIONS / 2, 1) {
            Ok(None) => Some(None),
            Ok(held) => (limit.available_permits() >= FLEET_PLACES).then_some(held),
            Err(()) => None,
        }
    };
    // Two TLS configurations: zones may switch HTTP/2 off, which is decided
    // per connection from the SNI before the handshake completes.
    // A third one answers CAs that validate ACME TLS-ALPN-01 challenges.
    let acceptor = tls.map(|(both, resolver)| {
        let mut h1 = (*both).clone();
        h1.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut acme = (*both).clone();
        acme.alpn_protocols = vec![tls::ACME_TLS_ALPN.to_vec()];
        (both, Arc::new(h1), Arc::new(acme), resolver)
    });
    loop {
        let Ok(permit) = limit.clone().acquire_owned().await else { return };
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            // the next binary takes this listener over: leave its queue to it
            _ = edge.handed_over() => {
                edge.taken_back().await;
                continue;
            }
        };
        let (mut stream, mut peer) = match accepted {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!("edge accept error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        // L3/4 protection (crate::edge::ddos): a banned source is closed at
        // once; behind a PROXY header the visitor is known only further on
        if !proxy_protocol && !ddos::admit_tcp(peer.ip()) {
            continue;
        }
        let held = match (!proxy_protocol).then(|| place(peer.ip())) {
            Some(None) => continue,
            Some(Some(held)) => held,
            None => None,
        };
        let place = place.clone();
        let _ = stream.set_nodelay(true);
        websocket::tcp_keepalive(&stream);
        let (edge, acceptor, linfo) = (edge.clone(), acceptor.clone(), listener_info.clone());
        tokio::spawn(async move {
            let (_permit, mut _held) = (permit, held);
            // the address the visitor connected to (what a PROXY header says it was)
            let mut local = stream.local_addr().ok();
            if proxy_protocol {
                match tokio::time::timeout(Duration::from_secs(5), read_proxy_header(&mut stream)).await {
                    Ok(Some((client, dest))) => {
                        peer = client;
                        local = dest.or(local);
                    }
                    _ => return,
                }
                if !ddos::admit_tcp(peer.ip()) {
                    return;
                }
                match place(peer.ip()) {
                    Some(held) => _held = held,
                    None => return,
                }
            }
            match acceptor {
                None => serve_conn(stream, peer, None, false, linfo, edge).await,
                Some((both, h1_only, acme, resolver)) => {
                    // names another server answers for (--tls-passthrough): theirs, still encrypted
                    if passthrough::enabled() {
                        match passthrough::maybe_pass(stream, peer, local).await {
                            Some(s) => stream = s,
                            None => return,
                        }
                    }
                    let fingerprint = ja4::peek(&stream).await;
                    let hello = tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
                    let Ok(Ok(start)) = tokio::time::timeout(Duration::from_secs(10), hello).await else {
                        ddos::half_open(peer.ip());
                        return;
                    };
                    if start.client_hello().alpn().is_some_and(|mut offered| offered.any(|p| p == tls::ACME_TLS_ALPN)) {
                        // The handshake (with the challenge certificate) is the whole exchange.
                        if let Ok(Ok(mut tls)) = tokio::time::timeout(Duration::from_secs(10), start.into_stream(acme)).await {
                            let _ = tokio::io::AsyncWriteExt::shutdown(&mut tls).await;
                        }
                        return;
                    }
                    let sni = start.client_hello().server_name().map(str::to_ascii_lowercase);
                    let sni_absent = sni.is_none();
                    if let (Some(res), Some(name)) = (resolver.as_ref(), sni.as_deref()) {
                        res.warm_sni(name).await;
                    }
                    let http2 = sni
                        .as_deref()
                        .and_then(|name| edge.store.snapshot().host_zone(name).map(|z| z.zone.settings.http2))
                        .unwrap_or(true);
                    if let Some(name) = sni.as_deref() {
                        edge.expect_visitor(name, peer.ip());
                    }
                    let relay = start.client_hello().alpn().is_some_and(|mut offered| offered.any(|p| p == tls::RELAY_ALPN));
                    let mut config = if http2 || relay { both } else { h1_only };
                    // no server name (a visitor that came by address): the certificate for the
                    // address it connected to, when there is one (an IPv4 and an IPv6 one, say);
                    // else the --tls-default-sni name as before
                    if sni_absent && !relay {
                        if let Some(cert) = local.and_then(|l| tls::local_ip_cert(&edge.store, l)) {
                            config = tls::with_cert(&config, cert);
                        }
                    }
                    // from here the handshake waits for the visitor once: one round trip
                    let asked = std::time::Instant::now();
                    if let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(10), start.into_stream(config)).await {
                        let session = tls.get_ref().1;
                        // (TLS 1.2 waits for the visitor twice: not a measure of one round trip)
                        if session.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3) {
                            edge.measured(peer.ip(), asked.elapsed());
                        }
                        let alpn_h2 = matches!(session.alpn_protocol(), Some(b"h2" | tls::RELAY_H2_ALPN));
                        let info = TlsInfo {
                            version: match session.protocol_version() {
                                Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
                                _ => "TLSv1.3",
                            },
                            sni: session.server_name().is_some(),
                            server_name: session.server_name().map(str::to_ascii_lowercase).unwrap_or_default(),
                            kex: session.negotiated_key_exchange_group().map(|group| format!("{:?}", group.name())).unwrap_or_default(),
                            ja4: fingerprint,
                            // rustls keeps a client's certificates only once the verifier took them
                            client_cert_verified: session.peer_certificates().is_some_and(|chain| !chain.is_empty()),
                        };
                        serve_conn(tls, peer, Some(info), alpn_h2, linfo, edge).await;
                    } else {
                        ddos::half_open(peer.ip());
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests;
