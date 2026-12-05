//! What Caddy's request matchers and placeholders do for `LocalProxyRule`s:
//! conditions on the method, headers, query, visitor address and path
//! patterns ([`holds`]), and `{host}`, `{uri}`, `{remote_host}`... in the
//! values a rule sets ([`Vars::expand`]).

use crate::celexpr::{self, Expr, Val};
use crate::items::{parse_net, ProxyMatch};
use hyper::header::HeaderMap;
use hyper::Method;
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

/// What of a request the conditions look at (besides host and path).
pub struct ReqView<'a> {
    pub method: &'a Method,
    pub headers: &'a HeaderMap,
    pub query: Option<&'a str>,
    pub ip: IpAddr,
    /// The host the rule is looked up for (`host(...)` in an expression).
    pub host: &'a str,
    /// Did the request come over TLS?
    pub ssl: bool,
    /// The server name of its TLS handshake (empty: none or not known).
    pub server_name: &'a str,
}

impl<'a> ReqView<'a> {
    /// The view of a request as the edge sees it.
    pub fn of<B>(req: &'a hyper::Request<B>, ip: IpAddr, host: &'a str) -> ReqView<'a> {
        let tls = req.extensions().get::<super::TlsInfo>();
        ReqView {
            method: req.method(),
            headers: req.headers(),
            query: req.uri().query(),
            ip,
            host,
            ssl: tls.is_some(),
            server_name: tls.map_or("", |t| t.server_name.as_str()),
        }
    }
}

static EXPRESSIONS: RwLock<Option<HashMap<String, Arc<Expr>>>> = RwLock::new(None);

/// The parsed form of a rule's expression (checked when the rule was saved).
pub fn expression(src: &str) -> Option<Arc<Expr>> {
    if let Some(e) = EXPRESSIONS.read().unwrap().as_ref().and_then(|m| m.get(src)) {
        return Some(e.clone());
    }
    let e = Arc::new(celexpr::parse(src).ok()?);
    let mut guard = EXPRESSIONS.write().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    if map.len() > 1024 {
        map.clear();
    }
    map.insert(src.to_string(), e.clone());
    Some(e)
}

static REGEXES: RwLock<Option<HashMap<String, Arc<Regex>>>> = RwLock::new(None);

/// The compiled form of a rule's regular expression (checked when the rule was saved).
pub fn regex(pattern: &str) -> Option<Arc<Regex>> {
    if let Some(re) = REGEXES.read().unwrap().as_ref().and_then(|m| m.get(pattern)) {
        return Some(re.clone());
    }
    let re = Arc::new(regex::RegexBuilder::new(pattern).size_limit(1 << 20).build().ok()?);
    let mut guard = REGEXES.write().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    if map.len() > 1024 {
        map.clear();
    }
    map.insert(pattern.to_string(), re.clone());
    Some(re)
}

/// `*` matches any run of characters (`/` included), as in Caddy's matchers.
pub fn glob(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// The path as the matchers compare it: percent-decoded.
pub fn decoded_path(path: &str) -> String {
    percent_encoding::percent_decode_str(path).decode_utf8_lossy().into_owned()
}

/// The query's parameters, decoded (`+` is a space).
pub fn query_pairs(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            let dec = |s: &str| percent_encoding::percent_decode_str(&s.replace('+', " ")).decode_utf8_lossy().into_owned();
            (dec(k), dec(v))
        })
        .collect()
}

fn net_contains((net, len): (IpAddr, u8), ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) };
            u32::from(n) & mask == u32::from(a) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            let mask = if len == 0 { 0 } else { u128::MAX << (128 - u32::from(len)) };
            u128::from(n) & mask == u128::from(a) & mask
        }
        _ => false,
    }
}

/// Do all of the rule's further conditions hold for this request?
pub fn holds(m: &ProxyMatch, path: &str, req: &ReqView) -> bool {
    holds_with(m, path, req, &BTreeMap::new())
}

/// [`holds`], for a rule that sets these variables (Caddy's `vars`).
pub fn holds_with(m: &ProxyMatch, path: &str, req: &ReqView, rule_vars: &BTreeMap<String, String>) -> bool {
    let mut vars = None;
    holds_in(m, path, req, rule_vars, &mut vars)
}

fn holds_in(m: &ProxyMatch, path: &str, req: &ReqView, rule_vars: &BTreeMap<String, String>, vars: &mut Option<Vars>) -> bool {
    if !m.methods.is_empty() && !m.methods.iter().any(|x| x.as_str() == req.method.as_str()) {
        return false;
    }
    if !m.paths.is_empty() || m.path_regex.is_some() {
        let decoded = decoded_path(path);
        if !m.paths.is_empty() {
            let lower = decoded.to_lowercase();
            if !m.paths.iter().any(|p| glob(&p.to_lowercase(), &lower)) {
                return false;
            }
        }
        if let Some(re) = &m.path_regex {
            if !regex(re).is_some_and(|re| re.is_match(&decoded)) {
                return false;
            }
        }
    }
    for (name, values) in &m.headers {
        if let Some(absent) = name.strip_prefix('!') {
            if req.headers.contains_key(absent) {
                return false;
            }
            continue;
        }
        let mut present = req.headers.get_all(name.as_str()).iter().peekable();
        if present.peek().is_none() {
            return false;
        }
        if !values.is_empty() && !present.any(|v| values.iter().any(|pat| glob(pat, &String::from_utf8_lossy(v.as_bytes())))) {
            return false;
        }
    }
    for (name, re) in &m.header_regex {
        let Some(re) = regex(re) else { return false };
        if !req.headers.get_all(name.as_str()).iter().any(|v| re.is_match(&String::from_utf8_lossy(v.as_bytes()))) {
            return false;
        }
    }
    if !m.query.is_empty() {
        let pairs = query_pairs(req.query.unwrap_or(""));
        for (key, values) in &m.query {
            let mut found = pairs.iter().filter(|(k, _)| k == key).peekable();
            if found.peek().is_none() {
                return false;
            }
            if !values.is_empty() && !values.iter().any(|v| v == "*") && !found.any(|(_, v)| values.iter().any(|pat| glob(pat, v))) {
                return false;
            }
        }
    }
    if !m.remote_ip.is_empty() && !m.remote_ip.iter().filter_map(|n| parse_net(n)).any(|n| net_contains(n, req.ip)) {
        return false;
    }
    if !m.vars.is_empty() || !m.vars_regex.is_empty() || m.expression.is_some() {
        // placeholders, and the rule's variables, only when a condition reads them
        let v = vars.get_or_insert_with(|| Vars::of_view(path, req, rule_vars));
        for (key, values) in &m.vars {
            let have = v.var_or_placeholder(key);
            if !values.iter().any(|want| glob(&v.expand(want), &have)) {
                return false;
            }
        }
        for (key, re) in &m.vars_regex {
            if !regex(re).is_some_and(|re| re.is_match(&v.var_or_placeholder(key))) {
                return false;
            }
        }
        if let Some(src) = &m.expression {
            let Some(e) = expression(src) else { return false };
            if !celexpr::holds(&e, &ExprEnv { vars: v, path, req, rule_vars }) {
                return false;
            }
        }
    }
    m.not.iter().all(|inner| !holds_in(inner, path, req, rule_vars, vars))
}

/// What an `expression` is evaluated against: the placeholders and Caddy's
/// matchers as functions.
struct ExprEnv<'a, 'b> {
    vars: &'a Vars,
    path: &'a str,
    req: &'a ReqView<'b>,
    rule_vars: &'a BTreeMap<String, String>,
}

fn strings(args: &[Val]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for a in args {
        match a {
            Val::Str(s) => out.push(s.clone()),
            Val::List(l) => out.extend(strings(l)?),
            other => return Err(format!("{other} is not a string")),
        }
    }
    Ok(out)
}

/// `{'Name': 'value'}` or `{'Name': ['a', 'b']}`.
fn string_map(args: &[Val]) -> Result<BTreeMap<String, Vec<String>>, String> {
    let Some(Val::Map(m)) = args.first() else { return Err("a map ({'name': 'value'}) is needed".into()) };
    let mut out = BTreeMap::new();
    for (k, v) in m {
        let Val::Str(k) = k else { return Err("map keys are strings".into()) };
        let vals = match v {
            Val::Null => vec![],
            other => strings(std::slice::from_ref(other))?,
        };
        out.insert(k.clone(), vals);
    }
    Ok(out)
}

impl celexpr::Env for ExprEnv<'_, '_> {
    fn placeholder(&self, key: &str) -> Option<String> {
        self.vars.lookup(key)
    }

    fn regex(&self, pattern: &str) -> Option<Arc<Regex>> {
        regex(pattern)
    }

    fn matcher(&self, name: &str, args: &[Val]) -> Result<bool, String> {
        let mut m = ProxyMatch::default();
        // `name(regexp)` or `name(capture name, regexp)`: the capture name is not needed here
        let last_two = |args: &[Val]| -> Result<(String, String), String> {
            let s = strings(args)?;
            match s.as_slice() {
                [k, re] | [_, k, re] => Ok((k.clone(), re.clone())),
                _ => Err(format!("{name}() takes a field and a regular expression")),
            }
        };
        match name {
            "path" => m.paths = strings(args)?,
            "path_regexp" => m.path_regex = strings(args)?.pop(),
            "host" => return Ok(super::proxy::host_matches(&strings(args)?, self.req.host)),
            "method" => m.methods = strings(args)?.into_iter().map(|x| x.to_ascii_uppercase()).collect(),
            "header" => m.headers = string_map(args)?.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v)).collect(),
            "header_regexp" => {
                let (k, re) = last_two(args)?;
                m.header_regex.insert(k.to_ascii_lowercase(), re);
            }
            "query" => m.query = string_map(args)?,
            "remote_ip" | "client_ip" => {
                let nets: Vec<String> = strings(args)?.iter().flat_map(|s| s.split_whitespace().map(str::to_string).collect::<Vec<_>>()).collect();
                m.remote_ip = nets
                    .into_iter()
                    .flat_map(|n| match n.as_str() {
                        "private_ranges" => ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128"].map(str::to_string).to_vec(),
                        "forwarded" => vec![],
                        _ => vec![n],
                    })
                    .collect();
            }
            "protocol" => {
                let want = strings(args)?.pop().unwrap_or_default().to_ascii_lowercase();
                return match want.as_str() {
                    "https" => Ok(self.req.ssl),
                    "http" => Ok(!self.req.ssl),
                    "grpc" => Ok(self
                        .req
                        .headers
                        .get(hyper::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|ct| ct.starts_with("application/grpc"))),
                    other => Err(format!("protocol('{other}') is not known here")),
                };
            }
            "vars" => {
                for (k, vals) in string_map(args)? {
                    m.vars.insert(k, vals);
                }
            }
            "vars_regexp" => {
                let (k, re) = last_two(args)?;
                m.vars_regex.insert(k, re);
            }
            other => return Err(format!("{other}() is not supported")),
        }
        if m.is_empty() {
            return Err(format!("{name}() needs something to match"));
        }
        let mut v = Some(self.vars.clone());
        Ok(holds_in(&m, self.path, self.req, self.rule_vars, &mut v))
    }
}

/// What placeholders stand for, for one request.
#[derive(Clone, Debug, Default)]
pub struct Vars {
    pub host: String,
    /// The host as the visitor wrote it, port included.
    pub hostport: String,
    pub scheme: &'static str,
    pub method: String,
    /// The path and query now (after the rule's rewriting, once it happened).
    pub path: String,
    pub query: Option<String>,
    pub orig_path: String,
    pub orig_query: Option<String>,
    pub headers: HeaderMap,
    pub ip: Option<IpAddr>,
    /// The `path_regex` groups: (name, value) by number, 0 the whole match.
    pub re: Vec<(Option<String>, String)>,
    /// The user `basic_auth` let in.
    pub user: Option<String>,
    /// `host:port` of the upstream that answered.
    pub upstream: Option<String>,
    /// The server name of the TLS handshake (`{http.request.tls.server_name}`).
    pub server_name: String,
    /// The rule's variables (`{vars.<name>}`), their placeholders filled in.
    pub vars: BTreeMap<String, String>,
    /// Groups of `header_regex` (by header name) and `vars_regex` (by its
    /// key): `{re.<name>.1}`.
    pub named_re: Vec<(String, Vec<(Option<String>, String)>)>,
}

impl Vars {
    pub fn new(host: &str, hostport: &str, ssl: bool, method: &Method, path: &str, query: Option<&str>, headers: &HeaderMap, ip: IpAddr) -> Vars {
        Vars {
            host: host.to_string(),
            hostport: if hostport.is_empty() { host.to_string() } else { hostport.to_string() },
            scheme: if ssl { "https" } else { "http" },
            method: method.as_str().to_string(),
            path: path.to_string(),
            query: query.map(str::to_string),
            orig_path: path.to_string(),
            orig_query: query.map(str::to_string),
            headers: headers.clone(),
            ip: Some(ip),
            ..Default::default()
        }
    }

    /// The placeholders of a request the conditions are held against.
    fn of_view(path: &str, req: &ReqView, rule_vars: &BTreeMap<String, String>) -> Vars {
        let mut v = Vars::new(req.host, req.host, req.ssl, req.method, path, req.query, req.headers, req.ip);
        v.server_name = req.server_name.to_string();
        v.set_vars(rule_vars);
        v
    }

    /// The rule's variables, in name order (each sees the ones before it).
    pub fn set_vars(&mut self, rule_vars: &BTreeMap<String, String>) {
        for (k, template) in rule_vars {
            let value = self.expand(template);
            self.vars.insert(k.clone(), value);
        }
    }

    /// A `vars` condition's key: a placeholder (`{host}`) or a variable.
    fn var_or_placeholder(&self, key: &str) -> String {
        match key.strip_prefix('{').and_then(|k| k.strip_suffix('}')) {
            Some(p) => self.lookup(p).unwrap_or_default(),
            None => self.vars.get(key).cloned().or_else(|| self.lookup(key)).unwrap_or_default(),
        }
    }

    fn groups(re: &Regex, text: &str) -> Option<Vec<(Option<String>, String)>> {
        let caps = re.captures(text)?;
        let names: Vec<Option<&str>> = re.capture_names().collect();
        Some(caps.iter().enumerate().map(|(i, g)| (names.get(i).copied().flatten().map(str::to_string), g.map_or(String::new(), |g| g.as_str().to_string()))).collect())
    }

    /// Fill in the groups of the `path_regex`, `header_regex` and `vars_regex`.
    pub fn capture(&mut self, m: &ProxyMatch) {
        if let Some(re) = m.path_regex.as_deref().and_then(regex) {
            if let Some(g) = Self::groups(&re, &decoded_path(&self.orig_path)) {
                self.re = g;
            }
        }
        for (name, pattern) in &m.header_regex {
            let Some(re) = regex(pattern) else { continue };
            let found = self.headers.get_all(name.as_str()).iter().find_map(|v| Self::groups(&re, &String::from_utf8_lossy(v.as_bytes())));
            if let Some(g) = found {
                self.named_re.push((name.to_ascii_lowercase(), g));
            }
        }
        for (key, pattern) in &m.vars_regex {
            let Some(re) = regex(pattern) else { continue };
            if let Some(g) = Self::groups(&re, &self.var_or_placeholder(key)) {
                let name = key.trim_start_matches('{').trim_end_matches('}').to_string();
                self.named_re.push((name, g));
            }
        }
    }

    fn port(&self) -> String {
        match self.hostport.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(':') && p.bytes().all(|b| b.is_ascii_digit()) && !p.is_empty() && !(h.contains(':') && !h.ends_with(']')) => p.to_string(),
            _ => if self.scheme == "https" { "443" } else { "80" }.to_string(),
        }
    }

    fn uri(&self, path: &str, query: &Option<String>) -> String {
        match query {
            Some(q) if !q.is_empty() => format!("{path}?{q}"),
            _ => path.to_string(),
        }
    }

    /// The value of one placeholder (without braces), `None` when unknown.
    pub fn lookup(&self, key: &str) -> Option<String> {
        // Caddy's long names are the short ones with a prefix
        let key: String = match key.strip_prefix("http.request.") {
            Some(k) => match k {
                "uri.path" => "path".into(),
                "uri.query" => "query".into(),
                "uri.path.dir" => "dir".into(),
                "uri.path.file" => "file".into(),
                "remote.host" => "remote_host".into(),
                "remote.port" => "remote_port".into(),
                "orig_uri.path" => "orig_path".into(),
                "orig_uri.query" => "orig_query".into(),
                "tls.server_name" => "tls_server_name".into(),
                other => match other.strip_prefix("uri.query.") {
                    Some(q) => format!("query.{q}"),
                    None => other.to_string(),
                },
            },
            None => key.to_string(),
        };
        let key = key.as_str();
        // a variable the rule sets wins over Caddy's own (`client_ip`)
        if let Some(v) = key.strip_prefix("vars.").or_else(|| key.strip_prefix("http.vars.")).and_then(|name| self.vars.get(name)) {
            return Some(v.clone());
        }
        Some(match key {
            "host" => self.host.clone(),
            "hostport" => self.hostport.clone(),
            "port" => self.port(),
            "scheme" => self.scheme.to_string(),
            "method" => self.method.clone(),
            "uri" => self.uri(&self.path, &self.query),
            "path" => self.path.clone(),
            "query" => self.query.clone().unwrap_or_default(),
            "orig_uri" => self.uri(&self.orig_path, &self.orig_query),
            "orig_path" => self.orig_path.clone(),
            "orig_query" => self.orig_query.clone().unwrap_or_default(),
            "dir" => match self.path.rfind('/') {
                Some(i) => self.path[..=i].to_string(),
                None => "/".to_string(),
            },
            "file" => self.path.rsplit('/').next().unwrap_or("").to_string(),
            "remote" | "remote_host" | "client_ip" | "http.vars.client_ip" | "vars.client_ip" => self.ip.map(|ip| ip.to_string()).unwrap_or_default(),
            "remote_port" => String::new(),
            "tls_server_name" => self.server_name.clone(),
            "uuid" => uuid::Uuid::new_v4().to_string(),
            "http.auth.user.id" | "auth.user" => self.user.clone().unwrap_or_default(),
            "upstream_hostport" | "http.reverse_proxy.upstream.hostport" => self.upstream.clone().unwrap_or_default(),
            "time.now.unix" => chrono::Utc::now().timestamp().to_string(),
            "time.now.unix_ms" => chrono::Utc::now().timestamp_millis().to_string(),
            "time.now.http" => chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string(),
            other => {
                if let Some(name) = other.strip_prefix("header.") {
                    let vals: Vec<String> = self.headers.get_all(name).iter().map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).collect();
                    vals.join(",")
                } else if let Some(name) = other.strip_prefix("query.") {
                    query_pairs(self.query.as_deref().unwrap_or("")).into_iter().find(|(k, _)| k == name).map(|(_, v)| v).unwrap_or_default()
                } else if let Some(name) = other.strip_prefix("cookie.") {
                    self.headers
                        .get_all(hyper::header::COOKIE)
                        .iter()
                        .filter_map(|v| v.to_str().ok())
                        .flat_map(|v| v.split(';'))
                        .filter_map(|kv| kv.trim().split_once('='))
                        .find(|(k, _)| *k == name)
                        .map(|(_, v)| v.to_string())
                        .unwrap_or_default()
                } else if let Some(n) = other.strip_prefix("path.").or_else(|| other.strip_prefix("uri.path.")) {
                    let i: usize = n.parse().ok()?;
                    self.path.split('/').filter(|s| !s.is_empty()).nth(i).unwrap_or("").to_string()
                } else if let Some(n) = other.strip_prefix("labels.").or_else(|| other.strip_prefix("host.labels.")) {
                    let i: usize = n.parse().ok()?;
                    self.host.rsplit('.').nth(i).unwrap_or("").to_string()
                } else if let Some(name) = other.strip_prefix("vars.").or_else(|| other.strip_prefix("http.vars.")) {
                    self.vars.get(name).cloned().unwrap_or_default()
                } else if let Some(rest) = other.strip_prefix("re.").or_else(|| other.strip_prefix("http.regexp.")) {
                    // {re.1}, {re.name}, or Caddy's {re.<matcher>.1}; a header's
                    // or variable's groups by its name: {re.user-agent.1}
                    let (prefix, last) = rest.rsplit_once('.').unwrap_or(("", rest));
                    let groups = match self.named_re.iter().find(|(n, _)| !prefix.is_empty() && n.eq_ignore_ascii_case(prefix)) {
                        Some((_, g)) => g,
                        None => &self.re,
                    };
                    match last.parse::<usize>() {
                        Ok(i) => groups.get(i).map(|(_, v)| v.clone()).unwrap_or_default(),
                        Err(_) => groups.iter().find(|(n, _)| n.as_deref() == Some(last)).map(|(_, v)| v.clone()).unwrap_or_default(),
                    }
                } else {
                    return None;
                }
            }
        })
    }

    /// `template` with the placeholders it names filled in; unknown ones stay as written.
    pub fn expand(&self, template: &str) -> String {
        if !template.contains('{') {
            return template.to_string();
        }
        let mut out = String::with_capacity(template.len() + 16);
        let mut rest = template;
        while let Some(open) = rest.find('{') {
            out.push_str(&rest[..open]);
            let after = &rest[open + 1..];
            match after.find('}') {
                Some(close) if !after[..close].is_empty() && !after[..close].contains(['{', ' ']) => {
                    let key = &after[..close];
                    match self.lookup(key) {
                        Some(v) => out.push_str(&v),
                        None => {
                            out.push('{');
                            out.push_str(key);
                            out.push('}');
                        }
                    }
                    rest = &after[close + 1..];
                }
                _ => {
                    out.push('{');
                    rest = after;
                }
            }
        }
        out.push_str(rest);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    fn view<'a>(method: &'a Method, headers: &'a HeaderMap, query: Option<&'a str>, ip: &str) -> ReqView<'a> {
        ReqView { method, headers, query, ip: ip.parse().unwrap(), host: "app.example.com", ssl: true, server_name: "sni.example.com" }
    }

    #[test]
    fn globs_like_caddy() {
        assert!(glob("/api/*", "/api/x/y"));
        assert!(!glob("/api/*", "/api"));
        assert!(glob("*.php", "/a/b/index.php"));
        assert!(glob("/u/*/edit", "/u/42/edit"));
        assert!(!glob("/u/*/edit", "/u/42/view"));
        assert!(glob("*", ""));
        assert!(glob("/exact", "/exact"));
        assert!(!glob("/exact", "/exactly"));
        assert!(glob("*foo*", "xxfooyy"));
    }

    #[test]
    fn conditions() {
        let mut h = HeaderMap::new();
        h.insert("x-api-key", HeaderValue::from_static("abc123"));
        h.insert("user-agent", HeaderValue::from_static("curl/8.0"));
        let get = Method::GET;
        let post = Method::POST;
        let m = ProxyMatch { methods: vec!["POST".into()], ..Default::default() };
        assert!(holds(&m, "/", &view(&post, &h, None, "1.2.3.4")));
        assert!(!holds(&m, "/", &view(&get, &h, None, "1.2.3.4")));

        let m = ProxyMatch { headers: [("x-api-key".to_string(), vec!["abc*".to_string()])].into(), ..Default::default() };
        assert!(holds(&m, "/", &view(&get, &h, None, "1.2.3.4")));
        let m = ProxyMatch { headers: [("!x-api-key".to_string(), vec![])].into(), ..Default::default() };
        assert!(!holds(&m, "/", &view(&get, &h, None, "1.2.3.4")));
        let m = ProxyMatch { headers: [("authorization".to_string(), vec![])].into(), ..Default::default() };
        assert!(!holds(&m, "/", &view(&get, &h, None, "1.2.3.4")));

        let m = ProxyMatch { query: [("debug".to_string(), vec!["1".to_string()])].into(), ..Default::default() };
        assert!(holds(&m, "/", &view(&get, &h, Some("a=b&debug=1"), "1.2.3.4")));
        assert!(!holds(&m, "/", &view(&get, &h, Some("debug=0"), "1.2.3.4")));
        assert!(!holds(&m, "/", &view(&get, &h, None, "1.2.3.4")));
        let m = ProxyMatch { query: [("q".to_string(), vec!["*".to_string()])].into(), ..Default::default() };
        assert!(holds(&m, "/", &view(&get, &h, Some("q="), "1.2.3.4")));

        let m = ProxyMatch { remote_ip: vec!["10.0.0.0/8".into(), "2001:db8::/32".into()], ..Default::default() };
        assert!(holds(&m, "/", &view(&get, &h, None, "10.9.8.7")));
        assert!(holds(&m, "/", &view(&get, &h, None, "::ffff:10.1.1.1")));
        assert!(holds(&m, "/", &view(&get, &h, None, "2001:db8::1")));
        assert!(!holds(&m, "/", &view(&get, &h, None, "11.0.0.1")));

        let m = ProxyMatch { paths: vec!["/Admin/*".into()], ..Default::default() };
        assert!(holds(&m, "/admin/x", &view(&get, &h, None, "1.2.3.4")));
        assert!(holds(&m, "/%61dmin/x", &view(&get, &h, None, "1.2.3.4")));
        assert!(!holds(&m, "/public", &view(&get, &h, None, "1.2.3.4")));

        let m = ProxyMatch { path_regex: Some(r"^/u/(?P<id>\d+)$".into()), ..Default::default() };
        assert!(holds(&m, "/u/42", &view(&get, &h, None, "1.2.3.4")));
        assert!(!holds(&m, "/u/x", &view(&get, &h, None, "1.2.3.4")));

        let m = ProxyMatch { header_regex: [("user-agent".to_string(), "^curl/".to_string())].into(), ..Default::default() };
        assert!(holds(&m, "/", &view(&get, &h, None, "1.2.3.4")));

        // not: anything but the admin pages from outside the office
        let m = ProxyMatch {
            not: vec![ProxyMatch { remote_ip: vec!["10.0.0.0/8".into()], ..Default::default() }],
            paths: vec!["/admin*".into()],
            ..Default::default()
        };
        assert!(holds(&m, "/admin", &view(&get, &h, None, "1.2.3.4")));
        assert!(!holds(&m, "/admin", &view(&get, &h, None, "10.0.0.1")));
    }

    #[test]
    fn sni_vars_and_expressions() {
        let mut h = HeaderMap::new();
        h.insert("user-agent", HeaderValue::from_static("Mozilla/5.0 x"));
        let get = Method::GET;
        let v = view(&get, &h, Some("a=1"), "10.1.2.3"); // server name sni.example.com, host app.example.com
        let yes = |m: ProxyMatch| holds_with(&m, "/p/x", &v, &[("k".to_string(), "{http.request.tls.server_name}".to_string())].into());
        let vars = |k: &str, val: &str| ProxyMatch { vars: [(k.to_string(), vec![val.to_string()])].into(), ..Default::default() };
        assert!(yes(vars("{http.request.tls.server_name}", "sni.example.com")));
        assert!(!yes(vars("{http.request.tls.server_name}", "other.example.com")));
        assert!(yes(vars("k", "*.example.com")), "a rule variable, set from a placeholder");
        assert!(yes(vars("{vars.k}", "sni.example.com")));
        let ex = |e: &str| ProxyMatch { expression: Some(e.to_string()), ..Default::default() };
        assert!(yes(ex(r#"{http.request.tls.server_name} in ["a.example", "sni.example.com"]"#)));
        assert!(yes(ex(r#"host('app.example.com') && path('/p/*') && method('GET') && protocol('https')"#)));
        assert!(yes(ex(r#"header({'User-Agent': 'Mozilla/*'}) && header_regexp('ua', 'User-Agent', '^Mozilla/5') && query({'a': '1'})"#)));
        assert!(yes(ex(r#"remote_ip('10.0.0.0/8') && !client_ip('192.168.0.0/16') && vars({'k': 'sni.example.com'})"#)));
        assert!(!yes(ex(r#"{host} == 'nope' || path('/q/*')"#)));
        assert!(!yes(ex(r#"protocol('http/2')"#)), "unknown here: no");
        assert!(yes(ex(r#"{host}.endsWith('.example.com')"#)));
        assert!(yes(ex(r#"{vars.k} != ''"#)));
        assert!(yes(ex(r#"{host}.endsWith('.example.com') && {vars.k} != ''"#)));
        let rx = ProxyMatch { vars_regex: [("{http.request.tls.server_name}".to_string(), r"^(\w+)\.example".to_string())].into(), ..Default::default() };
        assert!(yes(rx.clone()));
        // groups of header_regex and vars_regex, by their name
        let mut vs = Vars::new("app.example.com", "", true, &get, "/", None, &h, "10.1.2.3".parse().unwrap());
        vs.server_name = "sni.example.com".into();
        vs.set_vars(&[("k".to_string(), "{http.request.tls.server_name}".to_string())].into());
        let mut m = rx;
        m.header_regex.insert("user-agent".into(), r"^Mozilla/(\d+)".into());
        vs.capture(&m);
        assert_eq!(vs.expand("{re.user-agent.1}|{re.http.request.tls.server_name.1}|{vars.k}|{http.vars.k}|{http.request.tls.server_name}"), "5|sni|sni.example.com|sni.example.com|sni.example.com");
    }

    #[test]
    fn placeholders() {
        let mut h = HeaderMap::new();
        h.insert("x-trace", HeaderValue::from_static("t1"));
        h.insert("cookie", HeaderValue::from_static("a=1; session=xyz"));
        let mut v = Vars::new("app.example.com", "app.example.com:8443", true, &Method::GET, "/u/42/edit", Some("x=1&y=a+b"), &h, "203.0.113.9".parse().unwrap());
        v.capture(&ProxyMatch { path_regex: Some(r"^/u/(?P<id>\d+)/(\w+)$".into()), ..Default::default() });
        assert_eq!(v.expand("https://{host}{uri}"), "https://app.example.com/u/42/edit?x=1&y=a+b");
        assert_eq!(v.expand("{http.request.host}|{hostport}|{port}|{scheme}|{method}"), "app.example.com|app.example.com:8443|8443|https|GET");
        assert_eq!(v.expand("{remote_host} {http.request.remote.host}"), "203.0.113.9 203.0.113.9");
        assert_eq!(v.expand("{path}|{query}|{dir}|{file}"), "/u/42/edit|x=1&y=a+b|/u/42/|edit");
        assert_eq!(v.expand("{query.y}|{http.request.uri.query.x}|{header.X-Trace}|{cookie.session}"), "a b|1|t1|xyz");
        assert_eq!(v.expand("{path.0}/{path.1}|{labels.0}.{labels.1}"), "u/42|com.example");
        assert_eq!(v.expand("{re.1}-{re.id}-{re.2}-{re.mymatcher.2}"), "42-42-edit-edit");
        assert_eq!(v.expand("{unknown} {not closed"), "{unknown} {not closed");
        assert_eq!(v.expand("{\"json\": true}"), "{\"json\": true}");
        let plain = Vars::new("[2001:db8::1]", "", false, &Method::GET, "/", None, &h, "::1".parse().unwrap());
        assert_eq!(plain.expand("{port}{uri}"), "80/");
    }
}
