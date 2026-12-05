//! What Caddy's request matchers and placeholders do for `LocalProxyRule`s:
//! conditions on the method, headers, query, visitor address and path
//! patterns ([`holds`]), and `{host}`, `{uri}`, `{remote_host}`... in the
//! values a rule sets ([`Vars::expand`]).

use crate::items::{parse_net, ProxyMatch};
use hyper::header::HeaderMap;
use hyper::Method;
use regex::Regex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

/// What of a request the conditions look at (besides host and path).
pub struct ReqView<'a> {
    pub method: &'a Method,
    pub headers: &'a HeaderMap,
    pub query: Option<&'a str>,
    pub ip: IpAddr,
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
    m.not.iter().all(|inner| !holds(inner, path, req))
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

    /// Fill in the `path_regex` groups.
    pub fn capture(&mut self, m: &ProxyMatch) {
        let Some(re) = m.path_regex.as_deref().and_then(regex) else { return };
        let decoded = decoded_path(&self.orig_path);
        if let Some(caps) = re.captures(&decoded) {
            let names: Vec<Option<&str>> = re.capture_names().collect();
            self.re = caps
                .iter()
                .enumerate()
                .map(|(i, g)| (names.get(i).copied().flatten().map(str::to_string), g.map_or(String::new(), |g| g.as_str().to_string())))
                .collect();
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
                other => match other.strip_prefix("uri.query.") {
                    Some(q) => format!("query.{q}"),
                    None => other.to_string(),
                },
            },
            None => key.to_string(),
        };
        let key = key.as_str();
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
            "remote" | "remote_host" | "client_ip" | "http.vars.client_ip" => self.ip.map(|ip| ip.to_string()).unwrap_or_default(),
            "remote_port" => String::new(),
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
                } else if let Some(rest) = other.strip_prefix("re.").or_else(|| other.strip_prefix("http.regexp.")) {
                    // {re.1}, {re.name}, or Caddy's {re.<matcher>.1}
                    let last = rest.rsplit('.').next().unwrap_or(rest);
                    match last.parse::<usize>() {
                        Ok(i) => self.re.get(i).map(|(_, v)| v.clone()).unwrap_or_default(),
                        Err(_) => self.re.iter().find(|(n, _)| n.as_deref() == Some(last)).map(|(_, v)| v.clone()).unwrap_or_default(),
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
        ReqView { method, headers, query, ip: ip.parse().unwrap() }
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
