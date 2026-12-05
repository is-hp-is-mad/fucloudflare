//! Docker service names as upstreams (`http://app:8080`), the way Caddy in a
//! compose network reaches its neighbours: off unless this node was given
//! Docker's socket (`--docker-socket`). Then a one-label host name is looked
//! up as a container (by name, then by compose service) and its address on
//! the container's network is dialled; the Host header and TLS name stay as
//! written. Names Docker does not know go to DNS as before.

use super::upstream::Target;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long an answer (found or not) is kept.
const KEEP: Duration = Duration::from_secs(10);
/// How long Docker may take to answer.
const ASK: Duration = Duration::from_secs(2);

static SOCKET: OnceLock<PathBuf> = OnceLock::new();

fn cache() -> &'static Mutex<HashMap<String, (Option<IpAddr>, Instant)>> {
    static C: OnceLock<Mutex<HashMap<String, (Option<IpAddr>, Instant)>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Look container names up through this socket (`/var/run/docker.sock`).
pub fn set_socket(path: PathBuf) {
    let _ = SOCKET.set(path);
}

pub fn enabled() -> bool {
    SOCKET.get().is_some()
}

/// A name that could be a container or compose service: one label, no IP.
fn looks_like_service(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 128
        && host != "localhost"
        && !host.contains('.')
        && host.parse::<IpAddr>().is_err()
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && host.as_bytes()[0].is_ascii_alphanumeric()
}

/// Dial the container behind `target.host`, when Docker knows it.
pub async fn resolve_target(target: &mut Target) {
    if !enabled() || !looks_like_service(&target.host) {
        return;
    }
    if let Some(ip) = lookup(&target.host).await {
        target.host = ip.to_string();
    }
}

/// The address of the running container or compose service called `name`.
pub async fn lookup(name: &str) -> Option<IpAddr> {
    let socket = SOCKET.get()?;
    if let Some((ip, at)) = cache().lock().unwrap().get(name) {
        if at.elapsed() < KEEP {
            return *ip;
        }
    }
    let found = tokio::time::timeout(ASK, ask(socket, name)).await.ok().flatten();
    let mut c = cache().lock().unwrap();
    if c.len() > 1024 {
        c.clear();
    }
    c.insert(name.to_string(), (found, Instant::now()));
    found
}

async fn ask(socket: &PathBuf, name: &str) -> Option<IpAddr> {
    if let Some(v) = get(socket, &format!("/containers/{name}/json")).await {
        if let Some(ip) = address(&v) {
            return Some(ip);
        }
    }
    let filters = format!("{{\"label\":[\"com.docker.compose.service={name}\"],\"status\":[\"running\"]}}");
    let q: String = percent_encoding::utf8_percent_encode(&filters, percent_encoding::NON_ALPHANUMERIC).to_string();
    let list = get(socket, &format!("/containers/json?filters={q}")).await?;
    let mut items: Vec<&serde_json::Value> = list.as_array()?.iter().collect();
    // the same container each time, whichever order Docker lists them in
    items.sort_by_key(|c| c.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string());
    items.into_iter().find_map(address)
}

/// The container's address: running only, IPv4 first, networks in name order.
fn address(c: &serde_json::Value) -> Option<IpAddr> {
    let running = match c.get("State") {
        Some(serde_json::Value::String(s)) => s == "running",
        Some(s) => s.get("Running").and_then(|v| v.as_bool()).unwrap_or(false),
        None => false,
    };
    if !running {
        return None;
    }
    let settings = c.get("NetworkSettings")?;
    let mut found: Vec<IpAddr> = Vec::new();
    if let Some(nets) = settings.get("Networks").and_then(|n| n.as_object()) {
        let mut names: Vec<&String> = nets.keys().collect();
        names.sort();
        for n in names {
            for key in ["IPAddress", "GlobalIPv6Address"] {
                if let Some(ip) = nets[n].get(key).and_then(|v| v.as_str()).and_then(|s| s.parse::<IpAddr>().ok()) {
                    found.push(ip);
                }
            }
        }
    }
    for key in ["IPAddress", "GlobalIPv6Address"] {
        if let Some(ip) = settings.get(key).and_then(|v| v.as_str()).and_then(|s| s.parse::<IpAddr>().ok()) {
            found.push(ip);
        }
    }
    found.iter().find(|ip| ip.is_ipv4()).or(found.first()).copied()
}

async fn get(socket: &PathBuf, path: &str) -> Option<serde_json::Value> {
    let stream = tokio::net::UnixStream::connect(socket).await.ok()?;
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.ok()?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::get(path).header("host", "docker").body(Empty::<Bytes>::new()).ok()?;
    let resp = send.send_request(req).await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.into_body().collect().await.ok()?.to_bytes();
    if body.len() > 4 << 20 {
        return None;
    }
    serde_json::from_slice(&body).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::Response;

    #[test]
    fn only_one_label_names_are_asked_about() {
        assert!(looks_like_service("app"));
        assert!(looks_like_service("my_app-2"));
        assert!(!looks_like_service("localhost"));
        assert!(!looks_like_service("app.example.com"));
        assert!(!looks_like_service("127.0.0.1"));
        assert!(!looks_like_service("::1"));
        assert!(!looks_like_service("-x"));
        assert!(!looks_like_service(""));
    }

    #[test]
    fn address_prefers_running_ipv4() {
        let c = serde_json::json!({
            "State": {"Running": true},
            "NetworkSettings": {"Networks": {
                "b_net": {"IPAddress": "172.19.0.5"},
                "a_net": {"IPAddress": "", "GlobalIPv6Address": "fd00::5"}
            }}
        });
        assert_eq!(address(&c), Some("172.19.0.5".parse().unwrap()));
        let stopped = serde_json::json!({"State": {"Running": false}, "NetworkSettings": {"IPAddress": "172.17.0.2"}});
        assert_eq!(address(&stopped), None);
        let listed = serde_json::json!({"State": "running", "NetworkSettings": {"Networks": {"x": {"IPAddress": "10.1.2.3"}}}});
        assert_eq!(address(&listed), Some("10.1.2.3".parse().unwrap()));
    }

    /// A fake Docker answering on a unix socket: `web` by name, `api` only as a compose service.
    #[tokio::test]
    async fn looks_containers_and_services_up_over_the_socket() {
        let dir = std::env::temp_dir().join(format!("fucf-docker-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async move {
                        let pq = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
                        let (status, body) = if pq == "/containers/web/json" {
                            (200, r#"{"State":{"Running":true},"NetworkSettings":{"Networks":{"app_default":{"IPAddress":"172.20.0.7"}}}}"#.to_string())
                        } else if pq.starts_with("/containers/json?filters=") && pq.contains("service%3Dapi") {
                            (200, r#"[{"Id":"b","State":"running","NetworkSettings":{"Networks":{"n":{"IPAddress":"172.20.0.9"}}}},{"Id":"a","State":"running","NetworkSettings":{"Networks":{"n":{"IPAddress":"172.20.0.8"}}}}]"#.to_string())
                        } else if pq.starts_with("/containers/json") {
                            (200, "[]".to_string())
                        } else {
                            (404, r#"{"message":"No such container"}"#.to_string())
                        };
                        let mut r = Response::new(http_body_util::Full::new(Bytes::from(body)));
                        *r.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
                        Ok::<_, std::convert::Infallible>(r)
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                });
            }
        });
        let path = sock.clone();
        assert_eq!(ask(&path, "web").await, Some("172.20.0.7".parse().unwrap()));
        assert_eq!(ask(&path, "api").await, Some("172.20.0.8".parse().unwrap()));
        assert_eq!(ask(&path, "nothing").await, None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
