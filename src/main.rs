mod acme;
mod alerts;
mod api;
mod auth;
mod autoupdate;
mod backup;
mod bcrypt;
mod caddyimport;
mod celexpr;
mod catalogue;
mod custom_hostnames;
mod deployment;
mod detect;
mod dkim;
mod dns;
mod edge;
mod expr;
#[cfg(test)]
mod fuzz;
#[cfg(test)]
mod perf;
mod fleet;
mod fleetkey;
mod fleetview;
mod withheld;
mod geo;
mod geo_cn;
mod geo_zx;
mod gfw;
#[cfg(unix)]
mod handoff;
#[cfg(not(unix))]
#[path = "handoff_plain.rs"]
mod handoff;
mod items;
mod limits;
mod lists;
mod log;
mod mail;
mod mail_addresses;
mod mail_out;
mod mcp;
mod mcp_auth;
mod memlimit;
mod node;
mod oauth;
mod origin_ca;
mod panel_live;
mod perpeer;
mod release;
mod reports;
mod rtt;
mod rulesets;
mod spectrum;
mod spf;
mod store;
mod site_acme;
mod sync;
mod tenancy;
mod tokens;
mod tunnel;
mod vulnpatch;
mod workers;
mod zonecheck;

use anyhow::Context;
use clap::Parser;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// jemalloc on Linux: with many threads glibc's malloc keeps freed memory
/// in its arenas, and a node's working set swings by a hundred MB and more.
#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// What jemalloc starts with (it reads this symbol before the first
/// allocation; `_RJEM_MALLOC_CONF` in the environment still overrides it):
/// a background thread purges, so memory freed while the node is idle goes
/// back to the OS too, and freed pages are returned after about five
/// seconds: with one second, the pages a sync answer (every few seconds)
/// had just freed were handed back and faulted in again each time, which
/// on a small node cost more CPU than the answer itself.
#[cfg(target_os = "linux")]
#[export_name = "_rjem_malloc_conf"]
static JEMALLOC_CONF: &u8 = &JEMALLOC_OPTIONS[0];
#[cfg(target_os = "linux")]
const JEMALLOC_OPTIONS: &[u8] = b"background_thread:true,dirty_decay_ms:5000,muzzy_decay_ms:0\0";

/// fucloudflare: a self-hosted Cloudflare-style edge platform.
#[derive(Parser)]
#[command(name = "fucf", version)]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,

    /// Public key that releases must be signed with (see release-keygen).
    /// With it, this node takes the releases its fleet rolls out, and goes
    /// back to what it ran before when one does not work. Without it, the
    /// binary is only ever replaced by hand.
    #[arg(long, env = "FUCF_RELEASE_KEY")]
    release_key: Option<String>,

    /// Address for the authoritative DNS server (UDP + TCP).
    #[arg(long, env = "FUCF_DNS_LISTEN", value_delimiter = ',', default_value = "0.0.0.0:53")]
    dns_listen: Vec<SocketAddr>,

    /// MaxMind GeoLite2-Country database; enables steering visitors to the
    /// edge node assigned to their continent.
    #[arg(long, env = "FUCF_GEOIP_DB")]
    geoip_db: Option<PathBuf>,

    /// MaxMind GeoLite2-ASN database; enables steering rules by network operator.
    #[arg(long, env = "FUCF_GEOIP_ASN_DB")]
    geoip_asn_db: Option<PathBuf>,

    /// ip2region databases (`ip2region_v4.xdb`, `ip2region_v6.xdb`): the
    /// provinces of mainland China, which GeoLite2 mostly lacks, for steering
    /// rules by province. Default: those files next to --geoip-db, if present.
    #[arg(long, env = "FUCF_GEOIP_CN_DB", value_delimiter = ',')]
    geoip_cn_db: Vec<PathBuf>,

    /// Agree to the licence of the "ZX IP地址数据库" (https://ip.zxinc.org/:
    /// free, for non-commercial use only) and use it for the provinces of
    /// mainland China's IPv6 addresses, most of which ip2region puts in
    /// Beijing. The node then downloads it into <data-dir>/geoip-zx and
    /// looks for a newer one every week. Off: nothing is downloaded or used.
    #[arg(long, env = "FUCF_GEOIP_ZX_ACCEPT_LICENSE", default_value_t = false, action = clap::ArgAction::Set)]
    geoip_zx_accept_license: bool,

    /// Domain whose every sub-name resolves to the edge (e.g. cdn.example.com,
    /// delegated to this server). Zones in "partial" mode CNAME their hosts to it.
    #[arg(long, env = "FUCF_CNAME_BASE")]
    cname_base: Option<String>,

    /// Publish the management panel and API on the edge under this host name.
    #[arg(long, env = "FUCF_PANEL_HOST")]
    panel_host: Option<String>,

    /// Serve the panel host from every node (it may then resolve to any of
    /// them, like a proxied site): this node forwards its requests to the
    /// node that runs the panel, at this address (`ip[:port]`, port 443 by
    /// default), over HTTPS under the panel host name (certificate checked).
    /// Peers reached under the panel host name are synced with there
    /// directly, whatever the name resolves to.
    #[arg(long, env = "FUCF_PANEL_ORIGIN")]
    panel_origin: Option<String>,

    /// Node role in the fleet: `peer` (read/write control plane + bidirectional
    /// sync + persistent state) or `accelerate` (read-only ephemeral data plane
    /// with zero persistent control-plane files and suppressed public NS).
    #[arg(long, env = "FUCF_ROLE", value_enum, default_value_t = sync::NodeRole::Peer)]
    role: sync::NodeRole,

    /// Comma-separated peer hosts (`host` reached over HTTPS, or `http(s)://host:port`)
    /// to sync configuration, accounts, and telemetry with.
    #[arg(long, env = "FUCF_PEERS", value_delimiter = ',')]
    peers: Vec<String>,

    /// Deprecated compatibility flag; use `--peers` and `--role` instead.
    #[arg(long, env = "FUCF_PRIMARY", hide = true)]
    primary: Option<String>,

    /// Name of this node in the fleet. Defaults to the configured edge node
    /// that owns one of the `--edge-ip` addresses.
    #[arg(long, env = "FUCF_NODE_NAME")]
    node_name: Option<String>,

    /// ACME directory of the certificate authority that issues the managed
    /// certificates (certificate packs); "off" disables them. Using a CA
    /// means agreeing to its terms of service.
    #[arg(long, env = "FUCF_ACME_DIRECTORY", default_value = acme::LETS_ENCRYPT)]
    acme_directory: String,

    /// E-mail address given to the certificate authority (expiry warnings).
    #[arg(long, env = "FUCF_ACME_EMAIL")]
    acme_email: Option<String>,

    /// Address for the management API. Keep it on loopback or behind TLS.
    #[arg(long, env = "FUCF_API_LISTEN", default_value = "127.0.0.1:8787")]
    api_listen: SocketAddr,

    /// Directory holding persistent state.
    #[arg(long, env = "FUCF_DATA_DIR", default_value = "data")]
    data_dir: PathBuf,

    /// API bearer token. If unset, one is generated and stored in <data-dir>/api_token.
    #[arg(long, env = "FUCF_API_TOKEN", hide_env_values = true)]
    api_token: Option<String>,

    /// Address for the edge HTTP listener (CDN / WAF); "off" disables it.
    #[arg(long, env = "FUCF_HTTP_LISTEN", default_value = "0.0.0.0:80")]
    http_listen: String,

    /// Address for the edge HTTPS listener; "off" disables it.
    #[arg(long, env = "FUCF_HTTPS_LISTEN", default_value = "0.0.0.0:443")]
    https_listen: String,

    /// The port the other nodes of the fleet take HTTPS on, for tunnel
    /// relays and presence, NODE records and accelerate nodes. Default: 443
    /// when the HTTPS listener is on a loopback address (behind HAProxy or
    /// the like, which holds the public 443), else the listener's port.
    #[arg(long, env = "FUCF_FLEET_HTTPS_PORT")]
    fleet_https_port: Option<u16>,

    /// UDP address for HTTP/3 (QUIC). Defaults to the HTTPS address; "off" disables it.
    #[arg(long, env = "FUCF_HTTP3_LISTEN")]
    http3_listen: Option<String>,

    /// Optional local UDP fallback address for non-CDN QUIC/UDP traffic sharing
    /// `--http3-listen` (e.g. Hysteria 2 on `127.0.0.1:14443`). When set, fucf
    /// decrypts QUIC Initial SNI on UDP 443 and handles all hosted zones with
    /// native multi-domain HTTP/3 while forwarding everything else here.
    #[arg(long, env = "FUCF_QUIC_FALLBACK")]
    quic_fallback: Option<SocketAddr>,

    /// Comma-separated SNI names (exact or `*.domain`) that are always routed
    /// to `--quic-fallback` even if they fall inside a hosted zone (e.g. a
    /// Hysteria 2 SNI that overlaps a zone).
    #[arg(long, env = "FUCF_QUIC_FALLBACK_SNI", value_delimiter = ',')]
    quic_fallback_sni: Vec<String>,

    /// Plain HTTP listener for an HTTP/3 front: another QUIC server that
    /// owns UDP 443 on this node (Hysteria 2 with a "proxy" masquerade, say)
    /// and passes ordinary HTTP/3 visitors on to this address, naming them
    /// in X-Forwarded-For. Whoever can connect is believed: keep it on loopback.
    #[arg(long, env = "FUCF_H3_FRONT_LISTEN")]
    h3_front_listen: Option<SocketAddr>,

    /// Certificate (PEM) that the HTTP/3 front presents to visitors. HTTP/3
    /// is advertised only for the host names it covers.
    #[arg(long, env = "FUCF_H3_FRONT_CERT")]
    h3_front_cert: Option<PathBuf>,

    /// Directories with certificates other tools issue and renew (acme.sh,
    /// certbot, Caddy's storage, hand-made `name.crt` + `name.key`): served for
    /// the names they cover when the configuration has none of its own.
    /// Looked at again every minute.
    #[arg(long = "tls-cert-dir", env = "FUCF_TLS_CERT_DIR", value_delimiter = ',')]
    tls_cert_dir: Vec<PathBuf>,

    /// The server name assumed when a TLS client sends none (clients that
    /// connect by IP address), e.g. this node's public address.
    #[arg(long = "tls-default-sni", env = "FUCF_TLS_DEFAULT_SNI")]
    tls_default_sni: Option<String>,

    /// Directories proxy rules with a `file_root` may serve files from (and
    /// everything below them). Without any, no files are served at all: the
    /// rules are shared by the whole fleet, what a node exposes is its own call.
    #[arg(long = "file-root-allow", env = "FUCF_FILE_ROOT_ALLOW", value_delimiter = ',')]
    file_root_allow: Vec<PathBuf>,

    /// Directory for the access logs of proxy rules that ask for one
    /// (`access_log`): `<name>.log`, one JSON line per request. Without it
    /// those rules log nothing.
    #[arg(long = "proxy-log-dir", env = "FUCF_PROXY_LOG_DIR")]
    proxy_log_dir: Option<PathBuf>,

    /// Docker's API socket (e.g. `/var/run/docker.sock`). With it, a proxy
    /// upstream whose host is one label (`http://app:8080`) is looked up as a
    /// running container or compose service first, as Caddy in the same
    /// compose network would reach it. Off without it.
    #[arg(long = "docker-socket", env = "FUCF_DOCKER_SOCKET")]
    docker_socket: Option<PathBuf>,

    /// Hand TLS connections for these server names, still encrypted, to
    /// another server, as HAProxy's SNI split in front of Caddy did:
    /// `NAME=HOST:PORT[;proxy=v1|v2][;port=N]`, NAME a host name,
    /// `*.domain` or `nosni` (clients that name no server). `proxy` sends a
    /// PROXY protocol header first; `port` keeps the entry to the listener
    /// on that local port. Every other connection is the edge's as before.
    #[arg(long = "tls-passthrough", env = "FUCF_TLS_PASSTHROUGH", value_delimiter = ',')]
    tls_passthrough: Vec<String>,

    /// UDP port of the HTTP/3 front, as visitors see it.
    #[arg(long, env = "FUCF_H3_FRONT_PORT", default_value_t = 443)]
    h3_front_port: u16,

    /// TTL in seconds of the DNS answers that point at the edge (at most 300
    /// for proxied records). A node that goes down or over its traffic
    /// allowance keeps getting visitors for this long.
    #[arg(long, env = "FUCF_EDGE_TTL", default_value_t = 300)]
    edge_ttl: u32,

    /// Answers per second the DNS server sends over UDP to one network (/24,
    /// /56) for one name; beyond it half go out truncated (ask again over
    /// TCP) and the rest is dropped. 0: no limit.
    #[arg(long, env = "FUCF_DNS_RRL", default_value_t = 100)]
    dns_rrl: u32,

    /// Write the addresses the automatic firewall bans (by rules that block)
    /// to this file as an nftables script (sets `banned4`, `banned6` and, for
    /// the IPv6 /64 networks, `banned6net` of the table `inet fucf`), for the
    /// host to load and drop them in the kernel. The bans of the L3/4
    /// protection go there too (plus `banned4net`, and `udpbanned*` for
    /// those from UDP alone).
    #[arg(long, env = "FUCF_BAN_EXPORT")]
    ban_export: Option<PathBuf>,

    /// L3/4 protection (see edge::ddos): sources (IPv4 address, IPv6 /64)
    /// and prefixes (/24, /48) that flood this node are refused for a while
    /// and written to --ban-export. On unless set to false.
    #[arg(long, env = "FUCF_DDOS", default_value_t = true, action = clap::ArgAction::Set)]
    ddos: bool,

    /// New TCP connections per second one source may open (over 10 s); 0: not counted.
    #[arg(long, env = "FUCF_DDOS_CONNECTIONS", default_value_t = edge::ddos::Config::default().connections_per_sec)]
    ddos_connections: u32,

    /// Half-open connections (TLS handshakes that fail or time out, connections
    /// silent until given up on) one source may have per 10 s; 0: not counted.
    #[arg(long, env = "FUCF_DDOS_HALF_OPEN", default_value_t = edge::ddos::Config::default().half_open)]
    ddos_half_open: u32,

    /// UDP datagrams per second one source may send to HTTP/3 and Spectrum UDP
    /// (over 10 s); 0: not counted. Bans from UDP keep the source off UDP only.
    #[arg(long, env = "FUCF_DDOS_DATAGRAMS", default_value_t = edge::ddos::Config::default().datagrams_per_sec)]
    ddos_datagrams: u32,

    /// Invalid QUIC Initial packets one source may send per 10 s; 0: not counted.
    #[arg(long, env = "FUCF_DDOS_QUIC_INVALID", default_value_t = edge::ddos::Config::default().quic_invalid)]
    ddos_quic_invalid: u32,

    /// A prefix (IPv4 /24, IPv6 /48) may do this many times what one source
    /// may; 0: prefixes are not counted.
    #[arg(long, env = "FUCF_DDOS_PREFIX_FACTOR", default_value_t = edge::ddos::Config::default().prefix_factor)]
    ddos_prefix_factor: u32,

    /// Seconds the first ban of a source lasts; each further one lasts twice as long.
    #[arg(long, env = "FUCF_DDOS_BAN", default_value_t = edge::ddos::Config::default().ban_secs)]
    ddos_ban: u64,

    /// Seconds no ban lasts longer than (and after which a source is forgotten).
    #[arg(long, env = "FUCF_DDOS_BAN_MAX", default_value_t = edge::ddos::Config::default().ban_max_secs)]
    ddos_ban_max: u64,

    /// Never banned by the L3/4 protection, besides the fleet's own nodes:
    /// addresses, CIDR networks and IP lists (`$name`, read anew when the list changes).
    #[arg(long = "ddos-allow", env = "FUCF_DDOS_ALLOW", value_delimiter = ',')]
    ddos_allow: Vec<String>,

    /// Authenticated origin pulls: a certificate (PEM) this node presents to
    /// origins that ask for a client certificate, so they can take requests
    /// from this fleet alone. Needs --origin-client-key.
    #[arg(long, env = "FUCF_ORIGIN_CLIENT_CERT", requires = "origin_client_key")]
    origin_client_cert: Option<PathBuf>,

    /// The private key (PEM) of --origin-client-cert.
    #[arg(long, env = "FUCF_ORIGIN_CLIENT_KEY", requires = "origin_client_cert")]
    origin_client_key: Option<PathBuf>,

    /// Visitors' client certificates (mTLS): the CA certificates (PEM) they
    /// are checked against. The HTTPS and HTTP/3 listeners then ask every
    /// visitor for one; zones with the setting `mtls: on` refuse the
    /// visitors without a valid one. Unset: no certificate is asked for.
    #[arg(long, env = "FUCF_MTLS_CA")]
    mtls_ca: Option<PathBuf>,

    /// Let Workers' Hyperdrive configs reach databases at loopback and
    /// private addresses (10/8, 192.168/16, fc00::/7, ...) from this node;
    /// without it they are refused, so a config cannot be turned against
    /// this node's own network. Link-local and metadata addresses stay refused.
    #[arg(long, env = "FUCF_HYPERDRIVE_PRIVATE_ORIGINS")]
    hyperdrive_private_origins: bool,

    /// Days this node keeps the points its Workers write to Analytics
    /// Engine (1 to 3650; Cloudflare keeps them 90 days).
    #[arg(long, env = "FUCF_ANALYTICS_ENGINE_RETENTION_DAYS", default_value_t = workers::analytics_engine::DEFAULT_RETENTION_DAYS)]
    analytics_engine_retention_days: u32,

    /// The most this node's Analytics Engine file may hold, in MiB; past
    /// it the oldest points are deleted first. Accelerate nodes keep none.
    #[arg(long, env = "FUCF_ANALYTICS_ENGINE_MAX_MB", default_value_t = workers::analytics_engine::DEFAULT_MAX_MB)]
    analytics_engine_max_mb: u64,

    /// SMTP listener for inbound e-mail routing (e.g. `0.0.0.0:25`). Off unless set.
    #[arg(long, env = "FUCF_SMTP_LISTEN")]
    smtp_listen: Option<SocketAddr>,

    /// Where forwarded mail is handed instead of each destination's exchangers:
    /// `smtp://[user[:pass]@]host[:port]` (submission, STARTTLS when offered) or `smtps://` (implicit TLS).
    #[arg(long, env = "FUCF_MAIL_RELAY", hide_env_values = true)]
    mail_relay: Option<String>,

    /// The names MX records point at on this node; the first is how the server greets.
    #[arg(long = "mail-host", env = "FUCF_MAIL_HOSTS", value_delimiter = ',')]
    mail_hosts: Vec<String>,

    /// Optional webroot directory for external ACME HTTP-01 challenges
    /// (`<dir>/.well-known/acme-challenge/<token>`), letting fucf serve port 80
    /// without Caddy/nginx.
    #[arg(long, env = "FUCF_ACME_WEBROOT")]
    acme_webroot: Option<PathBuf>,

    /// Write all hosted zone names (plus panel host and CNAME base) to this file
    /// whenever the domain list changes, one domain per line (for HAProxy `-m dom -f`).
    #[arg(long, env = "FUCF_EXPORT_DOMAINS")]
    export_domains: Option<PathBuf>,

    /// Optional local streaming backend for `/cdn-cgi/fucf-warp` (e.g. Xray xhttp:
    /// `h2c://127.0.0.1:10002/ray`, `https://127.0.0.1:10002/ray`, or `h2c://127.0.0.1:2443/`).
    #[arg(long, env = "FUCF_WARP_UPSTREAM")]
    warp_upstream: Option<String>,

    /// Native reverse-proxy HTTP/1.1 + h2c listener(s) (`<ip:port[=tag]>`),
    /// e.g. `127.0.0.1:3443` replacing Caddy behind HAProxy.
    #[arg(long = "proxy-listen", env = "FUCF_PROXY_LISTEN", value_delimiter = ',')]
    proxy_listen: Vec<String>,

    /// Native reverse-proxy HTTPS (TLS + HTTP/2 + HTTP/1.1) listener(s) (`<ip:port>`).
    #[arg(long = "proxy-tls-listen", env = "FUCF_PROXY_TLS_LISTEN", value_delimiter = ',')]
    proxy_tls_listen: Vec<String>,

    /// Native reverse-proxy HTTP/3 (QUIC) listener(s) (`<ip:port>`).
    #[arg(long = "proxy-h3-listen", env = "FUCF_PROXY_H3_LISTEN", value_delimiter = ',')]
    proxy_h3_listen: Vec<String>,

    /// Expect a PROXY protocol v1 header on every edge TCP connection. Only
    /// for listeners that are reachable solely through a trusted TCP proxy.
    #[arg(long, env = "FUCF_PROXY_PROTOCOL")]
    proxy_protocol: bool,

    /// Local IP that Spectrum (TCP/UDP proxy) listeners bind to.
    #[arg(long, env = "FUCF_SPECTRUM_BIND", default_value = "0.0.0.0")]
    spectrum_bind: IpAddr,

    /// On how many nodes a change must be (this one included) before it
    /// is answered: a peer's word that it saved it (config, accounts, KV,
    /// D1), so that losing this node for good loses nothing answered.
    /// 1: answered at once, as before.
    #[arg(long, env = "FUCF_WRITE_COPIES", default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=8))]
    write_copies: u8,

    /// How long a change waits for those copies (milliseconds), after
    /// which it is answered anyway and pushed once a peer answers (unless
    /// --write-strict).
    #[arg(long, env = "FUCF_WRITE_WAIT_MS", default_value_t = 5000)]
    write_wait_ms: u64,

    /// Answer a change that no other node took in time with an error (503)
    /// instead (it stays made here, and is still pushed later).
    #[arg(long, env = "FUCF_WRITE_STRICT")]
    write_strict: bool,

    /// Minutes after which the leader gives a KV namespace or D1 database
    /// whose primary node has not been heard of another primary (0: never;
    /// a primary can still be moved by hand, PUT .../d1/database/{id}/primary).
    #[arg(long, env = "FUCF_FAILOVER_AFTER_MINS", default_value_t = 10)]
    failover_after_mins: u64,

    /// Edge cache size in MiB (its memory tier). Never more than a quarter
    /// of the process's memory limit (cgroup v2 `memory.high`, else
    /// `memory.max`), when it has one.
    #[arg(long, env = "FUCF_CACHE_MB", default_value_t = 512)]
    cache_mb: usize,

    /// Size of the edge cache's disk tier in MiB (0: memory only). It keeps
    /// what does not fit in memory, and what was cached before a restart.
    /// Unset: a tenth of the free space where it is kept, between 150 MiB
    /// and 1 GiB.
    #[arg(long, env = "FUCF_CACHE_DISK_MB")]
    cache_disk_mb: Option<usize>,

    /// Directory of the disk tier (default: `<data dir>/cache`).
    #[arg(long, env = "FUCF_CACHE_DISK_DIR")]
    cache_disk_dir: Option<PathBuf>,

    /// Directory of Cache Reserve, a third tier below the disk tier that
    /// keeps what it lets go of zones with `cache_reserve` on (may be on
    /// another disk; a directory of its own, not the disk tier's: `.c`,
    /// `.k` and `.tmp` files there that are not cache files are deleted).
    /// Unset: no reserve.
    #[arg(long, env = "FUCF_CACHE_RESERVE_DIR")]
    cache_reserve_dir: Option<PathBuf>,

    /// Total size of Cache Reserve in MiB.
    #[arg(long, env = "FUCF_CACHE_RESERVE_MB", default_value_t = 10240)]
    cache_reserve_mb: u64,

    /// Largest object Cache Reserve keeps, in MiB.
    #[arg(long, env = "FUCF_CACHE_RESERVE_MAX_OBJECT_MB", default_value_t = 32)]
    cache_reserve_max_object_mb: u64,

    /// Days an object stays in Cache Reserve without being used.
    #[arg(long, env = "FUCF_CACHE_RESERVE_DAYS", default_value_t = edge::reserve::RETENTION_DAYS)]
    cache_reserve_days: u64,

    /// Host names of this deployment's nameservers, assigned to new zones.
    #[arg(long = "ns", env = "FUCF_NS", value_delimiter = ',', default_value = "ns1.fucf.local,ns2.fucf.local")]
    name_servers: Vec<String>,

    /// Root servers to ask (`address:port`) when a zone's delegation is looked
    /// up, in place of the internet's: for a network with a DNS root of its own.
    /// Every server below them is then asked on the port of the first.
    #[arg(long, env = "FUCF_DNS_ROOTS", value_delimiter = ',')]
    dns_roots: Vec<SocketAddr>,

    /// Score visitors' addresses by public block lists (FireHOL, Tor exits,
    /// VPNs, data centres; fetched every 12 hours) for the security levels
    /// and `fcf.threat_score` in rules.
    #[arg(long, env = "FUCF_IP_REPUTATION", default_value_t = true, action = clap::ArgAction::Set)]
    ip_reputation: bool,

    /// Leaked password checks: a file of SHA-1 hashes of leaked passwords,
    /// one per line in hex (whole, as in the Pwned Passwords files, or
    /// their first 16 digits; see edge::credcheck), for the rule field
    /// `cf.waf.credential_check.password_leaked`. At most 1 GiB and 10
    /// million entries; looked at again every minute.
    #[arg(long, env = "FUCF_LEAKED_PASSWORDS")]
    leaked_passwords: Option<PathBuf>,

    /// Where this node keeps its backups (default: `<data dir>/backups`).
    #[arg(long, env = "FUCF_BACKUP_DIR")]
    backup_dir: Option<PathBuf>,

    /// Hours between backups (0: none).
    #[arg(long, env = "FUCF_BACKUP_EVERY_HOURS", default_value_t = 6)]
    backup_every_hours: u64,

    /// How many backups are kept.
    #[arg(long, env = "FUCF_BACKUP_KEEP", default_value_t = 28)]
    backup_keep: usize,

    /// Merge this backup in at start (what is newer here stays): bringing
    /// a fleet back from a backup.
    #[arg(long, env = "FUCF_RESTORE_FROM")]
    restore_from: Option<PathBuf>,

    /// Public IPs of the edge proxy nodes; proxied records resolve to these
    /// instead of their origin. Without any, proxied records resolve to the origin.
    #[arg(long = "edge-ip", env = "FUCF_EDGE_IPS", value_delimiter = ',')]
    edge_ips: Vec<IpAddr>,

    /// Add this node to the fleet when no node record matches it (by
    /// --node-name, --edge-ip or the public address it detects), and fill
    /// in the empty colo of its own record. Only with --peers, and never as
    /// the first node of a fleet; a node it adds stays out of DNS answers
    /// until the health probes have seen it up.
    #[arg(long, env = "FUCF_AUTO_REGISTER", default_value_t = true, action = clap::ArgAction::Set)]
    auto_register: bool,
}

/// Tools that go with the server.
#[derive(clap::Subcommand)]
enum Command {
    /// Print the credential of the accelerate node NODE: what it is started
    /// with as `--api-token` instead of the fleet's token. Run where the
    /// token is: it is read as the server reads it (`--api-token`,
    /// FUCF_API_TOKEN, or <data-dir>/api_token). The credential lets that
    /// node sync as NODE and nothing else, and cannot be turned into the
    /// token (see the fleet's security settings to revoke it).
    AccelerateKey {
        /// The node's name in the fleet.
        #[arg(long)]
        node: String,
    },
    /// Create a key pair for signing releases. Prints the private key (keep
    /// it where releases are built) and the public key (for every node).
    ReleaseKeygen,
    /// Print the public key that belongs to the private key in KEY_FILE.
    ReleasePubkey { key_file: PathBuf },
    /// Sign BINARY with the private key in KEY_FILE. Prints its digest and
    /// the signature: what the release API of the primary asks for.
    ReleaseSign { key_file: PathBuf, binary: PathBuf },
    /// Fetch URL over HTTP/3 and print the response: is HTTP/3 really
    /// served there, by whom, and under which certificate name?
    H3Get {
        url: String,
        /// Connect to this address (IP or IP:port) instead of resolving the host name.
        #[arg(long)]
        connect: Option<String>,
        /// Accept any certificate.
        #[arg(long)]
        insecure: bool,
    },
    /// Bridge an MCP client that speaks stdio to a panel's MCP endpoint:
    /// JSON-RPC lines from stdin are POSTed to URL, the answers written to
    /// stdout. The API token is read from FUCF_MCP_TOKEN (never a flag, so it
    /// stays out of process lists).
    Mcp {
        /// The MCP endpoint, such as https://panel.example.com/client/v4/mcp.
        #[arg(long)]
        url: String,
        /// Ask the panel for a grant first: open the address printed, sign
        /// in again and allow it; the grant is kept for later runs.
        #[arg(long)]
        login: bool,
    },
    /// Turn a Caddyfile into proxy rules: prints them as a JSON array (what
    /// POST /client/v4/proxy/rules takes, one by one, or the panel's import),
    /// and on stderr what could not be carried over. `{$VAR}` is read from
    /// this environment; `import <file>` relative to the Caddyfile.
    CaddyImport {
        caddyfile: PathBuf,
        /// Only for these nodes (repeat; none: every node).
        #[arg(long)]
        node: Vec<String>,
        /// The first rule's priority; the rest follow one by one.
        #[arg(long, default_value_t = 100)]
        priority: i32,
    },
    /// Print the bcrypt hash of a password read from stdin (for basic_auth;
    /// what `caddy hash-password` gives).
    HashPassword {
        /// Work factor, 4 to 16.
        #[arg(long, default_value_t = 10)]
        cost: u32,
    },
    /// A tunnel client: reach services of this network through the edge.
    Tunnel {
        #[command(subcommand)]
        action: TunnelCommand,
    },
}

/// `fucf tunnel ...`.
#[derive(clap::Subcommand)]
enum TunnelCommand {
    /// Connect to the edge and answer its requests until stopped. Nothing
    /// of a node runs (no store, DNS or listeners).
    Run {
        /// The tunnel's token, as the panel or the API showed it.
        #[arg(long, env = "FUCF_TUNNEL_TOKEN", hide_env_values = true)]
        token: String,
        /// The service (`http://host:port` or `https://host:port`) that takes
        /// every request no ingress rule of the edge takes.
        #[arg(long)]
        url: Option<String>,
        /// Connect to these edge addresses (`ip`, `ip:port`, `[ip6]:port`)
        /// instead of the token's host name and the nodes the edge names.
        #[arg(long, value_delimiter = ',')]
        edge: Vec<String>,
        /// How many connections to keep, each to another node (1 to 8).
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=8))]
        edge_connections: u8,
        /// The port of edge addresses that name none.
        #[arg(long, default_value_t = 443)]
        edge_port: u16,
        /// Where the client keeps the nodes it learned and the releases it
        /// took (default: systemd's `$STATE_DIRECTORY`, from `StateDirectory=`).
        #[arg(long, env = "FUCF_TUNNEL_STATE_DIR")]
        state_dir: Option<std::path::PathBuf>,
        /// Take the releases the fleet runs (`on`, the default; needs a state
        /// directory and `FUCF_RELEASE_KEY`), or never (`off`). The panel can
        /// also turn it off per tunnel.
        #[arg(long, env = "FUCF_TUNNEL_AUTO_UPDATE", default_value = "on", value_parser = ["on", "off"])]
        auto_update: String,
    },
}

/// `fucf tunnel run`.
async fn tunnel_run(release_key: Option<&str>, action: &TunnelCommand) -> anyhow::Result<()> {
    let TunnelCommand::Run { token, url, edge, edge_connections, edge_port, state_dir, auto_update } = action;
    let token = tunnel::Token::decode(token).context("--token: not a tunnel token (copy it again from the panel, or rotate it)")?;
    // systemd's StateDirectory= (the first, if several)
    let state_dir = state_dir.clone().or_else(|| std::env::var("STATE_DIRECTORY").ok().and_then(|d| d.split(':').next().filter(|d| !d.is_empty()).map(std::path::PathBuf::from)));
    if let Some(dir) = &state_dir {
        if let Err(e) = std::fs::create_dir_all(dir) {
            tracing::warn!("the state directory {} cannot be made: {e}", dir.display());
        }
    }
    let key = release_key.map(str::trim).filter(|k| !k.is_empty());
    let updater: Result<Arc<release::Updater>, &'static str> = match (auto_update.as_str(), key, &state_dir) {
        ("off", ..) => Err("turned off with --auto-update off"),
        (_, None, _) => Err("no release key (FUCF_RELEASE_KEY)"),
        (_, _, None) => Err("no state directory (--state-dir, or StateDirectory= in the systemd unit)"),
        (_, Some(key), Some(dir)) => {
            let mut updater = release::Updater::new(dir, Some(key.to_string()));
            updater.set_trial(tunnel::update::TRIAL);
            let updater = Arc::new(updater);
            // a release taken before is what runs: this binary turns into it
            if let Some(note) = updater.launch() {
                tracing::warn!("{note}");
            }
            updater.watchdog();
            Ok(updater)
        }
    };
    tracing::info!(tunnel = %token.tunnel, host = %token.host, "tunnel client starting");
    let mut opts = tunnel::client::Options::new(token);
    opts.url = url.clone();
    opts.edges = edge.clone();
    opts.connections = usize::from(*edge_connections);
    opts.port = *edge_port;
    opts.state_dir = state_dir;
    if let Ok(updater) = &updater {
        // a release on trial stays only once a connection got its configuration
        let configured = opts.configured.clone();
        tokio::spawn(updater.clone().settle(move || async move {
            if configured.load(std::sync::atomic::Ordering::Relaxed) {
                Ok(())
            } else {
                Err("no connection got its configuration from the edge".to_string())
            }
        }));
    }
    opts.updater = updater;
    tunnel::client::run(opts).await
}

/// One request over HTTP/3, the way a browser would make it.
async fn h3_get(url: &str, connect: Option<&str>, insecure: bool) -> anyhow::Result<()> {
    use bytes::Buf;
    let uri: hyper::Uri = url.parse().with_context(|| format!("'{url}' is not a URL"))?;
    anyhow::ensure!(uri.scheme_str() == Some("https"), "HTTP/3 needs an https:// URL");
    let host = uri.host().context("the URL names no host")?.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = uri.port_u16().unwrap_or(443);
    let addr: SocketAddr = match connect {
        Some(to) => match to.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, port),
            Err(_) => to.parse().with_context(|| format!("--connect: '{to}' is not an address"))?,
        },
        None => tokio::net::lookup_host((host.as_str(), port)).await?.next().with_context(|| format!("{host} does not resolve"))?,
    };
    let mut tls = (*edge::tls::client_config(!insecure)?).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let bind: SocketAddr = if addr.is_ipv4() {
        if addr.ip().is_loopback() { "127.0.0.1:0" } else { "0.0.0.0:0" }.parse()?
    } else {
        if addr.ip().is_loopback() { "[::1]:0" } else { "[::]:0" }.parse()?
    };
    let mut endpoint = quinn::Endpoint::client(bind)?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls)?)));
    let started = std::time::Instant::now();
    let exchange = async {
        let conn = endpoint.connect(addr, &host)?.await.context("QUIC handshake")?;
        let handshake = started.elapsed();
        let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
        tokio::spawn(async move {
            std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let request = hyper::Request::builder().uri(url).header("user-agent", concat!("fucf-h3-get/", env!("CARGO_PKG_VERSION"))).body(())?;
        let mut stream = sender.send_request(request).await?;
        stream.finish().await?;
        let response = stream.recv_response().await?;
        let mut body = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await? {
            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        anyhow::Ok((handshake, response, body))
    };
    let (handshake, response, body) = tokio::time::timeout(Duration::from_secs(20), exchange).await.map_err(|_| anyhow::anyhow!("no HTTP/3 answer from {addr} within 20 s"))??;
    println!("{:?} {} from {addr} (handshake {} ms, total {} ms)", response.version(), response.status(), handshake.as_millis(), started.elapsed().as_millis());
    for (name, value) in response.headers() {
        println!("{name}: {}", String::from_utf8_lossy(value.as_bytes()));
    }
    println!("\n{}", String::from_utf8_lossy(&body[..body.len().min(4096)]));
    Ok(())
}

fn run_command(command: &Command) -> anyhow::Result<()> {
    let read_key = |path: &PathBuf| std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()));
    match command {
        Command::ReleaseKeygen => {
            let (private, public) = release::keygen().map_err(anyhow::Error::msg)?;
            println!("private={private}\npublic={public}");
        }
        Command::ReleasePubkey { key_file } => {
            println!("{}", release::public_key(&read_key(key_file)?).map_err(anyhow::Error::msg)?);
        }
        Command::ReleaseSign { key_file, binary } => {
            let bytes = std::fs::read(binary).with_context(|| format!("reading {}", binary.display()))?;
            let sha256 = release::sha256_hex(&bytes);
            let key = read_key(key_file)?;
            let signature = release::sign(&key, &sha256).map_err(anyhow::Error::msg)?;
            let legacy = release::sign_legacy(&key, &sha256).map_err(anyhow::Error::msg)?;
            println!("sha256={sha256}\nsignature={signature}\nlegacy_signature={legacy}");
        }
        Command::CaddyImport { caddyfile, node, priority } => {
            let text = std::fs::read_to_string(caddyfile).with_context(|| format!("reading {}", caddyfile.display()))?;
            let opts = caddyimport::Options {
                nodes: node.clone(),
                priority: *priority,
                base_dir: Some(caddyfile.parent().map(|p| p.to_path_buf()).unwrap_or_default()),
                env: true,
            };
            let out = caddyimport::import(&text, &opts).map_err(anyhow::Error::msg)?;
            for w in &out.warnings {
                eprintln!("warning: {w}");
            }
            for r in &out.rules {
                let mut rule: items::LocalProxyRule = serde_json::from_value(r.clone()).context("a converted rule")?;
                if let Err(e) = rule.validate() {
                    eprintln!("warning: rule '{}' will be refused: {}", rule.name, match e { store::StoreError::Invalid(m) => m, other => format!("{other:?}") });
                }
            }
            println!("{}", serde_json::to_string_pretty(&out.rules)?);
            eprintln!("{} rule(s)", out.rules.len());
        }
        Command::HashPassword { cost } => {
            anyhow::ensure!((4..=16).contains(cost), "cost must be 4 to 16");
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            let password = line.trim_end_matches(['\r', '\n']);
            anyhow::ensure!(!password.is_empty(), "no password on stdin");
            println!("{}", bcrypt::hash(password.as_bytes(), *cost).map_err(anyhow::Error::msg)?);
        }
        Command::H3Get { .. } | Command::Mcp { .. } | Command::Tunnel { .. } | Command::AccelerateKey { .. } => unreachable!("handled by main"),
    }
    Ok(())
}

/// `fucf accelerate-key --node NODE`: the fleet's token as the server
/// reads it (never a new one), and the credential made from it.
fn accelerate_key(args: &Args, node: &str) -> anyhow::Result<()> {
    let token = match args.api_token.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => t.to_string(),
        None => {
            let path = args.data_dir.join("api_token");
            let t = std::fs::read_to_string(&path).with_context(|| format!("no --api-token and cannot read {}", path.display()))?;
            t.trim().to_string()
        }
    };
    anyhow::ensure!(!token.is_empty(), "the fleet's token is empty");
    println!("{}", fleetkey::issue(&token, node).map_err(anyhow::Error::msg)?);
    Ok(())
}

fn load_token(args: &Args, accel: bool) -> anyhow::Result<String> {
    if let Some(t) = args.api_token.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        return Ok(t.to_string());
    }
    if accel {
        // Accelerate nodes keep zero control-plane files on disk unless explicitly given a token.
        return Ok(format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple()));
    }
    let path = args.data_dir.join("api_token");
    if let Ok(t) = std::fs::read_to_string(&path) {
        if !t.trim().is_empty() {
            return Ok(t.trim().to_string());
        }
    }
    let token = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    auth::write_private(&path, token.as_bytes()).with_context(|| format!("writing {}", path.display()))?;
    tracing::info!("generated a new API token, stored in {}", path.display());
    Ok(token)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    fleet::mark_start();
    let mut args = Args::parse();
    // stdout is the MCP client's: nothing may be logged to it
    if let Some(Command::Mcp { url, login }) = &args.command {
        if *login {
            return mcp::login(url).await;
        }
        return mcp::bridge(url).await;
    }
    let _log_guard = log::init_stdout();
    match &args.command {
        Some(Command::H3Get { url, connect, insecure }) => return h3_get(url, connect.as_deref(), *insecure).await,
        Some(Command::Tunnel { action }) => return tunnel_run(args.release_key.as_deref(), action).await,
        Some(Command::AccelerateKey { node }) => return accelerate_key(&args, node),
        Some(command) => return run_command(command),
        None => {}
    }

    tracing::info!("memory: allocator {}", memlimit::allocator());
    let role = args.role;
    let accel = role.is_accelerate();
    if !accel || args.release_key.is_some() {
        std::fs::create_dir_all(&args.data_dir).context("creating data dir")?;
    }
    // If a release was rolled out to this node, this binary is only its
    // launcher: it becomes that release here and now.
    let updater = Arc::new(release::Updater::new(&args.data_dir, args.release_key.clone()));
    if let Some(note) = updater.launch() {
        tracing::warn!("{note}");
    }
    // a release on trial that hangs during start-up goes back too
    updater.watchdog_after(release::STARTUP_WATCHDOG);
    let name_servers = args
        .name_servers
        .iter()
        .map(|n| dns::wire::normalize_name(n).map_err(|e| anyhow::anyhow!("--ns: {e}")))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let cname_base = match &args.cname_base {
        Some(b) => Some(dns::wire::normalize_name(b).map_err(|e| anyhow::anyhow!("--cname-base: {e}"))?),
        None => None,
    };
    let panel_host = args.panel_host.as_ref().map(|h| h.trim().to_ascii_lowercase());
    // names the node itself answers for: never decoys, whatever zone they fall in
    store::reserve_names([cname_base.clone(), panel_host.clone()].into_iter().flatten().collect());
    let store = if accel {
        Arc::new(store::Store::open_ephemeral(name_servers.clone()))
    } else {
        Arc::new(store::Store::open(&args.data_dir.join("state.json"), name_servers.clone())?)
    };
    let token = load_token(&args, accel)?;
    // the fleet's token, or an accelerate node's credential (crate::fleetkey)
    let secrets = fleetkey::Secrets::new(&token);
    if let Some(node) = secrets.accelerate_as.clone() {
        anyhow::ensure!(accel, "--api-token is the accelerate credential of node {node}: start this node with --role accelerate, or give it the fleet's token");
        match args.node_name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
            Some(n) if !n.eq_ignore_ascii_case(&node) => anyhow::bail!("--node-name {n}, but --api-token is the accelerate credential of node {node}"),
            _ => args.node_name = Some(node.clone()),
        }
        tracing::info!("accelerate node {node}: started with its credential, not the fleet's token");
    }
    let mut peer_specs = args.peers.clone();
    if let Some(primary) = &args.primary {
        tracing::warn!("--primary is deprecated; use --peers <url,...> and --role <peer|accelerate>");
        let p = primary.trim();
        if !p.is_empty() && !peer_specs.iter().any(|x| x.trim() == p) {
            peer_specs.push(p.to_string());
        }
    }
    let peer_targets: Vec<edge::upstream::Target> = peer_specs
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(sync::peer_target)
        .collect::<anyhow::Result<Vec<_>>>()?;
    let panel_origin = match (&panel_host, args.panel_origin.as_deref().map(str::trim).filter(|o| !o.is_empty())) {
        (Some(host), Some(origin)) => Some(edge::panel_origin(origin, host)?),
        (None, Some(_)) => anyhow::bail!("--panel-origin needs --panel-host"),
        _ => None,
    };
    // a peer known by the panel's name is where the panel runs: go there directly;
    // a peer named by its address is that node itself, spoken to under the panel's name
    // (its certificate) and answering sync itself (see edge, SYNC_DIRECT)
    let peer_targets: Vec<edge::upstream::Target> = peer_targets
        .into_iter()
        .map(|mut t| {
            if let Some(origin) = panel_origin.as_ref().filter(|_| panel_host.as_deref() == Some(t.host.as_str())) {
                (t.host, t.port) = (origin.host.clone(), origin.port);
            } else if let (Ok(_), Some(host)) = (t.host.parse::<IpAddr>(), panel_host.as_ref()) {
                (t.sni, t.host_header) = (host.clone(), host.clone());
            }
            t
        })
        // not with itself
        .filter(|t| !t.host.parse::<IpAddr>().is_ok_and(|ip| args.edge_ips.contains(&ip)) || panel_host.as_deref().is_some_and(|h| t.sni != *h))
        .collect();

    // a node told neither its name nor its addresses finds its record by the addresses it can detect
    if args.edge_ips.is_empty() && args.node_name.is_none() {
        detect::early_addresses(detect::cloud::METADATA_ADDR).await;
    }
    let fleet_self = fleet::self_name(&store, &args.edge_ips, args.node_name.as_deref());
    let sync_node_id = sync::resolve_sync_node_id(if accel { None } else { Some(args.data_dir.as_path()) }, &fleet_self);
    store.set_sync_node_id(sync_node_id.clone());

    let accounts = if accel {
        Arc::new(auth::Accounts::open_ephemeral(panel_host.clone()))
    } else {
        Arc::new(auth::Accounts::open(args.data_dir.join("accounts.json"), panel_host.clone()))
    };
    accounts.set_sync_identity(store.clock(), sync_node_id.clone());
    match &secrets.token {
        Some(token) => accounts.set_api_token_secret(token),
        // nothing of the accounts reaches a node with a credential: a secret of its own
        None => accounts.set_api_token_secret(&format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple())),
    }
    if !accel {
        accounts.spawn_writer();
    }

    let cache = {
        let configured = args.cache_mb * 1024 * 1024;
        let limit = memlimit::own_limit();
        let memory = memlimit::cache_bytes(configured, limit);
        match limit {
            Some(limit) => tracing::info!(
                "edge cache: {} MiB in memory (configured {} MiB, memory limit {} MiB)",
                memory >> 20,
                args.cache_mb,
                limit >> 20
            ),
            None => tracing::info!("edge cache: {} MiB in memory (configured; no memory limit found)", memory >> 20),
        }
        // what the compressed copies of cached bodies may take goes with it
        edge::compress::set_memo_budget(memory / 2);
        let dir = args.cache_disk_dir.clone().unwrap_or_else(|| args.data_dir.join("cache"));
        let disk = match args.cache_disk_mb {
            Some(mb) => mb * 1024 * 1024,
            None => {
                let disk = default_disk_tier(&dir);
                tracing::info!("edge cache: disk tier of {} MiB (a tenth of the free space in {})", disk >> 20, dir.display());
                disk
            }
        };
        let disk_dir = dir.clone();
        let tiered = if disk > 0 {
            match tokio::task::spawn_blocking(move || edge::cache::Cache::with_disk(memory, dir, disk)).await? {
                Ok(c) => Some(c),
                Err(e) => {
                    tracing::warn!("edge cache: no disk tier ({e}); memory only");
                    None
                }
            }
        } else {
            None
        };
        let cache = tiered.unwrap_or_else(|| edge::cache::Cache::new(memory));
        if let Some(dir) = args.cache_reserve_dir.clone() {
            open_reserve(&cache, &args, dir, disk_dir).await?;
        }
        Arc::new(cache)
    };
    // Challenge clearances are derived from the edge secret: the nodes of a
    // fleet share it, so they accept each other's, and restarts do not void
    // them. Full nodes also take those made from the token itself (before the upgrade).
    let waf = {
        let (secret, former) = secrets.clearance(&store.fleet_security());
        Arc::new(edge::waf::Waf::with_secret(&secret).also_taking(former.as_deref()))
    };
    // TLS session tickets are this node's own (random keys, in memory only)
    edge::tls::share_tickets();
    if let (Some(cert), Some(key)) = (&args.origin_client_cert, &args.origin_client_key) {
        let read = |p: &PathBuf| std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()));
        edge::tls::present_to_origins(&read(cert)?, &read(key)?).map_err(|e| anyhow::anyhow!("--origin-client-cert: {e}"))?;
    }
    if let Some(ca) = &args.mtls_ca {
        let pem = std::fs::read_to_string(ca).with_context(|| format!("reading {}", ca.display()))?;
        edge::tls::verify_visitors(&pem).map_err(|e| anyhow::anyhow!("--mtls-ca: {e}"))?;
    }
    let telemetry = if accel {
        waf.set_outbox_only();
        let t = Arc::new(Telemetry {
            store: store.clone(),
            stats: Arc::new(edge::stats::Stats::new_ephemeral_reporting()),
            waf: waf.clone(),
            stats_path: args.data_dir.join("analytics.json"),
            events_path: args.data_dir.join("events.json"),
            reports: Default::default(),
            reports_path: args.data_dir.join("reports.json"),
            access_log: Default::default(),
            limits: Arc::new(limits::Limits::open_accelerate(&args.data_dir)),
            page_shield: Default::default(),
            page_shield_path: args.data_dir.join("page-shield.json"),
            web_analytics: Default::default(),
            web_analytics_path: args.data_dir.join("web-analytics.json"),
        });
        // the count of traffic is the one thing it keeps: written down
        // before an update takes over the process too
        let limits = t.limits.clone();
        updater.on_exec(move || limits.save());
        t
    } else {
        let t = Arc::new(Telemetry {
            store: store.clone(),
            stats: Arc::new(edge::stats::Stats::load(&args.data_dir.join("analytics.json"))),
            waf: waf.clone(),
            stats_path: args.data_dir.join("analytics.json"),
            events_path: args.data_dir.join("events.json"),
            reports: Default::default(),
            reports_path: args.data_dir.join("reports.json"),
            access_log: Default::default(),
            limits: Arc::new(limits::Limits::load(&args.data_dir.join("usage.json"))),
            page_shield: Arc::new(edge::pageshield::PageShield::load(&args.data_dir.join("page-shield.json"))),
            page_shield_path: args.data_dir.join("page-shield.json"),
            web_analytics: Arc::new(edge::webanalytics::WebAnalytics::load(&args.data_dir.join("web-analytics.json"))),
            web_analytics_path: args.data_dir.join("web-analytics.json"),
        });
        waf.load(&t.events_path);
        waf.load_scrape(&t.scrape_path());
        let (t_exec, reopen) = (t.clone(), waf.reopen.clone());
        updater.on_exec(move || {
            t_exec.save();
            reopen.save();
        });
        t
    };
    if !accel {
        // the WebSockets that may come back, after a restart too (edge::reopen)
        waf.reopen.keep_in(args.data_dir.join("websockets.json"));
        tokio::spawn(waf.reopen.clone().keep_saving());
    }
    let node_limits = telemetry.limits.clone();
    node_limits.refresh(&store, &args.edge_ips, args.node_name.as_deref());
    tokio::spawn(node_limits.clone().run(store.clone(), args.edge_ips.clone(), args.node_name.clone()));
    let gfw = Arc::new(gfw::GfwMonitor::default());
    let mut edge = edge::Edge::new(store.clone(), cache.clone(), waf.clone(), args.edge_ips.clone())?;
    edge.accelerate.store(accel, std::sync::atomic::Ordering::Relaxed);
    let kv_store = if accel {
        workers::kv::KvStore::open_ephemeral(store.clock(), sync_node_id.clone())
    } else {
        workers::kv::KvStore::open(args.data_dir.join("kv"), store.clock(), sync_node_id.clone())?
    };
    let d1_store = if accel {
        workers::db::D1Store::open_ephemeral(store.clock(), sync_node_id.clone())
    } else {
        workers::db::D1Store::open(args.data_dir.join("d1"), store.clock(), sync_node_id.clone())?
    };
    let replicated: Vec<Arc<dyn sync::SyncProvider>> = vec![store.clone(), accounts.clone(), kv_store.clone(), d1_store.clone()];
    if let Some(path) = &args.restore_from {
        let bundle = backup::read(&std::fs::read(path).with_context(|| format!("reading {}", path.display()))?).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        let changed = backup::restore(&bundle, &replicated, &store.clock()).map_err(|e| anyhow::anyhow!("restoring {}: {e}", path.display()))?;
        tracing::warn!("restored {} (taken {} on {}): changed {:?}", path.display(), bundle.created, bundle.node, changed);
        if !accel {
            accounts.flush_blocking();
        }
    }
    if args.backup_every_hours > 0 {
        let dir = args.backup_dir.clone().unwrap_or_else(|| args.data_dir.join("backups"));
        let every = std::time::Duration::from_secs(args.backup_every_hours * 3600);
        backup::spawn(dir, every, args.backup_keep, replicated.clone(), fleet::self_name(&store, &args.edge_ips, args.node_name.as_deref()));
    }
    // a user's KV and D1 are held to the account's quotas (crate::workers::quota)
    let limits_of = store.clone();
    kv_store.set_limits(move || limits_of.worker_limits());
    let limits_of = store.clone();
    d1_store.set_limits(move || limits_of.worker_limits());
    let _ = edge.kv.set(kv_store.clone());
    {
        let kv = kv_store.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(workers::kv::SWEEP_EVERY);
            loop {
                tick.tick().await;
                let kv = kv.clone();
                if let Ok(n) = tokio::task::spawn_blocking(move || kv.sweep_expired()).await {
                    if n > 0 {
                        tracing::info!("kv: dropped {n} keys that expired over an hour ago");
                    }
                }
            }
        });
    }
    let _ = edge.d1.set(d1_store.clone());
    edge.hyperdrive.set_allow_private(args.hyperdrive_private_origins);
    // accelerate nodes keep nothing on disk: their Workers' points are dropped (and counted)
    if !accel {
        edge.analytics_engine
            .enable(&args.data_dir.join("analytics-engine.sqlite"), args.analytics_engine_retention_days, args.analytics_engine_max_mb)
            .map_err(|e| anyhow::anyhow!("opening Analytics Engine: {e}"))?;
        edge.analytics_engine.clone().spawn();
    }
    edge.stats = telemetry.stats.clone();
    if !accel {
        edge.access_log.lock().unwrap().load(&telemetry.access_log_path());
        let _ = telemetry.access_log.set(edge.access_log.clone());
    }
    edge.page_shield = telemetry.page_shield.clone();
    edge.web_analytics = telemetry.web_analytics.clone();
    edge.limits = node_limits.clone();
    // what this node sends other nodes over connections it opens counts as its traffic too (crate::limits)
    {
        let (limits, nodes) = (node_limits.clone(), store.clone());
        edge.upstream.meter_fleet(Arc::new(move |ip| limits.is_other_node(ip, &nodes.snapshot().nodes)), node_limits.clone());
    }
    edge.gfw = gfw.clone();
    let _ = edge.node_name.set(fleet::self_name(&store, &args.edge_ips, args.node_name.as_deref()));
    if let Some(base) = &cname_base {
        // what the over-limit notice shows is loaded from here: a name that
        // only resolves to nodes with allowance left
        let _ = edge.assets_host.set(format!("{}.{base}", limits::ASSET_LABEL));
    }
    if let Some(root) = &args.acme_webroot {
        let _ = edge.acme_webroot.set(root.clone());
    }
    if let Some(url) = &args.warp_upstream {
        let up = edge::warp::WarpUpstream::parse(url).map_err(anyhow::Error::msg)?;
        let _ = edge.warp_upstream.set(up);
    }
    // what other tools issued, plus what this node obtains for its own sites
    let site_certs = args.data_dir.join("certs");
    let site_acme_on = args.acme_directory != "off" && std::fs::create_dir_all(&site_certs).is_ok();
    let mut dirs: Vec<PathBuf> = args.tls_cert_dir.iter().filter(|d| !d.as_os_str().is_empty()).cloned().collect();
    if site_acme_on {
        dirs.push(site_certs.clone());
    }
    if !dirs.is_empty() {
        let certs = tokio::task::spawn_blocking(move || edge::certdir::DiskCerts::new(dirs)).await?;
        tokio::spawn(certs.clone().watch());
        edge::tls::set_disk_certs(certs);
    }
    edge::files::set_allowed_roots(args.file_root_allow.iter().filter(|d| !d.as_os_str().is_empty()).cloned().collect());
    if let Some(dir) = args.proxy_log_dir.as_ref().filter(|d| !d.as_os_str().is_empty()) {
        if let Err(e) = edge::accesslog::start(dir.clone()) {
            tracing::warn!("proxy access logs in {}: {e}", dir.display());
        }
    }
    edge::passthrough::configure(edge::passthrough::parse(&args.tls_passthrough).map_err(anyhow::Error::msg)?);
    if let Some(sock) = args.docker_socket.as_ref().filter(|d| !d.as_os_str().is_empty()) {
        edge::docker::set_socket(sock.clone());
    }
    if let Some(name) = &args.tls_default_sni {
        edge::tls::set_default_sni(name);
    }
    if let Some(path) = args.export_domains.clone() {
        let extra: Vec<String> = [panel_host.clone(), cname_base.clone()].into_iter().flatten().collect();
        // proxy rules scoped to other nodes are none of this node's business
        let me = fleet::self_name(&store, &args.edge_ips, args.node_name.as_deref());
        let initial = {
            let (p, s, e, n) = (path.clone(), store.clone(), extra.clone(), me.clone());
            tokio::task::spawn_blocking(move || export_domains_file(&p, &s, &e, &n, None)).await.ok().flatten()
        };
        let store_bg = store.clone();
        tokio::spawn(async move {
            let mut changes = store_bg.subscribe();
            let mut last = initial;
            while changes.changed().await.is_ok() {
                // changes come in bursts: write once after the last of them
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                changes.borrow_and_update();
                let (p, s, e, n, prev) = (path.clone(), store_bg.clone(), extra.clone(), me.clone(), last.clone());
                if let Ok(next) = tokio::task::spawn_blocking(move || export_domains_file(&p, &s, &e, &n, prev.as_deref())).await {
                    last = next;
                }
            }
        });
    }
    // L3/4 protection: set before the first listener counts anything
    let ddos_allow = args.ddos_allow.iter().map(|a| a.trim()).filter(|a| !a.is_empty()).map(edge::ddos::parse_allow).collect::<Result<Vec<_>, _>>().map_err(|e| anyhow::anyhow!("--ddos-allow: {e}"))?;
    let ddos_set = edge::ddos::configure(edge::ddos::Config {
        enabled: args.ddos,
        connections_per_sec: args.ddos_connections,
        half_open: args.ddos_half_open,
        datagrams_per_sec: args.ddos_datagrams,
        quic_invalid: args.ddos_quic_invalid,
        prefix_factor: args.ddos_prefix_factor,
        ban_secs: args.ddos_ban,
        ban_max_secs: args.ddos_ban_max,
    });
    if !ddos_set {
        tracing::warn!("the L3/4 protection counted before it was configured: it keeps its default thresholds");
    }
    edge::ddos::spawn_refresh(store.clone(), args.edge_ips.clone(), ddos_allow);
    let edge = Arc::new(edge);
    // every node, whatever its role, pushes the requests it answered to the zones' log jobs
    edge::reqlog::spawn_push(edge.clone());
    tokio::spawn(edge.clone().refresh_stale());
    let mut edge_listeners = Vec::new();
    // Bound here (a port that is taken stops the start), served further down, once
    // everything a request is answered with is in place: what comes meanwhile waits in
    // the sockets' queues (see handoff). Served from the start, what other nodes relayed
    // in the first second was not known for theirs and ended as a loop (508), and
    // visitors had no country yet.
    let mut serving: Vec<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>> = Vec::new();
    for (what, addr, tls) in [("HTTP", &args.http_listen, false), ("HTTPS", &args.https_listen, true)] {
        if addr == "off" {
            continue;
        }
        let listener = handoff::tcp(addr.as_str())
            .await
            .with_context(|| format!("cannot bind edge {what} listener on {addr}"))?;
        tracing::info!("edge {what} listening on {}", listener.local_addr()?);
        edge_listeners.push(listener.local_addr()?);
        let tls_pair = if tls {
            let (cfg, resolver) = edge::tls::server_config_with_resolver(store.clone())?;
            tokio::spawn(resolver.clone().watch());
            Some((cfg, Some(resolver)))
        } else {
            None
        };
        if tls_pair.is_some() && args.http3_listen.as_deref() != Some("off") {
            // HTTP/3 shares the HTTPS port number (over UDP) unless told otherwise.
            let addr = match &args.http3_listen {
                Some(a) => a.parse().with_context(|| format!("invalid --http3-listen address '{a}'"))?,
                None => listener.local_addr()?,
            };
            let quic = match args.quic_fallback {
                Some(fb) => {
                    let fb_snis: Vec<String> = args
                        .quic_fallback_sni
                        .iter()
                        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                    let ep = edge::quic_mux::bind(addr, fb, store.clone(), panel_host.clone(), cname_base.clone(), fb_snis)
                        .await
                        .with_context(|| format!("cannot bind QUIC SNI mux on udp {addr} (fallback {fb})"))?;
                    tracing::info!("edge HTTP/3 QUIC SNI mux listening on {addr} (udp, fallback -> {fb})");
                    ep
                }
                None => {
                    let ep = edge::h3::endpoint(addr, store.clone())
                        .with_context(|| format!("cannot bind HTTP/3 (QUIC) listener on udp {addr}"))?;
                    tracing::info!("edge HTTP/3 listening on {addr} (udp)");
                    ep
                }
            };
            let alt = format!("h3=\":{}\"; ma=86400", addr.port());
            let _ = edge.alt_svc.set(alt.parse()?);
            serving.push(Box::pin(edge::h3::serve(quic, edge.clone())));
        }
        serving.push(Box::pin(edge::serve_with_resolver(listener, edge.clone(), tls_pair, args.proxy_protocol)));
    }
    for spec in &args.proxy_listen {
        let spec = spec.trim();
        if spec.is_empty() || spec == "off" {
            continue;
        }
        let (addr_str, tag) = spec.split_once('=').map(|(a, t)| (a.trim(), Some(t.trim()))).unwrap_or((spec, None));
        let listener = handoff::tcp(addr_str)
            .await
            .with_context(|| format!("cannot bind --proxy-listen on {addr_str}"))?;
        let local = listener.local_addr()?;
        match tag {
            Some(t) if !t.is_empty() => tracing::info!("native reverse proxy listening on {local} (tag={t})"),
            _ => tracing::info!("native reverse proxy listening on {local}"),
        }
        edge_listeners.push(local);
        serving.push(Box::pin(edge::serve_proxy_with_resolver(listener, edge.clone(), None, args.proxy_protocol)));
    }
    for spec in &args.proxy_tls_listen {
        let spec = spec.trim();
        if spec.is_empty() || spec == "off" {
            continue;
        }
        let addr_str = spec.split_once('=').map(|(a, _)| a.trim()).unwrap_or(spec);
        let listener = handoff::tcp(addr_str)
            .await
            .with_context(|| format!("cannot bind --proxy-tls-listen on {addr_str}"))?;
        let local = listener.local_addr()?;
        tracing::info!("native reverse proxy (TLS) listening on {local}");
        edge_listeners.push(local);
        let (cfg, resolver) = edge::tls::server_config_with_resolver(store.clone())?;
        tokio::spawn(resolver.clone().watch());
        serving.push(Box::pin(edge::serve_proxy_with_resolver(
            listener,
            edge.clone(),
            Some((cfg, Some(resolver))),
            args.proxy_protocol,
        )));
    }
    for spec in &args.proxy_h3_listen {
        let spec = spec.trim();
        if spec.is_empty() || spec == "off" {
            continue;
        }
        let addr_str = spec.split_once('=').map(|(a, _)| a.trim()).unwrap_or(spec);
        let addr: SocketAddr = addr_str
            .parse()
            .with_context(|| format!("invalid --proxy-h3-listen address '{addr_str}'"))?;
        let quic = edge::h3::endpoint(addr, store.clone())
            .with_context(|| format!("cannot bind --proxy-h3-listen on {addr}"))?;
        let local = quic.local_addr()?;
        tracing::info!("native reverse proxy (HTTP/3) listening on udp://{local}");
        serving.push(Box::pin(edge::h3::serve_with_proxy(quic, edge.clone(), true)));
    }
    let front = match args.h3_front_listen {
        Some(addr) => {
            let listener = handoff::tcp(&addr.to_string()).await.with_context(|| format!("cannot bind the HTTP/3 front's listener on {addr}"))?;
            if !addr.ip().is_loopback() {
                tracing::warn!("the HTTP/3 front's listener on {addr} believes whoever connects about the visitor's address: it belongs on loopback");
            }
            tracing::info!("HTTP/3 front (udp {}) hands its visitors to http://{}", args.h3_front_port, listener.local_addr()?);
            edge_listeners.push(listener.local_addr()?);
            let front = Arc::new(edge::front::Front::new(args.h3_front_port, args.h3_front_cert.clone()));
            let _ = edge.front.set(front.clone());
            tokio::spawn(front.clone().watch(edge.clone()));
            serving.push(Box::pin(edge::front::serve_with_limit(listener, edge.clone(), 4096)));
            Some(front)
        }
        None => None,
    };
    let geo = Arc::new(geo::Geo::open(args.geoip_db.as_deref(), args.geoip_asn_db.as_deref())?.with_cn(&args.geoip_cn_db, args.geoip_db.as_deref())?);
    let _ = edge.geo.set(geo.clone());
    if args.geoip_zx_accept_license {
        tokio::spawn(geo_zx::run(geo.clone(), edge.clone(), args.data_dir.join("geoip-zx")));
    }
    if args.ip_reputation {
        // threat scores of visitors' addresses (see edge::reputation)
        let rep = Arc::new(edge::reputation::Reputation::new(Some(args.data_dir.join("reputation"))));
        let _ = edge.reputation.set(rep.clone());
        rep.spawn_refresh(edge.clone());
    }
    if let Some(path) = args.leaked_passwords.clone() {
        // a file that cannot be used stops the process rather than leave a check that finds nothing
        let shown = path.display().to_string();
        let table = tokio::task::spawn_blocking(move || edge::credcheck::LeakedPasswords::open(&path))
            .await?
            .map_err(|e| anyhow::anyhow!("--leaked-passwords {shown}: {e}"))?;
        tracing::info!("leaked password table {shown}: {} entries", table.entries());
        let _ = edge.leaked_passwords.set(table.clone());
        tokio::spawn(table.watch());
    }
    tokio::spawn(gfw::run(gfw.clone(), geo.clone(), node_limits.clone(), args.edge_ips.clone()));
    let health = Arc::new(geo::Health::default());
    edge.tunnels.set_health(health.clone());
    // Probing with a name of ours gets the check through an SNI-routing proxy.
    tokio::spawn(geo::health_checker(store.clone(), health.clone(), cname_base.clone()));
    let flat = Arc::new(dns::resolver::Flattener::default());
    tokio::spawn(flat.clone().run(store.clone()));
    let resolver = Arc::new(dns::resolver::Resolver {
        flat,
        limits: node_limits.clone(),
        store: store.clone(),
        edge_v4: args.edge_ips.iter().filter_map(|ip| if let IpAddr::V4(a) = ip { Some(*a) } else { None }).collect(),
        edge_v6: args.edge_ips.iter().filter_map(|ip| if let IpAddr::V6(a) = ip { Some(*a) } else { None }).collect(),
        geo: geo.clone(),
        health: health.clone(),
        cname_base: cname_base.clone(),
        name_servers: name_servers.clone(),
        h3_port: edge.alt_svc.get().and_then(|v| v.to_str().ok()?.split('"').nth(1)?.trim_start_matches(':').parse().ok()),
        h3_front: front,
        edge_ttl: args.edge_ttl.max(1),
        accelerate: accel,
        rtt: edge.rtt.clone(),
    });

    dns::rrl::configure(args.dns_rrl);
    let mut dns_listeners = Vec::new();
    for addr in &args.dns_listen {
        if accel && !addr.ip().is_loopback() {
            tracing::info!("accelerate mode: skipping public DNS listener on {addr}");
            continue;
        }
        let here = dns::server::here(*addr);
        let (udp, tcp) = match dns::server::bind(*addr).await {
            Ok(both) => both,
            Err(e) if !here => {
                tracing::warn!("{e:#}; it is tried again until this machine has the address");
                tokio::spawn(dns::server::serve_when_here(*addr, resolver.clone()));
                continue;
            }
            Err(e) => return Err(e),
        };
        tracing::info!("DNS listening on {} (udp+tcp)", udp.local_addr()?);
        if here {
            dns_listeners.push(udp.local_addr()?);
        } else {
            // handed over by the process before: kept (going back to that one needs it), but
            // nobody can ask it, a release's self-test included
            tracing::warn!("this machine no longer has the address {addr}: nothing reaches DNS there");
        }
        tokio::spawn(dns::server::serve_udp(udp, resolver.clone()));
        tokio::spawn(dns::server::serve_tcp(tcp, resolver.clone()));
    }

    tokio::spawn(spectrum::run(store.clone(), args.spectrum_bind));
    // an accelerate node started with its credential is not sent the zones' DKIM keys (crate::withheld)
    let smtp_listen = match args.smtp_listen {
        Some(addr) if secrets.token.is_none() => {
            tracing::warn!("--smtp-listen {addr}: not on an accelerate node started with its credential (it holds no DKIM keys); run mail on a full node");
            None
        }
        other => other,
    };
    // how mail leaves this node (crate::mail_out): on every full node, so
    // that any of them can send the fleet's mail when marked to, or hand it
    // to the nodes that are; an accelerate node sends none
    let mail_hosts = args
        .mail_hosts
        .iter()
        .map(|h| dns::wire::normalize_name(h).map_err(|e| anyhow::anyhow!("--mail-host '{h}': {e}")))
        .collect::<anyhow::Result<Vec<_>>>();
    let mail_relay = args.mail_relay.as_deref().map(mail::Relay::parse).transpose().map_err(|e| anyhow::anyhow!("--mail-relay: {e}"));
    // a node that takes no mail in started with these wrong before, and still does: it sends without them
    let (mail_hosts, mail_relay) = match smtp_listen {
        Some(_) => (mail_hosts?, mail_relay?),
        None => (
            mail_hosts.unwrap_or_else(|e| {
                tracing::warn!("{e}: not used for sending mail");
                Vec::new()
            }),
            // (the address may hold a password: not logged)
            mail_relay.unwrap_or_else(|_| {
                tracing::warn!("--mail-relay is not a valid smtp:// or smtps:// address: not used for sending mail");
                None
            }),
        ),
    };
    let outbound = match accel || secrets.token.is_none() {
        true => None,
        false => Some(Arc::new(
            mail_out::Outbound::new(store.clone(), mail_hosts.clone(), mail_relay.clone())?
                .known_as(args.edge_ips.clone(), args.node_name.clone())
                .keep_counts_in(args.data_dir.join("mail-allowances.json")),
        )),
    };
    let mail = match smtp_listen {
        Some(addr) => {
            let (relay, hosts) = (mail_relay.clone(), mail_hosts.clone());
            // SRS sender rewriting is signed with a secret from the edge
            // secret: every node of a fleet shares it, so a bounce for what
            // one node forwarded can come back to any of them (full nodes
            // also take what was signed with the token before the upgrade).
            let (secret, former) = secrets.mail(u64::try_from(chrono::Utc::now().timestamp() / 86400).unwrap_or(0));
            let mut mail = mail::Mail::new(store.clone(), &secret, hosts, relay)?.also_taking(former);
            if let Some(out) = &outbound {
                mail = mail.sending_through(out.clone());
            }
            let mail = Arc::new(mail);
            let _ = mail.edge.set(edge.clone());
            let listener = handoff::tcp(&addr.to_string()).await.with_context(|| format!("cannot bind the SMTP listener on {addr}"))?;
            tracing::info!("SMTP listening on {}", listener.local_addr()?);
            tokio::spawn(mail.clone().serve(listener));
            Some(mail)
        }
        None => None,
    };
    tokio::spawn(apply_purges(store.clone(), cache.clone()));
    if cache.reserve_usage().is_some() {
        tokio::spawn(edge::reserve::follow(store.clone(), cache.clone()));
    }
    let mut internal_listeners = vec![args.api_listen];
    if let Some(addr) = args.h3_front_listen {
        internal_listeners.push(addr);
    }
    let _ = edge.internal_listeners.set(internal_listeners);
    // what another node of the fleet proves itself with, and what answers it when it asks this
    // very node by its address: on every node, with or without a panel host (edge, asked_directly)
    let _ = edge.own_api.set(args.api_listen);
    let _ = edge.panel_seal.set(secrets.panel_seal());
    if secrets.token.is_some() {
        let _ = edge.panel_seal_also.set(fleetkey::panel_seal(&secrets.edge));
    }
    if let Some(host) = &panel_host {
        let _ = edge.panel.set((host.clone(), args.api_listen));
        if let Some(origin) = panel_origin.clone() {
            tracing::info!("the panel {host} is served by {}:{}: its requests go there", origin.host, origin.port);
            let _ = edge.panel_origin.set(origin);
        }
    }
    // tunnels (crate::tunnel): relays and presence between the nodes are
    // signed with a key derived from the fleet's token, and go to the
    // other nodes' addresses at the fleet's HTTPS port (see fleet_https_port)
    match &secrets.token {
        Some(token) => edge.use_fleet_token(token),
        None => edge.use_edge_secret(&secrets.edge),
    }
    tokio::spawn(edge.clone().follow_edge_secret(secrets.clone()));
    let fleet_port = edge::tunnel::fleet_https_port(&args.https_listen, args.fleet_https_port);
    tracing::info!(port = fleet_port, "other nodes are reached on this HTTPS port (tunnel relays and presence)");
    edge.tunnels.set_port(fleet_port);
    tokio::spawn(edge.clone().announce_tunnels());
    let fleet = Arc::new(fleet::Fleet::default());
    // what the nodes report is taken here and kept for the peers: every peer has the whole fleet's
    let reports = {
        let (store, ips, name) = (store.clone(), args.edge_ips.clone(), args.node_name.clone());
        Arc::new(
            reports::Reports::new(edge.stats.clone(), waf.clone(), fleet.clone(), edge.rtt.clone(), edge.page_shield.clone(), move || fleet::self_name(&store, &ips, name.as_deref()))
                .with_web_analytics(edge.web_analytics.clone()),
        )
    };
    // the sending nodes are reached as the peers are, under the panel's name
    if let (Some(out), Some(host)) = (&outbound, &panel_host) {
        out.link(mail_out::PeerLink { edge: edge.clone(), token: token.clone(), panel_host: host.clone(), fleet: fleet.clone() });
    }
    if let Some(out) = &outbound {
        mail_out::publish(out.clone());
        out.clone().spawn_probe();
    }
    if !accel {
        reports.load(&telemetry.reports_path);
        let _ = telemetry.reports.set(reports.clone());
    }
    let releases = Arc::new(release::Releases::new(updater.clone(), !accel));
    {
        let (store, ips, name) = (store.clone(), args.edge_ips.clone(), args.node_name.clone());
        releases.named(move || fleet::self_name(&store, &ips, name.as_deref()));
    }
    // rolling updates from GitHub releases: the coordinator looks there
    let auto_update = autoupdate::AutoUpdater::new(store.clone(), fleet.clone(), releases.clone(), Arc::new(autoupdate::EdgeHttp { edge: edge.clone() }), &args.data_dir);
    auto_update.set_failover_after(std::time::Duration::from_secs(args.failover_after_mins.saturating_mul(60)));
    if !accel {
        tokio::spawn(auto_update.clone().run());
    }
    // tunnel clients that follow the fleet learn what this node runs, and take it from here
    {
        let store = store.clone();
        edge.tunnels.set_own_release(edge::tunnel::OwnRelease::of(updater.clone(), Arc::new(autoupdate::EdgeHttp { edge: edge.clone() }), move || store.auto_update().repo()));
    }
    let listeners = dns_listeners.iter().map(|a| format!("dns {a} (udp+tcp)")).chain(edge_listeners.iter().map(|a| format!("edge {a} (tcp)"))).collect();
    let detected = Arc::new(detect::Detected::default());
    let info = Arc::new(node::NodeInfo {
        started: std::time::Instant::now(),
        started_at: store::now(),
        listeners,
        cache: cache.clone(),
        limits: node_limits.clone(),
        gfw: gfw.clone(),
        updater: updater.clone(),
        front: edge.front.get().cloned(),
        detected: detected.clone(),
    });
    if !accel {
        tokio::spawn(fleet::publish_limits(store.clone(), fleet.clone(), node_limits.clone(), gfw.clone()));
        tokio::spawn(releases.clone().drive(store.clone(), fleet.clone()));
    }
    let polled = if !peer_targets.is_empty() && (accel || args.primary.is_some()) {
        Some(Arc::new(AtomicBool::new(false)))
    } else {
        None
    };
    let sync = if !peer_targets.is_empty() {
        edge.stats.set_reporting();
        edge.page_shield.set_reporting();
        edge.web_analytics.set_reporting();
        waf.set_reporting();
        let sync_polled = polled.clone().unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        let s = sync::PeerSync::new(
            role,
            peer_targets,
            edge.clone(),
            store.clone(),
            accounts.clone(),
            fleet.clone(),
            store.clock(),
            token.clone(),
            args.edge_ips.clone(),
            args.node_name.clone(),
            updater.clone(),
            info.clone(),
            sync_polled,
        );
        s.register_provider(kv_store.clone());
        s.register_provider(d1_store.clone());
        if !accel {
            s.keep_cursors_in(args.data_dir.join("sync-cursors.json"));
            s.register_provider(reports.clone());
            let _ = s.reports.set(reports.clone());
            let _ = s.releases.set(releases.clone());
        }
        // a change is answered once another node holds it too
        s.set_durability(sync::Durability {
            peers: usize::from(args.write_copies.saturating_sub(1)),
            wait: std::time::Duration::from_millis(args.write_wait_ms.clamp(100, 60_000)),
            strict: args.write_strict,
        });
        // one writer for each KV namespace and D1 database (sync::storage)
        let net = sync::storage::NetForward::new(s.clone(), sync_node_id.clone());
        net.set_failover_after(std::time::Duration::from_secs(args.failover_after_mins.saturating_mul(60)));
        let fwd: Arc<dyn sync::storage::Forward> = net;
        if accel {
            mail_out::set_accelerate_forward(fwd.clone());
        }
        kv_store.set_forward(fwd.clone());
        d1_store.set_forward(fwd.clone());
        sync::storage::spawn(kv_store.clone(), d1_store.clone(), fwd, !accel);
        tokio::spawn(s.clone().run());
        Some(s)
    } else {
        None
    };
    // the relays' keys, the panel's place, countries and storage are known: answer visitors
    // (an accelerate node keeps no configuration: it starts knowing no site, and would answer
    // a request for any of them as for none of its own until a peer has given it)
    let configured = (accel && sync.is_some()).then(|| store.clone());
    tokio::spawn(async move {
        if let Some(store) = configured {
            if !store.filled(FIRST_CONFIGURATION).await {
                tracing::warn!("no configuration from a peer within {}s: answering without one", FIRST_CONFIGURATION.as_secs());
            }
        }
        for listener in serving {
            tokio::spawn(listener);
        }
    });
    // where this node is, for the fleet page; and with --auto-register, its own record
    let detect_cfg = detect::Config {
        edge_ips: args.edge_ips.clone(),
        node_name: args.node_name.clone(),
        role,
        auto_register: args.auto_register,
        metadata: detect::cloud::METADATA_ADDR,
    };
    tokio::spawn(detect::run(detect_cfg, detected, store.clone(), geo.clone(), sync.clone()));
    if !accel {
        workers::cron::spawn_scheduler(edge.clone(), store.clone(), fleet.clone(), fleet_self.clone());
        workers::workflows::spawn(edge.clone(), fleet.clone(), fleet_self.clone());
        // the vulnerability patches' feeds, fetched by the leader among the peers
        let fetcher: Arc<dyn vulnpatch::feed::Fetcher> = Arc::new(vulnpatch::feed::HttpFetcher::new(edge.clone()));
        vulnpatch::feed::spawn(store.clone(), fleet.clone(), fetcher, fleet_self.clone());
    }
    if !accel && args.acme_directory != "off" {
        let account = args.data_dir.join("acme_account.json");
        let mut acme = acme::Acme::new(edge.clone(), fleet.clone(), args.acme_directory.clone(), args.acme_email.clone(), account);
        acme.sync = sync.clone();
        acme.node_name = Some(fleet_self);
        tokio::spawn(Arc::new(acme).run());
    }
    if site_acme_on {
        // automatic HTTPS for the proxy rules that name this node (accelerate nodes too)
        let account = args.data_dir.join("acme_site_account.json");
        let acme = acme::Acme::new(edge.clone(), fleet.clone(), args.acme_directory.clone(), args.acme_email.clone(), account);
        let site = site_acme::SiteAcme::new(Arc::new(acme), site_certs);
        tokio::spawn(Arc::new(site).run());
    }
    if !accel {
        tokio::spawn(telemetry.clone().keep_saving());
    }

    let listener = handoff::tcp(&args.api_listen.to_string())
        .await
        .with_context(|| format!("cannot bind API listener on {}", args.api_listen))?;
    tracing::info!("API listening on http://{}/client/v4", listener.local_addr()?);
    // whatever the process before listened on and this one does not
    handoff::close_unclaimed();
    // A release on trial has to show that it works here before it may stay.
    let self_test = SelfTest { api: listener.local_addr()?, token: token.clone(), edge: edge_listeners, dns: dns_listeners, polled };
    updater.watchdog();
    tokio::spawn(updater.clone().settle(move || self_test.run()));
    // SIGUSR2: start over as the binary now installed (after replacing it),
    // keeping the listeners open meanwhile (see handoff)
    #[cfg(unix)]
    {
        let (edge, updater, telemetry, accounts, sync) = (edge.clone(), updater.clone(), telemetry.clone(), accounts.clone(), sync.clone());
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            let Ok(mut usr2) = signal(SignalKind::user_defined2()) else { return };
            while usr2.recv().await.is_some() {
                tracing::info!("SIGUSR2: starting over as the installed binary; the listeners stay open");
                edge.leave(true, HANDOVER_GRACE).await;
                if let Some(s) = &sync {
                    s.tell_held_now(HELD_TOLD_WITHIN).await;
                }
                if !accel {
                    telemetry.save_async().await;
                    let acc = accounts.clone();
                    let _ = tokio::task::spawn_blocking(move || acc.flush_blocking()).await;
                }
                let u = updater.clone();
                if let Ok(why) = tokio::task::spawn_blocking(move || u.relaunch()).await {
                    tracing::error!("{why}");
                }
                // still here: go on serving
                edge.resume();
            }
        });
    }
    if !accel {
        // bans from the security events (zones that switched it on) and alerts: every
        // full node has the events and looks, the fleet's leader alone writes the rules
        // and tells the channels (the next node by itself once it is gone)
        edge::autofw::spawn(store.clone(), waf.clone(), edge.reputation.get().cloned(), fleet.clone(), args.edge_ips.clone(), args.node_name.clone());
        alerts::spawn(store.clone(), fleet.clone(), waf.clone(), edge.clone(), args.edge_ips.clone(), args.node_name.clone());
    }
    if !accel {
        // secondaries hear of a changed zone at once
        tokio::spawn(dns::transfer::notify(store.clone()));
    }
    if let Some(path) = args.ban_export.clone() {
        tokio::spawn(edge::banset::run(store.clone(), path));
    }
    // every node checks the origins itself: what it can reach is what it sends requests to
    tokio::spawn(edge::origins::run(edge.clone()));
    let edge_at_stop = edge.clone();
    let reopen = waf.reopen.clone();
    // new zones are served once their domain is seen handed to this fleet's name servers
    let zone_check = {
        let (nodes, own) = (store.clone(), args.edge_ips.clone());
        let fleet_ips = move || {
            let nodes = nodes.list_nodes();
            let theirs = nodes.iter().flat_map(|n| [n.ipv4.map(IpAddr::V4), n.ipv6.map(IpAddr::V6)]).flatten();
            theirs.chain(own.iter().copied()).map(|ip| ip.to_canonical()).collect()
        };
        let walk = zonecheck::parent::Walk::new(Arc::new(zonecheck::parent::Internet), args.dns_roots.clone(), fleet_ips);
        Arc::new(zonecheck::ZoneCheck::new(store.clone(), Arc::new(walk)))
    };
    if !accel {
        let (fleet, store, ips, name) = (fleet.clone(), store.clone(), args.edge_ips.clone(), args.node_name.clone());
        if let Some(sync) = &sync {
            zone_check.wait_for(sync.polled.clone());
        }
        tokio::spawn(zone_check.clone().run(move || fleet.leads(&fleet::self_name(&store, &ips, name.as_deref()), &store)));
    }
    let state = Arc::new(api::ApiState {
        zone_check,
        store,
        token,
        cache,
        waf,
        stats: edge.stats.clone(),
        cname_base,
        panel_host,
        health,
        fleet,
        reports,
        limits: node_limits,
        edge_ips: args.edge_ips.clone(),
        node_name: args.node_name.clone(),
        started_at: store::now(),
        releases,
        auto_update,
        accounts: accounts.clone(),
        info,
        password_checks: tokio::sync::Semaphore::new(2),
        mail,
        outbound,
        role,
        sync: sync.clone(),
        providers: vec![kv_store.clone(), d1_store.clone()],
        edge,
        views: Default::default(),
    });
    // whether a zone may have private origins follows its owner's role
    // (store::Zone::restricted_origins): at the start, when the accounts
    // change (here or by sync), and every few minutes
    {
        let (state, mut changed) = (state.clone(), accounts.subscribe());
        tokio::spawn(async move {
            loop {
                api::restrict_origins(&state).await;
                tokio::select! {
                    r = changed.changed() => if r.is_err() { return },
                    _ = tokio::time::sleep(std::time::Duration::from_secs(300)) => {}
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        });
    }
    let app = api::router(state);
    // who connected: X-Forwarded-For counts only from this host (api::client)
    axum::serve(listener, app.into_make_service_with_connect_info::<api::Peer>())
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            // whoever comes now is told that the node is updating, while what is under way finishes
            edge_at_stop.leave(false, STOP_GRACE).await;
        })
        .await?;
    if let Some(s) = &sync {
        s.tell_held_now(HELD_TOLD_WITHIN).await;
    }
    if !accel {
        telemetry.save_async().await;
        let acc = accounts.clone();
        let _ = tokio::task::spawn_blocking(move || {
            acc.flush_blocking();
            reopen.save();
        })
        .await;
    }
    Ok(())
}

/// How long the peers get to take what this node held back of its
/// figures and events, before it stops or starts over.
const HELD_TOLD_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

/// How long requests under way get to finish before the process turns
/// into the next binary (it keeps the listeners: nobody is refused).
#[cfg(unix)]
const HANDOVER_GRACE: std::time::Duration = std::time::Duration::from_secs(2);
/// How long requests under way get when the process stops; whoever comes
/// meanwhile gets the "node updating" page.
const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(3);

/// Completes when the process is asked to stop: Ctrl-C, or SIGTERM from a
/// service manager.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// What a release on trial is asked before it may stay on this node: do
/// the listeners answer, does the API, and (a replica) was the primary heard?
/// Whether the edge listener on `addr` is served: a connection alone proves
/// nothing, since the kernel completes it from the listener handed over by
/// the process before even when this one never takes it. The listener has
/// to react: an answer, an alert or a close (plain HTTP, TLS or PROXY), not
/// silence.
async fn edge_reacts(addr: SocketAddr, limit: Duration) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let connected = tokio::time::timeout(limit, tokio::net::TcpStream::connect(addr)).await;
    let mut stream = connected.ok().and_then(Result::ok).ok_or_else(|| format!("the edge listener on {addr} does not accept connections"))?;
    let reacted = async {
        let _ = stream.write_all(b"GET /cdn-cgi/selftest HTTP/1.1\r\nHost: selftest.invalid\r\nConnection: close\r\n\r\n").await;
        let mut byte = [0u8; 1];
        let _ = stream.read(&mut byte).await;
    };
    tokio::time::timeout(limit, reacted).await.map_err(|_| format!("the edge listener on {addr} takes connections but never reacts to them"))
}

#[cfg(test)]
mod self_test_tests {
    use super::*;

    #[tokio::test]
    async fn an_edge_listener_nobody_serves_fails_the_self_test() {
        let limit = Duration::from_millis(500);
        // bound and listening, but never accepted from: what a hung release leaves
        let idle = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(edge_reacts(idle.local_addr().unwrap(), limit).await.is_err());
        // served: a listener that answers, or only closes, passes
        let served = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = served.local_addr().unwrap();
        tokio::spawn(async move {
            for answer in [true, false] {
                let (mut s, _) = served.accept().await.unwrap();
                if answer {
                    use tokio::io::AsyncWriteExt;
                    let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\n\r\n").await;
                }
            }
        });
        assert!(edge_reacts(addr, limit).await.is_ok());
        assert!(edge_reacts(addr, limit).await.is_ok());
    }
}

/// How long an accelerate node lets visitors wait at its start for the
/// configuration (well below what a release on trial gives the listeners to
/// answer, see [`SelfTest`]).
const FIRST_CONFIGURATION: Duration = Duration::from_secs(8);

struct SelfTest {
    api: SocketAddr,
    token: String,
    edge: Vec<SocketAddr>,
    dns: Vec<SocketAddr>,
    polled: Option<Arc<AtomicBool>>,
}

impl SelfTest {
    /// A node that is busy right now gets a few attempts.
    async fn run(self) -> Result<(), String> {
        let mut last = String::new();
        for attempt in 0..6 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            match self.once().await {
                Ok(()) => return Ok(()),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    async fn once(&self) -> Result<(), String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // a listener on every address is asked on the loopback one
        let local = |addr: &SocketAddr| match addr.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), addr.port()),
            IpAddr::V6(ip) if ip.is_unspecified() => SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), addr.port()),
            _ => *addr,
        };
        let limit = Duration::from_secs(3);
        for addr in self.edge.iter().map(local) {
            edge_reacts(addr, limit).await?;
        }
        for addr in self.dns.iter().map(local) {
            // any question will do ("." NS): what counts is that an answer comes back
            let query = [0x5f, 0xcf, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1];
            let asked = async {
                let any: SocketAddr = if addr.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
                let socket = tokio::net::UdpSocket::bind(any).await.ok()?;
                socket.send_to(&query, addr).await.ok()?;
                let mut reply = [0u8; 512];
                let (n, _) = socket.recv_from(&mut reply).await.ok()?;
                Some(n >= 12 && reply[..2] == query[..2] && reply[2] & 0x80 != 0)
            };
            if tokio::time::timeout(limit, asked).await.ok().flatten() != Some(true) {
                return Err(format!("the DNS server on {addr} does not answer"));
            }
        }
        let api = local(&self.api);
        let asked = async {
            let mut stream = tokio::net::TcpStream::connect(api).await.ok()?;
            let request = format!("GET /client/v4/system HTTP/1.1\r\nHost: {api}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n", self.token);
            stream.write_all(request.as_bytes()).await.ok()?;
            let mut head = [0u8; 12];
            stream.read_exact(&mut head).await.ok()?;
            Some(head.ends_with(b" 200"))
        };
        if tokio::time::timeout(limit, asked).await.ok().flatten() != Some(true) {
            return Err(format!("the management API on {api} does not answer"));
        }
        if self.polled.as_ref().is_some_and(|polled| !polled.load(Ordering::Relaxed)) {
            return Err("the primary could not be reached once since this release started".into());
        }
        Ok(())
    }
}

/// Analytics and security events: kept in memory, written to the data
/// directory every so often and on shutdown.
struct Telemetry {
    store: Arc<store::Store>,
    stats: Arc<edge::stats::Stats>,
    waf: Arc<edge::waf::Waf>,
    stats_path: PathBuf,
    events_path: PathBuf,
    /// Which reports of the other nodes went into the analytics (see crate::reports).
    reports: std::sync::OnceLock<Arc<reports::Reports>>,
    reports_path: PathBuf,
    /// What the sign-in rules decided here (see edge::access::rules); an accelerate node keeps no file.
    access_log: std::sync::OnceLock<Arc<std::sync::Mutex<edge::access::rules::Log>>>,
    limits: Arc<limits::Limits>,
    /// The scripts the zones' pages load (see edge::pageshield); an accelerate node keeps no file.
    page_shield: Arc<edge::pageshield::PageShield>,
    page_shield_path: PathBuf,
    /// The zones' page views (see edge::webanalytics); an accelerate node keeps no file.
    web_analytics: Arc<edge::webanalytics::WebAnalytics>,
    web_analytics_path: PathBuf,
}

impl Telemetry {
    /// What the zones' usual traffic is (see edge::scrapelimit).
    fn scrape_path(&self) -> PathBuf {
        self.events_path.with_file_name("scrape-limit.json")
    }

    fn access_log_path(&self) -> PathBuf {
        self.events_path.with_file_name("access-log.json")
    }

    fn save(&self) {
        if let Some(lines) = self.access_log.get().and_then(|l| l.lock().unwrap().take_unsaved()) {
            // (whose sign-ins, from where: for the owner of the file alone)
            if let Err(e) = auth::write_private(&self.access_log_path(), &lines) {
                tracing::warn!("cannot save the log of the sign-in rules: {e}");
            }
        }
        let zones = self.store.list_zones().into_iter().map(|z| z.id).collect();
        if let Err(e) = self.stats.save(&self.stats_path, &zones) {
            tracing::warn!("cannot save analytics to {}: {e}", self.stats_path.display());
        }
        if let Err(e) = self.waf.save(&self.events_path) {
            tracing::warn!("cannot save security events to {}: {e}", self.events_path.display());
        }
        // (an accelerate node keeps no file: it starts over)
        if let Err(e) = self.waf.save_scrape(&self.scrape_path(), &zones) {
            tracing::warn!("cannot save the scraping limits to {}: {e}", self.scrape_path().display());
        }
        if let Some(Err(e)) = self.reports.get().map(|r| r.save(&self.reports_path)) {
            tracing::warn!("cannot save the report marks to {}: {e}", self.reports_path.display());
        }
        if let Err(e) = self.page_shield.save(&self.page_shield_path, &zones) {
            tracing::warn!("cannot save the Page Shield list to {}: {e}", self.page_shield_path.display());
        }
        if let Err(e) = self.web_analytics.save(&self.web_analytics_path, &zones) {
            tracing::warn!("cannot save the Web Analytics counts to {}: {e}", self.web_analytics_path.display());
        }
        self.limits.save();
    }

    async fn save_async(self: &Arc<Self>) {
        let this = self.clone();
        let _ = tokio::task::spawn_blocking(move || this.save()).await;
    }

    async fn keep_saving(self: Arc<Self>) {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(120)).await;
            self.save_async().await;
        }
    }
}

/// The disk tier's size when none is given: a tenth of the space free where
/// it is kept (that of the nearest directory that exists), no less than the
/// 150 MiB it always had and no more than 1 GiB.
fn default_disk_tier(dir: &std::path::Path) -> usize {
    const FLOOR: usize = 150 << 20;
    const CEILING: usize = 1 << 30;
    let free = dir.ancestors().find(|d| d.exists()).and_then(free_bytes).unwrap_or(0);
    usize::try_from(free / 10).unwrap_or(CEILING).clamp(FLOOR, CEILING)
}

/// Bytes free to an unprivileged writer on the file system holding `path`.
fn free_bytes(path: &std::path::Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c` is a NUL-terminated path and `st` a statvfs to fill
        if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
            return None;
        }
        Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Put Cache Reserve below the cache's disk tier. A reserve that cannot be
/// had (no disk tier, the disk tier's own directory, a directory that cannot
/// be opened) is logged and left out: the cache works without it.
async fn open_reserve(cache: &edge::cache::Cache, args: &Args, dir: PathBuf, disk_dir: PathBuf) -> anyhow::Result<()> {
    if args.cache_disk_mb == Some(0) {
        tracing::warn!("edge cache reserve: needs the disk tier (--cache-disk-mb above 0); no reserve");
        return Ok(());
    }
    let same = |a: &std::path::Path, b: &std::path::Path| match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    };
    let _ = std::fs::create_dir_all(&dir);
    if same(&dir, &disk_dir) {
        tracing::warn!("edge cache reserve: {} is the disk tier's directory; no reserve", dir.display());
        return Ok(());
    }
    if args.cache_reserve_mb == 0 || args.cache_reserve_max_object_mb == 0 || args.cache_reserve_days == 0 {
        tracing::warn!("edge cache reserve: its size, largest object and days must be above 0; no reserve");
        return Ok(());
    }
    let cfg = edge::reserve::Config {
        dir,
        max_bytes: args.cache_reserve_mb.saturating_mul(1024 * 1024),
        max_object: args.cache_reserve_max_object_mb.saturating_mul(1024 * 1024),
        retention: Duration::from_secs(args.cache_reserve_days.saturating_mul(86400)),
    };
    match tokio::task::spawn_blocking(move || edge::reserve::Reserve::open(cfg)).await? {
        Ok(reserve) => {
            if cache.attach_reserve(reserve).is_err() {
                tracing::warn!("edge cache reserve: the disk tier could not be opened; no reserve");
            }
        }
        Err(e) => tracing::warn!("edge cache reserve: cannot open it ({e}); no reserve"),
    }
    Ok(())
}

/// Apply cache purges recorded in the configuration (on every node).
async fn apply_purges(store: Arc<store::Store>, cache: Arc<edge::cache::Cache>) {
    let mut changes = store.subscribe();
    let mut seen: std::collections::HashSet<String> = store.snapshot().purges.iter().map(|p| p.id.clone()).collect();
    cache.purges_before(seen.iter().cloned());
    while changes.changed().await.is_ok() {
        for op in &store.snapshot().purges {
            // (the node the API asked has applied it already)
            if !seen.insert(op.id.clone()) || cache.purged(&op.id).is_some() {
                continue;
            }
            edge::cache::apply_purge(&cache, &op.id, &op.zone_id, op.everything, &op.files, &op.prefixes, &op.tags);
        }
    }
}

/// Atomically write all hosted zone names (plus extra hosts like panel/cname_base)
/// to `path`, one per line, only when the rendered content actually changed.
fn export_domains_file(path: &std::path::Path, store: &store::Store, extra: &[String], node: &str, last: Option<&str>) -> Option<String> {
    // certificate-only zones, and those whose domain has not been seen handed over,
    // are not served here: their names may be anybody's
    let mut set: std::collections::BTreeSet<String> = store.list_zones().into_iter().filter(|z| z.served()).map(|z| z.name).collect();
    let here = |rule: &&items::LocalProxyRule| rule.nodes.is_empty() || rule.nodes.iter().any(|n| n.eq_ignore_ascii_case(node));
    for rule in store.snapshot().local_proxy_rules.iter().filter(here) {
        for h in &rule.hosts {
            let h = h.trim().trim_end_matches('.').trim_start_matches("*.").to_ascii_lowercase();
            if !h.is_empty() && h != "*" {
                set.insert(h);
            }
        }
    }
    for h in extra {
        let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
        if !h.is_empty() {
            set.insert(h);
        }
    }
    let mut content = set.into_iter().collect::<Vec<_>>().join("\n");
    if !content.is_empty() {
        content.push('\n');
    }
    if last == Some(content.as_str()) {
        return Some(content);
    }
    let tmp = path.with_extension("lst.tmp");
    if let Err(e) = std::fs::write(&tmp, &content).and_then(|_| std::fs::rename(&tmp, path)) {
        tracing::warn!("cannot export domains list to {}: {e}", path.display());
        return last.map(str::to_string);
    }
    tracing::info!("exported {} domain(s) to {}", content.lines().count(), path.display());
    Some(content)
}

#[cfg(test)]
mod tests {
    use super::export_domains_file;
    use serde_json::json;

    #[test]
    fn export_domains_file_includes_enabled_proxy_rule_hosts() {
        let dir = std::env::temp_dir().join(format!("fucf-domains-test-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = crate::store::Store::open(&dir.join("state.json"), vec![]).unwrap();
        store.create_zone("zone.example").unwrap();
        // a certificate-only zone is neither exported nor served
        store.create_zone_as("certonly.example", "cert").unwrap();
        assert!(store.snapshot().find_zone("www.certonly.example").is_none());
        store
            .save_proxy_rule(
                None,
                json!({
                    "name": "enabled-proxy",
                    "hosts": ["app.proxy.example", "*.sub.example", "*"],
                    "upstreams": [{"url": "http://127.0.0.1:9001"}],
                    "enabled": true
                }),
            )
            .unwrap();
        store
            .save_proxy_rule(
                None,
                json!({
                    "name": "disabled-proxy",
                    "hosts": ["disabled.proxy.example"],
                    "upstreams": [{"url": "http://127.0.0.1:9002"}],
                    "enabled": false
                }),
            )
            .unwrap();

        store
            .save_proxy_rule(
                None,
                json!({
                    "name": "elsewhere",
                    "nodes": ["jp"],
                    "hosts": ["only.jp.example"],
                    "upstreams": [{"url": "http://127.0.0.1:9003"}]
                }),
            )
            .unwrap();

        let out = dir.join("domains.lst");
        let content = export_domains_file(&out, &store, &["dashboard.example".into()], "eu", None).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(
            lines,
            vec!["app.proxy.example", "dashboard.example", "sub.example", "zone.example"]
        );
        assert_eq!(std::fs::read_to_string(&out).unwrap(), content);
        // the node a rule is scoped to exports its hosts
        let content = export_domains_file(&out, &store, &[], "JP", None).unwrap();
        assert!(content.lines().any(|l| l == "only.jp.example"), "{content}");
        let _ = std::fs::remove_dir_all(dir);
    }
}
