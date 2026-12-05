# Caddy parity for the native reverse proxy

Goal: everything a typical Caddyfile does can be expressed as fucf
`LocalProxyRule`s (plus a few node flags), so fucf can replace Caddy on a node
— and the feature stays general, not tied to one deployment.

Status legend: ✅ done · 🟡 partial · ⬜ to do

## Sites and TLS

| Caddy | fucf | Status |
|---|---|---|
| site blocks by host name, wildcards | `hosts` (`example.com`, `*.example.com`, `*`) | ✅ |
| `tls cert key` (files) | `--tls-cert-dir` (acme.sh / certbot / Caddy storage / `name.crt`+`name.key`, reloaded every minute) | ✅ |
| `default_sni` | `--tls-default-sni` | ✅ |
| IP certificates for clients that send no SNI (`https://203.0.113.10/`) | the certificate whose name is the address the client connected to (on the listener, or named by a PROXY header), from `--tls-cert-dir` or the store; then `--tls-default-sni` | ✅ (TCP; HTTP/3 still uses the default) |
| HAProxy `req.ssl_sni` split in front (TLS passthrough) | `--tls-passthrough NAME=HOST:PORT[;proxy=v1\|v2][;port=N]` (`*.domain`, `nosni`) | ✅ (TCP only; UDP has `--quic-fallback`) |
| uploaded certificates | zone `custom_certificates` | ✅ (zone-bound) |
| automatic HTTPS (ACME) for every site | zones: managed certificates; proxy rules scoped to a node: `auto_https` (per host, HTTP-01 / TLS-ALPN-01 answered by that node, IPs with the `shortlived` profile, key stays on the node, renewed in the last third) | ✅ |
| on-demand TLS | — | ⬜ |
| automatic HTTP→HTTPS redirect | per-rule `https_redirect` (308; ACME challenges still answered) | ✅ |
| HTTP/3 | `--proxy-h3-listen`, or Hysteria front / QUIC SNI split | ✅ |

## Routing

| Caddy | fucf | Status |
|---|---|---|
| `handle`, `route` (ordered) | `priority` + longest path prefix | ✅ |
| `handle_path` / `uri strip_prefix` | `strip_prefix` | ✅ |
| `rewrite` | `rewrite_path` (placeholders, `{re.N}` from `path_regex`; a `?` replaces the query) | ✅ |
| path matchers `/api/*`, exact, globs, `path_regexp` | `path_prefix`, `exact_path`, `match.paths` (globs), `match.path_regex` | ✅ |
| `method`, `header`, `header_regexp`, `query`, `remote_ip`/`client_ip`, `not` matchers | `match` (`methods`, `headers` with `*` and `!name`, `header_regex`, `query`, `remote_ip`, `not`) | ✅ (no `expression`, `protocol`, `file`) |
| placeholders | `{host}` `{hostport}` `{scheme}` `{method}` `{uri}` `{path}` `{query}` `{dir}` `{file}` `{orig_uri}` `{remote_host}` `{header.X}` `{query.x}` `{cookie.x}` `{re.N}` `{upstream_hostport}` `{http.auth.user.id}` `{uuid}` `{time.now.*}` and Caddy's `http.request.*` long names | ✅ (`{remote_port}` empty; no `{env.*}`) |
| `redir` | `redirect_url` + `redirect_status` (placeholders) | ✅ |
| `respond` | `respond {status, body, content_type}` (placeholders in the body) | ✅ |
| `try_files` (SPA fallback) | `try_files` with `file_root` (`{path}`, `{path}/`, `/index.html`, `=404`) | ✅ |

## Proxying

| Caddy | fucf | Status |
|---|---|---|
| `reverse_proxy` http / https / h2c | `upstreams` (`http`, `https`, `h2c`, `ws`, `wss`) | ✅ |
| `tls_insecure_skip_verify` | `tls_insecure` | ✅ |
| WebSocket | HTTP/1.1 Upgrade, HTTP/2 RFC 8441, HTTP/3 RFC 9220 (h3 crate pending) | ✅/🟡 |
| `flush_interval -1` (streaming) | always streams | ✅ |
| several upstreams, weights | weighted round robin, passive cool-down | 🟡 |
| `lb_policy` (least_conn, ip_hash, cookie, header…) | — | ⬜ |
| active health checks | — | ⬜ |
| `header_up` / `header_down` | `set_request_headers`, `strip_request_headers`, `set_response_headers`, `strip_response_headers` (placeholders) | 🟡 (no partial replace `header X old new`) |
| `X-Forwarded-*` | added automatically | ✅ |
| unix socket upstreams | — | ⬜ |
| upstream names only resolvable inside Docker (`app:8080`) | `--docker-socket`: one-label hosts looked up as a running container, then a compose service (address on its network; Host and TLS name kept) | ✅ (off by default) |
| timeouts, retries, `max_fails` | built-in defaults | 🟡 |

## Static files and responses

| Caddy | fucf | Status |
|---|---|---|
| `file_server` | `file_root` + `index_files`; ETag/Last-Modified, ranges, streaming; only below `--file-root-allow` | ✅ |
| `file_server browse` | — | ⬜ |
| `precompressed` | — | ⬜ |
| `encode gzip zstd` | gzip/br on compressible responses (all routes) | 🟡 (no per-rule switch, no zstd) |
| `header` (static) | `set_response_headers` | ✅ |

## Security and operations

| Caddy | fucf | Status |
|---|---|---|
| `basicauth` | `basic_auth {users, realm}` (bcrypt, Caddy's base64 form accepted, plain text hashed on save; `fucf hash-password`) | ✅ |
| `forward_auth` | `forward_auth {url, uri, copy_headers, tls_insecure}` | ✅ (no `header_up` inside) |
| `request_body max_size` | global limit | 🟡 |
| per-site access log | `access_log` name, JSON lines in `--proxy-log-dir/<name>.log` (turned over at 100 MB) | ✅ (no other formats or outputs) |
| `import` / snippets | expanded by `caddy-import` (files only from the command line) | ✅ |
| Caddyfile → rules | `fucf caddy-import Caddyfile`, `POST /client/v4/proxy/rules/caddy_import`, the panel's import | ✅ (what it cannot carry over is listed) |

## Order of work

1. ✅ Disk certificates, `default_sni`, `respond`, `file_server`, per-node `domains.lst`.
2. ✅ ACME for proxy-rule hosts (TLS-ALPN-01 / HTTP-01 on the node that serves them) and automatic HTTP→HTTPS.
3. ✅ Matchers (method, header, query, remote IP, glob and regex paths, `not`) and placeholders in headers, rewrites, redirects and bodies.
4. ✅ `try_files`, `basicauth`, `forward_auth`, per-rule access logs.
5. ✅ Docker-aware upstream names, IP certificates for clients without SNI, TLS passthrough by SNI.
6. ✅ `fucf caddy-import Caddyfile` to turn an existing Caddyfile into rules.
7. Still to do: load-balancing policies, active health checks, unix socket and FastCGI upstreams, `header` partial replace, `file_server browse` / `precompressed`, on-demand TLS, `tls internal`, IP certificates over HTTP/3, UDP passthrough.

## Converting a Caddyfile

`fucf caddy-import /etc/caddy/Caddyfile [--node NAME] [--priority 100]`
prints the rules as a JSON array and, on stderr, every directive it could
not carry over. Each rule has its own priority, in the order Caddy would
apply its handlers (`redir`, `handle`/`route`, `respond`, `reverse_proxy`,
`file_server`; within one kind, the most specific path first). A modifier
with its own matcher (`header @static ...`, `basicauth /admin/* ...`)
becomes a copy of each answer for the matching requests, placed before it;
when several such modifiers match one request, only the first applies.
The panel (反向代理 → 从 Caddyfile 导入) shows the rules and warnings first
and saves them only when confirmed; there `{$VAR}` never reads the server's
environment and `import <file>` cannot read files.
