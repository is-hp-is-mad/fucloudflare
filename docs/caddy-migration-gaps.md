# `fucf` 替代 Caddy：现在能做什么、还缺什么

本文对照 [caddy-parity.md](caddy-parity.md) 和当前代码，说明 `fucf` 作为节点本地反向代理（`LocalProxyRule`）替代 Caddy / HAProxy 时已经具备的能力和仍然缺的部分。上一版里列为缺口的几项（Docker 服务名、无 SNI 的 IP 证书、443 上的 SNI 透传、匹配器和占位符、try_files、basicauth、forward_auth、按站点日志、Caddyfile 转换）已经补上，下面按现状重写。

---

## 一、已具备的能力

1. 站点与证书
   - 按域名、通配符、`*` 匹配（`hosts`），可限定监听端口（`listen_port`）。
   - 自动 HTTPS（ACME HTTP-01 / TLS-ALPN-01）和 HTTP→HTTPS 跳转（`https_redirect`）。
   - `--tls-cert-dir` 读外部证书（acme.sh、certbot、Caddy 的存储、`名字.crt` + `名字.key`），每分钟重新看一次。
   - 客户端不带 SNI（按 IP 访问，如 `https://203.0.113.10/doh`、`https://[2001:db8::1]/doh`）时，先按连接到的本机地址找名字就是这个地址的证书（`--tls-cert-dir` 里或配置里），IPv4 和 IPv6 各用各的；前面有 HAProxy 发 PROXY 头时按头里的目标地址算。都没有时才退回 `--tls-default-sni`。
   - 可导出域名列表（`--export-domains`）给前置 HAProxy 用。
2. 443 上的四层分流
   - `--tls-passthrough 名字=主机:端口[;proxy=v1|v2][;port=本机端口]`：按 ClientHello 里的 SNI 把连接原样（不解密）交给别的服务，名字可以是主机名、`*.example.com` 或 `nosni`（不带 SNI 的连接）；`proxy` 先给对方发 PROXY 协议头（访客地址和它连到的地址）；其余连接照旧由 fucf 处理。默认关闭。
   - UDP 443 照旧用 `--quic-fallback` / `--quic-fallback-sni` 按 QUIC Initial 的 SNI 分流。
3. 路由与匹配
   - 优先级加最长前缀（`priority`、`path_prefix`、`exact_path`），`strip_prefix`（`handle_path`）、`rewrite_path`（可用占位符，`?` 后面替换查询串）。
   - 附加匹配 `match`：`methods`、`paths`（通配）、`path_regex`（捕获组在占位符里写 `{re.1}`）、`headers`（值可用 `*`，名字写成 `!名字` 表示必须没有）、`header_regex`、`query`、`remote_ip`（地址或网段）、`vars`（变量或占位符等于某些值，可用 `*`，相当于 Caddy 的 `vars` 匹配器，比如 `{"{http.request.tls.server_name}": ["a.example.com"]}` 按 SNI 分）、`vars_regex`、`expression`（Caddy 的 CEL 表达式，见下）、`not`（一组排除条件）。同优先级同路径时带条件的规则排在前面。
   - `expression` 支持 Caddy 常用的写法：占位符（`{http.request.tls.server_name}`、`{host}`、`{vars.x}`、`{header.X}` 等）、字符串、数字、列表、`==` `!=` `<` `>` `in` `&&` `||` `!`、`startsWith` / `endsWith` / `contains` / `matches` / `lowerAscii` / `upperAscii` / `size` 等方法，以及 `path()` `host()` `method()` `header()` `header_regexp()` `query()` `remote_ip()` `client_ip()` `protocol()` `vars()` `vars_regexp()` 这些匹配函数。写错的表达式保存时就会被拒。
   - 规则可以带变量（`vars`，值里可用占位符），在占位符里写 `{vars.名字}` 或 `{http.vars.名字}`。没设 `client_ip` 变量时 `{vars.client_ip}` 是访客地址，和 Caddy 一样。
   - `{http.request.tls.server_name}` 是访客 TLS 握手里的 SNI（TCP 和 HTTP/3 都有，明文 HTTP 时为空）。前面有 HAProxy 之类按 SNI 透传、同一个监听口要按 SNI 分站点时用它。
   - `header_regex`、`vars_regex` 的捕获组按名字取：`{re.user-agent.1}`、`{re.http.request.tls.server_name.1}`；导入时 Caddy 的 `{re.匹配器名.1}` 会自动改成这种写法。
   - 占位符：`{host}` `{hostport}` `{scheme}` `{method}` `{uri}` `{path}` `{query}` `{dir}` `{file}` `{orig_uri}` `{remote_host}` `{header.X}` `{query.x}` `{cookie.x}` `{re.N}` `{upstream_hostport}` `{http.auth.user.id}` `{uuid}` `{time.now.unix}` 等，以及 Caddy 的长名字（`{http.request.uri.path}` 之类）。用在请求头、响应头、重写、重定向、固定响应内容和 forward_auth 的路径里；不认识的占位符原样保留。
   - 固定响应（`respond`）和重定向（`redirect_url`、`redirect_status`）。
4. 反向代理与静态文件
   - 上游 `http` / `https` / `h2c` / `ws` / `wss`，流式转发，`tls_insecure`，HTTP/1.1、HTTP/2、HTTP/3 的 WebSocket，多上游按权重轮流、失败的暂时歇一会。
   - `--docker-socket /var/run/docker.sock`：上游主机名只有一段时（`http://app:8080`）先当容器名、再当 compose 服务名问 Docker，连它在容器网络里的地址，Host 头和 TLS 名字保持原样；Docker 不知道的名字照旧走 DNS。默认关闭。
   - 静态文件（`file_root`、`index_files`、ETag、Range），`try_files`（如 `{path} {path}/ /index.html`，`=404` 直接回这个状态码），只提供 `--file-root-allow` 之内的目录。
   - 请求头和响应头的设置与删除（`set_request_headers`、`strip_request_headers`、`set_response_headers`、`strip_response_headers`），`X-Forwarded-*` 自动加。
5. 认证与日志
   - `basic_auth`：bcrypt 哈希（Caddy 的哈希和它的 base64 形式都能直接用，填明文保存时自动哈希；`fucf hash-password` 生成）。
   - `forward_auth`：先问验证服务（Authelia、Authentik 之类），2xx 放行并把指定的头（如 `Remote-User`，改名写 `A>B`）带给上游，否则把验证服务的应答回给访客。
   - 按站点访问日志：规则写 `access_log` 名字，节点给 `--proxy-log-dir` 后每个请求写一行 JSON 到 `名字.log`，满 100 MB 换成 `.log.1`。
6. Caddyfile 转换
   - `fucf caddy-import /etc/caddy/Caddyfile [--node 名字] [--priority 100]`：输出规则的 JSON 数组，转不过来的写在 stderr。支持全局选项、片段和 `import`、多地址站点、`http://` 站点、`:端口` 站点、命名匹配器、`handle` / `handle_path` / `route`、`redir`、`respond`、`reverse_proxy`（含 `header_up` / `header_down`、`transport http` 的 tls 和 h2c、端口范围）、`file_server`、`root`、`try_files`、`rewrite`、`uri strip_prefix`、`header`、`request_header`、`basicauth`、`forward_auth`、`log`、`vars`（带匹配器的 `vars @m ...` 会拆成两条规则，满足条件的那条排在前面）、`expression` / `protocol` / `vars` / `vars_regexp` / `header_regexp` 匹配器、`handle_errors`。规则按 Caddy 处理指令的顺序编优先级。
   - 接口 `POST /client/v4/proxy/rules/caddy_import`（管理员）和面板“反向代理 → 从 Caddyfile 导入”：先预览规则和警告，确认后才保存。这里 `{$变量}` 不读服务器环境，`import 文件` 不读文件（要把内容一起贴进来）。

---

## 二、仍然缺的部分

### 1. 负载均衡和健康检查
- 没有 `lb_policy`（least_conn、ip_hash、cookie、header 等），多上游只按权重轮流加失败后暂歇。
- 没有主动健康检查（`health_uri` 之类），只有被动的。
- 导入时遇到这些会给警告，按默认方式转。

### 2. 上游类型
- 不支持 unix socket 上游（`unix//run/app.sock`），也不支持 FastCGI（`php_fastcgi`）。PHP 要放在一个 HTTP 服务后面再反代过去。
- 上游地址里不能用占位符。

### 3. 请求头和匹配的细节
- 不支持只替换头的一部分（`header X 旧 新`），也不支持删除时用通配（`-X-*`，导入时会提示）。`?X 值`（只在没有时设）会当成总是设置。
- 匹配器里没有 `file`；`not host` 不支持。`expression` 只支持上面列的写法，CEL 的宏（`exists`、`all`、`map` 之类）不支持，用到时保存会被拒、导入会提示并跳过；`{http.request.tls.*}` 里 SNI 以外的字段（版本、加密套件、客户端证书）和其他不认识的占位符在表达式里都当空字符串。
- 站点的 `bind`（只监听某个地址）导入时不保留，节点按自己的监听地址收。
- `{remote_port}` 是空的，没有 `{env.*}`。
- 导入时，同一作用域里有多个各带匹配器的修饰指令（比如两条 `header @a ...`、`header @b ...`）时，一个请求同时满足好几个只会用到第一个。
- `rewrite` 和被剥离的前缀（`handle_path`）不能同时用在一条规则上。

### 4. 证书
- 没有 on-demand TLS，没有 `tls internal`（没证书时用自签名的顶上）。
- 按本机 IP 选证书目前只在 TCP（HTTPS）上生效，HTTP/3 的无 SNI 连接仍然用默认证书。

### 5. 四层分流
- `--tls-passthrough` 只管 TCP。UDP 只有按 QUIC SNI 分流到一个回落地址（`--quic-fallback`），不能按名字分到多个后端。
- 透传给别人的名字，本节点就不会再为它答 TLS-ALPN-01 质询，ACME 要走 HTTP-01 或由后端自己签。

### 6. 静态文件和其他
- 没有 `file_server browse`（目录列表）、`precompressed`、`encode` 的按规则开关和 zstd（压缩是全局的 gzip / br）。
- 访问日志只有 JSON 文件这一种输出。
- 没有 `templates`；`abort` 导入时转成 403。`handle_errors` 和 `reverse_proxy` 里按状态码的 `handle_response` 只支持“出错时回一个 404”这一种（规则的 `mask_upstream_errors`），这个 404 固定带 `Cache-Control: private, no-store`，其他只加在错误页上的头不保留。没有主机名的站点（如 `:3443`）里的 `handle_errors` 在 Caddy 里也管同一端口上其他站点的错误，导入时这些站点的规则会带上 `mask_unreachable`：上游连不上回同样的 404，上游自己的 4xx/5xx 照常返回。

---

## 三、迁移建议

1. 纯域名反代、静态站点、SPA：直接用 `fucf caddy-import` 转换，看一遍警告，导入后停掉 Caddy。
2. Docker 里的服务：节点加 `--docker-socket /var/run/docker.sock`（fucf 要能读这个 socket），不用再把端口映射到 127.0.0.1。
3. 双栈纯 IP HTTPS：把两张 IP 证书放进 `--tls-cert-dir`（文件名或证书名就是那个地址），不再需要 Caddy 兜底。
4. 443 上还要把某些 SNI 或无 SNI 流量原样交给 Xray、独立 DoH 后端等：可以用 `--tls-passthrough` 代替前面的 HAProxy；需要 UDP 按名字分到多个后端、或用到 HAProxy 其他功能时，继续保留 HAProxy，fucf 监听回环端口并开 `FUCF_PROXY_PROTOCOL=true`，无 SNI 的 IP 证书也会按 PROXY 头里的目标地址选。
5. 用到上面“仍然缺的部分”里的功能（php_fastcgi、unix socket、负载均衡策略、主动健康检查等）的站点，先留在 Caddy 上。
