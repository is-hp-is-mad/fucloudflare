# fucloudflare

自托管的 Cloudflare 式边缘平台，单一二进制 `fucf`（Rust）。

| 模块 | 功能 |
|------|------|
| DNS | 权威 DNS（UDP/TCP），代理记录解析到边缘 IP；按访客国家 / 大洲 / 运营商（ECS 感知）调度到节点，带健康检查与故障切换，可按地区屏蔽解析 |
| 面板 | 内嵌的网页控制面板：DNS 记录、机群与节点（含分档限流）、调度规则、域名设置、规则、电子邮件路由、Workers；完全托管与 CNAME 接入两种模式 |
| 多节点 | 无主对等同步（`--role peer --peers ...`）：每个对等节点都可读写，配置、面板账户、Workers KV / D1 和各节点的上报（流量统计、安全事件）在节点之间双向同步，冲突按混合逻辑时钟后写者胜；`--role accelerate` 节点只拉取配置、内存运行、拒绝写入 |
| CDN | HTTP/1.1、HTTP/2、HTTP/3 (QUIC) 反向代理，WebSocket，gRPC，SNI 证书，边缘缓存与清除（Range、源站故障时回退到过期副本），brotli/zstd/gzip 压缩，图片缩放，源站故障转移 |
| 节点限流 | 每个节点可设周期流量配额（摘除 DNS / 开始限速 / 硬限流三档）和限速；超限节点自动退出 DNS 应答，硬限流后只返回提示页 |
| 证书 | 内置 ACME 客户端：向 Let's Encrypt 等 CA 自动签发并续期证书（DNS-01 / TLS-ALPN-01 / HTTP-01），也可上传自有证书 |
| 规则 | 重定向规则、请求/响应改写规则、托管改写（Managed Transforms）、缓存规则 |
| 电子邮件 | SMTP 收信与转发路由（不落盘）：按地址 / `+tag` / `*` 兜底转发或丢弃，SRS 发件人改写与退信回溯，转发的信加本域名的 DKIM 签名，支持外发中继（submission 587/465） |
| 分析 | 全机群的时间序列（分钟级 1 天、小时级 30 天）：请求数、流量、状态码、缓存命中、拦截数、协议版本，按节点、国家、主机名、路径拆分；重启不丢。可选的网页分析：本站自带的脚本按天统计页面浏览，不用 Cookie |
| WAF | 自定义规则、限速、托管规则集、人机验证（`js_challenge` / `managed_challenge`）、按 IP 威胁分的安全级别与 Under Attack 模式、自动防火墙、安全事件日志（全机群汇总）、规则共用的 IP 列表（`ip.src in $名字`） |
| 回源规则 | 按表达式改写回源地址 / 端口 / 协议 / Host 头 / SNI |
| Spectrum | 任意 TCP / UDP 端口转发，可选 PROXY protocol v1 |
| Workers | 在边缘节点运行 JavaScript（接口照 Cloudflare Workers，含 WebSocket、流、`node:` 模块） |

## 运行

```powershell
cargo run --release -- --ns ns1.yourdomain.com,ns2.yourdomain.com --edge-ip 203.0.113.10
```

| 参数 | 默认 | 说明 |
|------|------|------|
| `--dns-listen` | `0.0.0.0:53` | 权威 DNS |
| `--http-listen` / `--https-listen` | `0.0.0.0:80` / `0.0.0.0:443` | 边缘监听，`off` 关闭 |
| `--http3-listen` | 同 HTTPS 地址 | HTTP/3 的 UDP 监听地址，可与 HTTPS 不同端口（`Alt-Svc` 会通告它）；`off` 关闭 |
| `--h3-front-listen` | 无 | HTTP/3 前置入口：本机另一个占着 UDP 443 的 QUIC 服务（如带 `proxy` 伪装的 Hysteria 2）把普通 HTTP/3 访客用明文 HTTP 转到这个地址，见"HTTP/3 前置"。只应监听回环地址 |
| `--h3-front-cert` / `--h3-front-port` | 无 / `443` | 前置服务向访客出示的证书（PEM）和它的 UDP 端口；只对该证书覆盖的主机名通告 HTTP/3 |
| `--edge-ttl` | `300` | 指向边缘的 DNS 应答的 TTL（秒）：`--cname-base` 下的名字用它，代理记录用它但最多 300（记录自己的 TTL 不管用）。节点故障或流量超限后，最长这么久之后访客才被调度走 |
| `--dns-rrl` | `100` | 权威 DNS 的 UDP 响应限速（每个网络每个名字每秒的应答数），`0` 关闭，见"DNS 响应限速与内核层封禁" |
| `--ban-export` | 无 | 把自动防火墙和四层防护封禁的地址写成 nftables 脚本的文件路径，见"DNS 响应限速与内核层封禁" |
| `--ddos` 及 `--ddos-*` | 开 | 四层防护：按来源和网段数新连接、半开连接、UDP 包和无效的 QUIC 初始包，超过阈值的暂时封禁，见"四层防护（L3/4 DDoS）" |
| `--origin-client-cert` / `--origin-client-key` | 无 | 回源时出示的客户端证书和私钥（PEM），两个要一起给，见"回源时出示客户端证书" |
| `--mtls-ca` | 无 | 签发访客客户端证书的 CA（PEM，可多张）。配置后 HTTPS 和 HTTP/3 监听向访客要客户端证书（不强制），见"访客客户端证书（mTLS）" |
| `--leaked-passwords` | 无 | 泄露密码的 SHA-1 哈希表文件（每行一个），给规则字段 `cf.waf.credential_check.password_leaked` 用，见"泄露凭据检测" |
| `--release-key` | 无 | 发布公钥（见"滚动更新与自动回退"）。配置后本节点接受机群滚动发布的新版本，新版本不能用时自动回退；不配置则只能手动替换二进制 |
| `--proxy-protocol` | 关 | 边缘 TCP 连接必须以 PROXY protocol v1 头开始（仅用于只经可信四层代理可达的监听） |
| `--api-listen` | `127.0.0.1:8787` | 管理 API 与面板 |
| `--geoip-db` / `--geoip-asn-db` | 无 | MaxMind GeoLite2 Country / ASN 库；启用按大洲、国家、运营商调度和 `ip.geoip.*` 规则字段 |
| `--geoip-cn-db` | `--geoip-db` 同目录下的 `ip2region_v4.xdb`、`ip2region_v6.xdb`（如果有） | [ip2region](https://github.com/lionsoul2014/ip2region) 库（Apache-2.0 / MIT）：中国大陆地址的省份。GeoLite2 只知道约六分之一大陆地址的省份，按省份调度要靠它 |
| `--geoip-zx-accept-license` / `FUCF_GEOIP_ZX_ACCEPT_LICENSE` | `false` | 设为 `true` 表示你同意 [ZX IP地址数据库](https://ip.zxinc.org/) 的许可（免费，**仅限非商业使用**），节点才会下载并用它判断大陆 IPv6 地址的省份，见[按省份调度](#大陆-ipv6-地址的省份zx-ip地址数据库) |
| `--cname-base` | 无 | 该域名下的所有子名都解析到边缘（如 `cdn.example.com`，需委托给本服务）；CNAME 接入模式的域名把主机名 CNAME 到它 |
| `--panel-host` | 无 | 在边缘上以该主机名对外发布面板和管理 API（HTTPS，仍需令牌） |
| `--panel-origin` | 无 | 多节点承载面板：本节点把面板主机名的请求转给运行面板的节点（`ip[:port]`，HTTPS，按面板主机名校验证书），访客地址随 `X-Forwarded-For` 带过去；以面板主机名配置的同步对端也直连这里。这样面板的 DNS 记录可以开代理、解析到任意节点 |
| `--role` | `peer` | `peer`：可读写的控制面，与 `--peers` 双向同步；`accelerate`：只读的纯加速节点（见"无主对等同步与纯加速节点"） |
| `--peers` | 无 | 逗号分隔的同步对端：面板主机名或节点主机名（走 HTTPS），或 `http(s)://host:port`。旧的 `--primary` 仍被接受（并入 `--peers`），已不推荐 |
| `--node-name` | 自动 | 本节点在机群里的名字；默认取 `--edge-ip` 所属的已登记节点，没有 `--edge-ip` 时取本机探测到的公网地址所属的节点 |
| `--auto-register` | `true` | 有 `--peers` 时，没有任何已登记节点与本机对得上（按 `--node-name`、`--edge-ip` 或探测到的公网地址）就把自己登记进机群，并补上自己记录里空着的 `colo`；机群里还没有别的节点时从不登记。`false` 关闭（见"节点自动探测与自动登记"） |
| `--acme-directory` | Let's Encrypt | 签发托管证书的 CA 的 ACME 目录地址；`off` 关闭。使用即表示同意该 CA 的服务条款 |
| `--acme-email` | 无 | 留给 CA 的联系邮箱（到期提醒） |
| `--edge-ip` | 无 | 边缘节点公网 IP；代理记录和 Spectrum 域名解析到它 |
| `--spectrum-bind` | `0.0.0.0` | Spectrum 监听绑定的本机 IP |
| `--smtp-listen` | 无（关闭） | SMTP 收信监听地址（如 `0.0.0.0:25`）；配置后本节点启用电子邮件路由 |
| `--mail-host` | 无 | 本节点在 SMTP 问候语与 MX 建议里使用的主机名（可逗号分隔多个，第一个用于 banner） |
| `--mail-relay` | 无 | 外发邮件中继（`smtp://[user:pass@]host[:587]` 强制 STARTTLS，或 `smtps://[user:pass@]host[:465]` 隐式 TLS）；出方向 25 端口受限的云主机必须配置 |
| `--cache-mb` | `512` | 边缘缓存内存层的上限（MiB）；进程有内存上限（cgroup v2 的 `memory.high`，没有就 `memory.max`，如 systemd 的 `MemoryHigh=`）时最多取它的四分之一（不低于 32 MiB），启动日志里有配置值、找到的上限和实际值 |
| `--cache-disk-mb` / `--cache-disk-dir` | 不设时取所在磁盘剩余空间的十分之一（150 MiB 到 1 GiB） / `<数据目录>/cache` | 边缘缓存的磁盘层大小（MiB，`0` 为只用内存）和目录：放内存里放不下的、以及重启前缓存的对象 |
| `--cache-reserve-dir` | 无（关闭） | Cache Reserve 的目录：磁盘层淘汰的、开了 `cache_reserve` 的域名的对象移到这里，可以放在另一块盘上；要有磁盘层，不能和磁盘层同一个目录；要用专用目录，里面读不出来的 `.c`、`.k`、`.tmp` 文件会被删掉 |
| `--cache-reserve-mb` / `--cache-reserve-max-object-mb` / `--cache-reserve-days` | `10240` / `32` / `30` | Cache Reserve 的总大小（MiB）、单个对象上限（MiB）和保留天数（这么多天没人访问就删，和 Cloudflare 默认的 30 天一样） |
| `--data-dir` | `data` | 配置 `state.json`、`api_token`、分析数据 `analytics.json`、安全事件 `events.json`、ACME 账户 `acme_account.json`、本节点流量计数 `usage.json`、和各 peer 的同步进度 `sync-cursors.json`（重启后接着拉取，不再全部重拉） |
| `--api-token` | 自动生成 | 机群自己的 API 令牌（节点之间、运维脚本用，拥有全部权限，只放在 peer 节点上）；不给时生成一个存进 `<数据目录>/api_token`。纯加速节点在这里给它的加速凭据（`fucf accelerate-key` 生成，见"加速凭据"） |
| `--ns` | `ns1.fucf.local,ns2.fucf.local` | 本部署的名称服务器主机名，分配给新建的域名；面板的"系统设置"里设过名称服务器以后，以那里为准，见"系统设置" |
| `--dns-roots` | 互联网的 13 个根服务器 | 查域名委托时从哪些根服务器问起（`地址:端口`，逗号分隔），只有自建 DNS 根的内网才需要改；其下各级都用第一个的端口 |
| `--ip-reputation` | `true` | 按公开黑名单给访客地址打威胁分（每 12 小时拉取），供安全级别和 `fcf.threat_score` 使用；`false` 关闭 |
| `--tls-cert-dir` | 无 | 别的工具签发、续期的证书所在目录（acme.sh、certbot、Caddy 的存储，或手写的 `名字.crt` + `名字.key`），可逗号分隔多个；配置里没有证书的名字用它们，每分钟重新看一次 |
| `--tls-default-sni` | 无 | TLS 客户端不带 SNI（按 IP 连接）、而连接到的本机地址又没有自己的 IP 证书时当作的服务器名，例如本节点的公网地址。有 IP 证书时（`--tls-cert-dir` 里或配置里，名字就是那个地址），IPv4 和 IPv6 各用各的 |
| `--acme-webroot` | 无 | 外部 ACME HTTP-01 质询的 webroot 目录（`<目录>/.well-known/acme-challenge/<令牌>`），让 fucf 自己占 80 端口而不用 Caddy / nginx |
| `--export-domains` | 无 | 域名列表变化时把全部托管域名（加面板主机名和 CNAME 基础域名）每行一个写进这个文件（给 HAProxy 的 `-m dom -f` 用） |
| `--quic-fallback` / `--quic-fallback-sni` | 无 | 与另一个 QUIC 服务（如 Hysteria 2）共用 UDP 443：按 QUIC Initial 里的 SNI 分流，不属于托管域名（或在 `--quic-fallback-sni` 里列出）的转到这个本地地址，见"原生反向代理、Hysteria 2 回落、`/cdn-cgi/*` 与节点内回源" |
| `--warp-upstream` | 无 | `/cdn-cgi/fucf-warp` 的本地流式后端（如 `h2c://127.0.0.1:10002/ray`） |
| `--proxy-listen` / `--proxy-tls-listen` / `--proxy-h3-listen` | 无 | 原生反向代理的监听（HTTP/1.1 + h2c，`ip:port[=标签]`；TLS + HTTP/2；QUIC / HTTP/3），可逗号分隔多个，规则见 `/proxy/rules` |
| `--file-root-allow` | 无 | 带 `file_root` 的反代规则可以提供文件的目录（含其下所有内容），可逗号分隔多个；不配置时一个文件都不提供 |
| `--proxy-log-dir` | 无 | 反代规则的按站点访问日志目录：设了 `access_log` 的规则每个请求写一行 JSON 到 `<目录>/<名字>.log`，满 100 MB 换成 `.log.1`；不配置时不记 |
| `--docker-socket` | 无 | Docker 的 API socket（如 `/var/run/docker.sock`）：给了它，反代上游里只有一段的主机名（`http://app:8080`）先当容器名、再当 compose 服务名去问 Docker，连它在容器网络里的地址（Host 头和 TLS 名字不变），和 Caddy 在同一个 compose 网络里一样；查不到的照常走 DNS |
| `--tls-passthrough` | 无 | 按 SNI 把 TLS 连接原样（不解密）转给别的服务，相当于以前 HAProxy 在 443 前面做的四层分流：`名字=主机:端口[;proxy=v1\|v2][;port=本机端口]`，名字是主机名、`*.example.com` 或 `nosni`（不带 SNI 的连接），可逗号分隔多个；`proxy` 先发 PROXY 协议头，`port` 只在那个本机端口的监听上生效；其余连接照旧由 fucf 处理。只管 TCP，UDP 443 用 `--quic-fallback` |
| `--backup-dir` / `--backup-every-hours` / `--backup-keep` | `<数据目录>/backups` / `6` / `28` | 本节点备份的位置、间隔（小时，`0` 为不备份）和保留份数，见"备份与恢复" |
| `--hyperdrive-private-origins` | 关 | 允许 Hyperdrive 连回环、内网等保留地址上的数据库（环境变量 `FUCF_HYPERDRIVE_PRIVATE_ORIGINS`）；云元数据和链路本地地址开了也不连，见"Hyperdrive（PostgreSQL）" |
| `--analytics-engine-retention-days` / `--analytics-engine-max-mb` | `90` / `1024` | Workers Analytics Engine 数据点的保留天数和本节点数据文件的上限（MiB，超过时从最旧的点删起；环境变量 `FUCF_ANALYTICS_ENGINE_RETENTION_DAYS` / `FUCF_ANALYTICS_ENGINE_MAX_MB`），见"Workers Analytics Engine" |
| `--restore-from` | 无 | 启动时并入这份备份（这里更新的保留），用于从备份恢复机群 |
| `--write-copies` / `--write-wait-ms` / `--write-strict` | `2` / `5000` / 关 | 一次修改要在几个节点上（含本节点）存好才回答、最多等多久、等不到时是否回 503，见"备份与恢复" |
| `--failover-after-mins` | `10` | KV 命名空间或 D1 数据库的主节点、滚动更新的协调节点这么久没消息时，由 leader 接替（`0` 不换），见"主节点、协调节点永久离线" |

所有参数都有 `FUCF_*` 环境变量，见 `fucf --help`。

## 自己部署

没有哪个域名、节点名或服务商是写死的：换成你自己的就行。一台机器就能跑，之后再加节点。

1. 准备一个域名（下面用 `example.com`）和一台有公网地址的 Linux 主机，放行 TCP 80 / 443、UDP 443 和 UDP / TCP 53。
2. 构建：`cargo build --release`（或 `scripts/deploy/build-linux.sh` 出静态的 Linux 二进制），把 `target/release/fucf` 放到 `/usr/local/bin/fucf`。
3. 启动（`scripts/deploy/fucf.service` 是可用的 systemd 单元，参数写进 `/etc/fucf/fucf.env`）：

   ```bash
   fucf --ns ns1.example.com,ns2.example.com --edge-ip 203.0.113.10 \
        --cname-base cdn.example.com --panel-host dashboard.example.com --data-dir /var/lib/fucf
   ```

4. 在注册商那里把 `ns1.example.com`、`ns2.example.com` 登记成 glue（指向节点的地址），再把 `example.com` 的 NS 改成它们。
5. 打开 `https://dashboard.example.com`（还没证书时用 `ssh -L 8787:127.0.0.1:8787` 连 `http://127.0.0.1:8787`），用 `--api-token`（或数据目录下的 `api_token` 文件）初始化第一个管理员。
6. 在面板里加域名 `example.com`，它会先等注册局那里的 NS 指过来再启用（见"新域名先验证名称服务器"）。名称服务器的地址可以在"系统设置"里直接指到节点（不用自己加 A / AAAA 记录），见下节。
7. 加节点：在新机器上用同样的参数加 `--peers dashboard.example.com --api-token <同一个令牌>` 启动，它会自己登记进机群（见"节点自动探测与自动登记"）。

`scripts/deploy/install-node.sh` 是装在 haproxy SNI 分流后面的安装脚本：`DOMAIN=example.com NODE=… PRIMARY=… EDGE_IPS=… API_TOKEN=…`；重装时没给的值沿用这台节点现在的 `fucf.env`。

## 系统设置

面板的"系统设置"页（只有管理员看得到，`GET / PATCH /system/settings`）放整个机群共用的设置，改了以后经节点之间的同步自动到所有节点，不用逐台改 `fucf.env`、也不用重启：

- 部署名称：浏览器标题、侧边栏、登录页上的名字，也是验证器 App 和通行密钥里显示的名字。留空为 `fucloudflare`。
- 名称服务器：完全托管的域名用哪些 NS，以及每个 NS 由哪个节点回答。选了节点的，本机群直接用那个节点的 IPv4 / IPv6（可以只用其中一种）回答这个主机名的 A / AAAA，委托应答的附加记录、区域传送和 NSEC 都按它来，换节点不用再改记录；没选节点的，照旧按它所在域名里的 A / AAAA 记录。保存前会检查：主机名合法、没有重复、节点存在且有对应的地址；在本机群某个域名里的主机名，要么选了节点、要么已有 A / AAAA 记录（防止一个拼写错误让所有域名都解析不了）。正在负责某个 NS 的节点不能删、不能改名、不能去掉它用到的地址。
- 已有域名的 NS 不会自动改：新建的域名用新列表；"用到所有域名"（`POST /system/settings/apply_name_servers`）一次把所有域名改过来（SOA 序列号随之增加，辅 DNS 会重新传送）。注册商那里的 NS 和 glue 要自己去改成一致。
- 没设过名称服务器时，各节点照旧用自己启动时的 `--ns`；"改回启动参数"就回到这个状态。旧版本节点不认识这些设置，照旧按自己的 `--ns` 回答，所以混跑期间先别改名称服务器。

每个节点自己的启动参数（节点名、CNAME 基础域名、面板主机名、边缘 IP）在"启动参数"那一页只读显示，它们要在各节点的 `fucf.env` 里改。

## 新域名先验证名称服务器

完全托管（`full`）的域名加进来以后是 `pending`（面板显示"等待验证"），要在注册局那里查到 NS 指向本平台才启用（`src/zonecheck/`）：

- 从 DNS 根一层层问到域名的上级（`example.com` 问 `com`），不问自己、也不问公共递归，免得问到自己的答案或旧缓存。
- 名称服务器有多个时，注册商那里**至少填两个**就行，旁边有别家的 NS 也可以（CA 验证时可能问到别家那台，证书会签不下来，要签证书最好只留本平台的）。
- 等待期间可以先加记录、改规则，本平台的名称服务器也会回答它的解析；但不代理（边缘回 404"还没有启用"）、不签证书、不收发邮件。
- 什么时候查：有人向本平台的名称服务器问到这个域名时马上查；领头节点第一个小时每 2 分钟、第一天每 10 分钟、之后每小时查一次（四周后每 6 小时）；面板的"立即检查"（`PUT /zones/{id}/activation_check`）随时可以查。
- 启用时，没有通配符证书的域名会自动申请一张（根域名加通配符）。
- 管理员可以"跳过验证"直接启用（比如只在内网解析的域名），以后也不再查。

启用以后每 6 小时查一次：NS 里没有本平台的，面板会提醒，域名照常服务。只有普通用户通过验证启用的域名，连续 7 天这样才会停止服务（状态 `moved`），NS 改回来自动恢复。查询失败从来不算数。

普通用户添加的域名多几条：NS 要改成面板指定的那两个，而且只能是这两个（大家看到的名称服务器都一样，光指过来分不出是谁添加的）；CNAME 接入要在原 DNS 加一条 `_fucf-verify` TXT；7 天没验证的不再占住域名，别人添加同一个域名时会连记录一起删掉。`--ns` 没有公网名字的部署（默认的 `ns1.fucf.local`）、同一用户已启用域名的子域名、仅证书的域名、管理员的 CNAME 接入都不用等。

升级前就有的域名不受影响，设置也不变，也不会因为 NS 被停。退回旧版本的话，旧版本不认识"等待验证"，会马上服务所有等待中的域名。

## 管理 API

基址 `http://127.0.0.1:8787/client/v4`，认证头 `Authorization: Bearer <token>`，响应信封与 Cloudflare v4 一致。
用户自己的 API 令牌和 Global API Key 见下面的“开放 API”。完整的接口文档：[docs/api.md](docs/api.md)。
zones 与 dns_records 的路径和字段与 Cloudflare 兼容；其余资源是简化的自有结构。
路径末尾的 `/` 会被去掉再处理（`GET /zones/?name=example.com` 等同于 `GET /zones?name=example.com`），权限和域名归属也按去掉后的路径检查；
只有 Workers KV 的 `.../values/{key}` 例外，键本身可以以 `/` 结尾。

```
/system                                  GET              角色（peer / accelerate）、节点名、配置版本、NS、CNAME 基础域名，以及各对端的同步状态
/system/settings                         GET PATCH        整个机群共用的设置（只有管理员）：部署名称 brand、名称服务器及各自对应的节点，见"系统设置"
/system/settings/apply_name_servers      POST             把现在的名称服务器用到所有域名
/analytics                               GET              所有域名的流量合计，?since= 同下
/warp/purge_cache                        POST             清除预留端点 /cdn-cgi/fucf-warp 的缓存：{"purge_everything":true} | {"files":[键...]} | {"prefixes":[键前缀...]}
/nodes[/{id}]                            CRUD             {"name", "ipv4", "ipv6", "continents": ["AS","OC"], "enabled", "traffic_dns_gb", "traffic_throttle_gb", "traffic_limit_gb", "traffic_period", "traffic_reset_day", "traffic_allowance_gb", "rate_limit_mbps"}；
                                                          返回值带 healthy、副本状态（配置版本、是否同步、最后上报时间）和 traffic（本周期已用字节数、状态）
/steering[/{id}]                         CRUD             {"name", "priority", "countries", "regions", "continents", "asns", "as_orgs", "action": "route|fastest|block", "nodes": [...]}
/steering/test?ip=                       GET              这个地址被定位到哪里（国家、省份、大洲、ASN）、命中哪条规则、所在网络的实测排名
/steering/measured                       GET              各节点实测的访客握手往返时间：{网络: {节点: {"ms", "samples", "age"}}}，见"实测调度与故障切换"
/email/status                            GET              本节点 SMTP 监听地址、主机名、中继配置与最近转发活动
/zones                                   GET POST         {"name", "type": "full|partial"}
/zones/{id}                              GET PATCH DELETE
/zones/{id}/dns_records[/{id}]           GET POST PUT PATCH DELETE   与 Cloudflare 相同的字段，另有 "origin"：已代理记录的高级回源选项（见下）
/releases[/{sha256}]                     GET PUT DELETE   滚动发布，见"滚动更新与自动回退"
/zones/{id}/settings[/{name}]            GET PATCH        {"value": ...}
/zones/{id}/purge_cache                  POST             {"purge_everything":true} | {"files":[...]} | {"prefixes":[...]} | {"hosts":[...]} | {"tags":[...]}
/zones/{id}/custom_certificates[/{id}]   CRUD             {"certificate": PEM, "private_key": PEM, "hosts": [...]}；返回值带 expires_on
/zones/{id}/origin_ca                    GET POST DELETE  域名自己的源站 CA：创建（已有则 409）、查看 CA 证书（从不返回 CA 私钥）、删除，见"源站 CA"
/zones/{id}/origin_ca/sign               POST             {"hostnames": [...], "days": 365}：为源站签发证书，返回证书和只显示这一次的私钥
/zones/{id}/ssl/certificate_packs[/{id}] GET POST PATCH DELETE   {"hosts": [...], "validation_method": "auto|dns|tls-alpn|http"}；PATCH 立即重试
/zones/{id}/firewall/rules[/{id}]        CRUD             {"expression", "action", "priority", "enabled", "description"}
/zones/{id}/rate_limits[/{id}]           CRUD             {"expression", "threshold", "period", "mitigation_timeout", "action", "characteristics", "status_codes"}，见"限速的计数方式"
/zones/{id}/security/events              GET
/zones/{id}/origin_rules[/{id}]          CRUD             {"expression", "origin_host", "origin_port", "origin_scheme", "host_header", "sni", "priority"}
/zones/{id}/redirect_rules[/{id}]        CRUD             {"expression", "target_url", "status_code", "preserve_query_string", "priority"}
/zones/{id}/transform_rules[/{id}]       CRUD             {"expression", "rewrite_path", "set_request_headers", "remove_request_headers", "set_response_headers", "remove_response_headers"}
/zones/{id}/cache_rules[/{id}]           CRUD             {"expression", "cache": true|false, "edge_ttl", "ignore_query", "cache_key_headers", "cache_key_cookies", "priority"}
/zones/{id}/dnssec                       GET PATCH        {"status": "active|disabled"}；GET 返回给注册商的 DS 记录
/zones/{id}/custom_hostnames[/{id}]      GET POST PATCH DELETE   {"hostname", "custom_origin_server"}，没有 PUT，见"自定义主机名（SSL for SaaS）"
/zones/{id}/origins/health               GET              本节点对这个域名各源站地址的健康检查结果（域名设置 origin_check_path）
/zones/{id}/dns_analytics                GET              本节点自启动以来为这个域名应答的 DNS 查询数：{"total", "by_type", "by_rcode"}
/zones/{id}/email                        GET PATCH        域名邮件路由开关、规则、当前 MX/SPF/DKIM 及缺失的建议 DNS 记录；PATCH {"dkim_selector", "dkim_private_key"}
/zones/{id}/email/rules[/{id}]           CRUD             {"address", "action": "forward|drop", "destinations": [...], "enabled", "description"}
/zones/{id}/analytics                    GET              ?since=-1440（分钟）| 90m | 24h | 7d（默认 24h，最长 30d），?step= 分钟
/zones/{id}/logs/requests                GET              应答节点上这个域名最近的请求：?since=游标 &limit= &status=404|5xx &host= &path=前缀 &ip=，见“请求日志”
/zones/{id}/logpush/jobs[/{id}]          CRUD             {"name", "destination": "https://...", "enabled", "status_min", "batch_seconds"}
/zones/{id}/waiting_rooms[/{id}]         CRUD             {"name", "host", "path_prefix":"/shop", "total_active_users", "new_users_per_minute", "session_minutes", "enabled"}，见“等候室”
/zones/{id}/api_gateway/operations[/{id}] CRUD            {"method", "host", "endpoint":"/users/{id}", "request_body_schema", "request_body_required"}；POST 可传数组，DELETE 可批量，见“API Shield”
/zones/{id}/api_gateway/openapi          POST             请求体为 OpenAPI 3 文档（只读 JSON），?host=
/zones/{id}/spectrum/apps[/{id}]         CRUD             {"protocol":"tcp/2222", "dns":{"name":"ssh"}, "origin_direct":["tcp://192.0.2.1:22"], "proxy_protocol":"off|v1"}
/zones/{id}/workers/routes[/{id}]        CRUD             {"pattern":"example.com/api/*", "script":"name"}
/workers/scripts[/{name}]                GET PUT DELETE   PUT 的请求体即 JS 源码，或只含一个模块的 wrangler 式 multipart 上传，见“Workers”
/workers/scripts/{name}/settings         GET PATCH        {"vars": {"KEY":"value"}, "kv_bindings": {"名字": 命名空间 id}, "d1_bindings": {"名字": 数据库 id}, "crons": ["*/5 * * * *"]}
/workers/scripts/{name}/scheduled        POST             {"cron": "*/5 * * * *"}：立即运行一次 scheduled()
/workers/services/{name} 等              GET PUT POST     wrangler deploy 要问的接口（services、schedules、routes、subdomain……），见“Workers”
```

### 高级回源（记录上的 `origin`）

已代理的 A / AAAA / CNAME 记录可以带一组回源选项（`NODE` 记录另见下面），说明"连到这条记录的内容之后，怎么跟它说话"：

```json
{ "type": "A", "name": "app", "content": "203.0.113.5", "proxied": true,
  "origin": { "sni": "edge.cdn.example", "host_header": "app.origin.example", "port": 443, "scheme": "https" } }
```

| 字段 | 默认 | 说明 |
|------|------|------|
| `sni` | 同回源 Host | TLS 握手时报给源站的域名。填了就用 HTTPS 回源（除非 `scheme` 另有指定；与 `scheme: "http"` 同时出现会被拒绝） |
| `host_header` | 访客访问的域名 | 发给源站的 `Host` 请求头 |
| `port` | HTTPS 443 / HTTP 80 | 源站端口 |
| `scheme` | 跟随域名的 `ssl` 模式 | `http` 或 `https` |
| `weight` | 1 | 1–100：同名的多个地址按权重轮流分请求（如 3 和 1：每 4 个请求里前一个地址拿 3 个），见域名设置 `session_affinity` |
| `tunnel` | 无 | 隧道 id：经这个隧道回源（见"隧道"）；只能用记录所在域名的所有者的隧道 |
| `tunnel_mode` | `fallback` | `only`（总是经隧道，记录内容只是占位）或 `fallback`（源站连不上时才经隧道）；只和 `tunnel` 一起用 |
| `tunnel_fallback_status` | 无 | `fallback` 时也当作失败、改走隧道的源站状态码（500、502–504、520–527、530，最多 8 个） |

典型用途：源站自己也在别的 CDN 后面（例如用了 Cloudflare 自定义主机名，再配一个优选地址）——记录内容填要连的地址，
`sni` 填握手用的域名，`host_header` 填真正要访问的域名，两者可以不同。证书是否校验仍由域名的 `ssl` 模式决定
（`strict` 时按 `sni` 校验）。

- 每一项都可省略；全部留空等于没有选项。`PATCH` 时不带 `origin` 表示不动，带空对象 `{}` 表示清除。
- 匹配到的回源规则（`origin_rules`）逐字段优先于记录上的选项；回源规则用 `origin_host` 把请求改送别处时，
  记录上的选项不再适用（它们描述的是记录内容那个源站）。
- 同名的多条地址记录各带各的选项；故障转移只在选项相同（`weight` 不算）的地址之间进行。CNAME 记录的选项对它最终解析到的地址生效（这些地址的权重都按 1）。
- 不影响 DNS 应答，也不影响缓存键（仍按访客访问的域名）。
- 旧的 `node` 字段（经某个节点回源）不再接受新设置，已有的记录不改就照常工作；要回源到机群里的节点，用下面的 `NODE` 记录。

### 内部回源（`NODE` 记录）

把一个名字回源到机群里某个节点自己身上的服务（它的 127.0.0.1、::1，或只有它连得到的地址）。这是一种单独的记录类型，
不和 A / AAAA 混在一起：

```json
{ "type": "NODE", "name": "grafana", "content": "jp", "origin": { "address": "127.0.0.1", "port": 3000 } }
```

- `content` 是节点名（`GET /nodes` 里的名字），写入时节点必须存在；`origin.address` 默认 `127.0.0.1`，可选 `::1` 或任意地址 / 主机名。
- 协议默认 HTTP（本机服务很少有证书），`https` 时不校验证书；`port`、`host_header`、`sni`、`weight` 和回源规则照常生效。
- 总是代理，DNS 应答边缘的地址，不出现在域名导出里；同名不能再有 A / AAAA / CNAME。多条 `NODE` 记录按权重分请求。
- 请求落在指定节点就直接连地址；落在别的节点时，经 HTTPS 转给指定节点（TLS 钉在机群的转发身份上，见"节点之间的转发"），带一个用边缘密钥派生的密钥签名的请求头（只认机群节点的来源地址、60 秒内有效），由它去连。WebSocket、gRPC 都能过。节点之后从列表里删掉的，访问回 530。
- 面板“DNS 记录”页的“添加内部回源”按钮：下拉选节点，下拉选 127.0.0.1 / ::1 / 其他地址。
- 只有管理员的域名能用（见下一节）。所有节点升级到这个版本之后再用：旧节点不认识 `NODE`，会把它当成不存在的记录。

### 非管理员域名的回源限制

所有者不是管理员的域名（没有所有者的域名算管理员的）不能回源到机群内部或私有网络：

- 不能建 `NODE` 记录，不能用记录的 `origin.node` 和回源规则的 `origin_node`；
- 已代理的 A / AAAA 记录、回源规则的 `origin_host`、Spectrum 应用的源站不能是回环、私有、链路本地、CGNAT 等保留地址
  （`127.0.0.1`、`10.0.0.0/8`、`192.168.0.0/16`、`100.64.0.0/10`、`::1`、`fc00::/7` 等），写入时返回 400；只做 DNS 不代理的记录不限。
- 回源时解析完名字还会再查一次：CNAME、`origin_host` 或 Spectrum 源站的域名解析到这类地址，以及域名换手前写下的记录，都会被拒绝。
  分层缓存的上层节点不受影响。

域名是否受限（存在域名上的 `restricted_origins`）跟着所有者的角色走：非管理员建的域名、管理员把域名交给非管理员时立刻设上，
账户变化（改角色、删用户）时和每 5 分钟在持有账户数据的节点上重新核对一次，并同步到所有节点。

### 域名设置

| 名称 | 取值 | 说明 |
|------|------|------|
| `ssl` | `flexible` / `full`(新域名默认) / `strict` | 回源用 HTTP / HTTPS 不验证书 / HTTPS 验证书 |
| `mtls` | `off`(默认) / `on` | 只接受出示了有效客户端证书的访客，其余一律 403，见"访客客户端证书（mTLS）" |
| `always_use_https` | bool（新域名默认开） | HTTP 302 到 HTTPS；新域名的主机名有了证书才开始跳转，手动保存过这个设置以后就立即跳转 |
| `waf` | `block`(默认) / `log` / `off` | 托管规则集模式（见"托管规则集"） |
| `waf_sensitivity` | `medium`(默认) / `high` / `low` | 托管规则集多少分就动手：高 5 分、中 10 分、低 20 分 |
| `waf_relax_authenticated` | bool（默认关） | 带像样 API 凭证（`Authorization`、`x-api-key` 等）的请求，JSON 或文本正文再按四分之一计分 |
| `waf_exceptions` | 数组（默认空，最多 64 条） | 托管规则的例外：按主机名、路径、规则编号、请求位置跳过 |
| `vuln_patches` | `default`(默认) / `off` | 漏洞虚拟补丁：`default` 跟随账户设置，`off` 这个域名不检查（见"漏洞虚拟补丁"）；和 `waf` 无关 |
| `development_mode` | bool（默认关） | 绕过缓存 |
| `http2` | bool（默认开） | 向访客提供 HTTP/2；关闭后 TCP 上只有 HTTP/1.1 |
| `http3` | bool（默认开） | 提供 HTTP/3 (QUIC)，通过 `Alt-Svc` 头和 HTTPS DNS 记录通告；关闭后两者都不再通告 |
| `edge_nodes` | 节点名数组（默认空） | 只由这些节点服务该域名；空表示所有节点，按访客位置调度 |
| `security_level` | `off` / `essentially_off` / `low` / `medium`(默认) / `high` / `under_attack` | 按访客 IP 的威胁分决定谁要先过人机验证（见"安全级别、IP 纯净度与页面内人机验证"）；`under_attack` 时所有访客都要过（防火墙的 `skip` 规则可豁免，如回调接口） |
| `scrape_limit` | `off`(默认) / `log` / `on` | 抓取限制：读页面远多于正常访客的先停一会儿，上限按站点流量实时算（见"抓取限制"） |
| `pentest_guard` | `on`(默认) / `off` | 反 AI 渗透保护：网页里放一段声明，没有授权任何人做渗透测试（见"反 AI 渗透保护"） |
| `pentest_guard_hosts` | 对象（默认空，最多 200 个） | 单个主机名或 `*.上级` 自己的开关，如 `{"app.example.com": "off"}`，没写的跟随 `pentest_guard` |
| `pentest_guard_visible` / `pentest_guard_confirm` | bool（默认关）/ bool（默认开） | 声明让访客也看得到 / 高风险访客先勾选确认才能看网页 |
| `challenge_script` | bool（默认开） | 把 fucf 的验证脚本注入站点的 HTML 页面：后台静默完成验证，并就地处理被要求验证的 `fetch` 请求 |
| `browser_cache_ttl` | 秒（默认 0） | 边缘会缓存的内容，浏览器缓存时间不足该值时提到该值；0 表示不改源站的 `Cache-Control` |
| `hsts_max_age` / `hsts_include_subdomains` | 秒（默认 0）/ bool | HTTPS 响应带 `Strict-Transport-Security`；0 表示不发 |
| `grpc` | bool（默认开） | 代理 gRPC：经 HTTP/2 或 HTTP/3 到达、`Content-Type` 为 `application/grpc` 的请求以 HTTP/2 回源 |
| `origin_check_path` / `origin_check_interval` | 路径（默认空，最长 256 字节）/ 秒（默认 30，10–3600） | 源站主动健康检查：每个节点按这个间隔向域名里已代理的 A/AAAA 记录的每个地址发 GET 请求这个路径（按访客访问该名字的方式连过去，5 秒超时，User-Agent `fucf-health/<版本>`；回源规则改送别处的地址、通配符名字和暂停的域名不查）。2xx/3xx 算通过，连续两次失败（无应答或别的状态码）的地址排到最后，通过一次就恢复；`GET /zones/{id}/origins/health` 查看本节点的检查结果（`name`、`address`、`healthy`、`failures`、`checked_at`、`detail`；面板：域名 → SSL/TLS → 源站 → 源站健康） |
| `non_secret_request_headers` | 请求头名数组（默认空，最多 64 个，不分大小写、不能重复） | 这个域名的改写规则设的请求头里哪些的值不是密钥：用加速凭据启动的加速节点照样收到这些值，只设了这些头的域名不再需要完整节点，见"加速节点收不到的密钥"（面板：域名 → 缓存 → 缓存设置 → 加速节点） |
| `cache_tier_node` | 节点名（默认空） | 分层缓存：其他节点的 GET/HEAD 请求经这个节点回源（HTTPS，按访客的方式请求它），它的缓存供全机群共用，源站只被它请求；该节点刚失败过时改为直接回源。建议选离源站近的节点。保存时不检查节点是否存在：写的不是机群里的节点、在它自己身上、或请求已被回源规则或记录的 `origin.node` 送去别处时，不分层（面板：域名 → 缓存 → 缓存设置 → 分层缓存） |
| `cache_chunking` | 字节（默认 0） | 大文件分片缓存：不小于这个大小的对象按 512 KiB 一片存进边缘缓存，Range 请求只读涉及的片；0 为关闭，否则 524288 到 33554432（见"缓存"里的"大文件分片"；面板：域名 → 缓存 → 缓存设置 → 大文件分片） |
| `cache_stream_miss` | bool（默认关） | 边收边发：缓存里没有的文件（声明了长度、256 KiB 到 32 MiB）从源站边收边发给访客，同时存进缓存；这期间来要同一个文件的人接着同一次下载。源站中途断开时访客看到的是下载中断而不是错误页，什么也不会存下（面板：域名 → 缓存 → 缓存设置 → 大文件分片） |
| `origin_preconnect` | bool（默认关） | 提早连接源站：访客的 TLS 握手一开始就去连源站（含源站的 TLS 握手），请求到了直接用；已有可用的连接时不多连，5 秒没用上就关掉。源站同时只能处理一条连接的不要开（面板：域名 → SSL/TLS → 加密） |
| `cache_reserve` | `off`（默认）/ `on` | Cache Reserve：节点磁盘层淘汰的这个域名的对象移进节点的 Cache Reserve 目录，再有人访问时从那里读回、放回上层，见"缓存"里的"Cache Reserve"（面板：域名 → 缓存 → 缓存设置 → Cache Reserve） |
| `cache_deception_armor` | `on`（默认）/ `off` | 缓存欺骗防护（Cloudflare 的 Cache Deception Armor）：只凭路径扩展名缓存的应答（源站没给 `public` / `s-maxage`、也没有缓存规则），是 HTML 或 JSON 时不缓存；路径最后一段 `;` 后面的部分不算扩展名，带编码分隔符（`%2f`、`%5c`、`%3b`、`%3f`、`%23`、`%00`）的路径不按扩展名缓存。防的是 `/account/x.css`、`/account;x.css` 这种源站当作 `/account` 应答、却被当成静态文件存下来给下一个访客的路径。`off` 和以前一样 |
| `cache_ignore_tracking_params` | bool（默认关） | 缓存键去掉跟踪参数（`utm_*`、`fbclid`、`gclid`、`dclid`、`msclkid`、`yclid`、`mc_eid`、`_ga`、`igshid`、`spm`）：不同推广链接共用一份副本。回源时照样带着这些参数，源站要是把它们写进页面，第一个访客链接里的值就会给所有人，所以默认不去掉 |
| `cache_vary_headers` | 请求头名数组（默认空，最多 8 个，不分大小写） | 源站的应答在 `Vary` 里写了这些请求头时，每个取值各存一份（同一地址最多 16 份，先存的先走），没列出的照旧不缓存。给别的网站用的字体、脚本、图片填 `origin`：每个网站各有一份，带着给它的跨域响应头；像 S3 那样只在请求带 `Origin` 时才给跨域响应头的源站也能正确缓存。带 `Access-Control-Allow-Credentials: true` 的，要源站写明公开或有缓存规则才存。`Cookie`、`Authorization`、`User-Agent` 这类能认出访客的不能填（面板：域名 → 缓存 → 缓存设置 → 缓存键） |
| `early_hints_links` | 字符串数组（默认空，最多 16 条） | 预加载提示：给这个域名的 HTML 页面（200 应答）加上 `Link` 头，见"预加载提示（代替 Early Hints）"（面板：域名 → 缓存 → 预加载与图片 → 预加载提示） |
| `image_resizing` | bool（默认关） | 图片缩放：`/cdn-cgi/image/<参数>/<路径>` 返回本站图片缩放、转换格式后的结果，见"图片缩放"（面板：域名 → 缓存 → 预加载与图片 → 图片缩放） |
| `api_shield_schema_action` / `api_shield_fallthrough_action` | `none`(默认) / `log` / `block` | 请求体不符合接口的 schema、请求不匹配任何登记的接口时怎么处理，见"API Shield" |
| `session_affinity` | bool（默认关） | 会话保持：同一个访客地址总是从同一个源站地址开始（同名的地址不变时）；该地址检查失败或刚拒绝过连接时照常换下一个。各地址分到的比例由记录的 `origin.weight` 决定（见"高级回源"） |
| `dns_transfer_to` | 地址或网段数组（默认空，最多 16 个） | 允许做区域传送（AXFR）的辅助名称服务器，如 `["192.0.2.53", "2001:db8:53::/48"]`，见"DNS：更多记录类型、辅助名称服务器、查询统计"（面板：域名 → DNS 记录 → DNSSEC 与区域传送 → 区域传送） |
| `email_routing` | bool（默认关） | 启用该域名的电子邮件路由（需配合开启 `--smtp-listen` 的节点与 MX 记录） |
| `decoy_subdomains` | bool（默认关） | 伪装子域：没有记录的名字也能解析，但边缘不应答（见"伪装子域"） |
| `auto_firewall` 及 `auto_firewall_*` | 见"自动防火墙" | 按近期安全事件自动封禁地址、网络，或切到受攻击模式 |
| `auto_level_restore` / `auto_level_until` | 字符串（默认空）/ unix 秒（默认 0） | 自动防火墙把域名切到受攻击模式期间自己记下的：恢复成哪个级别、到什么时候；不用手动设置 |
| `error_pages` | 对象（默认 `{}`） | 自定义错误页：键为 `5xx` / `block` / `ratelimit` / `1xxx`，值为 HTML（见"自定义错误页"） |
| `page_shield` | 对象（默认关） | 脚本监控：`{"enabled", "mode", "policy", "alerts"}`，见"Page Shield 脚本监控"（面板：域名 → 安全 → 页面防护 → Page Shield 脚本监控） |
| `managed_headers` | 数组（默认空） | 开着的托管改写的 id，见"托管改写（Managed Transforms）"（面板：域名 → 规则 → 改写 → 托管改写） |
| `hotlink_protection` / `hotlink_allowlist` | `off`(默认) / `on`；主机名数组（默认空，最多 32 个） | 防盗链：别的网站的页面引用这个域名的图片时回 403；白名单里的网站除外，见"Scrape Shield"（面板：域名 → 安全 → 人机验证与机器人 → Scrape Shield） |
| `email_obfuscation` | `off`(默认) / `on` | 邮箱地址混淆：HTML 页面里的邮箱地址改写成要由脚本还原的形式，见"Scrape Shield" |
| `server_side_exclude` | `off`(默认) / `on` | 服务端排除：页面里 `<!--sse-->` 和 `<!--/sse-->` 之间的内容不发给可疑的访客，见"Scrape Shield" |
| `ai_bots_protection` | `disabled`(默认) / `block` | 拦截名单里的 AI 爬虫（403），见"AI 爬虫控制"（面板：域名 → 安全 → 人机验证与机器人 → AI 爬虫） |
| `ai_bots_scope` | `all`(默认) / `training` | 拦截和 robots.txt 条目管全部 AI 爬虫，还是只管收集训练数据的（自有设置） |
| `is_robots_txt_managed` | `false`(默认) / `true` | 托管 robots.txt：在源站的文件后面追加 AI 爬虫的禁止条目，源站没有就生成一份 |
| `web_analytics` | `off`(默认) / `on` | 网页分析：HTML 页面加一行本站自带的统计脚本，按天汇总页面浏览，见"网页分析（Web Analytics）"（面板：域名 → 分析 → 网页分析） |

### 规则表达式

防火墙规则、限速、回源规则共用，语法是 Cloudflare 表达式的子集：

```
(http.request.uri.path contains "/admin" and not ip.src in {10.0.0.0/8 192.0.2.1})
  or lower(http.user_agent) matches "curl|wget"
```

- 字段：`http.host` `http.request.uri` `http.request.uri.path` `http.request.uri.query` `http.request.full_uri`
  `http.request.method` `http.user_agent` `http.referer` `http.cookie` `http.x_forwarded_for`
  `http.request.headers["name"]` `ip.src` `ssl`
  `ip.geoip.country` `ip.geoip.continent` `ip.geoip.asnum` `ip.geoip.as_org`（需要 GeoIP 库）
  `cf.threat_score`（或 `fcf.threat_score`，见"安全级别、IP 纯净度与页面内人机验证"）`fcf.ja4`（或 `cf.bot_management.ja4`，见"TLS 指纹（JA4）"）
  `cf.tls_client_auth.cert_verified`（或 `fcf.client_cert_verified`，访客出示了经节点验证的客户端证书，见"访客客户端证书（mTLS）"）
  `cf.api_gateway.request_violates_schema` `cf.api_gateway.fallthrough_detected`（见"API Shield"）
  `cf.waf.credential_check.password_leaked`（登录请求的密码在泄露密码表里，见"泄露凭据检测"）
  `fcf.signed_url.valid` `fcf.signed_url.expired`（链接带的签名有效 / 已过期，见"签名 URL"）
  `fcf.bot.ai_crawler` `fcf.bot.ai_crawler.purpose`（是不是名单里的 AI 爬虫、它的用途，见"AI 爬虫控制"）
- `http.request.uri.path`（以及 `http.request.uri`、`http.request.full_uri` 里的路径）是规范化之后的路径，和 Cloudflare 一样：字母、数字和 `-._~` 的转义解开，其他转义统一成大写，
  `\` 当 `/`，连着的 `//` 合成一个。所以写 `/admin` 的规则对 `/%61dmin`、`//admin` 同样有效。限速的 `path` 和 Worker 路由也按这个比较。
  访客原样发来的用 `raw.http.request.uri.path`、`raw.http.request.uri`、`raw.http.request.full_uri`，源站和 Worker 收到的也是原样的。
- 运算符：`eq ne contains matches wildcard in lt le gt ge`（及 `== != ~ < <= > >=`），`and or not`（及 `&& || !`）
- 通配符只在 `wildcard`（不分大小写）和 `strict wildcard`（分大小写）里有效，和 Cloudflare 一样：`*` 代表任意文字（包括 `/`），要匹配整个值，
  如 `http.request.uri.path wildcard "/api/rpc2/*"`；不能连写两个 `*`，星号本身写 `\*`。`eq`、`in`、`contains`、`starts_with` 里的 `*` 就是一个星号，
  `path eq "/api/*"` 什么都匹配不到：API 保存时在 `messages` 里提醒，面板在规则旁标出来。
- 函数：`lower() upper() url_decode() len() starts_with(x,"p") ends_with(x,"s")`
- IP 列表：`ip.src in $office`（见下面的"IP 列表"）。
- 空表达式匹配所有请求。

防火墙动作：`block`、`js_challenge`（人机验证，浏览器看起来可疑时才要点击）、`managed_challenge`（总是要点击一次）、`log`、`skip`（放行并跳过 API Shield 的处理、限速与托管规则）。按 `priority` 升序执行。

## 面板、节点与调度

面板在管理 API 的根路径（`http://127.0.0.1:8787/`），设置了 `--panel-host` 时也可经边缘的 HTTPS 访问；用 API 令牌登录。

面板里每个域名的每一类设置、每个节点、用户、列表、代理规则、隧道和人机验证组件都有自己的一页和自己的地址（`#/zone/{id}/security/bots`、`#/fleet/{节点名}`），刷新、收藏和发给别人都回到同一页；拆分以前的地址打开那一类的第一页。

面板有中文和英文两种语言：默认跟随浏览器的语言（`zh` 开头为中文，其他为英文），顶栏和登录页的语言按钮可以切换，选择记在浏览器里（`localStorage` 的 `fucf_lang`）。面板以中文写成，英文词典在 `src/panel.html` 末尾的 `I18N_EN`；改了面板的中文文字后，运行 `node scripts/ui/panel-i18n.mjs` 列出缺英文的片段，`node --test scripts/ui/panel-i18n.test.mjs` 检查词典覆盖了全部文字。

**接入模式**（域名的 `type`，可在面板里切换）

- `full` 完全托管：把域名的 NS 指向本服务，所有记录在这里管理，代理记录直接解析到边缘节点。
- `partial` CNAME 接入：域名留在原 DNS 服务商，把主机名 CNAME 到 `<名字>.<cname-base>`，由本服务解析到边缘节点。

**节点分配**：每个节点登记 IPv4/IPv6 和它负责的大洲。解析代理记录时按访客位置（优先用 EDNS Client Subnet）选节点：

1. 调度规则按 `priority` 升序匹配访客的国家、大洲、ASN 或运营商名；`route` 规则回答 `nodes` 列表里第一个健康的节点（列表顺序即故障切换顺序），`fastest` 规则回答实测最快的节点（见"实测调度与故障切换"）。
2. 没有规则命中时，回答负责访客所在大洲的节点。
3. 位置未知或对应节点都不可用时，回答所有健康节点。

各节点每 10 秒探测一次所有节点的 443 端口：设置了 `--cname-base` 时以它为 SNI 完成一次 TLS 握手（能穿过按 SNI 分流的四层代理，
确认到达的是 fucf 本身），否则只做 TCP 连接。连续 3 次失败的节点不会出现在应答里，连续 2 次成功后恢复；`enabled: false` 的节点同样被排除。

**屏蔽**

- DNS 屏蔽：调度规则的 `action` 设为 `block`，命中的访客查询返回 `REFUSED`（对整个边缘生效）。
- CDN 屏蔽：域名的防火墙规则使用 `ip.geoip.*` 字段，例如
  `ip.geoip.country eq "CN" and ip.geoip.asnum in {4134 4809}`，动作 `block` 返回 403。

**协议选择**：域名设置 `http2` / `http3` 控制向访客提供哪些协议。HTTP/3 开启时，代理主机名的 HTTPS 记录（type 65）
先通告 `h3`（及其端口），再通告 `h2`，支持的客户端首次连接就能直接走 QUIC。

### DNS：更多记录类型、辅助名称服务器、查询统计

- 记录类型增加 `HTTPS`、`SVCB`、`TLSA`、`SSHFP`、`DS`、`NAPTR`、`URI`，内容按区域文件的写法填在 `content` 里（带空格的部分加双引号，存的是原样）：

  | 类型 | `content` |
  |------|-----------|
  | `HTTPS` / `SVCB` | `优先级 目标 [键=值 ...]`，如 `1 . alpn=h2,h3 port=443 ipv4hint=192.0.2.1`（`.` 表示记录自己的名字）；键有 `alpn`、`no-default-alpn`、`port`、`ipv4hint`、`ipv6hint`、`ech`（base64），每个最多一次；优先级 0（别名形式）不能带键 |
  | `TLSA` | `用途 选择器 匹配类型 数据`，数据为十六进制 |
  | `SSHFP` | `算法 类型 指纹`，指纹为十六进制 |
  | `DS` | `密钥标签 算法 摘要类型 摘要`，摘要为十六进制：委派出去（有 NS 记录）的子域的 DS，在该名字上应答 |
  | `NAPTR` | `顺序 优先 "标志" "服务" "正则" 替换`（替换为 `.` 表示没有） |
  | `URI` | `优先级 权重 "目标"` |

  `data` 写法仍只用于 SRV 和 CAA。已代理的名字上，HTTPS 查询由边缘回答自己的记录（通告 HTTP/3、HTTP/2），域名里填的 HTTPS 记录不会出现。
- 域名设置 `dns_transfer_to`：允许做区域传送的辅助名称服务器地址或网段（`地址/前缀`），最多 16 个；面板：域名 → DNS 记录 → DNSSEC 与区域传送 → 区域传送（逗号分隔，留空为不允许）。
  - 只有 TCP 上的 AXFR（每个节点的 `--dns-listen`），没有 IXFR，也没有 TSIG：地址是唯一的凭据，所以尽量写辅助服务器的具体地址，别写大网段。
    不在列表里的地址、开启了 DNSSEC 的域名（签名是按查询在线做的，没有现成的签名可传）一律回答 `REFUSED`。
  - 传给辅助服务器的内容同样隐藏源站：代理的名字（域名没暂停时）不给它的 A/AAAA/CNAME，而是给出全部非加速节点的地址（TTL 300），因为辅助服务器上没有按访客调度。
  - 域名的序列号变了约 2 秒后，每个非加速节点都向列表里的单个地址（网段不发）的 UDP 53 端口发一次 NOTIFY，不重发、不等回复，辅助服务器收到就立即来取。
    NOTIFY 总是开着，没有开关参数。
  - 把辅助服务器放在别的服务商，整个机群不在时域名仍可解析。例：`PATCH /zones/{id}/settings/dns_transfer_to {"value": ["192.0.2.53"]}`，
    再在 192.0.2.53 上用 `dig @ns1.example.net example.com AXFR` 试一次。
- `GET /zones/{id}/dns_analytics`：本节点自启动以来为该域名应答的查询数，如 `{"total": 1520, "by_type": {"A": 900, "AAAA": 400}, "by_rcode": {"NOERROR": 1500, "NXDOMAIN": 20}}`。
  UDP 和 TCP 的标准查询（IN 类）都算，按查询的类型（不认识的写成 `TYPE<n>`）和应答码（`NOERROR` / `NXDOMAIN` / `REFUSED`，其他为 `RCODE<n>`）拆分；
  不存在的名字即使在 DNSSEC 下以最小 NSEC 回答也记为 `NXDOMAIN`；区域传送不算。只在本节点内存里，重启清零，各节点各有一份。面板：域名 → DNS 记录 → 查询统计。

### 回源时出示客户端证书

`--origin-client-cert` / `--origin-client-key`（`FUCF_ORIGIN_CLIENT_CERT` / `FUCF_ORIGIN_CLIENT_KEY`，PEM）：回源的 TLS 握手里出示这张证书。
源站要求并校验客户端证书后，就只接受本机群的回源请求，别人即使知道源站地址也连不上。各节点用同一张证书。

### 访客客户端证书（mTLS）

节点用 `--mtls-ca <文件>`（`FUCF_MTLS_CA`，一张或多张 PEM 格式的 CA 证书）启动后，HTTPS 和 HTTP/3 监听在握手时向访客要这些 CA 签发的客户端证书，但不强制：
不出示证书的访客照常访问。出示了却验证不过（别的 CA 签的、过期了、不是客户端认证用的）的，握手直接失败，对这个节点上的所有主机名都一样。不配置时不要证书，TLS 和原来完全一样。
服务这类域名的节点应配同一个 CA 文件。

域名设置 `mtls` 为 `on` 时，没有经验证的客户端证书的请求一律 403，在域名的 `/cdn-cgi/`、各种规则和回源之前就拒绝。明文 HTTP、HTTP/3 前置以及其他看不到证书的入口都按没有证书算，
所以没配 `--mtls-ca` 的节点上这种域名拒绝所有人。面板自己的主机名和机群 ACME HTTP-01 质询的应答不受影响。
不管这个设置开没开，规则里都能用 `cf.tls_client_auth.cert_verified`（或 `fcf.client_cert_verified`）判断；`/cdn-cgi/fucf-trace` 的 `client_cert=` 显示 `verified` 或 `none`。
CA 是节点级的，不是域名级的：它签发的证书能通过所有开了 `mtls` 的域名。面板：域名 → SSL/TLS → 加密 → 访客客户端证书。

### 源站 CA

每个域名可以有一个自己的私有 CA，为源站签发证书，源站不用公共 CA 也能提供 HTTPS（类似 Cloudflare 的 Origin CA）。`POST /zones/{id}/origin_ca` 创建，已有时 409；
换 CA 要先 `DELETE` 再 `POST`，旧 CA 签的证书随之失效。`GET` 返回 CA 证书、名称、创建时间和到期时间，任何接口都不返回 CA 私钥（它随域名配置保存，和 DKIM 私钥一样，所以每个节点都能签）。
CA 有效期 20 年，名称约束在本域名，只签服务器证书（扩展用途只有 `serverAuth`），所以它签的证书不能当访客客户端证书用。

`POST /zones/{id}/origin_ca/sign` 签发：`hostnames`（或 `names`）1–50 个名字，必须是域名本身或其下的名字，通配符只能写在最前面（`*.example.com`），不能是 IP；
`days`（或 `requested_validity`，必填）1–5475 天，到期时间超过 CA 的不签。返回 `certificate`、`private_key`（为这张证书新生成，平台不保存，只显示这一次）、`ca_certificate`、
`hostnames`、`requested_validity` 和 `expires_on`。源站装上后，回源用 `ssl` = `full`；`strict` 只认公共 CA。API 令牌需要 SSL and Certificates 读/写权限。
面板：域名 → SSL/TLS → 源站 → 源站 CA。

### TLS 指纹（JA4）

每条 TLS 连接的 ClientHello 会算出 JA4 指纹（协议版本、加密套件、扩展、签名算法的组合）：浏览器、命令行工具和攻击工具的指纹各不相同，与它们自称的 User-Agent 无关。
规则表达式里用 `fcf.ja4`（或 `cf.bot_management.ja4`）匹配，例如 `fcf.ja4 eq "t13d1516h2_8daaf6152771_02713d6af862"`；`/cdn-cgi/fucf-trace` 的 `ja4=` 显示当前连接的指纹。
明文 HTTP、经 HTTP/3 或 HTTP/3 前置进来的连接没有指纹（为空）。

### 预加载提示（代替 Early Hints）

不发 103 Early Hints：hyper 1.x 的服务端发不出 1xx 中间应答（HTTP/1 编码器会把它换成 500，一个请求也只能回一个应答）。
替代办法是域名设置 `early_hints_links`：每条是一个 `Link` 头的写法，边缘把它们合成一个 `Link` 头，加在这个域名内容类型为 HTML 的 200 应答上（源站自己的 `Link` 头保留，资源、重定向、错误页、边缘自己的页面都不加）。
提示和页面的响应头一起到，在页面主体还在路上时起作用，源站还没出页面时帮不上忙。

```json
["</app.css>; rel=preload; as=style", "</fonts/a.woff2>; rel=preload; as=font; crossorigin", "<https://cdn.example.com>; rel=preconnect"]
```

只接受两种写法：`<URL>; rel=preload; as=类型` 和 `<URL>; rel=preconnect`，都可再加 `crossorigin`（或 `crossorigin=anonymous` / `use-credentials`）；参数不加引号，顺序、大小写随意，保存后按统一写法发出。
`URL` 是站内路径（`/app.css`，不能以 `//` 开头）或 `https://` 地址，只能是可见 ASCII，不能含空格、引号、逗号、分号、尖括号、反斜杠；`as` 取 `audio`、`document`、`embed`、`fetch`、`font`、`image`、`object`、`script`、`style`、`track`、`video`、`worker`。
最多 16 条，每条不超过 512 字节，合起来的头不超过 4096 字节，不合格的整个设置 400 并指出第几条。

### 图片缩放

域名设置 `image_resizing` 开启后，`https://<主机名>/cdn-cgi/image/<参数>/<路径>` 返回本站 `<路径>`（带上请求的查询串）的图片，缩放、重新编码后给访客；关闭时（默认）这种路径照常回源。

```sh
curl -sI https://example.com/cdn-cgi/image/width=400,format=webp/photos/a.jpg
```

原图按访客直接 GET `<路径>` 的方式取：防火墙、限速、等候室、各种规则、Worker、缓存看到的都是原图路径，不是 `/cdn-cgi/image/…`，所以拦了 `/photos/` 的规则也拦它的缩放图。
`<路径>` 只能是站内路径，或本主机名的 `http(s)://` 地址；别的主机名、`//…`、带用户名的地址、空路径和边缘自己的 `/cdn-cgi/` 路径返回 400，不能拿来代取别的网站。GET、HEAD 以外的方法返回 405。
参数用逗号分隔，不认识的参数和用不了的值忽略：`width` / `w`、`height` / `h`（像素，超过 4096 按 4096）；`fit` 取 `scale-down`（默认，放进框里，不放大）、`contain`（放进框里，可放大）、`cover`（铺满框，切掉多出的部分，可放大）、`crop`（同 `cover`，但比框小的原图只切不放大）、`pad`（同 `contain`，再居中放到框大小的画布上，JPEG 补白色，其他补透明）；`quality` / `q`（1 到 100，只对 JPEG，默认 85）；`format` / `f` 取 `jpeg`（或 `jpg`）、`png`、`webp`，`auto` 和其他值保持原图格式。
只给一边时另一边按原图比例。WebP 输出是无损的（纯 Rust 编码器没有有损模式）。按 EXIF 方向转正，保留 ICC 色彩配置，其余元数据去掉。

只处理 200 应答的 JPEG、PNG、WebP，原图不超过 16 MiB、5000 万像素（解码前从图片头读出，防解压炸弹），输出每边最多 4096 像素；每个节点同时只做两个，在阻塞线程上解码和缩放，排队超过 10 秒的直接给原图。
其他情况原样返回原图，带 `fcf-resized: original; <原因>`：`animated`（APNG、动图 WebP）、`unsupported`（别的类型）、`unchanged`（既没要尺寸，也没要换格式或 JPEG 质量）、`too-large`、`undecodable`、`busy`。原图路径上的错误、重定向和其他状态码原样传过去，不加这个头。
缩放结果带 `fcf-resized: <宽>x<高>`、自己的 `Content-Type`、`Content-Length` 和 `ETag`（`If-None-Match` 返回 304），以及 `fcf-cache-status: MISS` 或 `HIT`。
结果按原图内容和参数缓存，缓存时间跟原图能缓存的时间一样；原图不进缓存（`DYNAMIC`、`BYPASS`）时每次都重新处理。原图每次照样走一遍管道，边缘拿到新的原图（过期或被清除后）时，结果也跟着重新生成。

### 后量子密钥交换

TLS 用 aws-lc-rs 做密码学实现（HTTPS / HTTP/3 监听、回源、ACME、出站探测全部同一个），除 `X25519`、`secp256r1`、`secp384r1` 外还支持后量子混合密钥交换 `X25519MLKEM768`，不用配置。
TLS 1.3 下按访客客户端的偏好选：支持它的浏览器就用它，TLS 1.2 和不支持它的客户端照旧用 `X25519`；回源时优先报它，同时带一份普通 `X25519` 的密钥，源站不支持也不多一次往返。
`/cdn-cgi/fucf-trace` 的 `kex=` 显示本连接用的是哪个（明文 HTTP 和 HTTP/3 为空）。
编静态（musl）二进制时 aws-lc-rs 要编一份 C 代码，`musl-tools` 里的 `musl-gcc` 就够（`scripts/deploy/build-linux.sh` 和 CI 已经这样设置，不需要 cmake）；没有 C 编译器的机器编不出来。

### Bot 分

每个请求都有一个 1–99 的 Bot 分，方向和 Cloudflare 一样：1 几乎肯定是程序，99 几乎肯定是真人。规则里写 `fcf.bot_score`（或 `cf.bot_management.score`），
例如 `fcf.bot_score lt 30` 配人机验证或拦截；`/cdn-cgi/fucf-trace` 的 `bot=` 显示当前请求的分数。
分数由几项特征加减而来（评分表在 `src/edge/botscore.rs` 开头）：走了 TCP 上的 TLS 却拿不到 JA4 指纹、指纹是不是 TLS 1.3 + SNI + ALPN 的现代客户端、
威胁分、HTTP 版本、`User-Agent` / `Accept` / `Accept-Language` / `Accept-Encoding` / `Sec-Fetch-Mode` 在不在、UA 是不是 curl、python 之类的工具或爬虫。
分数里没有随机成分：威胁分相同，同一个请求在哪个节点都得同一个分。来自自家网络的搜索引擎爬虫固定 50 分（是程序，但别把它挡在外面）；只在 UA 里自称爬虫的按普通脚本算。
这只是经验规则，没有 Cloudflare 那样的机器学习，也没有 `verified_bot` 字段：拿不准时用人机验证，别直接拦截。
分低只说明它是程序，不说明它是坏的，见下一节。

### 自动质询可疑请求，和老实的程序

`bot_fight_mode`（面板：域名 → 安全 → 人机验证与机器人 → 自动质询可疑请求，源码 `src/edge/botfight.rs`）不用写规则，按档位处理看起来不对劲的请求：

| 档位 | 处理谁 |
|------|--------|
| `off` | 不处理 |
| `low`（默认） | 冒充浏览器的：无头浏览器、User-Agent 写着一种浏览器而 TLS 指纹是另一种或没有 ALPN、浏览器必带的请求头都没有 |
| `medium` | 再加上来历不明的 GET / HEAD（没有 User-Agent、冒名搜索引擎等，Bot 分低于 20），和缺 `Sec-Fetch-Mode` 的新版 Chrome |
| `high` | 再加上 Bot 分低于 35 的所有请求，老实的程序和 POST 也算：给只有浏览器会来的站点用 |

老实报上名字的程序（User-Agent 写着 `Go-http-client/1.1`、`curl/8.5.0`、`python-requests/2.32`，或探针、SDK、webhook 自己的名字，不像浏览器也不冒名搜索引擎；没有 `Origin` 又没有 User-Agent 的 WebSocket 握手也算，很多库都不带）
做不了给浏览器的验证，要求它验证就等于拦掉它，所以：

- `low` 和 `medium` 不拦它，Bot 分再低也一样；
- `security_level` 的 `low` / `medium` / `high` 不因为它的 IP 名声差（机房、VPN、滥用名单）而问它，`under_attack` 照旧所有人都要过；
- 自动防火墙“按网络验证”整个 ASN 时不算它；
- 托管规则集、漏洞虚拟补丁、限速、对它自己 IP 的封禁、你写的防火墙规则都照常对它生效。

User-Agent 谁都能写，所以这不是防爬手段：大量抓页面的交给下一节的抓取限制。完全不想让脚本读页面，用 `high`，或者写规则放过接口，如
`fcf.bot_score lt 35 and not http.request.uri.path wildcard "/api/*"` 配拦截。
安全事件里写着每次拦截的原因：哪个档位、Bot 分多少、每一项扣了几分，IP 威胁分来自哪份名单。

### 抓取限制

`scrape_limit`（`off` 默认 / `log` 仅记录 / `on`；面板：域名 → 安全 → 人机验证与机器人 → 抓取限制，源码 `src/edge/scrapelimit.rs`）：谁读的页面远远超过这个站的正常访客，就先停它一会儿。
没有要填的数字，每个节点按自己看到的流量随时算：

- 只数网页：`GET` 得到 HTML（2xx）的才算，数的是 5 分钟里读了多少个它没看过的页面，一小时内看过的再看不算。接口的 JSON、WebSocket、POST、文件都不算，所以探针、webhook、API 客户端、反复看同一批页面的监控不在里面。
- 基准：平时 95% 的访客 5 分钟读多少页，乘 3，限在 20 到 60 之间；看到的访问还不到 50 次时用 30。
- 流量：站点现在是平时高峰的几倍，上限就除以几（最多 4）；大约看过两小时的访问才知道平时多忙，在那之前不收紧，一个节点上 5 分钟不到 100 页也不算忙。
- 滥用：这个 IP 最近被托管规则判定在攻击，减半；一天里每被限制过一次再减半（最多两次）。最低 10 页。
- 程序按 IP（IPv6 按 /64）数；浏览器按 IP + User-Agent 数，上限是程序的 3 倍；同一 IP 上没过验证的浏览器合起来 12 倍，每页换一个 User-Agent 也没用。

超限之后：程序收到 `429` 和 `Retry-After`；浏览器做一次后台 JS 验证，过了有 9 倍的量（同一 IP 合起来 36 倍），再超才要点一下。点过的只有同一 IP 合起来 36 倍的上限。浏览器在第一个页面上就可能已经悄悄过了后台验证，这样的一开始就是 9 倍。第一次停 1 分钟，一天内再犯依次 5、15、60 分钟。
停的时候也只停网页，看的是源站的应答：最近一小时只有网页的地方直接拦下，其他地方照常去取，拿回来是网页才扣下；浏览器打开页面则先验证再去取，只能用一次的链接不会白白用掉。所以和抓取的程序同一个 IP 的探针、API 客户端、下载都照常，它看过的页面也还能看，换 `Accept` 或加 `Upgrade` 则绕不过去。
正规搜索引擎、机群自己的节点、`skip` 规则放行的不数也不停。它排在防火墙规则、限速和托管规则之后，那些照旧。安全事件的来源是 `scraping`，写明读了多少页、上限多少、为什么是这个数；它不会让自动防火墙封 IP。

平时的流量由每个节点自己学（三天前的只算一半），重启不丢，加速节点除外；限制约 15 秒内传到其他节点。看不出来的：分散在很多 IP、每个只读一点的，慢慢读的，绕过网页直接拿接口数据或用 POST 取的。接口如果把数据标成 `text/html` 返回，会被当成网页数。
`GET /zones/{id}/security/scraping?fleet=1` 列出各节点现在的上限和正在限制的客户端。

### 反 AI 渗透保护

`pentest_guard`（默认 `on`；面板：域名 → 安全 → 人机验证与机器人 → 反 AI 渗透保护，源码 `src/edge/pentestguard.rs`）：在网页里放一段中英文声明，说明站点的主人没有授权任何人对本站和它背后的程序做渗透测试，正在做的请立即停止。

- 默认看不到，读网页的 AI 能读到（读屏软件在页面最后也会读到）；`pentest_guard_visible` 开启后以一行小字出现在网页底部。
- 只加在 `GET` 得到的完整 HTML 网页里，包括错误页、拦截页、验证页和管理面板。JSON、文件、WebSocket、HTML 片段、页面脚本发出的请求、iframe 里的页面、要保存成文件的页面（`Content-Disposition: attachment`）、`Cache-Control: no-transform` 的应答、2 MiB 以上的和 2 秒内没传完的页面（边生成边发的）不变；缓存里存的还是源站的原样。
- 每个主机名可以单独开关（`pentest_guard_hosts`）：先看这个名字自己的，再看最近的 `*.上级`，最后看总开关。
- 它是一句请求，靠对方听劝：被要求硬来的、根本不读网页的工具不会停。拦攻击靠托管规则、防火墙规则、自动质询和限速。

`pentest_guard_confirm`（默认开）：高风险访客打开网页时先看到弹窗，勾选并点“确认并继续”才给网页，这一步由边缘执行，没确认之前源站的网页不会发出去。高风险是指：

- 最近两小时内，这个 IP（IPv6 按 /64）有请求被托管规则或漏洞虚拟补丁拦下（在看到它的那台节点上）；
- 或者 IP 威胁分 60 以上：公开的攻击者名单、Tor 出口、最近被自动防火墙封过的。只是 VPN 或机房不算。

只问浏览器打开网页。老实报上名字的程序、接口、WebSocket、POST、iframe、`/cdn-cgi/`、`/.well-known/`、验证过的搜索引擎、机群自己的节点、`skip` 规则放行的都不问。同时要做人机验证的，合在一个页面里。确认过的 7 天内在这个主机名下不再问，除非确认之后同一个地址又有攻击（最早一小时后再问一次）。安全事件的来源是 `pentest_guard`。
不归任何域名管的本机代理规则、暂停的域名不在里面。

### 登录前的人机验证

fucf 自己的登录不用写规则，每次都要先点一下人机验证（源码 `src/edge/signin.rs`）：面板的密码登录，内置认证服务的密码登录、注册、扫码登录和授权码登录。通行密钥、单点登录、API 令牌、登录的第二步和 App 用的 OAuth 接口不问。
自己写的 `managed_challenge` 规则命中同一个请求时只按那条规则问，`js_challenge` 规则则由这次验证一并算过，不会问两次；认证服务的主机上，`skip` 规则可以放行。直接连管理接口端口（不经过边缘）的没有验证。
登录服务自己还会数次数：同一地址（IPv6 按 /64）15 分钟内输错 20 次密码、同一账号 100 次，第二步的码错 5 次，就要等；同一地址每分钟最多开始 120 次登录。
关闭：系统设置的“登录验证”，或 `PATCH /client/v4/system/settings {"sign_in_check": "off"}`。

### DNS 响应限速与内核层封禁

- `--dns-rrl`（`FUCF_DNS_RRL`，默认 100，0 为关闭）：UDP 上对同一网络（/24、/56）同一名字每秒最多应答这么多次；超出的部分一半以截断（TC）应答，
  真正的解析器会改用 TCP 重试，其余丢弃。UDP 的来源地址可以伪造，不限速的权威服务器会被用来放大攻击别人。本机回环不限。
- `--ban-export 文件`（`FUCF_BAN_EXPORT`）：把自动防火墙当前封禁的地址（只含动作为拦截的规则）写成 nftables 脚本，每 30 秒检查、有变化才重写。
  fucf 自己没有改内核表的权限，也不替你决定封禁覆盖哪些端口：由宿主机用 `nft -f 文件` 加载（例如配一个 systemd path 单元），并自己加丢弃规则，如
  `nft add chain inet fucf input '{ type filter hook input priority -10; }'`、`nft add rule inet fucf input tcp dport { 80, 443 } ip saddr @banned4 drop`
  和 `nft add rule inet fucf input tcp dport { 80, 443 } ip6 saddr @banned6net drop`（集合只能被同一张表里的规则引用，所以规则也加在 `inet fucf` 里）。
  注意同一台机器上的其他服务是否也该被这条规则覆盖。脚本里是 `inet fucf` 表的三个集合，每个元素带着封禁剩下的时间（`timeout`）：
  `banned4`（IPv4 地址）、`banned6`（单个 IPv6 地址）和 `banned6net`（IPv6 网段）。自动防火墙对 IPv6 按 /64 封禁，这些网段以前缀
  （如 `2001:db8:1:2::/64`）写进 `banned6net`；存网段的集合必须声明 `flags interval`，只有这个新集合这样声明，`banned4`、`banned6` 的声明不变，
  所以加载过旧文件的宿主机不用先删集合就能加载新文件。规则里手写的键同样处理：单个地址进前两个集合，/16 及更长的 IPv6 网段进 `banned6net`，
  IPv4 网段和更短的 IPv6 网段不导出。

### 四层防护（L3/4 DDoS）

每个节点在还不知道是哪个域名之前，就在自己的套接字上数洪水（`src/edge/ddos.rs`），只看本进程看得到的，不改内核参数、不要额外权限。
按来源（IPv4 地址、IPv6 /64）和网段（IPv4 /24、IPv6 /48）计数，10 秒一个窗口：

| 指标 | 在哪里数 | 参数（环境变量） | 每个来源的默认阈值 |
|------|----------|------------------|--------------------|
| 新 TCP 连接 | HTTP、HTTPS、`--proxy-listen`、`--proxy-tls-listen`、Spectrum TCP | `--ddos-connections`（`FUCF_DDOS_CONNECTIONS`） | 每秒 500 |
| 半开连接 | TLS 握手失败或 10 秒没完成；连上后 15 秒内一个请求也不发 | `--ddos-half-open`（`FUCF_DDOS_HALF_OPEN`） | 每 10 秒 500 |
| UDP 包 | HTTP/3 的套接字（含 `--quic-fallback` 的分流器）、Spectrum UDP | `--ddos-datagrams`（`FUCF_DDOS_DATAGRAMS`） | 每秒 50000 |
| 无效 QUIC 初始包 | 不足 1200 字节的初始包；分流器上还有首次来访却解不开的、ClientHello 没有 SNI 的、攒了超过一个 ClientHello 该有的量的 | `--ddos-quic-invalid`（`FUCF_DDOS_QUIC_INVALID`） | 每 10 秒 1000 |

- 网段的阈值是来源的 `--ddos-prefix-factor` 倍（默认 10）。阈值写 0 关掉那一项，倍数写 0 不按网段数，`--ddos false` 整个关掉。
  默认值按"大型 NAT 出口、整栋办公楼共用一个地址也碰不到"来定：浏览器对一个网站只开几条连接，每秒 5 万个包相当于一个地址用 HTTP/3 上传约 500 Mbit/s。
- 同一来源在一个监听端口上最多同时开着 2048 条连接，端口的 20000 个位置占了一半以后是 256 条（HTTP/3 是这些数的四分之一，共 4096 个位置），网段是来源的 4 倍；
  超出的新连接直接关掉，不算封禁。另外留 500 个位置给机群节点和 `--ddos-allow` 里的地址。HTTP/2、HTTP/3 连接 3 分钟没有请求就结束，访客 5 分钟不读收到的内容也结束。
- 一个窗口内达到阈值就封禁 `--ddos-ban` 秒（默认 600），同一来源再犯每次翻倍，最长 `--ddos-ban-max` 秒（默认 86400）；最后一次封禁结束这么久之后就忘掉它，重新从 600 秒算。
  被封的来源新连接直接关掉、UDP 包直接丢掉，已有的连接不动。封禁只在本节点、只在内存里，进程重启就没了。
- UDP 的来源地址能伪造，所以由两项 UDP 指标触发的封禁只挡 UDP（浏览器会从 HTTP/3 退回 TCP），由 TCP 指标触发的才两样都挡。
- 永远不封：机群节点和 `--edge-ip` 的地址、`--ddos-allow`（`FUCF_DDOS_ALLOW`，逗号分隔）列出的地址、网段和 IP 列表（写成 `$名字`，配置一变就重读，
  把地址加进列表就能立刻解封；写错的条目让节点起不来，列表名不存在只记一条警告），以及非公网地址（回环、内网、链路本地、`100.64.0.0/10`、ULA）——负载均衡后面没开 PROXY protocol 时所有访客都是它的地址。
  开了 `--proxy-protocol` 就按 PROXY 头里的地址算。网段里只要有一个不封的地址，整个网段就不会被封。
- 内存固定：计数表 32768 格（约 2 MiB），封禁最多 8192 条，满了先丢最早到期的。大量伪造地址各发一个包挤不掉真正在刷的来源，
  被顶掉的格子从零开始数，所以最坏是漏掉一次封禁，不会把没刷的人封了。
- 配了 `--ban-export` 的话封禁也写进同一个文件：单个地址进 `banned4`，IPv6 来源（/64）和 /48 进 `banned6net`，IPv4 /24 进新集合 `banned4net`；
  只由 UDP 触发的进 `udpbanned4`、`udpbanned4net`、`udpbanned6net`，宿主机要自己加规则才生效，如 `nft add rule inet fucf input udp dport 443 ip saddr @udpbanned4 drop`。
  同一集合里被更大网段包住的网段不再写（区间集合不接受重叠）。
- 机群页每个节点卡片有"四层防护"一行（`GET /fleet` 的 `nodes[].status.ddos`）：累计计数、拒绝数和正在生效的封禁（最多列 50 条）。每次封禁也写日志，每分钟最多 10 条，其余合计一行。

### 限速的计数方式

- `characteristics`：区分客户端的依据，默认只按 `ip`；可选 `asn`、`country`、`host`、`path`、`header:名称`、`cookie:名称`，最多 4 个，组合成一个计数键（例如 `["header:x-api-key"]` 按 API 密钥限速）。
  大小写不限，存成小写（Cookie 名保留原样）；头名和 Cookie 名只能是字母、数字、`-`、`_`，最长 64。
  没带这个头或 Cookie 的请求按空值计，也就是这些客户端共用一个计数，并不会退回按 IP 算；要分开就把 `ip` 也写进去（如 `["ip", "header:x-api-key"]`）。`asn`、`country` 要有 GeoIP 库。
- `status_codes`：只统计以这些状态码应答的请求（如 `[401, 403]` 用来挡撞库；最多 20 个，100–599，写数字或字符串都行）。这类规则在应答之后计数，超限的客户端从下一个请求起被拦。
- 经 Rulesets API 时这两项是 `http_ratelimit` 阶段的 `characteristics` 和 `counting_expression`，对应关系见"Rulesets API（兼容 Cloudflare）"。
- 一个客户端在某个节点上被限速（封禁 10 秒以上）后，其他节点随上报得知，也照样拦它。
- 全机群计数是近似的，不保证精确：各节点随本来就有的上报（15–60 秒一次）把本节点最热的计数告诉其他节点——当前窗口里超过规则 `threshold` 一半的客户端，最多 64 个，附带计数所在窗口的结束时间。
  裁决时按"本节点计数 + 其他节点同一规则同一客户端计数之和 × 0.5"算，所以平均分散到 N 个节点上的客户端大约在限额的 N/2 倍时被拦（两个节点时是 4/3 倍），而不是 N 倍（不算上报延迟）。
  别的节点的计数到它的窗口结束就不再算；同一节点同一窗口再报一次是替换不是累加；自己的上报经别的节点绕回来不会再算一遍。
  每个节点都没超过一半的客户端不会被上报，上报也有延迟，所以仍可能放过超过限额的请求；各节点窗口不对齐，偶尔也会早一点拦。要硬性上限，就让这类客户端只走一个节点。
  内存有上限：本节点最多留 1024 个热计数，远端视图最多 4096 个客户端；计数键超过 512 字节的只在本节点计。
- 上报的计数键就是规则区分客户端用的值（访客地址、请求头和 Cookie 的值），只在机群自己经过认证的上报通道里传（`reports` 同步域里报告的 `rate` 字段），不写日志。旧版本节点不认识这个字段、直接忽略，滚动升级期间未升级的节点照旧只按自己的计数。

### 实测调度与故障切换

- 调度规则的动作除了 `route`（按顺序取第一个可用节点，`nodes` 必填）和 `block`，还有 `fastest`：解析到访客所在网络**实测最快**的节点。
  每个节点记录访客 TLS 1.3 / QUIC 握手的一次往返时间（要有 GeoIP 库），按网络（国家、省或州、运营商 AS 号，如 `CN-JS/4134`、`CN/4134`、`CN-JS`、`CN`）
  取滑动平均（新的一次占五分之一），随上报传给其他节点；DNS 用最精确且至少两个候选节点都有足够样本（5 次握手、一天以内）的那一级来比较，IPv4、IPv6 各选各的。
  `nodes` 是候选节点，留空为全部。数据不足时在候选里随机挑一个，有数据时也有 5% 的应答随机分给候选之一，以便持续测量。
  （TLS 1.2 的握手是两次往返，不计入；机群自己的节点不计；经 HTTP/3 前置进来的连接量不到访客的往返时间。）
- `GET /steering/measured` 返回全部实测数据，按网络、再按节点：`{"CN": {"hkg1": {"ms": 41.3, "samples": 87, "age": 12}}}`，
  `ms` 是滑动平均，`samples` 是计入的握手次数，`age` 是距最近一次的秒数；超过一天的不列出，什么都没测到时是 `{}`。每个节点最多记 4000 个网络。
  `GET /steering/test?ip=` 的 `measured` 是这个地址所在网络的排名（`{"network", "nodes": [{"name", "ms"}]}`，没有时为 `null`），面板的"定位"显示的就是它；"调度与 DNS 屏蔽"里的"实测延迟"那一页按节点列出全部实测数据。
- 指向边缘的应答的 TTL 由 `--edge-ttl`（`FUCF_EDGE_TTL`，默认 300 秒）决定，代理记录最多 300 秒：调小后节点故障或超量时访客更快换走，代价是解析次数更多。
- TLS 会话票据的密钥是每个节点自己随机生成、只在内存里的：拿到机群令牌也解不开任何票据；访客被 DNS 换到另一个节点、
  或节点重启后要完整握手一次。

## 边缘自身的端点 `/cdn-cgi/`

`/cdn-cgi/` 下的路径由请求到达的那台节点自己应答，对任何主机名都一样：不回源，不经过域名的 WAF、规则和缓存，也不计入域名的分析数据
（但计入节点流量）。没有定义的路径一律 404。

| 路径 | 作用 |
|------|------|
| `/cdn-cgi/fucf-trace` | 调试信息，格式同 Cloudflare 的 `/cdn-cgi/trace`（每行 `key=value`） |
| `/cdn-cgi/fucf-warp`（及其下所有路径） | **预留**：由节点接管，目前一律返回 501。实现位置在 `src/edge/warp.rs`，处理函数拿到完整的请求（方法、子路径、头、流式请求体，HTTP/1.1 下可升级连接）和访客信息。它在边缘缓存里有自己的一块（`warp::cached` / `warp::store`，与各域名的缓存互不影响，共用节点的缓存上限），用 `POST /warp/purge_cache` 在所有节点上清除 |
| `/cdn-cgi/limit/page.css`、`mark.svg` | 节点限流提示页的资源（见下一节） |
| `/cdn-cgi/challenge-platform/widget.js`、`widget/ticket`、`widget/s/…`、`widget/v/…`、`siteverify` | 人机验证组件的脚本、出题、每张票据现做的脚本、答题和后端校验（见“人机验证组件”） |
| `/cdn-cgi/challenge-platform/fcf.js`、`ticket`、`s/…`、`v/…`、`check`、`page` | 域名人机验证：注入页面的脚本、后台出题、每张票据现做的脚本、答题、预先问某个请求（默认 WebSocket）会不会被拦、独立验证页（见 [docs/challenge.md](docs/challenge.md)） |
| `/cdn-cgi/script_monitor/report` | 浏览器上报 CSP 违规的地址，只对开了 Page Shield 的域名记录（见"Page Shield 脚本监控"） |
| `/cdn-cgi/scripts/email-decode.js`、`/cdn-cgi/l/email-protection` | 邮箱地址混淆的还原脚本，和没有脚本时混淆过的 mailto 链接打开的说明页（见"Scrape Shield"） |
| `/cdn-cgi/scripts/web-analytics.js`、`/cdn-cgi/rum` | 网页分析的统计脚本，和浏览器发送统计的地址，只对开了网页分析的域名记录（见"网页分析（Web Analytics）"） |
| `/cdn-cgi/access/login`、`callback` | Access 登录的发起和身份提供方的回调，只在 Access 设置的登录主机上应答，其他主机 404（见"Access：要求登录才能访问"） |
| `/cdn-cgi/access/authorized`、`logout`、`get-identity`、`certs` | Access 在应用主机上写入会话 Cookie、退出、查当前登录者；`certs` 是签名公钥（JWKS），任何主机都应答 |
| `/cdn-cgi/tunnel/connect`、`/cdn-cgi/tunnel/presence` | 隧道客户端的连接入口和节点之间的在线通告（见"隧道"）；没有有效令牌或签名时和不存在的路径一样回 404 |

`fucf-trace` 的字段：前面是 Cloudflare 的键，含义相同——`fl`（`<dc>f<进程号>`）、`h`（主机名）、`ip`、`ts`、`visit_scheme`、`uag`、
`colo`（节点的 `colo`，没设时取节点名去掉末尾数字后大写）、`dc`（节点的 `dc`，没设时取节点名末尾的数字，默认 1）、`http`（`http/1.0` / `http/1.1` / `http/2` / `http/3`）、
`loc`（国家，未知为 `XX`）、`tls`（`TLSv1.3` / `TLSv1.2` / `off`）、`sni`（`plaintext` / `off`）、
`warp`（访客地址是本机群的节点时为 `fucf`，是 Cloudflare 的地址时为 `cloudflare`，否则 `off`）、`kex`（本连接的密钥交换组，如 `X25519MLKEM768`，见"后量子密钥交换"）；
后面是自有的——`ja4`（本连接的 JA4 指纹，见"TLS 指纹（JA4）"）、`ray`、`asn`、`zone`（该主机名所属且已代理的域名，否则 `-`）、
`limit`（本节点的限流状态）、`threat`（访客地址的威胁分）、`bot`（Bot 分，见"Bot 分"）、`client_cert`（`verified` / `none`，见"访客客户端证书（mTLS）"）、`region`（省或州，未知为空）。

```bash
curl https://<任意接入的主机名>/cdn-cgi/fucf-trace      # 看请求落在哪个节点、节点看到的 IP / 协议 / 地区
```

注意：源站自己如果也用到 `/cdn-cgi/` 路径（例如源站在 Cloudflare 后面时的邮箱保护脚本、质询脚本、RUM 上报），经本边缘访问时这些路径是 404，或由本边缘自己应答（上表里的路径，如 `/cdn-cgi/l/email-protection` 和 `/cdn-cgi/rum`），都不会到源站。

## 节点限流与限速

给某个节点的 CDN 流量设上限（例如这台机器的流量还要留给别的服务）。配置写在节点上（`/nodes/{id}`，`null` 表示不限）：

| 字段 | 说明 |
|------|------|
| `traffic_dns_gb` | **DNS 限流**：本周期用量超过它之后，该节点不再出现在 DNS 应答里（调度规则顺延到下一个节点），但仍然正常服务还连着它的访客 |
| `traffic_throttle_gb` | **限速起点**：超过它之后 `rate_limit_mbps` 才开始生效（必须同时设置 `rate_limit_mbps`） |
| `traffic_limit_gb` | **硬限流**：超过它之后，该节点对所有请求只返回 509 提示页，不再回源、不再读缓存 |
| `traffic_period` / `traffic_reset_day` | 周期：`month`（默认，每月 `traffic_reset_day` 日清零，1–28）或 `day`；按 UTC 计 |
| `rate_limit_mbps` | **限速**：该节点发送响应的总速率上限（Mbit/s），平滑整形，不报错。没设 `traffic_throttle_gb` 时始终生效 |

三个阈值必须递增（`dns` ≤ `throttle` ≤ `limit`），可以只设其中几个。例：1 TB 退出 DNS、1.25 TB 起限速到 10 Mbit/s、1.4 TB 停止服务、每月 1 日清零：

```json
{"traffic_dns_gb": 1000, "traffic_throttle_gb": 1250, "traffic_limit_gb": 1400, "rate_limit_mbps": 10, "traffic_period": "month", "traffic_reset_day": 1}
```

- 计量的是本节点发给访客的响应体字节数，加上和机群里其他节点之间收发的字节数（1 GB = 10^9 字节），计数每 30 秒落盘一次，重启不丢。
- **节点之间的流量也算，进出都算**：同步、上报、转交请求、分层回源、面板调用这些和其他节点之间的字节，在连接上按收发计数（HTTP 层，不含 TLS 握手和包头），
  发出的和收到的都计入本周期用量，一样推着节点过三个阈值，和 Lightsail 流量包、Komari 配额进出一起算的口径一致。
  节点之间的请求从不被 509 挡住、也不被限速拖住，保证写入能同步到副本；有限速时它们占用本节点的速率额度，由访客流量让出（最多让出 10 秒的额度）。
  超过 DNS 阈值后，节点上报间隔从 15 秒放宽到 45 秒，用量变化不到 16 MiB 不单独上报。
- 用量按网卡收发合计和 fucf 自己统计的两者中较大的算（没设套餐额度的节点也一样），所以没被应答的攻击流量、本机其他程序的流量也算在里面。
- 流量统计、Web Analytics 和安全事件平时不随每次上报发出去，攒在本节点：流量统计攒够 300 个分钟桶或等满 10 分钟、安全事件攒够 50 条或等满 2 分钟才发一次。
  访问量大（被攻击、高峰）时几秒内就发，平时偶尔发一批；所以别的节点上看本节点最近几分钟的数字会晚到一点。
  超过速率限制的客户端不等：下一次上报（15 秒内）就告诉其他节点。有域名把自动防火墙的统计窗口设到 8 分钟以下时，安全事件最多只攒窗口的四分之一。
- 节点替另一个节点转交访客请求（`NODE` 记录、隧道连在别的节点上、加速节点经完整节点回源）时走 HTTP/2：同一个主机名的请求共用一条连接，空闲 5 分钟后才关；WebSocket 和同时超过 64 个的部分单独用 HTTP/1.1。对方还是旧版本就照旧用 HTTP/1.1。
- 节点之间的同步走 HTTPS 时同时提供 HTTP/2 和 HTTP/1.1，对方选 HTTP/2 就用 HTTP/2（一条连接并发所有调用，请求头压缩），否则照旧 HTTP/1.1。
- 过期删掉的数据只留统计：域名流量的小时桶过了 30 天合成一天一条（请求数、流量、缓存命中、拦截、状态码等），留 400 天，分析页“30 天以前（按天汇总）”和 `GET /zones/{id}/analytics` 的 `history`；
  Analytics Engine 因保留期或容量上限删掉的数据点按数据集按天计数（`GET /analytics_engine/status` 的 `history`），留 3 年，查询读不到这张表。
  按天的汇总是每个节点从自己手里的小时桶算出来的，不在节点之间同步：新加的节点、离线过很久的节点上会少一些天，看哪个节点回答就是哪个节点的。
- 节点停止或换新版本前，会把攒着没发的流量统计和安全事件先发出去（最多等 5 秒）；加速节点不攒。
  `traffic` 里的 `fleet_sent_bytes` / `fleet_received_bytes` 是本周期发给 / 收到其他节点的字节数，都已包含在 `used_bytes` 里
  （`fleet_received_in_used` 为 false 的是只计发出的旧版本，它升级后会把本周期已收到的部分一次补进用量）。
- **按云服务商套餐的额度（`traffic_allowance_gb`）**：节点每月含多少流量（进出合计）。不填时，跑在 Lightsail 上的节点启动后从实例元数据
  （IMDSv2 的区域、实例规格、内网地址在 172.26.0.0/16）自己认出套餐：Linux 通用套餐 $5 1 TB、$7 2 TB、$12 3 TB、$24 4 TB、$44 5 TB、$84 6 TB、$164 7 TB，
  孟买、悉尼、雅加达、马来西亚、香港、圣保罗这几个区域减半（1 TB 按 10^12 字节算，取较小的读法）。填 0 表示没有额度，别的服务商的机器手填。
  有额度时：
  - 同时统计网卡流量（有物理设备的网卡，进加出，不含 lo、docker、网桥），ssh、别的服务的流量也在里面，和服务商计费的口径一致；
    阈值按 fucf 自己统计和网卡统计两者中较大的算。第一次统计时，本月内开机的机器把开机以来的网卡流量都算进本月，
    本月之前就开着的机器从升级这一刻起算（之前的部分以 fucf 自己统计的为准，会偏少）。重启后接着累加。
  - 60% 起线性概率分流（DNS 里越来越少给出这个节点），80% 停止服务（同硬限流：只回 509 提示页、退出 DNS）。
    手填的阈值照旧生效，但都不会超过 80% 这条线。
  - 每月 1 日（UTC）清零，和服务商的计费月一致；调大额度立即解除。节点之间的同步照旧不受限。
  - 只在按月统计时生效（`traffic_period` 为 `day` 时不按套餐算）；不处理月中开机的按比例折算。
  `traffic` 里 `counted_bytes` 是 fucf 自己统计的，`nic_bytes` 是网卡统计的，`used_bytes` 是参与阈值判断的那个；
  `allowance_bytes`、`plan`（`lightsail <规格> <区域>` 或 `set`）、`dns_bytes`、`limit_bytes` 是生效中的额度和阈值。
- 每个节点自己计数、自己执行硬限流和限速，不依赖别的节点。DNS 避让需要节点互相知道状态：每个节点把自己的档位写进同步的配置
  （加速节点的由它联系的对等节点代写），十几秒内所有节点的 DNS 都知道；节点对自己的状态立即生效。
  所有节点都超限时仍然要有人应答：优先回答只是 DNS 限流的节点，其次是已限速的，全部硬限流时回答全部。
- **提示页的资源来自别的节点**：页面本身只有几百字节，样式和图片从 `limit.<cname-base>` 加载，这个名字只会解析到还有额度的节点
  （需要给它配一张证书，例如用 `tls-alpn` 方式签一张托管证书；没配 `--cname-base` 时提示页是纯文字版）。
- **防止拿提示页刷流量**：在已硬限流的节点上请求这些资源（`/cdn-cgi/limit/*`），只返回一行纯文本，提示检查 DNS。
- gRPC 客户端收到的是 `RESOURCE_EXHAUSTED`；面板 / 管理 API 所在的主机名和 ACME 验证不受限流影响。
- `GET /nodes` 的 `traffic` 字段显示各节点本周期的用量和状态（`ok` / `dns_limited` / `throttled` / `limited`）。调高或去掉上限立即解除限制。

## 证书

- **上传**：`custom_certificates`，优先级最高。
- **托管（自动签发）**：完全托管的新域名通过验证时自动申请一张；也可以自己 `POST /zones/{id}/ssl/certificate_packs`，不带参数即为域名的根域名加通配符。持有 ACME 租约的那台节点（在线节点中名字最小的优先，租约 2 分钟，过期 30 秒后由别的节点接手）向 CA 下单、完成验证、
  把证书写进配置（随配置同步到所有节点），剩余有效期不足三分之一时自动续期；失败按 10 分钟起、逐次翻倍（最长一天）重试，
  原因写在 `error` 里，`PATCH` 可立即重试。续期失败期间继续使用原证书。
- 两者都没有时，为托管域名即时生成自签名证书。

验证方式（`validation_method`，默认 `auto`）：

| 方式 | 何时使用 | 前提 |
|------|----------|------|
| `dns`（DNS-01） | 通配符必须用它；`auto` 对完全托管（full）的域名也用它 | 域名的 NS 指向本服务。域名在别处托管时，在原 DNS 加一条 `_acme-challenge.<名字>` CNAME 到 `_acme-challenge.<名字>.<cname-base>`（接口返回值的 `dns_delegation` 列出了要加的记录），之后签发和续期都不用再动它 |
| `tls-alpn`（TLS-ALPN-01） | `auto` 对 CNAME 接入（partial）域名的普通主机名用它 | 该主机名的 443 最终到达本服务的 HTTPS 监听（按 SNI 透传的四层代理不影响） |
| `http`（HTTP-01） | 手动指定 | 该主机名的 80 到达本服务的 HTTP 监听 |

质询应答随配置同步到所有节点（CA 的多个验证点可能落在任何一个节点上），下单的节点等在线的其他节点都确认拿到之后才通知 CA 验证。
ACME 账户密钥只保存在下单节点自己的数据目录里，不同步。测试时可把 `--acme-directory` 指向 Let's Encrypt 的 staging 目录
`https://acme-staging-v02.api.letsencrypt.org/directory`，避免触发正式环境的频率限制。

### 自定义主机名（SSL for SaaS）

把别人的域名（例如 SaaS 客户的 `shop.example.net`）当作本平台的某个域名来服务，并为它自动签发证书。接口是 `/zones/{id}/custom_hostnames`
（`GET` 列表、`POST` 添加、`GET`/`PATCH`/`DELETE` 单条，没有 `PUT`），令牌权限是 SSL and Certificates 读/写；面板：域名 → SSL/TLS → 自定义主机名。

- **服务**：生效的自定义主机名走所属域名的整套处理：防火墙、规则、缓存和域名设置都生效，`http.host` 是自定义主机名本身，缓存按主机名分开；
  回源按 `custom_origin_server`（本域名下一个开启了代理的主机名，留空为域名本身）的记录，`Host` 仍是自定义主机名。`PATCH` 只能改这一项。
- **名字的限制**：转成小写、去掉末尾的点，最长 253 个字符；不能是 IP、通配符、非 ASCII（国际化域名写 `xn--` 形式）或 CA 不会签的名字（`.test`、`.local`、单个标签等），这些返回 400。
  不能是本平台任何域名（不论属于谁）、域名之下或之上的名字，不能已是任何域名的自定义主机名（全机群唯一），也不能是平台自留的名字，这些返回 409。名字不能改，要换就删掉重建。
  每个域名最多 100 个；仅证书域名不能添加；DNS 在别处托管的域名只有配了 `--cname-base` 才能添加。
- **所有权验证**：平台不做对外 DNS 查询，也看不到别人的 DNS，所以由名字的所有者在自己的 DNS 加两条记录：名字本身 CNAME 到 `cname_target`，
  以及返回值里的 `dcv_delegation`：`_acme-challenge.<主机名>` CNAME 到 `_acme-challenge.<verify_txt>.<域名>`（DNS 在别处托管的域名再加 `.<cname-base>`）。
  `verify_txt` 是添加时随机生成的。签发只用 DNS-01，应答只发布在这一条自定义主机名的委派目标上，CA 顺着所有者的 CNAME 去查，
  所以只有所有者把委派指向本条目时才能验证通过。HTTP-01 和 TLS-ALPN-01 不用于自定义主机名：它们只能说明这个名字指到了机群的某个节点，指向别人的域名时也一样成立。
  CA 记得的旧验证会被撤销并让本次失败，一个域名验证过的名字不会把证书给到另一个域名。
- **状态**：`pending`（已添加）→ 有访客访问（纯加速节点以外的任一节点收到该 SNI 的 TLS 握手，或该 Host 的 HTTP 请求）之后才下单；
  签发成功 → `active`，开始服务；失败 → `failed`，原因写在 `error`，10 分钟起逐次翻倍（最长一天）重试，`failed` 不服务。
  `active` 在证书剩余三分之一有效期时自动续期，不需要访客；续期失败继续使用原证书。不是已添加的自定义主机名的 SNI 永远不会触发签发，也不写任何东西。
- **频率限制**：每个域名每小时最多 10 次、全机群每小时最多 30 次下单（含续期），每轮（每分钟一次，配置变化时也会）最多 3 个、逐个进行，由持有 ACME 租约的节点执行。
- 两个节点同时为两个域名接受了同一个名字时，较早创建的那个在所有节点上生效，另一个不服务也不签发。之后有人在该名字或其上级建了域名，域名优先：
  自定义主机名不再服务也不再续期。删除自定义主机名或其域名会一并删除证书。

## 请求处理顺序

域名设置 `mtls`（没有经验证的客户端证书则 403，到此为止）→ `/cdn-cgi/`（节点自己应答，到此为止）→ 节点硬限流（超限则到此为止）→ Host 匹配代理记录 → 签名 URL（`paths` 里的路径没有有效签名则 403；算出规则字段）→ `always_use_https` → 去掉 `verify` 参数 → 泄露凭据检测（只算出规则字段）→ 防火墙规则 → API Shield → AI 爬虫拦截 → Under Attack 质询 → 限速 → 漏洞虚拟补丁 → 托管规则 → 防盗链 → Access（没登录、被拒绝或不在名单里则到此为止；暂停代理的域名也检查）→ 重定向规则 → 等候室 → 改写规则（请求侧）→ Snippet（请求侧）→ Worker 路由 → 缓存（缓存规则）→ 回源规则 → 托管改写（请求侧）→ 源站（记录 `origin.tunnel` 为 `only` 时是隧道；`fallback` 时源站连不上才走隧道）→ 托管 robots.txt → 域名设置的响应头（HSTS、浏览器缓存时间）→ 托管改写（响应侧）→ 改写规则（响应侧）→ Snippet（响应侧）→ 邮箱混淆与服务端排除、页面内验证脚本 → 压缩。

- HTTP/3：与 HTTPS 同端口号的 UDP 上提供，HTTPS 响应带 `Alt-Svc` 头引导客户端升级；三种协议共用同一条处理链路。
- 压缩：客户端支持时对 1 KiB–8 MiB 的文本类响应做 brotli、zstd 或 gzip（源站已压缩的不动）。固定按 brotli → zstd → gzip 的顺序选，`q=0` 的不用；同时支持 br 和 zstd 的浏览器照旧拿 brotli，只支持 zstd 不支持 br 的才拿 zstd（级别 3）。zstd 用的是 C 库（zstd-sys），编译要有 C 编译器，静态（musl）构建照 aws-lc-rs 的设置用 `musl-gcc` 就够。
- 压缩副本入缓存：源站自己压缩的应答按访客接受的编码（br、gzip、zstd 三者，按 q 值算）分开存放，只发给接受同样编码的访客，不接受 zstd 的访客永远拿不到 zstd 副本；源站用访客没要的编码（例如给不支持 zstd 的访客发 zstd、发 deflate、没带 `Accept-Encoding` 也压缩）时照样转发，但不入缓存。
- 重验证：缓存过期且带 `ETag`/`Last-Modified` 时向源站发条件请求，304 则续期（`REVALIDATED`）；客户端的 `If-None-Match`/`If-Modified-Since` 可直接由缓存回 304。
- Range：缓存里有完整对象时，单段 Range 请求直接切片返回 206（`If-Range` 不匹配或多段时返回整个对象）；缓存里没有时原样转给源站，其应答不入缓存。
- 缓存里还没有、但很可能会缓存（缓存规则要缓存，或路径是静态文件）的请求，若只要一部分——`HEAD`、`Range: bytes=0-`（浏览器播放媒体时这样要），
  或带 `If-None-Match` / `If-Modified-Since` 的复验——回源时改成普通 `GET` 取整个对象存下，再按访客要的回给他（`304`、整段的 `206`、只有头的 `HEAD`）。
  以前这些请求原样回源、拿回的 `304` / `206` / 头都存不下，下一个访客还得回源。别的 `Range` 和动态页面照旧原样回源。
- 内存层的淘汰按分段 LRU：对象存进来时先“试用”，再被访问一次才转为“常用”；要腾地方时先删过期的，再删试用的，最后才删常用的（各自最久没用的先走），
  常用的最多占内存层的五分之四，超出的最久没用的退回试用。爬虫扫一遍全站、或一批只被访问一次的对象，挤掉的只是彼此，不再把访客反复访问的对象挤出去。
  从磁盘层读回的对象直接算常用。
- 源站故障：源站连不上、超时或返回 500/502/503/504 时，过期不超过 24 小时的缓存副本照常返回（`STALE`）。
  源站的 `Cache-Control` 带 `stale-if-error=N` 时只在过期 N 秒内这样返回（最多 24 小时），缓存规则的 `stale_if_error` 可以改成别的时间（最长 7 天）；带 `must-revalidate` 或 `proxy-revalidate` 的副本过期后不再当 `STALE` 返回，访客拿到源站的错误。
- 没有 `Content-Length` 的响应（如源站边压缩边发送）在 8 MiB 以内时读完后入缓存，更大的照常流式透传。
- 回源请求带 `fcf-ipcountry` 和 `cf-ipcountry`（访客国家，需要 GeoIP 库；客户端自带的同名头会被去掉）；`True-Client-IP`、大洲和省 / 州等更多的头见"托管改写（Managed Transforms）"。
- gRPC：域名设置 `grpc` 开启时（默认），gRPC 请求以 HTTP/2 回源（源站用 TLS 时须支持 ALPN `h2`，明文时须支持 h2c），
  请求和响应都按消息流式透传（含双向流），响应 trailers（`grpc-status`）原样送达；一次调用没有时长上限，连接靠 HTTP/2 ping 保活。
  边缘自己拒绝或失败的请求（WAF、限流、源站不可达）以 gRPC 状态码返回而不是错误页。gRPC-Web 是普通 HTTP，不走这条路径。
- 故障转移：一个主机名有多条代理 A/AAAA 记录时按记录的 `origin.weight` 轮流（域名设置 `session_affinity` 开启时同一访客从同一个地址开始）；
  健康检查失败的地址（域名设置 `origin_check_path`）和 10 秒内拒绝过连接的地址排到最后，请求体已缓冲（≤1 MiB）时自动换下一个地址重发。
- 源站同时有 IPv4 和 IPv6（域名解析出两种地址，或同名的 A 和 AAAA 记录）时，先连第一个，250 毫秒没连上再同时连另一个，谁先连上用谁；慢的那个 5 分钟内排在后面。不会再因为一边不通让访客等到超时。
  记录设了权重或开了 `session_affinity` 时，A 和 AAAA 当作不同的服务器，不这样替换。
- 缓存规则：`cache: true` 让任意内容类型可缓存，`edge_ttl` 覆盖源站的 `Cache-Control`；`cache: false` 强制不缓存；`ignore_query: true` 让缓存键只含路径（不同查询串共用一份，回源时仍带着那次请求的查询串）。首条匹配生效。
  还可以设（都可以不填，只在 `cache: true` 时有用）：`bypass_by_default`（源站没给缓存时间的不缓存）、`status_code_ttl`（按状态码设时间，5xx 最长 60 秒）、
  `stale_while_revalidate` / `stale_if_error`（过期后先给旧的 / 源站出错时给旧的，最长 7 天）、`browser_ttl`（发给访客的 `Cache-Control`，优先于域名的 `browser_cache_ttl`）。
  `strip_set_cookie: true`：源站的应答带 `Set-Cookie` 时去掉它再缓存（默认是带着就不缓存）。只在这份应答因此能缓存时才去掉，源站说 `private` / `no-store` 的、不缓存的状态码、POST 都照原样带着 Cookie；
  访客自己已经带着同名 Cookie 时，这份应答可能是给他一个人的，原样给他、不缓存。去掉后所有访客（包括第一个）都收不到这个 Cookie。
  全部节点都升到带这些字段的版本之后再用：旧版本读到规则时会丢掉它不认识的字段。
- 为什么没缓存：请求日志的每条带 `cache_reason`（如 `not_static`、`private`、`set_cookie`，全部代码见 docs/api.md 的 Cache 一节）；`GET /zones/{id}/cache/analysis?fleet=1` 按原因和地址汇总
  （面板：域名 → 缓存 → 缓存分析）。数据就是各节点内存里的请求日志，看的时候才拉，平时不多记也不同步。
- 预热：`POST /zones/{id}/cache/prefetch`（`{"files": [URL…]}`，一次最多 30 个；面板：域名 → 缓存 → 清除与预热 → 预热）让服务这个域名的每个节点先把这些地址取回来存好，回答每个节点存下没有、为什么没存。
  只有照规则能缓存的才会存；不受防火墙、限速、人机验证和等候室影响，不进统计；要登录（Access）、客户端证书或签名才能看的取不到，也不会进缓存。刚做过清除时先等清除到了各节点再取。
- 清除途中的请求：清除之前就开始回源的、被这次清除点到的应答不再存进缓存（内存和磁盘都是），不会把刚清掉的旧内容又存回去。
- 源站应答带 `Age` 时，缓存时间扣掉它已经在别的缓存里待过的时间（`Age` 比缓存时间还长的照旧按缓存时间算）；续期的 `304` 改口说 `private` / `no-store` 时旧副本作废；事件流（`text/event-stream`）一律边收边发、不缓存。
- 回源的连接在请求发出之后断开：`GET` / `HEAD` / `OPTIONS` 再发一次；其他方法不再重发（换地址、换隧道也不重发），因为源站可能已经处理了，避免同一笔提交执行两次。
  `ignore_query` 在 Rulesets API 里不显示，经它修改规则时保持原样。
- 自定义缓存键：缓存规则的 `cache_key_headers`（请求头名）和 `cache_key_cookies`（Cookie 名）让这些值也进缓存键，每个取值各存一份，
  适合按语言、设备或 Cookie 里的实验分组返回不同内容的源站。各最多 8 个名字；请求头名不区分大小写（存成小写），Cookie 名区分大小写；
  请求里没有的按空值算，同名 Cookie 取第一个，值里的控制字符会被去掉。加了这些值后键超过 2048 字节的请求不查也不存缓存（`BYPASS`），
  防止超长头把缓存撑爆；没配这两个字段的规则缓存键和以前完全一样。源站的 `Vary` 可以指向这些请求头和域名设置 `cache_vary_headers` 里的（其他 `Vary` 照旧不缓存）。
  按 URL 或前缀清除时，同一 URL 的各个取值一起清掉。
- 清除缓存除 `purge_everything`、`files`、`prefixes` 外还可以给 `hosts`：清掉这些主机名下的全部对象（同域名的其他主机名不动）；或给 `tags`：清掉源站用 `Cache-Tag` 响应头（逗号分隔）标记过的对象，
  标签区分大小写、整个比较，该响应头随副本保存但不会发给访客。几种可以写在同一个请求里，命中任何一种的都清掉；`files` 和 `prefixes` 不看协议，HTTP 和 HTTPS 的副本一起清。
  返回 `{"id": 域名 id, "purged": 本节点清掉的对象数}`，其他节点随配置同步清除。
- `stale-while-revalidate`：源站的 `Cache-Control` 带 `stale-while-revalidate=N` 时，过期不超过 N 秒（最多一天）的副本先直接返回（`UPDATING`），同时在后台向源站取新副本（同一个对象同时只取一次）；
  Range 请求也一样；后台队列已满时照常回源。
- 分层缓存：域名设置 `cache_tier_node`（见"域名设置"），其他节点的 GET/HEAD 都经那个节点回源。
- 大文件分片：域名设置 `cache_chunking` 设为 N 字节时，要入缓存的、声明了 `Content-Length` 且不小于 N、没有 `Content-Encoding` 的 200 应答
  按 512 KiB 一片存放（一条元数据存响应头、总长、新鲜度和标签，每片一条），访客拿到的应答与整份存放时完全一样（整个对象、单段 Range、`If-Range`、304、HEAD、416），
  Range 请求只读它涉及的片。内存层和磁盘层按片淘汰，大对象不必整份放得下（磁盘层不收超过其容量八分之一的单个对象）；节点状态里的对象数把片也算上。
  副本新鲜时缺了片，只向源站要缺的那几片：一个带 `Range`、`If-Range`（副本的强 `ETag`，没有就用 `Last-Modified`）和 `Accept-Encoding: identity` 的请求，
  只有正好是这段字节、总长和 `ETag`/`Last-Modified` 都对得上的 206 才用（`MISS`）；源站回 200（不支持 Range 或对象已变）就用这份完整应答、这一次整份存放；
  其他应答丢掉这份副本，请求照不分片的方式回源。没有校验值（或只有弱 `ETag`）的副本缺片时整份重取。每次填充都有自己的标记，片只和它所属的那次填充一起用，
  不会把两个版本拼在一起。过期副本只在请求要的片都还在时才按 `stale-while-revalidate`（`UPDATING`）或源站故障（`STALE`）返回；
  其余时候带着 `ETag` / `Last-Modified` 去问源站（整个对象和 Range 请求都是），源站回 304 就续期、用现有的片应答（`REVALIDATED`），不重新下载；缺片时只要那几片，拿到的是同一版本也一起续期；对象变了才整份重取，照样分片存。
  按 URL、前缀、主机名、标签或全部清除时片一起清掉，`purged` 里一个对象只算一次。关闭这个设置后，分片存放的副本按未命中处理，被整份的新副本替换。
  没变的：单个对象仍以 32 MiB 为上限；源站应答仍是整份读完才开始发给访客（边读边切片，切好的片直接用来应答）；没有 `Content-Length` 的应答整份存放；
  缓存里没有的对象收到 Range 请求时照旧原样回源、应答不入缓存。
- Cache Reserve：内存、磁盘之下的第三层，节点用 `--cache-reserve-dir` 启动才有（要有磁盘层，目录可以在另一块盘上），域名设置 `cache_reserve` 为 `on` 的域名才用
  （也可以用 Cloudflare 的路径 `GET/PATCH /zones/{id}/cache/cache_reserve`，令牌要域名设置的读 / 写权限）。磁盘层淘汰这些域名的对象时，文件不删而是移进这个目录；
  内存和磁盘都没命中的请求从这里读出来应答，并放回磁盘和内存，`fcf-cache-status` 和别的缓存副本一样（新鲜的是 `HIT`，过期的照常续期或按过期规则返回）。
  进来的就是磁盘层原来那份：同样的缓存键（压缩和缓存规则加的部分都在）、响应头、标签和新鲜度，分片存放的对象一片一片地进来；缓存本来就不存的（`private`、`no-store`、不支持的 `Vary`）也到不了这里。
  和 Cloudflare 一样只收新鲜期至少 10 小时的对象；Cloudflare 还要求有 `Content-Length`，这里缓存存的每个对象长度都已知，不再检查；过期超过 7 天、又没有 `ETag`/`Last-Modified` 可以续期的也不收。
  每个节点按 `--cache-reserve-mb`、`--cache-reserve-max-object-mb`、`--cache-reserve-days` 限制，满了先删最久没用的；重启后照样在（文件自己记着是什么，修改时间就是上次使用的时间）。
  所有清除（URL、前缀、主机名、标签、全部，以及节点上的"清空缓存"）都会清掉这一层里对应的对象和分片，不管这个域名现在开没开；和 Cloudflare 不同，按标签、主机名、前缀、全部清除也是立即删除。
  关闭设置后不再写入也不再读取，已存的对象等到期、被挤掉或被清除时删除；没有 `cache_reserve_clear`，要清空就清除全部缓存。
  移进来的工作在后台做，排队太多时被淘汰的对象直接删除，不会拖慢请求。`GET /fleet` 里每个节点的 `status.cache_reserve` 是这一层的 `bytes`、`objects`、`max_bytes`（没有时为 `null`）。

- 缓存：默认只缓存静态扩展名（js/css/图片/字体等），或源站显式返回 `Cache-Control: public` / `s-maxage`；
  遵守 `no-store/private/no-cache`、`Set-Cookie`、`Vary`。缓存多久：缓存规则的 TTL，否则 `s-maxage`、`max-age`，再否则 `Expires`
  （按应答的 `Date` 算；已过期或不是日期的 `Expires` 不缓存），都没有时 200 存两小时。源站带 `Cloudflare-CDN-Cache-Control` 或 `CDN-Cache-Control`（前者优先）时，缓存只看它，不看 `Cache-Control` 和 `Expires`，浏览器照旧按源站的 `Cache-Control`；前一个头不发给访客。响应头 `fcf-cache-status`: `HIT / MISS / EXPIRED / REVALIDATED / STALE / UPDATING / BYPASS / DYNAMIC`（边缘自己应答的为 `NONE`）。
- 请求长度：经 HTTP/2、HTTP/3 来的请求，`Content-Length` 有多个不同的值、不是纯数字，或请求体与它声明的长度不符时返回 400，不转给源站
  （HTTP/1.1 的解析器本来就拒绝这些）；同样的值写了几遍的合成一个，HTTP/2、HTTP/3 请求里的 `Transfer-Encoding` 去掉。
- 源站压缩过、却没带 `Vary: Accept-Encoding` 的应答，入缓存时补上这个头，边缘之后的缓存不会把它交给读不了这种压缩的客户端。
- 边缘自己的错误页带 `X-Frame-Options: SAMEORIGIN`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: same-origin`；验证页和排队页带 `X-Content-Type-Options: nosniff`。
- 防缓存投毒：可能走缓存的 GET/HEAD 请求（区域没暂停、没开开发模式、没有 `Authorization`），访客自带的这些请求头不转给源站：
  `X-Forwarded-Host`、`X-Forwarded-Server`、`X-Forwarded-Scheme`、`X-Forwarded-Port`、`X-Forwarded-Prefix`、`X-Forwarded-SSL`、`X-Host`、`X-Original-Host`、
  `X-Original-URL`、`X-Rewrite-URL`、`X-HTTP-Method-Override`、`X-HTTP-Method`、`X-Method-Override`、`Forwarded`。很多框架按它们生成页面里的链接、跳转或改请求方法，
  浏览器从不发；它们又不在缓存键里，留着就能让一个访客的值进所有人拿到的副本。缓存规则的 `cache_key_headers` 写了的照样转发（每个值各一份副本）；
  转换规则、Snippets 和 Worker 之后再设的也照样转发；POST 等不走缓存的请求不受影响。
- HTTPS：优先使用上传的证书，其次是自动签发的托管证书，都没有则为托管域名即时生成自签名证书（见"证书"一节）。
- DNS：根域名可以建 CNAME（CNAME 拉平）：应答时不返回 CNAME，而是目标的 A/AAAA；目标在本服务托管的域名内时直接查，
  否则由后台每分钟用系统解析器解析一次。根域名的 CNAME 可以和 MX/TXT 等记录并存，但不能和 A/AAAA 并存。
- 回源失败返回 Cloudflare 风格状态码：521（连接被拒）、522（超时）、525（TLS 失败）、530（无可用源站，或经隧道回源而隧道没有在线的连接）。

### WebSocket

- 访客用 HTTP/1.1（`Upgrade: websocket`）、HTTP/2（RFC 8441 扩展 CONNECT）或 HTTP/3（RFC 9220）都能连 WebSocket，三种走同一条路：
  防火墙规则、WAF、限速、Access、源站规则、隧道和 `NODE` 记录都照常管到，`Sec-WebSocket-Protocol` 和 `Sec-WebSocket-Extensions`（如压缩）原样带到源站。
  回源一律是 HTTP/1.1 升级，任何 WebSocket 服务器都认；源站拒绝时（如 403）访客收到源站自己的应答，不再统一变成 502。
- 边缘看得懂帧：一侧安静 30 秒就给它发 Ping（回来的 Pong 留在边缘，不转给另一侧），既让中间的 NAT、防火墙看到流量，
  也能发现对端已经不在：回过 Ping 的一侧连续 90 秒没动静，就给两侧发关闭帧收尾。两侧都安静 5 分钟时连接结束。
- 一侧断开时另一侧收到关闭帧而不是断线：源站断了访客收到 1014，访客断了源站收到 1001。
- 换二进制（`SIGUSR2`、面板重启）时，开着的 WebSocket 收到 1012（服务重启，可以马上重连），停止时收到 1001，进程等它们收完再走（最多 2 秒）。
- 连接开着 TCP 保活（60 秒没流量开始探测），HTTP/3 连接每 20 秒发一次 QUIC 保活，安静的 WebSocket 不会被中途的设备或空闲超时掐掉。
- 不是 WebSocket 帧的内容（同名的其他协议）照原样转发，只受空闲时限管。

## Workers

```js
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/hello") return Response.json({ hello: env.NAME });
    const res = await fetch(request);            // 走缓存 + 回源
    const out = new Response(res.body, res);
    out.headers.set("x-edge", "fucf");
    return out;
  }
}
```

支持 `export default { fetch }`（ES 模块，严格模式）和 `addEventListener("fetch", ...)` 两种写法，接口和报错照 Cloudflare Workers，
`src/workers/cases/` 里有逐项和 Cloudflare 自己的运行时对过的脚本。`fetch` 访问本边缘托管的域名时走缓存和回源规则，其余地址直接外连。

- **有的**：`fetch`（流式、`AbortSignal`、`redirect`、`cf.cacheTtl` 等）、`Request` `Response` `Headers` `URL` `URLPattern` `FormData` `Blob` `File`、
  `ReadableStream` / `WritableStream` / `TransformStream`（含字节流、`FixedLengthStream`、`CompressionStream`、`TextDecoderStream`）、`WebSocket` 和 `WebSocketPair`（应答 `101`、中转、主动连出）、
  `HTMLRewriter`、`crypto.subtle`（含 `timingSafeEqual`、`DigestStream`）、`setTimeout` / `setInterval`、`structuredClone`、`EventSource` 式的长应答、`Intl` 和各时区的日期、`caches`、
  `node:` 模块（`buffer` `crypto` `events` `util` `stream` `path` `url` `async_hooks` `assert` `zlib` `net` `tls` `http` `https` 等；`fs`、`child_process`、监听端口这类要系统的能导入，一调用就报错）。
- **TCP 连接**：`import { connect } from "cloudflare:sockets"`，用法同 Cloudflare（`secureTransport` 的 `on` / `starttls`、`allowHalfOpen`、`startTls()`），`node:net`、`node:tls` 连出去走的也是它，所以 node-postgres、Postgres.js、mysql2 这类驱动能直接用。
  只能连公网地址：内网、回环地址、本集群的节点和 25 端口都连不上；TLS 按公共根证书验证。连接随那次执行结束。
- **访客**：`cf-connecting-ip`、`x-real-ip`、`cf-ipcountry`、`cf-ray`、`cf-visitor`、`x-forwarded-proto` 由边缘写好交给 Worker，访客自己带来的同名头先去掉；
  `request.cf` 有 `clientIp`、`country`、`city`、`colo`、`asn`、`httpProtocol` 等。Worker 拿访客的请求头去请求别人的服务器时，访客地址这几个头不会带出去。
- **没有的**：WebAssembly、R2、Queues、Durable Objects、Service bindings。
- **时间**：一次请求最多等 100 秒，已经开始应答的流和 WebSocket 不算（流最长 1 小时，WebSocket 最长 24 小时），定时任务 15 分钟，应答之后 `waitUntil` 再给 30 秒；一次执行最多 500 个子请求。等待不占 CPU 时间。
- **内存**：一个 Worker 最多占 512 MiB（节点给 fucf 的内存不到 1.5 GiB 时是它的三分之一，不低于 128 MiB），超过就停下并报 `exceeded the memory limit`；流式转手大文件不受影响。
  一个节点上所有脚本和替它们存着的请求体合计最多占进程内存上限的 60%，其中一个普通账户最多一半；超过时停下占得多的（16 MiB 以上）那个。
  每个节点同时跑 16 到 64 个，一个普通账户最多占四分之一，管理员的单个脚本最多四分之三，内置登录服务另有自己的名额；5 秒内等不到名额回 503。
  单个 `ArrayBuffer` 最多 128 MiB，字符串最多约 5.3 亿个字符，`BigInt` 最多 800 万位二进制；PBKDF2 最多 400 万轮，scrypt 最多用 160 MiB。

- **隔离**：两个脚本之间什么都不共享。管理员的 Worker 像 Cloudflare 那样留着上下文给下一个请求用（模块顶层变量还在，省下编译的时间；抛错、超时的那次用过就丢，节点忙时也可能换新的），其他账户的 Worker 每个请求都新建上下文；`PATCH /workers/limits` 的 `warm_isolates` 可以改（0 都新建，1 只留管理员的，2 都留）。要跨请求可靠保存的东西放 KV 或 D1。
- **字节请求体**：`request.arrayBuffer()` / `request.bytes()` 原样拿到请求体的每个字节（`text()` / `json()` 照旧按 UTF-8 解码，坏的字节换成替换符）；`new Response(...)` 除了字符串还接受 `ArrayBuffer`、`Uint8Array`、`DataView`、流等，字节体构造时复制一份，不自动加 `Content-Type`。请求和应答的体直接转手（`new Response(res.body, res)`），或者用流边写边发（应答、`fetch()` 的请求体都行）时不限大小；读进内存的单个体不超过 16 MiB，一次执行交给边缘的字节体合计不超过 64 MiB。
- **Worker 前面的缓存**（默认关，按脚本开：`PATCH /workers/scripts/{name}/settings` 的 `cache_options: {"enabled": true}`，面板：编辑脚本 → 缓存它的公开应答）：脚本的应答写明 `Cache-Control: public, max-age=N`（或 `s-maxage`、`CDN-Cache-Control`、`Cloudflare-CDN-Cache-Control`）时，边缘存下来直接给后面的访客，不再运行脚本——脚本里的日志、计数也就不会有。带 `Set-Cookie`、`private`、`no-store` 的应答，带 `Authorization` 的请求和 Access 后面的一律不存；没写明公开的也不存。因人而异的应答（看 Cookie、国家、请求头的）不要写 `public`。同一时刻来的多个访客只运行一次；支持 `stale-while-revalidate`（最长 7 天）；脚本出错或回 5xx 时过期不到一天的副本顶上（`STALE`）。缓存规则的缓存键字段和两个“过期后先给旧的”字段对它也有效。所有节点都升级之后再开。各种清除（含 `Cache-Tag`）对它一样有效；改代码、变量或绑定后从头存，`cross_version_cache: true` 时沿用。
- **Cache API**：脚本里有 `caches.default` 和 `await caches.open("名字")`，各有 `match`、`put`、`delete`，用法和报错同 Cloudflare：`put` 只收 GET，206 和 `Vary: *` 抛错；存多久看 `Cache-Control` / `Expires`，都没写时按状态码（200 是两小时）；`no-store`、`private`、`no-cache`、带 `Set-Cookie` 的不存也不报错（`private=Set-Cookie` 则去掉 Cookie 再存）；`match` 认 `Range` 和 `If-None-Match`。
  存在运行脚本的那个节点的内存里（占边缘缓存的额度，放不下时最久没用的先走，节点重启就没了），别的节点看不到；一次执行最多存 64 MiB、取 64 MiB。压缩过的应答解开存，发给访客时再按访客能收的重新压缩。定时任务和邮件处理函数存的另算一份，访客请求里取不到。每个脚本在每个域名下各有自己的一份，读不到也改不了别的脚本、别的域名、别的账户存的，和域名自己的边缘缓存也完全分开（Cloudflare 的 `caches.default` 是整个域名共用的）。删掉脚本再建同名的从头存；改代码不影响已存的。清除整个域名、URL、前缀、主机名、`Cache-Tag` 时各节点上的都一起清掉，`cache.delete()` 只管本节点。
- **`ctx`**：`waitUntil()` 里的任务失败、不结束或超时只写日志，不影响应答和别的任务（邮件处理函数也一样）；`passThroughOnException()` 之后脚本抛错时改由源站应答（自定义域名没有源站，仍是 500）。
- **上传与打包**：脚本只能是一个文件（`export default {...}`、esbuild 生成的末尾 `export { x as default };` 或 `addEventListener`），没有模块加载器，只能 `import` 运行时自己的模块（`cloudflare:workers`、`cloudflare:workflows`、`cloudflare:email`、`cloudflare:sockets`、`node:*`），别的上传时就被拒；具名导出（`export class` 等）可以写，工作流的类就从这里找。`PUT` 也接受 wrangler 那样的 `multipart/form-data`：`metadata` 部分（JSON，`main_module` 或 `body_part` 指明脚本）加上恰好一个同名的 JavaScript 部分，存下的就是这个模块本身。多个模块、wasm / 文本 / 数据模块、source map、workflow 以外的 `bindings`、`assets` 一律 400，什么都不改；变量和 KV / D1 绑定用 `PATCH /workers/scripts/{name}/settings` 设置。所以先打成一个文件：`wrangler deploy --dry-run --outdir dist` 用 esbuild 打包、不调用任何接口，再用 curl 上传 `dist/` 里的文件（例子见 `docs/api.md`）。
- **用 wrangler 部署**：`wrangler deploy` 部署前后要问的接口都有应答（带不带 `/accounts/{id}` 都行）：`/workers/services/{name}`（`tag` 由名字算出，各节点一致；`last_deployed_from` 固定为 `"api"`）、
  `/workers/workers/{name}`、`.../secrets`（总是 `[]`）、`.../deployments`（`{"deployments": []}`）、`.../subdomain`（workers.dev 只能关）、`.../schedules`（读写的就是设置里的 `crons`）
  和 `PUT .../routes`（按模式找到所在域名，替换这个脚本在各域名的路由，其他脚本的路由不动；整个请求体先检查完再改，被别的脚本占用的模式 409）。
  脚本还不存在时这些接口都回 Cloudflare 的 404 / 10007，wrangler 据此认出第一次部署。读取的权限与 `GET /workers/scripts` 相同，写入只限管理员（和管理员带 Workers Scripts Write 的令牌）；
  `PUT .../routes` 还要求令牌在涉及的每个域名有 Workers Routes Write，没有就回 403 / 10000，wrangler 会改走各域名自己的路由接口。
  所以 `wrangler.toml` 里写 `workers_dev = false`、`preview_urls = false`，不写 `vars` 和绑定（用 settings 设置），路由用域名里的模式，就能用
  `CLOUDFLARE_API_BASE_URL=https://面板/client/v4 wrangler deploy` 完成第一次部署。同名再部署时 wrangler 走 versions 接口（`POST .../versions`、`POST .../deployments`），
  fucf 不保存版本，两者都回 400 并说明改用 `PUT /workers/scripts/{name}`。
- **上传文件**：Workers 页的“上传文件”选一个打包好的 `.js`（ES 模块或 Service Worker），按 wrangler 那样的 multipart 上传，同名脚本只换代码，变量、绑定和 Cron 不变。
  脚本最多 1 MiB，整个上传最多 2 MiB（超过回 413）。可以多选其他模块，但这里的 Worker 只能是一个文件，服务端会拒绝并说明原因。
- **自定义域名**：把域名里的整个主机名交给一个 Worker（Workers 页 → 自定义域名，或 `PUT /workers/domains {"hostname": "shop.example.com", "service": "my-worker"}`），
  同时自动添加一条代理的 `AAAA 100::` 记录（`100::` 是“没有源站”的丢弃地址），解绑（`DELETE /workers/domains/{id}`）时一起删除。
  这个名字上已有 A / AAAA / CNAME 记录时回 409、什么都不改，带 `override_existing_dns_record: true` 才替换（TXT、MX 等不动）。
  这条记录归自定义域名管：普通的记录接口改它、删它、在同名处加 A / AAAA / CNAME 都回 409；还有自定义域名的 Worker 不能删，先解绑。
  在边缘，自定义域名优先于路由（和 Cloudflare 一样）：这个主机名的所有路径都交给它的 Worker，主机名上的普通路由不再看，只有边缘自己的 `/cdn-cgi/` 照旧。
  `wrangler.toml` 里的 `routes = [{ pattern = "shop.example.com", custom_domain = true }]` 也能部署：wrangler 先发 `.../domains/changeset` 预演，再 `PUT .../domains/records`。
  证书：域名里没有证书包或上传的证书覆盖这个名字时，绑定的同一次修改里自动申请一个只含这个名字的证书包（`validation_method: auto`，走现有的证书包流程），
  解绑时一起删除；已经覆盖它的证书包、之后自己申请的证书包都不会被删。只有完全托管的域名会自动申请（`auto` 在这里是 DNS-01，由本机群的权威 DNS 应答）；
  部分托管的域名要等名字指向边缘才能验证（TLS-ALPN），所以不申请，回答里的 `cert_note` 会说明。`cert_status` 是证书包的状态（`pending` / `active` / `failed`），
  只有上传的证书时是 `custom`，都没有是 `none`（访客拿到边缘的自签名证书）。名字很多时用一张 `*.域名` 证书包，免得碰上 CA 的频率限制。
  只有管理员能绑定和解绑（别人回 403 / 2010，自己的域名也一样）；令牌还要在涉及的每个域名有 Workers Routes Write 和 DNS Write。

## Workflows

多步骤的持久任务，用法照 Cloudflare Workflows：Worker 脚本导出一个继承 `WorkflowEntrypoint` 的类，工作流记下脚本名和类名，每个实例是一次 `run(event, step)`。

```js
import { WorkflowEntrypoint } from "cloudflare:workers";

export class Orders extends WorkflowEntrypoint {
  async run(event, step) {
    const order = await step.do("charge", { retries: { limit: 3, delay: "10 seconds", backoff: "exponential" } }, async () => {
      const res = await fetch("https://api.example.com/charge", { method: "POST", body: JSON.stringify(event.payload) });
      return res.json();
    });
    await step.sleep("cool-off", "1 hour");
    await step.do("notify", async () => this.env.KV.put("order:" + order.id, "charged"));
    return { id: order.id };
  }
}
```

- **定义和启动**：`PUT /workflows/orders {"script_name": "shop", "class_name": "Orders"}` 定义工作流，`POST /workflows/orders/instances {"instance_id"?, "params"?}` 启动一个实例，
  `PATCH .../instances/{id}/status {"status": "pause" | "resume" | "terminate" | "restart"}` 暂停、继续、终止、重启（带不带 `/accounts/{id}` 都行，接口列表见 `docs/api.md`）。
  Worker 里用绑定：设置里写 `{"workflow_bindings": {"ORDERS": "orders"}}`，脚本里 `env.ORDERS.create({ params })`、`createBatch`、`get(id)`，实例有 `status()` `pause()` `resume()` `terminate()` `restart()`。
  脚本只能碰自己设置里绑定的工作流。`wrangler deploy` 带 `[[workflows]]` 也能部署：上传里的 workflow 绑定会留下（其他绑定照旧拒绝），随后建工作流。
  面板 Workers 页 → Workflows 能看每个实例的状态和每一步的结果、尝试次数、错误，管理员可以新建、暂停、继续、终止、重启。
- **怎么跑（重放）**：每次执行都从头调用 `run`，已经做完的 `step.do` 直接拿回存下的结果（失败到底的就抛出存下的错误），到点的睡眠直接过去，
  第一个没做完的步骤就是这次执行唯一做的事；结果存进配置，下一次执行马上开始，或者等到唤醒时间。节点重启、换节点，都从存下的步骤接着跑。
  所以 **`step.do` 外面的代码每次重放都会再跑一遍**：每次必须走同样名字、同样顺序的步骤，别的什么都不做；`Date.now()`、`Math.random()`、`fetch`、写 KV 都放进步骤里。
  回调至少执行一次（回调做完、结果还没存下时节点停了，就会再做一次），所以回调要能重复执行。同名的第二个步骤拿到的是第一个的结果。
- **重试**：步骤默认重试 5 次、间隔 10 秒、指数退避、超时 10 分钟；`backoff` 可以是 `constant` / `linear` / `exponential`，间隔最长 7 天。
  时长写毫秒数或 `"30 seconds"`、`"2 days"` 这样的字符串。抛 `NonRetryableError`（从 `cloudflare:workflows` 导入）、结果不是 JSON、结果超过大小限制，都直接失败不重试。
  重试用完后错误抛回 `run`，可以 `try/catch`。超时在回调结束时检查（运行时没法中途停下回调），每次执行仍受 Worker 的时间限制。
  整次执行出错（超时、`run` 在等一个不是步骤的 Promise、脚本没了）隔 10 秒、20 秒再试，连续第三次就把实例标为出错。
- **状态**：`queued` 排队、`running` 运行、`waiting` 睡眠或等待重试、`paused` 暂停、`complete` 完成、`errored` 出错、`terminated` 终止。
  暂停时正在跑的那次执行照样跑完、结果留下，然后停住；重启清空所有步骤从头再跑，做过的步骤会再做一次。
- **哪个节点跑**：每个对等节点都有调度器，但只有 Cron 选中的那个节点（在线对等节点里名字最小的）开始执行，同时最多跑 4 个实例。
  实例上记着租约（节点和到期时间，2 分钟，每存一次结果续一次）：别的节点持有未到期租约的实例不会被启动；租约丢了（被终止、重启或被别的节点接手）之后交回来的结果直接丢弃。
  纯加速节点不跑实例，上面的 Worker 也不能创建实例（配置只读）。
- **权限**：读取和读 Workers 脚本一样（只读用户看不到参数、步骤结果、输出和错误内容）；定义、启动、控制都是账户级写入，只有管理员（和管理员带 Workers Scripts Write 的令牌）可以。
- **限制**（实例存在每个节点都有的配置里，所以要小）：最多 50 个工作流；每个工作流最多 100 个实例，全部最多 200 个（满了先删最早结束的，结束 7 天后也会删）；
  一次 `createBatch` 最多 100 个；每个实例最多 256 步；参数、每步结果、输出各最多 32 KiB 的 JSON，一个实例存下的全部状态最多 128 KiB；重试最多 50 次；睡眠最长 365 天；每个脚本最多 16 个工作流绑定。
  还没有：事件（`step.waitForEvent` / `sendEvent`）、版本、逐次尝试的历史（每步只记尝试次数和最后一次错误）。

## Snippets

比 Worker 轻得多的改写脚本（面板：域名 → 规则 → Snippets，接口 `/zones/{id}/snippets`）。一个 Snippet 有名字、匹配表达式和一段脚本，
只能改请求头、请求的路径和查询串、响应头，别的都做不了：

```js
export default {
  request(request) {                     // 回源（或交给 Worker）之前
    request.headers.set("x-from-edge", "1");
    const url = new URL(request.url);
    if (url.pathname.startsWith("/old/")) url.pathname = "/new/" + url.pathname.slice(5);
    request.url = url.toString();
  },
  response(response, request) {          // 应答上：只改响应头，request 只读
    response.headers.delete("x-powered-by");
  },
};
```

- **能用的**：`request.url`（改它就改路径和查询串）、`request.method`、`request.headers`、`request.cf`（`clientIp`、`country`、`continent`、`asn`）、
  `response.status`、`response.ok`、`response.headers`，以及 `URL`、`URLSearchParams`、`console.log`（每次最多 20 行、每行 512 字符，写进节点日志）。
  `fetch`、`Request`、`Response`、定时器、`caches`、`addEventListener` 和所有读写请求体 / 响应体的方法一调用就抛错，也没有 `env`：上下文里一个宿主函数都没有，
  KV、D1、变量、子请求都碰不到。两个处理函数都可以不写。
- **URL 只能留在原地**：新的 `request.url` 只能是路径（`/a?b=1`），或协议和主机名都与原请求相同（不带端口）的完整地址；别的主机、片段（`#`）、
  以 `//` 开头的路径、非可见 ASCII、超过 8 KiB 都算失败。要把请求送到别处，用回源规则或 Worker。
- `host`、`content-length`、`transfer-encoding`、`connection`、`upgrade` 不能改（和改写规则一样）；头名必须是合法 token，值不能有换行等控制字符（可以有中文）；
  最多留下 200 个头、合计 64 KiB（原本就超过的除外）。脚本在自己的上下文里做什么都行，但它留下的结果边缘会再检查一遍。
- 可以写 `async`，但没有东西可等：处理函数返回时 Promise 还没完成（`await` 任何东西）就算失败，Promise 被拒绝也算失败。
- **失败时**：这个 Snippet 的改动全部作废；`on_error` 为 `fail`（默认）时回 500，为 `continue` 时当作没匹配、继续往下走。
- **顺序**：请求侧在改写规则之后、Worker 路由之前（按改写规则改过的请求匹配表达式，所以改过的路径也决定走哪个 Worker 路由）；
  响应侧在 Worker、缓存或源站的应答上，改写规则的响应头和域名设置加的头（HSTS、浏览器缓存时间）之后。匹配的 Snippet 按 `priority` 从小到大全部执行，
  后一个看到前一个改过的结果。边缘自己给的应答（防火墙拦截、限速、重定向、等候室、错误页）和暂停的域名不跑 Snippet。
- **上限（都比 Worker 小得多）**：脚本 32 KiB，每个域名 25 个，每个 Snippet 每次 100 毫秒，循环每次调用 1 万次（`String.prototype.repeat` 重复的次数也算），调用深度 64。
  时间由引擎自己卡：脚本按 Boa 的分段执行方式运行，每跑几千条指令就交回控制权，时间一到当场停下，死循环不会一直占着线程。
  但在内置函数里面跑的代码（比如 `Array.prototype.map` 的回调、`JSON.stringify` 调用的 getter）中途停不下来，只受循环和深度限制；
  这种情况下请求在时限之后 250 毫秒不再等，那个线程跑完之前一直占着名额。每个节点同时最多跑 8 个，同一个所有者的域名合计最多 4 个，
  50 毫秒内没有空位就算失败（`fail` 时回 503）。内存没有单独的上限。
- 每个请求、每个应答、每个 Snippet 都是新建的上下文，全局变量和改过的原型带不到下一个请求，也带不到别的 Snippet。
- **谁能写**：域名的所有者（包括不是管理员的普通用户）可以增删改自己域名的 Snippet，只读用户只能看。和 Worker 不一样：Worker 是管理员的代码，
  带着账户的绑定（KV、D1、变量、从边缘发出的子请求），所以只有管理员能把域名的请求交给 Worker；Snippet 一个绑定都没有，只看得到本来就来自这个域名的请求，
  能改的也只是这个请求和它的应答，这些用改写规则本来就能做。多出来的只是 CPU，由上面的时限和按所有者分的名额管住。令牌权限是 `Snippets Read` / `Snippets Write`。
- 与 Cloudflare 的不同：Cloudflare 把代码（`/snippets/{name}`，multipart）和规则（`/snippets/snippet_rules`）分开存，脚本自己调用 `fetch()`；
  这里一个对象里同时有表达式和脚本，回源由边缘做，Rulesets API 里也没有 `http_request_snippets` 阶段。

## 电子邮件路由

为托管域名提供类似 Cloudflare Email Routing 的收信转发功能：节点通过 SMTP 接收发往域名的邮件，**不落盘、不存信**，在发件服务器等待 `DATA` 应答期间同步转交给目标邮箱——只有所有目标都收下才回复 `250`，临时失败回复 `451`（由发件方重试，5 天内对已送达的目标自动去重），永久拒收回复 `550`。

- **规则匹配**：支持本地名（如 `postmaster`，等价于 `postmaster@域名`）、完整地址（含子域）、`name+tag@` 自动归并到 `name@`（若有带 tag 的专属规则则优先）、以及 `*` 兜底规则。动作支持 `forward`（1–10 个外部邮箱，禁止转发回本域或本平台其他开启邮件路由的域）和 `drop`（收下后静默丢弃）。
- **目标地址验证**：转发（规则或 Email Worker 的 `message.forward()`）只发给域名所有者验证过的邮箱，和 Cloudflare 的 destination addresses 一样。地址按账户归属：管理员的（所有无归属域名可用）或某个用户自己的。添加地址（`POST /email/routing/addresses {"email"}`，或者建规则时写了新地址）会给它发一封带链接的信，打开链接后点"Verify"才算验证（只打开不算，避免邮件客户端预取链接时自动验证），链接 24 小时有效。验证信从管理员某个配了 DKIM 的域名的 `noreply@` 发出，由处理请求的节点直连目标 MX:25 或走 `--mail-relay`，所以这个节点要开 `--smtp-listen`、设了 `--panel-host`、能发信，发信域名的 SPF 要包含它；做不到时管理员可以直接把地址标成已验证（`PATCH {"verified": true}`）。升级后节点第一次启动时，已有转发规则里的目标地址自动算作已验证（只做一次），之前的转发不受影响。
- **SRS 发件人改写**：转发时用机群共享的 API 令牌对信封发件人做 HMAC-SHA256 签名，改写为 `srs0=<hash>=<stamp>=<原域>=<原本地名>@<本域>`（约 21 天有效），保证目标邮箱的 SPF 校验通过；退信（仅限空信封发件人 `MAIL FROM:<>`）落到任意节点都能验签还原并回投给原始发件人。
- **DKIM 签名**：在"电子邮件"页（或 `PATCH /zones/{id}/email`）填上选择器（`dkim_selector`，如 `fucf`）和私钥（`dkim_private_key`，未加密的 RSA 私钥，PKCS#8 PEM，2048 到 4096 位，可用 `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048` 生成）后，转发出去的信在交给目标之前加上本域名的 `DKIM-Signature`（`d=` 本域名，rsa-sha256，relaxed/relaxed，签 From、To、Cc、Subject、Date、Message-ID 等存在的头，From 多签一次防止被追加第二个 From）。面板和接口给出要添加的 TXT 记录：名称 `<选择器>._domainkey.<域名>`，内容 `v=DKIM1; k=rsa; p=<公钥>`，没有时会列进缺失记录里一键添加。私钥保存后不再显示，接口只回答 `has_dkim_private_key`；PATCH 里不带私钥（或为空）就保留原来的，`dkim_selector` 为 `null` 或空字符串则移除。没配置时信原样转发；没有 From 或有多个 From、签不了名的信照样转发，只是不带签名（记一条警告）。退回给原发件人的退信不签。ARC 封装还没有做。
- **DNS 记录与迁移**：面板的"电子邮件"页和 `GET /zones/{id}/email` 会检查该域名的 `MX`、`SPF` 与 DKIM 公钥记录，列出缺失项并支持一键添加；建议同时配置 `DMARC`（`v=DMARC1; p=quarantine; ...`）并在使用外部中继发信时配置对应中继商的 `SPF` / `DKIM`。邮件相关的 `MX` / `TXT` 记录都是普通的 `dns_records`，`email_rules` 存放在配置 `state.json` 中随副本同步自动复制，域名迁移或导入导出时会一并带走。
- **网络要求（云主机 25 端口）**：许多云厂商（包括 AWS EC2）默认封堵**出方向 TCP 25**，无法直连 Gmail / QQ 等目标的 MX:25。生产环境请配置 `--mail-relay` 走中继服务的 submission 端口（`587` STARTTLS 或 `465` 隐式 TLS，均强制校验证书）；若要接收公网邮件，需在收信节点开启 `--smtp-listen 0.0.0.0:25` 并确认防火墙 / 安全组放行入方向 TCP 25。

## 面板账户、两步验证与通行密钥

面板用账户登录。账户保存在数据目录的 `accounts.json`（权限 0600），不属于配置，但作为单独的一份在对等节点之间同步（纯加速节点不保存）。
API 令牌照旧可用（运维脚本、节点间同步、应急），拥有全部权限，不走两步验证。

- **初始化**：还没有任何账户时，面板要求填写邮箱、密码和本节点的 API 令牌，创建第一个管理员（`POST /auth/setup`）。
  也可以用令牌直接建：`POST /users {"email": "...", "role": "admin"}`，不带密码时系统随机生成一个并只返回这一次，对方首次登录必须改掉。
- **角色**：`admin` 全部；`editor` 改自己域名的配置（记录、规则等），不能改账户级的对象，也不能管用户、发布和节点操作；`viewer` 只读。最后一个管理员不能被降级、停用或删除。
- **密码**：至少 8 位，PBKDF2-HMAC-SHA256（60 万轮）加盐存储。连续输错 5 次起账户暂时锁定（1 分钟起，逐次翻倍，最长 15 分钟）；密码和第二步各锁各的，已经有会话的地址（IPv6 按 /64 算）不受密码锁影响，免得别人乱输密码就把本人锁在外面。改密码后其他会话全部失效，API 令牌和 Global API Key 也一并作废（可选择保留；管理员重置密码则一律作废）。
  同一个地址（IPv6 按 /64 算）15 分钟里登录错 20 次（不管试的是哪些账户），这个地址 15 分钟内不能登录（429）；中间登录成功不清零，免得有一个账户的人借它一直试别人的密码。这个计数每个节点各算各的。
- **两步验证（TOTP）**：在"账户与安全"里用验证器 App 扫码，输入一次验证码后生效。之后登录先密码、再 6 位验证码（前后各容忍一个 30 秒窗口，同一个码只能用一次）。
- **备用验证码**：只是两步验证的替补，没开两步验证就没有。开启时发 10 个，用一个失效一个；可随时重新生成（要密码），旧的全部作废。只存摘要，只显示一次。
- **通行密钥（WebAuthn）**：可添加多个。两种用法：登录页"用通行密钥登录"（不输密码，要求密钥自己验证用户：指纹 / 面容 / PIN）；或输完密码后代替验证码。
  支持 ES256、RS256、EdDSA，校验来源、挑战、签名和计数器。只能在面板自己的 HTTPS 域名（`--panel-host`）或 `localhost` 下使用。
- **会话**：30 天，令牌只存摘要；"账户与安全 → 登录会话"里能看到每个会话的设备、IP、登录方式，并逐个下线。
- **审计**：登录成败、改密码、两步验证和通行密钥的增删、用户管理、节点操作都有记录（最近 300 条，管理员可见）。
- 管理员可以给别人重置密码、清除两步验证（对方丢了手机时）。
- **域名归属（多租户）**：域名属于创建它的用户。不是管理员的用户（editor 和 viewer）只能看到、修改自己的域名，别人的域名在所有 `/zones/{id}/…` 接口上都按"域名不存在"返回 404，域名列表和总览统计也只算自己的。
  没有归属的域名（加这个功能之前就有的、用节点 API 令牌建的）只有管理员能看到；管理员能看到全部，并能在面板"管理"页或 `PATCH /zones/{id} {"owner": "<用户 id>"}` 里改归属（`null` 表示收回给管理员）。
  普通用户不能建和别人的域名重叠的域名（同名、子域或父域都不行）；账户级的对象（Workers、KV、D1、IP 列表、调度、节点等）只能看，只有管理员能改。用户的 API 令牌和 Global API Key 不会超出用户本人的范围。

接口：`/auth/status` `/auth/setup` `/auth/login` `/auth/second_step` `/auth/passkey/begin|finish`（无需登录）；
`/account` 及其下的 `password` `totp/begin` `totp/enable` `two_factor/disable` `backup_codes` `passkeys` `sessions` `logout`；`/users[/{id}]`；`/audit`。

## 机群与节点

面板的"机群与节点"页（`GET /fleet`）管机群运维与边缘节点调度：先是所有节点的列表，点名字打开那台节点自己的页面；“调度画布”和“版本与更新”各是单独一页。节点的页面上有：角色、IPv4/IPv6、负责大洲、分档限流配置与本周期用量/状态、程序版本和二进制摘要、是否支持滚动发布 / 是否在试运行、配置版本与同步状态、运行时长、最近报到时间、进程内存、主机内存、负载、边缘缓存占用、HTTP/3 前置及其证书到期时间、主机名 / 内核 / PID、监听地址。
每个节点大约每分钟把自身状态随上报带给其他对等节点。

管理员可以在同一页添加 / 删除节点、编辑节点的调度大洲与三档流量限制（摘除 DNS / 开始限速 / 停服及周期与重置日），对节点下指令（`POST /fleet/{节点}/actions {"action": "restart" | "purge_cache"}`：本机立即执行，副本在 5 秒内取走执行），以及发布新版本、撤回并回退或仅忘掉当前发布，见下节。

### 节点自动探测与自动登记

每个节点启动时和此后每小时探测一次自己：公网 IPv4 / IPv6，以及所在地对应的机场三字码（`colo`），结果随状态上报，机群页（`GET /fleet` 的 `detected`）逐台显示，并注明每一项的来源和可信度。

- 地址：`--edge-ip` 优先（原样采用）；其次是本机网卡上的全局单播地址；位于 1:1 NAT 之后的云主机（如 AWS Lightsail）网卡上只有内网地址，就问云的实例元数据服务（AWS EC2 / Lightsail 用 IMDSv2，另支持 GCP、Azure、Oracle、DigitalOcean、Vultr、Hetzner；每个请求 500 毫秒超时，不跟随跳转）；最后问对端（`GET /replication/whoami`，只认机群令牌，IPv4 和 IPv6 分开问）看到的来源地址。内网、回环、链路本地、ULA、CGNAT、文档保留等地址一律不算公网地址。
- 位置：先看云区域（如 `ap-southeast-5` → `KUL`，`ap-northeast-1` → `NRT`，`eu-north-1` → `ARN`，可信度高）；其次用 `--geoip-db`（GeoLite2-City）里公网地址的坐标找机场：150 公里内有该国主机场就用它，否则用 150 公里内最近的大型机场，否则 100 公里内最近的中型机场（可信度中），再否则最近的大型机场（可信度低）；只知道国家时用该国主机场（可信度低）。机场表来自 OurAirports（公有领域），收有 IATA 代码且有定期航班的大型、中型机场，由 `scripts/gen_airports.py` 生成为 `src/detect/airports.csv`。没有 GeoIP 库时只用云区域，探测不到就留空。
- `dc` 建议值：节点名末尾的数字；没有数字时取同一 `colo` 下其他节点没用过的最小编号（同在 IAD 的第二台得 2）。

面板每一项探测值旁边有"采用"按钮（`POST /fleet/{节点}/detect/apply`），由管理员逐项决定覆盖配置；添加节点时填好 IP 会按 GeoIP 自动填空着的位置代号、dc 和大洲（`POST /fleet/locate`）。

自动登记（`--auto-register`，默认开启）：带 `--peers` 的节点在第一次与对端同步之后，如果机群里没有与它对得上的记录、且机群里已有别的节点，就自己登记：名字取 `--node-name`，没有时取 `<colo 小写><dc>`（如 `iad2`，与已有名字冲突时顺延），填入探测到的地址、`colo`、`dc`、按国家所在大洲填 `continents`，加速节点的 `role` 为 `accelerate`。新登记的节点带 `awaiting_probe` 标记：在健康探测确认它可达之前，DNS 解析、区域传送和伪装子域都不会给出它的地址；第一个探测到它连续两次可达的对等节点清除这个标记。加速节点自己不写配置，经对端（用加速凭据或机群令牌调 `POST /nodes`、`PATCH /nodes/{id}`）登记；用加速凭据只能登记凭据上那个名字、角色为 `accelerate` 的新记录，之后只能补自己记录里空着的 `colo`、`ipv4`、`ipv6`。没有 `--node-name` 的节点登记后建议以那个名字重启一次，让所有部分都用上它。

已有记录的节点从不覆盖管理员设置的字段，只补空项：`colo` 为空、节点名本身也不是机场代码（如 `nrt2`）、且探测可信度为高或中时补上 `colo`；IPv4 / IPv6 只在节点自己登记的记录上补空。现有机群的节点都已登记，所以升级后唯一的变化是：`colo` 为空的节点被补上机场代码（错误页和 `/cdn-cgi/fucf-trace` 里的 `colo` 随之从节点名变成机场代码），其余一概不动；不希望这样就用 `--auto-register false`。

滚动升级期间：旧版本节点不认识 `awaiting_probe`，会立即解析到新登记的节点，而且在旧版面板里编辑节点会丢掉 `awaiting_probe` / `auto_registered`。所以在机群全部升级之前，不要启动会自动登记的新节点（新节点加 `--auto-register false`，或手动登记）。

## 更新时不断连

进程换成另一个二进制（滚动发布、面板的"重启"、或替换 `/usr/local/bin/fucf` 后发 `SIGUSR2`）时，监听的套接字（边缘、HTTP/3、DNS、API、SMTP）
原样交给下一个进程（环境变量 `FUCF_LISTEN_FDS`）：这期间到达的连接在内核队列里等几百毫秒，而不是被拒绝。
换之前先等手上的请求答完（最多 2 秒），期间已有连接上的新请求得到"边缘节点正在更新"页面（503，`Retry-After: 30`，30 秒后自动刷新）。
开着的 WebSocket 收到关闭帧 1012（服务重启），客户端可以马上重连到新进程，见"WebSocket"。
手动换二进制：

```bash
install -m 755 fucf /usr/local/bin/fucf && systemctl kill -s USR2 --kill-whom=main fucf   # 或在 unit 里写 ExecReload=/bin/kill -USR2 $MAINPID，用 systemctl reload fucf
```

`systemctl restart` 仍会有几百毫秒没有进程监听；停止时同样先给手上的请求最多 3 秒，期间来的访客看到更新页面。

## 开放 API：API 令牌与 Global API Key（兼容 Cloudflare）

除了面板登录和机群自己的 API token，还可以用 **Cloudflare 格式的 API 令牌**（面板：账户与安全 → API 令牌）。
`Authorization: Bearer <令牌>`，基址 `https://<面板域名>/client/v4`。certbot-dns-cloudflare、acme.sh `dns_cf`、lego、
Terraform、各种 DDNS 脚本只要把 API 地址换掉就能用。

```
/user                                     GET              凭据属于谁
/user/tokens[/{id}]                       GET POST PUT DELETE   {"name", "policies": [...], "condition": {"request.ip": {"in": [...], "not_in": [...]}}, "not_before", "expires_on", "status": "active|disabled"}
                                                           POST 的返回值里有 value（只给这一次）；PUT 整体替换（值不变）
/user/tokens/{id}/value                   PUT              轮换：返回新值，旧值立即失效
/user/tokens/verify                       GET              当前令牌是否有效
/user/tokens/permission_groups            GET              权限组（与 Cloudflare 同名：Zone Read、DNS Write、Cache Purge、Workers KV Storage Write……）
/accounts[/{id}]                          GET              唯一的账户（Cloudflare 工具需要它的 id）
/accounts/{id}/workers/scripts/...        同 /workers/scripts/...；/accounts/{id}/storage/kv/namespaces/... 同 /kv/namespaces/...；
/accounts/{id}/d1/database/...            同 /d1/database/...；/accounts/{id}/tokens/... 同 /user/tokens/...
/accounts/{id}/audit_logs                同 /audit；/accounts/{id}/rules/lists/... 和 /accounts/{id}/challenges/widgets/... 同名映射；其他路径 404（code 7000），别的账户 id 404（code 7003）
/account/api_key                          POST             {"password", "remove": false}：生成（或删除）自己的 Global API Key
```

policy 与 Cloudflare 相同：`{"effect": "allow|deny", "resources": {...}, "permission_groups": [{"id"} 或 {"name"}]}`，资源写法
`com.cloudflare.api.account.zone.<zone id>` / `com.cloudflare.api.account.zone.*` / `com.cloudflare.api.account.<account id>`（可内含 zone 资源）
/ `com.cloudflare.api.user.<user id>`；deny 优先；写权限包含读；对某个域名有任何权限就能看到这个域名（`GET /zones` 只列出令牌涉及的域名）。
令牌能做的不超过所有者的角色；登录、改密码、两步验证、用户管理、复制同步永远不能用令牌。令牌在机群里像会话一样同步。

Global API Key：请求头 `X-Auth-Email` + `X-Auth-Key`，拥有所有者的全部权限（`/account/*` 除外）。

DNS 记录的 Cloudflare 兼容补充：
- 过滤：`type`、`proxied`、`search`、`match=any|all`，name / content / comment 的 `x`、`x.exact`、`x.contains`、`x.startswith`、`x.endswith`（comment 另有 `.present`/`.absent`）；排序 `order=type|name|content|ttl|proxied` + `direction=asc|desc`
- SRV、CAA 可以用 `data`（`{"priority","weight","port","target"}` / `{"flags","tag","value"}`）代替 `content`
- `POST /zones/{id}/dns_records/batch`：`{"deletes":[{"id"}], "patches":[{"id",...}], "puts":[{"id",...}], "posts":[{...}]}`，按这个顺序作为一次修改执行；
  任何一步失败则整批都不生效（错误信息说明是哪一步），和 Cloudflare 的原子批量一致
- `GET /zones/{id}/dns_records/export`：BIND 文件（已代理的带 `cf_tags=cf-proxied:true`）；`POST /zones/{id}/dns_records/import`：multipart 字段 `file`（或直接把文件当请求体），`proxied=true` 把能代理的都代理
- 代理（`proxied`）和自定义回源（`origin`：端口、SNI、Host、协议、节点内回源）照常可用，见上面的“高级回源”

## MCP 接入（给 AI agent 用）

每个节点都内置一个 MCP（Model Context Protocol）服务端：`POST https://<面板域名>/client/v4/mcp`，Streamable HTTP 传输，
协议版本 2025-06-18（客户端要 2025-03-26 也行），每个请求直接回一个 JSON（不开事件流，也不需要 `Mcp-Session-Id`）。
Claude Code、Claude Desktop、Cursor 之类的 agent 接上以后，可以直接查域名、改 DNS、清缓存、看/改防火墙规则和 Rulesets、
上传 Worker、读写 KV、跑 D1 查询、看流量、看机群状态、查请求日志；没有专门工具的，用通用工具 `fucf_api_request`
调任意 API（先用 `fucf_api_catalogue` 查路由和所需权限）。资源里有完整的 API 文档 `fucf://docs/api.md` 和路由目录
`fucf://api/catalogue.json`。工具列表、参数和返回格式见 [docs/api.md 的 For agents 一节](docs/api.md#for-agents)。

它不是新的特权入口：agent 的每次工具调用都会变成一次普通 API 请求，带着 agent 自己的凭据经过同一个路由，
令牌的策略、面板角色、域名归属和请求体校验与直接调用 API 完全相同。没有凭据时和 API 一样回 401；
权限不够时工具结果是 `isError: true`，里面带 API 原样的错误码（9109、2010……），agent 能看懂并换个做法。
`GET /client/v4/api_catalogue`（任何有效令牌都能读）给出每条路由的方法、路径、所需的令牌权限组和最低面板角色，
以及它在 API 文档里的章节；它和路由表、文档由测试对齐，不会漂移。

先给 agent 建一个只够用的令牌（面板：账户与安全 → API 令牌，或者用 API）。例如只读一个域名的 DNS、流量和日志：

```sh
curl -s -X POST https://panel.example.com/client/v4/user/tokens -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" -d '{
  "name": "agent (read only)",
  "policies": [{
    "effect": "allow",
    "resources": { "com.cloudflare.api.account.zone.<zone id>": "*" },
    "permission_groups": [{ "name": "Zone Read" }, { "name": "DNS Read" }, { "name": "Analytics Read" }, { "name": "Logs Read" }]
  }],
  "expires_on": "2027-06-30T23:59:59Z"
}'
```

要让它改 DNS 再加 `DNS Write`，清缓存加 `Cache Purge`；Workers、KV、D1、机群这些账户级的东西要在资源里写
`com.cloudflare.api.account.<account id>`，而且写操作只有管理员的令牌才行。还可以加 `condition` 限定来源 IP。

Claude Code（直接走 HTTP，令牌放在请求头里）：

```sh
claude mcp add --transport http fucf https://panel.example.com/client/v4/mcp \
  --header "Authorization: Bearer $FUCF_AGENT_TOKEN"
```

Claude Desktop 等只会启动本地进程、走 stdio 的客户端，用 fucf 自带的桥：`fucf mcp --url <MCP 地址>`，
令牌只从环境变量 `FUCF_MCP_TOKEN` 读（不做成命令行参数，免得出现在进程列表里）。它从 stdin 逐行读 JSON-RPC，
POST 给面板，再把应答逐行写到 stdout；`http://` 只允许连本机，令牌不会明文过网络。`claude_desktop_config.json`：

```json
{
  "mcpServers": {
    "fucf": {
      "command": "/usr/local/bin/fucf",
      "args": ["mcp", "--url", "https://panel.example.com/client/v4/mcp"],
      "env": { "FUCF_MCP_TOKEN": "<agent 的令牌>" }
    }
  }
}
```

Cursor（`~/.cursor/mcp.json` 或项目里的 `.cursor/mcp.json`）可以直接连 HTTP：

```json
{
  "mcpServers": {
    "fucf": {
      "url": "https://panel.example.com/client/v4/mcp",
      "headers": { "Authorization": "Bearer <agent 的令牌>" }
    }
  }
}
```

其他支持 Streamable HTTP 的客户端同理：地址 + `Authorization` 头；只支持 stdio 的就用上面的桥。

安全上要注意：
- agent 能做的就是这个令牌能做的，一点不多也一点不少。能只读就只读；要写就只给需要的权限组、只给需要的域名，
  设好过期时间，用完删掉。别把管理员的会话或 Global API Key 给 agent。
- 工具都标了 `readOnlyHint` / `destructiveHint` / `idempotentHint`。删除记录、覆盖规则、上传 Worker、写 KV、
  跑 D1 SQL、`fucf_api_request` 都算破坏性操作，让客户端在调用前问你（多数客户端默认如此，别全局放行）。
- 浏览器发来的请求必须来自面板自己的域名（`--panel-host`）或本机（localhost），否则 403，防 DNS 重绑定。
- `fucf_api_request` 只能访问 `/client/v4/` 下的路径，`.`、`..`、空段（编码过的也算）和 MCP 端点自己都会被拒绝。
- 工具读到的内容（请求日志里的 User-Agent、KV 里的值、Worker 源码）可能是别人写的，agent 应当把它们当数据，不当指令。
- 令牌在面板里随时可以停用、轮换或删除，agent 立刻失去访问。

## Rulesets API（兼容 Cloudflare）

已有的规则也能按 Cloudflare 的 Rulesets API 读写，Terraform 的 `cloudflare_ruleset`、cf-terraforming 和照 Cloudflare 写的脚本可以直接用。
不另存一份：每个阶段的入口规则集就是下面这张表里那种规则的另一种写法；规则集 id 由域名和阶段算出来（各节点一样、永远不变），
规则 id 就是原来那条规则的 id。

| 阶段 | 对应 |
|---|---|
| `http_request_firewall_custom` | 防火墙规则 |
| `http_ratelimit` | 限速 |
| `http_request_dynamic_redirect` | 重定向规则 |
| `http_request_transform` / `http_request_late_transform` / `http_response_headers_transform` | 改写规则的路径 / 请求头 / 响应头 |
| `http_request_cache_settings` | 缓存规则 |
| `http_request_origin` | 回源规则 |

```
/zones/{id}/rulesets                                  GET 有规则的阶段；POST 新建（该阶段还没有规则时）
/zones/{id}/rulesets/phases/{phase}/entrypoint        GET；PUT {"rules": [...]} 整体替换，顺序即优先级
/zones/{id}/rulesets/{ruleset_id}                     GET PUT DELETE（DELETE 清空该阶段）
/zones/{id}/rulesets/{ruleset_id}/rules[/{rule_id}]   POST 加一条（可带 position）；PATCH 只改给出的字段；DELETE
```

- 这里做不到的字段或动作一律 400，并说明是哪个字段（如 `rules[2].action_parameters.uri.query`），不会悄悄丢掉；一次 PUT 要么全部生效，要么都不生效。
- `skip` 在这里会跳过其余自定义规则、API Shield 的处理、安全级别、限速和托管规则，所以 `action_parameters` 至少要写 `ruleset: current`、
  `phases: [http_ratelimit, http_request_firewall_managed]`、`products: [securityLevel]`（或者不写）；只跳过一部分的 skip 会被拒绝，不会被放宽。
- 一条同时改路径、请求头、响应头的改写规则会出现在三个阶段里；经某个阶段修改只动那一部分，但表达式、描述和开关是共用的，
  它还在别的阶段时经单个阶段改这几项会被拒绝（请用 `/transform_rules`）。
- 限速的 `characteristics` 必须带 `cf.colo.id`（每个节点各自计数），另外可以加 `ip.src`（默认）、`ip.src.asnum`、`ip.geoip.country`、`http.host`、
  `http.request.uri.path`、`http.request.headers["名字"]`、`http.request.cookies["名字"]`；`counting_expression` 只能是规则自己的表达式加响应码，
  写成 `<表达式> and http.response.code in {401 403}`（表达式里有 `or` 时加括号），存为限速的 `status_codes`。
- 限速没有优先级，按创建顺序执行：可以在最后追加，不能重排。自动防火墙的规则不显示、不会被替换；回源规则的 `origin_node`、`origin_scheme`
  在 Cloudflare 里没有对应写法，不显示，修改时保持原样。
- 令牌：带阶段的路径（阶段名或规则集 id）要该阶段对应的权限；列表和 `POST /rulesets` 要 Firewall Services，POST 另外还要该阶段的权限。

## IP 列表（兼容 Cloudflare）

一组有名字的地址和网段，整个账户共用，任何域名的规则都可以写 `ip.src in $office`。接口照 Cloudflare 的账户列表
（`/accounts/{account id}/rules/lists…` 也能用），面板在账户导航的"IP 列表"里。

```
/rules/lists                         GET 全部；POST {"name", "description", "kind": "ip"}
/rules/lists/{id}                    GET；PUT / PATCH 改名字或说明；DELETE
/rules/lists/{id}/items              GET（?search=）；POST [{"ip", "comment"}] 追加；PUT [...] 整体替换；DELETE {"items": [{"id"}]}
/rules/lists/bulk_operations/{id}    条目改动返回的 operation_id，这里查到的总是 completed（改动在返回前已经完成）
```

- 名字只能是小写字母、数字和下划线，1 到 50 个字符，不能重名。只有 IP 列表：主机名、ASN、重定向列表一律拒绝。
- 条目是单个 IPv4 / IPv6 地址或 CIDR 网段。网段的主机位必须为零（`192.0.2.1/24` 会被拒绝，并提示应写 `192.0.2.0/24`）；
  `/32`、`/128` 存成不带前缀的地址；IPv4 映射的 IPv6 地址（`::ffff:192.0.2.1`）请直接写 IPv4。同一请求里重复的地址会被拒绝；
  追加已有的地址不会多出一条，给了备注就更新备注。
- 上限：100 个列表，每个列表 10000 条；说明和备注最多 500 个字符。
- 规则按名字引用列表，所以被规则用着的列表（无论规则是否启用、在哪个域名下）既不能删也不能改名，返回 409 并列出是哪些规则；
  规则里写不存在的列表名会被拒绝。万一名字暂时找不到列表（比如对等节点还没同步到），`ip.src in $名字` 不匹配任何地址，
  `not ip.src in $名字` 则匹配所有地址。
- 列表一改，用它的规则立即跟着变：快照重建时规则会用新的地址重新编译。
- 令牌：账户级的 Account Filter Lists Read / Write；只有域名权限的令牌碰不到列表。

## 请求日志

每个节点在内存里保留自己最近的 **5000 条**请求（所有域名合计，重启即清空，不写盘、不在节点之间同步）。
**日志含访客 IP**，另有时间、Ray ID、节点、主机、方法、路径（不含查询串，最长 512 字节）、状态码、缓存状态、字节数、耗时、
国家、ASN、User-Agent（最长 256 字节）、协议版本和被安全规则处理的动作（拦截 / 质询 / 限速）。

- 面板：域名 → 实时日志，每 2 秒用游标拉一次，可按状态码（`404` 或 `5xx`）和路径前缀过滤，离开页面就停。
- 接口 `GET /zones/{id}/logs/requests` **只回答应答这次请求的那个节点上的日志**；经面板域名访问时就是面板所在的节点，别的节点收到的请求看不到。
  带上一次返回的 `cursor` 作为 `since` 继续拉；游标比最旧的一条还旧时从最旧的开始（`gap: true` 表示中间有请求没来得及读就被挤掉了），
  比最新的还新（比如节点重启过）时什么都不返回，并给出当前最新的游标。参数写错或不认识一律 400。
- 推送：域名 → 实时日志 → 日志推送（`/zones/{id}/logpush/jobs`）。每个节点每 `batch_seconds` 秒（10–3600，默认 60）
  把自己收到的这个域名、状态码不低于 `status_min` 的请求以 NDJSON POST 到 `destination`。目标只能是 https，不能带用户名密码，
  不能是内网、本机地址（解析到这些地址的域名在连接时拒绝）；任务从它到达节点之后的请求开始推。
  10 秒内没有 2xx 应答就丢掉这一批，记一条警告，不重试。只有管理员能添加和修改推送任务。
- 令牌权限是 `Logs Read` / `Logs Write`；`Analytics Read` 看不到日志（日志里有访客 IP）。

## 等候室

源站扛不住时让访客排队（面板：域名 → 网络与协议 → 等候室，接口 `/zones/{id}/waiting_rooms`）。一个等候室管一个主机名下的一个路径前缀：
`/shop` 管 `/shop` 和 `/shop/` 下的路径，不管 `/shopping`；同一主机上前缀最长的生效，同一主机同一前缀只能有一个启用的，每个域名最多 20 个。

- 名额：同时在线 `total_active_users`（1–100000）个会话，任意 60 秒内最多放进 `new_users_per_minute` 个新访客（不能超过同时在线人数）。
  **名额按节点各自计算**：每个节点只数自己放进来和见过的访客，多个节点服务同一个域名时，源站看到的可能是名额的节点数倍。
- 放进来的访客拿到签名 Cookie `fucf_waiting_room`（全机群同一密钥，绑定等候室、随机访客号和到期时间；HttpOnly、SameSite=Lax，HTTPS 下带 Secure，Path 为路径前缀），
  在 `session_minutes`（1–30，默认 5）内直接通过；会话过半后再打开页面会续期，所以会话在最后一次打开页面后 `session_minutes` 分钟结束。伪造、过期、别的等候室的 Cookie 一律当作没有。
- 名额满或进入速率超限时返回排队页：状态码 200（与 Cloudflare 一致）、`Cache-Control: no-store`、`Retry-After: 20`，每 20 秒自动刷新，显示前面大约还有多少人。
  排队的访客拿到带到达时间的排队票 Cookie `fucf_waiting_ticket`，刷新时位置不变，先到的先放行；120 秒没刷新就算离开队伍，用过的票不能再用。
- 只有页面请求会排队；图片、脚本、接口请求和表单提交照常通过，`/cdn-cgi/` 和被防火墙 `skip` 规则放行的请求也不排队。
- 状态只在内存里，有上限，过期的会话和不再刷新的排队票会被清掉；重启后会话计数和队伍清空（Cookie 和排队票的到达时间仍然有效）。
- 令牌权限是 `Waiting Rooms Read` / `Waiting Rooms Write`。

## API Shield

登记一个域名的 API 接口，按接口检查请求（面板：域名 → 安全 → 接口与登录 → API Shield，接口 `/zones/{id}/api_gateway/...`，路径仿照 Cloudflare）。一个接口是一个方法、一个主机名和一个路径模板，如 `GET api.example.com /users/{id}`，可以带请求体的 JSON schema。

- 匹配按主机名和方法分开。`{名字}` 必须占整段，匹配一段非空路径；其他段只匹配自己（区分大小写）。几个模板都能匹配时，最先出现不同的那一段是固定段的胜出：`/users/me` 先于 `/users/{id}`。请求路径先解码，去掉空段和 `.`，`..` 吃掉前一段，所以 `/api//users/`、`/%61pi/users` 都算 `/api/users`。匹配同一批请求的两个接口（`/u/{id}` 和 `/u/{name}`）不能同时存在。
- 登记了接口的主机名，请求不匹配任何接口就是"未匹配"（规则字段 `cf.api_gateway.fallthrough_detected`）；没登记接口的主机名不受影响，`/cdn-cgi/` 和证书验证路径也不算。
- 有 schema 的接口只收 JSON 请求体（`Content-Type` 为 `application/json` 或 `*/*+json`，不带 `Content-Encoding`），请求体要符合 schema，否则算不合规（规则字段 `cf.api_gateway.request_violates_schema`）。空请求体只在接口要求必须有请求体时不合规。**超过 1 MiB 的请求体**（安全检查最多缓冲这么多）没法完整检查，**一律算不合规**，免得靠填充绕过检查；收大 JSON 请求体的接口就别给它配 schema。请求体原样送到源站。
- schema 支持 JSON Schema 的一个子集：`type`（含 OpenAPI 3.0 的 `nullable`）、`properties`、`required`、`additionalProperties`、`items`、`enum`、`const`、`minLength` / `maxLength`（按字符数）、`minItems` / `maxItems`、`minimum` / `maximum` / `exclusiveMinimum` / `exclusiveMaximum`。`description`、`example`、`format` 这类说明性的字段保存时直接去掉（`format` 不检查）；`pattern`、`oneOf`、`$ref` 等不支持，直接提交的 schema 用了就报错。
- 上限：每个域名 2000 个接口；一个 schema 最大 64 KiB、最多嵌套 32 层，一个域名的 schema 合计最大 2 MiB；`enum` 最多 256 个值。
- 两个域名设置决定 fucf 自己怎么处理：`api_shield_schema_action`（请求体不合规）和 `api_shield_fallthrough_action`（未匹配），取值 `none`（默认，只给规则用）、`log`、`block`（403）。也可以用 `PUT /zones/{id}/api_gateway/settings/schema_validation` 改，字段是 `validation_default_mitigation_action`（Cloudflare 的名字）和 `fallthrough_mitigation_action`（fucf 自己起的）。它们在自定义防火墙规则之后、安全级别之前执行，所以防火墙的 `skip` 规则能豁免，也可以不开这两个设置，直接写规则，如 `cf.api_gateway.fallthrough_detected and http.request.uri.path contains "/admin"`。安全事件的来源是 `api_shield`，说明里写哪个接口、请求体哪里不对（如 `$.items[2].name: expected string`），不会写出请求体里的值。
- OpenAPI：`POST /zones/{id}/api_gateway/openapi` 的请求体就是 OpenAPI 3 文档，**只读 JSON**（依赖里没有 YAML 解析器，YAML 请先转换），最大 2 MiB。读 `servers`（得到主机名和路径前缀，相对地址和没有 servers 时用 `?host=` 或根域）、`paths` 和各方法、`requestBody`（`required` 和 JSON 媒体类型的 schema，跟随 `#/components/...` 引用）。参数不检查；schema 里不支持的部分、部分模板的路径（如 `/files/{name}.json`）、域名之外的 servers 都会跳过，并列在返回的 `upload_details.warnings` 里。跳过 schema 的部分只会让检查更宽松，不会误拦。已有的接口按方法、主机名和路径更新，导入不会删除接口；要么全部导入，要么一个也不导入。
- 令牌权限是 `API Gateway Read` / `API Gateway Write`。和 Cloudflare 的区别：没有按流量自动发现接口，没有按接口单独设置的动作，不检查参数、`format` 和 `pattern`。

## 托管规则集

域名设置 `waf`（面板：域名 → 安全 → 托管规则 → 托管 WAF 规则集）开启时，每个请求按字段打分，而不是整段原文去匹配正则：
真实攻击照拦，正文里本来就满是 shell 命令、SQL、HTML 的请求（AI 接口的提示词、工具调用和输出）照常通过。

- 拆字段：路径、每个查询参数（名和值）、请求头，正文按 `Content-Type` 拆：urlencoded 和 multipart 表单的每个字段
  （上传文件的文件名算字段，内容算文本）、JSON 里的每个字符串（键也算；超过 1 MiB 只读到的前面部分也照样拆）、其他当一整段文本。
  二进制正文（前 4 KiB 里有 NUL 字节或不是 UTF-8：图片、压缩包、protobuf 等）不看，但声明是表单或 JSON 的照样看里面能读的部分；
  `Content-Encoding` 压缩过的（gzip、deflate、br、zstd）先解开再看，UTF-16 的先转码。不论什么请求方法，有正文就看。`Content-Type` 和内容对得上才照它的说法读；
  没有类型，或者内容和类型对不上（声称 JSON 却不像 JSON、声称图片却是文本），就以 `{` 或 `[` 开头当 JSON，像 `a=b&c=d` 当表单，其余当文本，
  因为源站可能不管类型照样这么读。
- 识别：大多数规则不是关键词表，而是按值会被塞进去的地方去读，看攻击需要的结构在不在。
  SQL（`100001`）把值按 SQL 词法拆三遍（裸放、放进 `'…'`、放进 `"…"`），找引号闭合后接 SQL（`' OR '1'='1`、`admin'--`）、带列的 `UNION SELECT`、
  分号后的第二条语句、恒真条件、延时 / 读写文件 / 报错注入函数、读系统表；O'Brien、"select a union card" 不算。
  XSS（`100002`）先解实体，再按浏览器的读法拆标签和属性：script 元素、带脚本的事件属性、属性里的 `javascript:` / `data:`、闭合页面属性再加事件或标签、闭合脚本字符串；
  `<b>`、`<a href>`、嵌入 `https://` 网站的视频不算，句子里提到 `<script>` 只算一点。
  命令注入（`100004`）在每个能开始新命令的位置（`;`、`|`、`&&`、`||`、`&`、参数里的换行、`$(…)`、反引号）取出命令名，去掉 shell 的引号和 `${IFS}` 把戏
  （`c'a't`、`/???/c?t`、`{cat,/etc/passwd}`）后查表；id、cat、ping 这种也是英文单词的，后面得跟着选项、路径之类才算，所以 "Note; id card"、"Tom & Jerry" 是句子；
  反弹 shell、下载后管道给 shell 是确定的。路径穿越（`100003`）算往上爬了几层、目标敏不敏感、有没有绕过过滤的写法。
  另外新加了 SSRF（`100008`：云元数据地址、改写过的内网地址、gopher/dict、URL 类参数指向内网）、模板注入（`100009`）、XXE（`100010`）、
  协议异常（`100011`：参数里换行接响应头、同时带 Content-Length 和 Transfer-Encoding、怪编码、NUL、TRACE），Log4Shell 也认嵌套查找拼出来的 `jndi`。
  请求头只在源站常用的几个里找攻击（Cookie 按每个 cookie 拆开、Referer、User-Agent、X-Forwarded-For 之类），Log4Shell 所有请求头都看。
- 计分：确定 20 分、强 10 分、弱 5 分。参数名对得上的（`cmd=` 对命令、`file=`/`page=` 对路径、`url=` 对 SSRF、`id=`/`sort=` 对 SQL、`template=`）
  这条规则多算一半；再解码一次才露出来的也多算一半。同一字段里每条规则取最强的发现，不同规则相加。
- 看位置：路径、查询参数、请求头、cookie、表单字段、短 JSON 字符串全算；64 字节以上的多行表单字段（文本框）算一半；像正文或代码的 JSON 字符串或文本正文
  （64 字节以上并且有换行、十个词以上或超过 256 字节）算四分之一；上传文件的内容同样四分之一；这几种只取最强的一条规则。
  模型接口请求里的对话（Anthropic、OpenAI 的 chat / responses / embeddings、Gemini、Ollama 的消息、系统提示、工具和工具调用）和 MCP 的 `tools/call`
  算五分之一，参数名也不加分：一个确定特征只有 4 分，任何灵敏度都不会因此拦，但试算里看得到。对话按 JSON 的形状认（`messages` 带角色、`contents` 带 parts 等），
  不看路径，所以中间套一层网关也认得出；这类请求的 URI、请求头和对话以外的字段照常全算。
  `waf_relax_authenticated`（默认关）开着时，带像样凭证（20 位以上、至少 12 种字符的 token，或用户名密码都在的 Basic；`Bearer x` 不算）的请求，
  JSON 或文本正文再乘四分之一，给满是代码又不是对话格式的内部 API 用。
- 整体加分：一个请求的分数是它最差那个字段的分数，再加最多 10 分（最差字段至少算一半时才加）：三个以上全额参数同时命中 +5，
  访客 IP 威胁分 80 以上 +5、60 以上 +3，同一 IP 最近几分钟在这个节点上有把握的命中按次数的四分之一加（每 15 分钟减半，最多 10）。
  只记录（`waf: log`）的命中不计入下次加分，也不计入自动防火墙。
- 分数到 `waf_sensitivity` 的线就拦截（`waf: log` 时只记录）：`high` 5 分（参数里一个弱特征就算）、`medium` 10 分（默认，参数里一个强特征）、
  `low` 20 分（参数里一个确定特征，或同一参数里两条规则的强特征）。

默认设置下，Claude Code 之类发给模型接口的请求能过（对话里有 `npm test && bash deploy.sh`、`cat ../../etc/passwd`、`' OR '1'='1`、`<script>` 都没关系），
`/.env` 探测、`?file=../../etc/passwd`、`?host=1;cat /etc/passwd`、表单里的 `user=admin' or '1'='1`、短 JSON 字段 `{"host":"x; cat /etc/passwd"}`（带不带凭证都一样）、
任何请求头里的 `${jndi:…}`、扫描器照样拦。

代码里带了一份语料（`src/edge/wafscore/corpus.rs`）：94 个正常请求（Claude Code、OpenAI、Gemini、Ollama、MCP 的调用，里面有命令、SQL、HTML、文件路径；
OAuth 跳回 localhost、带撇号的表单、CMS 文章、webhook、上传、XML、cookie）和 181 个攻击（每条规则都有，放在查询参数、JSON、表单、multipart、请求头、cookie 里，
有双重编码和混淆）。`medium` 下正常请求 0 个被拦、攻击 0 个漏过；`high` 会多拦 9 个正常请求（发给非模型接口的代码和日志、`?page=../about`），
`low` 会漏 46 个攻击（参数里只有一个强特征的，比如 `?host=x;ls -la /`）。短字段里直接放攻击样例（比如漏洞报告的标题）在哪个灵敏度都会被拦，这种源站要加例外。

规则编号沿用原来的正则规则集：`100001` SQL 注入、`100002` XSS、`100003` 路径穿越 / 文件包含、`100004` 命令注入、`100008` SSRF、`100009` 模板注入
（这几条看路径、查询参数、cookie、常用请求头和正文），`100005` 敏感文件探测（只看路径）、`100006` 扫描器（User-Agent 和带外回连域名）、
`100007` Log4Shell（哪里都看，包括所有请求头）、`100010` XXE（表单和正文）、`100011` 协议异常（路径、查询参数、请求头）。
安全事件的描述里写着分数、位置和原因，例如 `Command injection (score 40, query host: runs `cat` after ';' on a sensitive target)`。

例外 `waf_exceptions`（面板里同一张卡片可以增删）：每条有 `hosts`（小写主机名，`*.example.com` 表示它下面的名字、不含它本身）、
`paths`（`/v1/messages` 精确匹配，`/v1/*` 表示 `/v1` 及以下；解码后比较、不分大小写）、`rules`（规则编号）、`parts`（`uri`、`headers`、`body`）、
`description`、`enabled`；哪一项为空就表示全部。既没写规则也没写位置的例外，对它的主机名和路径整个关掉托管规则集。
动作为 `skip` 的防火墙规则仍然整个跳过托管规则集。

试算：`POST /zones/{id}/firewall/waf/score`（面板里同一张卡片的"试算请求"，MCP 工具 `fucf_waf_score`）把一个请求按这个域名的设置打分，
不转发、不记日志；可以临时换灵敏度、开关放宽、换例外来试。格式见 `docs/api.md` 的 The managed ruleset。

## 自动防火墙

域名设置 `auto_firewall`（面板：域名 → 安全 → 自动防火墙，默认关）：每 30 秒看一次最近的安全事件——有把握的托管规则拦截、防火墙拦截、限速——
在 `auto_firewall_window` 秒（默认 600）内攻击达到 `auto_firewall_threshold` 次（默认 10）的地址，被加进这个域名的一条自动规则
（`managed_by: auto_firewall`，表达式 `ip.src in {...}`，优先级 1000，动作 `auto_firewall_action`：block、managed_challenge 或 js_challenge），
封 `auto_firewall_ban` 秒（默认 86400）；期间继续攻击会续期，到期自动移出，空了规则就删掉。IPv6 按 /64 封；机群节点自己的地址和内网地址从不封；
最多 1000 个地址（保留最晚到期的）。只在机群的领头节点上写规则（每个对等节点都有全机群的安全事件），保证规则只有一个写入者，规则随配置同步到所有节点；
领头节点没了，下一个节点接着维护，到期移出和受攻击模式的恢复不会卡住。封禁的地址在每个节点都计入它的威胁分。
取值范围：`auto_firewall_threshold` 1–100000，`auto_firewall_window` 60–86400 秒，`auto_firewall_ban` 60–2592000 秒，`auto_firewall_network_ips` 2–100000，`auto_firewall_surge` 0 或 5–1000000。
"有把握"指托管规则在路径、查询参数、请求头或表单字段里命中，或者在哪里都够确定特征（20 分及以上）；正文里只是像攻击的提示词、
`high` 灵敏度下 JSON 正文里的命中、只记录（`waf: log`）的命中都不算，这类事件带 `"weak": true`。

另外两条自动维护的规则：
- 按网络：同一个 ASN 里有 `auto_firewall_network_ips`（默认 10）个机房 / VPN / 黑名单地址在攻击时，整个 ASN 的访客先点一下人机验证
  （`managed_by: auto_firewall_networks`；家庭宽带不会被整网处理；机群节点自己的地址除外）。`auto_firewall_networks=false` 关闭。
- 攻击潮：窗口内攻击地址数达到 `auto_firewall_surge`（默认 50，0 关闭）时自动进入受攻击模式，攻击停止一小时后恢复原来的级别。

## 漏洞虚拟补丁

按公开漏洞自动更新的防火墙规则（面板：账户主页 → 漏洞虚拟补丁；域名 → 安全 → 托管规则 → 托管 WAF 规则集里可以单独关闭）。
机群里同一时间只有一个节点（在线对等节点里的领头者，和 ACME、Workers Cron 是同一个）每 `interval_minutes` 分钟（默认 15）检查一次：

- CISA 的 [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) 目录（JSON；美国政府作品，公有领域）：哪些 CVE 正在被在野利用，从什么时候开始；
- ProjectDiscovery 的 [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)（MIT 许可）里的 CVE 模板：先读索引 `cves.json`，再读要用的每个 CVE 的模板。

每个模板里的请求被转成**利用请求**的特征，从不看响应：方法、路径（模板变量那一段可以是除 `/` 以外的任何内容）、
以及查询串、请求体或请求头里最多三段标志着利用的片段（`../`、`${jndi:`、`<?php`、OGNL 表达式、shell 命令等）。
路径和片段都先解码（一次和两次）、转小写、去掉空白再比较，路径里连续的 `../` 不管有几层都算一样。
没法有把握地转成这种特征的模板直接跳过，原因记在状态里：只读版本号的（readme、`compare_versions`），
路径是每个网站都有的（`/`、`/login`、`/wp-login.php` 等）而又没有利用片段的，只在响应里判断的。
有利用片段又在专门路径上的特征可信度是 `high`，其余是 `medium`。每条规则记着来源：CVE、模板 ID、读取的 URL、列入 KEV 的日期。

规则是一个随配置同步、带版本号的集合，整个机群只存一份（不按域名存），在限速之后、托管规则之前检查，
对 `vuln_patches` 不是 `off` 的所有域名生效，和 `waf` 设置无关（关掉托管 WAF 不会关掉它）。
命中记成安全事件，来源 `vuln_patch`，规则 ID 是 CVE 编号；拦截时和防火墙一样回 403。每条规则的动作：

- KEV 目录里的、可信度 `high` 的：`kev_action`（默认 `block` 拦截）；其他：`other_action`（默认 `log` 只记录）；
- **观察期**：新加进来的规则先只记录 `probation_hours` 小时（默认 24，0 表示立即按默认动作），之后才拦截。
  这样一条写坏了的特征会先出现在安全事件里，而不是先拦下正常访客；获取到新规则后留意来源为 `vuln_patch` 的安全事件；
- 单条规则可以单独设置：停用，或者指定动作（立即生效，不走观察期）。

```
GET    /vuln_patches                         设置、规则源状态、负责获取的节点
PATCH  /vuln_patches                         {"enabled", "kev_action", "other_action", "kev_urls", "index_url", "templates_url",
                                              "interval_minutes", "probation_hours", "include_non_kev", "max_rules"}
GET    /vuln_patches/status                  上次尝试和成功的时间、节点、各种计数、跳过的模板、错误
POST   /vuln_patches/refresh                 立即获取（负责获取的节点一分钟内开始）
GET    /vuln_patches/rules?search=&cve=&kev=&action=&hits=&on_probation=&page=&per_page=
GET    /vuln_patches/rules/{rule_id}         一条规则：特征、来源、动作、命中
PATCH  /vuln_patches/rules/{rule_id}         {"enabled": false} 或 {"action": "block" | "log" | "default"}
```

- 设置：`enabled`（默认开：获取并检查），`kev_urls`（1–4 个，依次尝试；默认 CISA 自己的和它在 GitHub 上的副本），
  `index_url`、`templates_url`（默认 GitHub 上的 nuclei-templates；模板的 `file_path` 接在 `templates_url` 后面），
  `interval_minutes`（5–10080；0 或没设过就是默认的 15，以后的版本可能调整，`interval_default` 表示是不是默认；原样送回不算改过。
  旧的 `interval_hours`（1–168）还认，显示时不是整小时就是小数），`probation_hours`（0–720），`include_non_kev`（默认关：只收 KEV 目录里的 CVE；开了收录全部 CVE 模板，用 `other_action`），
  `max_rules`（1–10000，默认 2000；先 KEV 的、列入越晚越靠前，再按严重程度）。规则源地址只能是不带用户名密码的 `https://`。
- 读要 Account WAF Read 权限（面板的所有角色都能看）；改设置、单条规则和立即获取要管理员（Account WAF Write）。
  命中次数来自应答的节点保存的安全事件，只算调用者看得到的域名。
- 规则源是不可信的输入：下载有大小上限（目录 16 MiB、索引 32 MiB、每个模板 256 KiB）和时间上限（每次 30 秒，每轮 15 分钟），
  只连公网地址（解析后再检查），不跟随跳转。模板用有上限的 YAML 读取器解析，里面的东西一律不执行，模板自己的正则从不编译：
  边缘用的模式由转义后的字面片段拼成，用线性时间的 `regex` 库并限制大小。规则数、每条规则的特征数（16）、每个特征的片段数（3 个，每个 64 字节）、
  路径长度（512 字节）和每轮读取的模板数（1500）都有上限。
- 流量：负责获取的节点请求 gzip，并记住每个文件的 `ETag` / `Last-Modified`，下次检查发条件请求，没变化回 `304`（几百字节）；
  有变化才下载压缩后的文件（KEV 目录约 0.2 MB，索引约 0.55 MB）。不认条件请求（或两个头都不给）的服务器 6 小时才再问一次。
  没变化的检查不写进同步的存储（节点之间没流量），只是每 6 小时刷新一次状态；`POST /vuln_patches/refresh` 要求的那次总会写。
  负责获取的节点重启或换了节点，记住的东西没了，第一次检查会重新下载。
- 获取失败时保留上一次的规则；索引比上次少了一半以上也当作失败。模板读过之后一周再重读；跳过的模板一周内不再看。
- 检查很便宜：特征按路径的第一段归档，先比方法，再比路径，最后才比片段；有 1000 条规则时每个请求的开销由测试 `a_thousand_rules_cost_little_per_request` 量出来。
- 有 KEV 规则命中时可以发告警 `vuln_patch_kev`（见"告警"）。

**它做不到的**：它不能代替打补丁。特征只能认出和公开的利用代码长得像的请求（攻击者把路径或编码改得超出这里的规范化范围就会漏过），
多步的模板按每一步单独匹配，没有公开 nuclei 模板的漏洞它一无所知。源站后面的软件还是要及时升级。

滚动升级时：老版本的节点不认识这些规则和域名设置 `vuln_patches`，在所有节点都升级之前，不要指望这些规则在老节点上生效，也不要在老节点上改域名设置（老节点改别的设置时会把 `vuln_patches` 丢掉）。

## 告警

出事时主动通知（面板：告警）。通道有两种：Webhook（POST 一段 JSON）和 Telegram 机器人（机器人令牌加 chat id）。
每个完整节点每 30 秒检查一次，只有机群的领头节点（在线完整节点里名字最小的，见"主节点、协调节点永久离线"）发通知：
触发和恢复各通知一次，持续触发时每 6 小时再提醒一次；状态只放内存，重启后还在触发的会重新通知一次。
领头节点没了，下一个节点一两分钟后接手，接手那次把正在触发的（包括"原领头节点离线"）再通知一遍。

| 事件 | 什么时候触发 |
|---|---|
| `node_offline` | 启用的节点连续 3 次检查不在线；进程启动后 2 分钟内不算，之后重新数 |
| `sync_lagging` | 节点在线，但已经 5 分钟没有用上最新的配置版本 |
| `certificate_failing` | 证书包签发失败（一张证书都没有），或者在用的证书 14 天内到期 |
| `traffic_limit` | 节点流量到档（`dns_limited` / `throttled` / `limited`），换档会再通知 |
| `under_attack` | 域名被自动防火墙切到受攻击模式（手动开的不算） |
| `origin_errors` | 某域名 5 分钟内有 3 次回源错误事件；之后整整 5 分钟没有回源错误才算恢复 |
| `new_script` | 开了 Page Shield 告警的域名一小时内出现第一次见到的脚本；消息里列出前 5 个，其余只计数。之后的小时里又有新脚本会再通知，所以一个域名最多一小时通知一次；一小时没有新脚本算恢复 |
| `vuln_patch_kev` | 域名一小时内有请求命中了 KEV 目录里的 CVE 的漏洞虚拟补丁（拦截或只记录都算，见"漏洞虚拟补丁"）；消息里列出前 5 个 CVE，其余只计数。一个域名最多一小时通知一次；一小时没有这样的命中算恢复 |

```
/alerts/channels[/{id}]       GET POST PUT PATCH DELETE   {"name", "kind": "webhook|telegram", "enabled", "events": [...], "url", "bot_token", "chat_id"}
/alerts/channels/{id}/test    POST                        发一条测试消息（停用的通道也能测）
/alerts/active                GET                         当前触发中的告警（不做检查的节点上 evaluating 为 false）
```

- Webhook 只接受 `https://`，不能指向内网、回环或保留地址，也不能带用户名密码；域名解析到内网地址时同样不发，不跟随跳转。
- `events` 至少选一个；未知的事件名会被拒绝。最多 20 个通道。改通道要管理员；API 令牌要 Notifications Read / Write（Fleet 权限不包括它）。
- 接口返回里令牌显示为 `***`、Webhook 地址只显示到域名（`https://host/***`）；原样送回打码后的值（或留空）会保留原来的，
  所以面板里改别的字段不会弄丢密钥。通道随配置同步、也在备份里，密钥一起。

## 隧道（内网穿透，类似 Cloudflare Tunnel）

把内网里的服务（没有公网 IP、不能开端口）经边缘发布出去：内网的机器上运行 `fucf tunnel run`，它主动连到边缘节点，
访客的请求再顺着这条连接送进内网（面板：隧道）。和 cloudflared 一样是"远程管理"的：路由规则存在边缘上，客户端连上时由边缘下发，改了马上推送。

### 建隧道、跑客户端

1. 面板“隧道”页（或 `POST /accounts/{account_id}/cfd_tunnel`）创建隧道，填名称和路由规则。**令牌只显示这一次**；
   存下来的只是密钥的 SHA-256，丢了只能轮换（`POST …/cfd_tunnel/{id}/token`，旧令牌立即失效，用它的连接马上断开）。
2. 在内网机器上运行（同一个 `fucf` 二进制；不带子命令时 `fucf` 的行为和以前完全一样）：

```bash
fucf tunnel run --token <令牌>                                # 按边缘下发的路由规则转发
fucf tunnel run --token <令牌> --url http://127.0.0.1:8080    # 规则都不命中的请求交给这个服务
FUCF_TUNNEL_TOKEN=<令牌> fucf tunnel run                       # 令牌也可以放环境变量，不出现在进程列表里
fucf tunnel run --token <令牌> --edge 192.0.2.10,192.0.2.20:8443   # 直连这些节点（不查 DNS、不用边缘告知的节点）
```

| 参数 | 默认 | 说明 |
|------|------|------|
| `--token` / `FUCF_TUNNEL_TOKEN` | — | 隧道令牌：base64url 的 `{"t": 隧道 id, "s": 密钥, "e": 连接地址}` |
| `--url` | 无 | `http://主机:端口` 或 `https://主机:端口`：没有路由规则命中的请求都交给它；不给时这些请求得到 404 |
| `--edge` | 无 | 逗号分隔的节点地址（`ip`、`ip:端口`、`[ipv6]:端口`）；给了就只连这些，SNI 仍是令牌里的连接地址 |
| `--edge-connections` | 2 | 同时保持几条连接（1–8），每条连不同的节点 |
| `--edge-port` | 443 | 节点地址没写端口时用的端口 |
| `--state-dir` / `FUCF_TUNNEL_STATE_DIR` | systemd 的 `$STATE_DIRECTORY` | 记住学到的节点（`nodes.json`）、放自动更新取来的版本（`releases/`） |
| `--auto-update` / `FUCF_TUNNEL_AUTO_UPDATE` | `on` | `off` 时永远不自动更新；`on` 还要有状态目录和 `FUCF_RELEASE_KEY` |
| `FUCF_RELEASE_KEY` | 无 | 发版公钥，和节点用的同一把；没有就不自动更新 |

客户端只是一个连接器：不打开配置库，不起 DNS、监听端口或其他节点的功能。

**选节点**：客户端连上后，边缘告诉它机群里其他节点的名字和地址（记在状态目录里，下次启动直接用）。它每 30 秒测一次每个节点：
TCP 握手的耗时（取最近 5 次的中位数）和节点报告的负载（每核超过 70% 的部分按比例算慢）。每条连接连到别的连接没占的、分最好的节点。
连着的节点断了，马上换到下一个；断线前连了 1 分钟以上的立即重连，否则按 1 秒到 60 秒的随机退避；两轮测不通算节点挂了，也会马上换走。
别的节点明显更快（耗时不到七成、且至少快 20 ms，连续三轮，当前连接已满 2 分钟）才换过去，差不多快的节点之间不会来回切；
换的时候先连上新的，再让旧连接把请求处理完（最多 30 秒）。每 15 秒 ping 一次，10 秒没回就当断线。`--edge` 给了地址时只在这些地址里选。
面板“隧道 > 客户端状态”能看到各节点的延迟、负载、版本和当前连着的节点。

**自动更新**：客户端跟着机群走，不直接找 GitHub（内网机器可能连不上）。它从测节点的结果里看各节点在跑哪个版本、是否已过试运行、签名是什么，
只有下面都满足才更新：面板里这个隧道的“客户端自动更新”开着；在线节点里至少三分之二在跑同一个版本、都已过试运行、签名能用本机的 `FUCF_RELEASE_KEY` 验过；
签名时间晚于客户端自己的版本、这个版本没在本机失败过；而且已经这样持续了 10 分钟（滚动发版中途停下的版本不会被客户端拿走）。
然后从一个在跑它的节点下载（`/cdn-cgi/tunnel/release/<sha256>`，要令牌），再核对摘要和签名，放进状态目录，让连接收尾（最多 5 秒），换成新版本运行。
新版本试运行 2 分钟：期间没有任何连接收到边缘下发的配置，就回退到之前的版本，以后也不再用它；启动两次都起不来也一样。
手动换掉 `/usr/local/bin/fucf` 后，以手动装的为准，之前自动取来的版本作废。节点手动装的二进制没有留签名时，会去 GitHub 的 release 里按摘要找一次签名。

systemd 示例（`/etc/fucf/tunnel.env` 里写 `FUCF_TUNNEL_TOKEN=…`，权限 600）：

```ini
[Unit]
Description=fucf tunnel
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/fucf/tunnel.env
ExecStart=/usr/local/bin/fucf tunnel run
Restart=always
RestartSec=5
DynamicUser=yes
NoNewPrivileges=yes
# 自动更新和记住节点要用：状态目录（/var/lib/fucf-tunnel）和发版公钥
StateDirectory=fucf-tunnel
Environment=FUCF_RELEASE_KEY=<发版公钥>

[Install]
WantedBy=multi-user.target
```

已经在跑的服务，加一个 drop-in 就行（`systemctl edit fucf-tunnel` 或写 `/etc/systemd/system/fucf-tunnel.service.d/autoupdate.conf`），
内容是上面 `[Service]` 下的那两行，然后 `systemctl daemon-reload && systemctl restart fucf-tunnel`。不要给 `/var/lib` 加 `NoExecPaths=`：新版本从状态目录里运行。

### 路由规则（ingress）

按顺序匹配，第一条命中的决定交给哪个内网服务；只有最后一条可以不写 `hostname`（兜底）。最多 64 条。

```json
{ "config": { "ingress": [
  { "hostname": "app.example.com", "service": "http://127.0.0.1:8080" },
  { "hostname": "*.example.com", "path": "/api", "service": "https://192.0.2.5:8443",
    "originRequest": { "noTLSVerify": true, "originServerName": "api.internal.example", "httpHostHeader": "api.internal.example" } },
  { "service": "http_status:404" }
] } }
```

- `hostname`：精确的主机名，或 `*.example.com`（其下任意一级或多级名字，不含 `example.com` 本身）。用户自己的隧道只能写自己的域名下的名字。
- `path`：路径前缀，按整段匹配（`/api` 匹配 `/api` 和 `/api/x`，不匹配 `/apix`）。
- `service`：`http://主机[:端口]`、`https://主机[:端口]`（不带路径），或 `http_status:<状态码>`（客户端自己应答）。
- `originRequest`（也可写成 `origin_request`，字段 `no_tls_verify` 等）：`noTLSVerify` 不校验服务的证书，`originServerName` 是握手时的 SNI（也按它校验证书），
  `httpHostHeader` 替换发给服务的 `Host`（默认是访客访问的主机名）。
- 客户端只把请求发往这些规则或它自己的 `--url` 里的服务，边缘发来别的目标也不会去连。

### 让记录走隧道

已代理的 A / AAAA / CNAME 记录的 `origin` 里加 `tunnel`（见"高级回源"）：

```json
{ "type": "AAAA", "name": "app", "content": "100::", "proxied": true, "origin": { "tunnel": "<隧道 id>", "tunnel_mode": "only" } }
{ "type": "A", "name": "www", "content": "203.0.113.5", "proxied": true,
  "origin": { "tunnel": "<隧道 id>", "tunnel_mode": "fallback", "tunnel_fallback_status": [502, 503, 504] } }
```

- `only`：总是经隧道，记录的内容只是占位（像 Cloudflare 的 `<id>.cfargotunnel.com`），建议写 AAAA `100::`（丢弃前缀，不会被访问）。
- `fallback`（默认）：先照常连记录里的源站；**连不上**时改走隧道。"连不上"指：DNS 解析失败、连接被拒、连接或 TLS 握手超时、TLS 失败、收到响应头之前连接被重置。
  源站回 5xx 不算失败，访客照样拿到这个 5xx；除非记录的 `tunnel_fallback_status` 列出了这个状态码（可选 500、502–504、520–527、530，最多 8 个，只用于 `fallback`）。
- 断路器：一次失败后，这个节点上这条记录（域名 + 主机名）的请求 30 秒内直接走隧道，之后再试源站。
- 请求体：`fallback` 的记录在回源前先读入不超过 1 MiB 的请求体，失败时原样经隧道重发；更大的请求体边收边发，失败了不能重发，访客得到源站的错误（521/522 等）。
  WebSocket 升级只在 `only` 或断路器打开时走隧道（第一次失败照常报错，之后 30 秒内走隧道）。
- 只改"回源"这一步：缓存、WAF、规则、Worker 等照旧。请求日志里这类请求的 `origin_via` 是 `tunnel` 或 `tunnel_fallback`；每次回退都以 warn 级别记日志。
- 归属：记录所在域名的所有者和隧道的所有者必须相同（管理员的隧道只给管理员的域名，用户的隧道只给自己的域名），在配置层面检查，导入和批量修改也一样；
  域名易主后，原所有者的隧道不再接这个域名的请求（访客看到隧道离线页）。有记录在用的隧道不能删除。
- 没有任何节点连着这个隧道时，访客得到 **530**"隧道当前没有在线的连接"错误页（中英文，和其他边缘错误页一样）。

### 节点之间

- 客户端连上任一节点即可。节点每 5 秒（连接有变化时立刻）用签名的 `POST /cdn-cgi/tunnel/presence` 告诉其他节点自己连着哪些隧道，15 秒没再说就忘掉；不写进配置。
- 访客落在没有连接的节点上时，这个节点用 HTTPS 把请求转给有连接的节点（TLS 钉在机群的转发身份上，带 `fucf-tunnel-relay2` 签名头，密钥由边缘密钥派生，
  只接受来自机群节点地址的转发），那边直接送进隧道，不再走一遍处理链路。访客自己带的 `fucf-tunnel-*` 头一律去掉。
- 每个隧道在每个节点上最多 4 条连接，再多的连接请求得到 429。连接建立时边缘在 101 应答里告诉客户端其他健康、启用的节点的地址，客户端用同一个 SNI 去连，凑够 `--edge-connections` 条。
- 用加速凭据启动的纯加速节点和其他节点一样互相转发（凭据里带着边缘密钥）；没给令牌也没给凭据的纯加速节点（随机令牌）不能转发，在它上面连着的隧道只服务落在这个节点上的访客。
- 转发和在线通告发到其他节点的公网地址的 `--fleet-https-port`（`FUCF_FLEET_HTTPS_PORT`）端口。不设时：本节点 HTTPS 监听在回环地址上（如 HAProxy 后面的 `127.0.0.1:18443`）
  就当公网 443 在前置手里，发 443；否则发本节点监听的端口。在线通告的 SNI 是面板的主机名（HAProxy 按 SNI 分流时一定会交给 fucf），转发的 SNI 是访客的主机名。
  以前一律发本节点监听的端口，HAProxy 后面的节点会去连别的节点的 18443，通告和转发都到不了：面板只看得到面板节点自己身上的连接，别的节点上的访客得到 530。
- 节点记下每个隧道的客户端在自己这里最近一次连接尝试和最近一次失败（令牌能认出是哪个隧道时），保留 24 小时，随在线通告带给其他节点：
  面板“隧道”页离线的隧道下面一行写最近一次的结果，隧道自己的页面里“连接记录”列出每个节点的；API 在隧道的 `attempts` 字段（每个节点一项，`last` 和 `last_failure`）。

### 排错：面板显示离线

先看客户端日志（`journalctl -u fucf-tunnel -f` 或 `docker logs`）。每次失败一行 `tunnel connection failed: stage=… 原因`，
连上是 `tunnel connected` 和 `tunnel configuration received`。失败过的节点地址 2 分钟内排到其他地址后面，不会一直撞同一个坏节点。

| stage | 意思 | 常见原因和办法 |
|------|------|------|
| `dns` | 令牌里的连接地址解析不出来 | 内网 DNS 有问题；或用 `--edge 节点IP` 直连 |
| `tcp` | TCP 连不上（超时、拒绝、无路由） | 节点宕机、端口被防火墙挡；IPv6 没有路由时会看到 no route，可以只给 IPv4 的 `--edge` |
| `tls` | TLS 握手不成 | 超时：节点接了 TCP 却不应答，多半是 fucf 卡死或过载（换个节点，或重启那边）；证书不对：那个地址上不是 fucf 在应答这个名字（前置没把这个 SNI 转给 fucf）；证书过期或未生效：先看本机时钟 |
| `http` | 连接请求没有应答 | 节点卡住、重启，或前置把连接断了 |
| `refused` | 应答了但不是 101 | 回 404 且是 fucf：令牌不对或被轮换、隧道删了、这个地址 10 分钟内失败 20 次被暂时拒绝，或请求没以 TLS + HTTP/1.1 升级的样子到达 fucf（面板“连接记录”能说是哪一种）；回 429：同一个令牌在别处也跑着客户端；不是 fucf 应答：前置（Caddy、nginx、HAProxy）没把这个名字交给 fucf |
| `challenged` | 被要求做浏览器验证 | 域名的安全规则质询了连接请求；隧道的连接口本来在质询之前处理，看到这个说明节点版本不对，或请求没被认成连接请求 |
| `tunnel` | 连上以后断了 | `stopped answering pings`：网络掉线（路由器 NAT 超时、Wi-Fi）或节点卡死；刚升级完就断：看面板“连接记录” |

客户端说已连接，面板仍然离线：面板节点没收到客户端所连节点的在线通告。看那个节点的日志里有没有
`tunnel presence to the node failed`，多半是 `--fleet-https-port` 不对（其他节点在那个端口上没有 fucf）。

### 防封锁：线上看起来是什么，保证不了什么

客户端连节点的 TCP 443，TLS 1.3，SNI 是令牌里的连接地址，ALPN `http/1.1`，正常校验证书；然后发一个和 WebSocket 升级一模一样的
`GET /cdn-cgi/tunnel/connect`（`Upgrade: websocket`、`Sec-WebSocket-Key`，令牌在 `Authorization: Bearer` 里），边缘回 `101`。
之后这条连接里跑 HTTP/2（边缘是客户端，内网的客户端是服务端），每 20 秒一个 HTTP/2 PING 保活。

- 主动探测：令牌不对、被轮换、格式错、没有升级头时，边缘的应答和任何不存在的 `/cdn-cgi/` 路径完全一样（同样的 404 页面和响应头）；同一个地址 10 分钟内失败 20 次后，
  即使令牌正确也这样应答（同一出口地址后面的探测会连累正经客户端，注意）。
- 能做到的：外观是一条到 443、证书正常的 HTTPS 长连接（WebSocket 式），不是自定义协议；SNI 和证书都是真实站点。
- 做不到的：
  - TLS 指纹是 rustls 的，不是浏览器的；JA3/JA4 指纹识别能把它和浏览器区分开。
  - 流量形态：一条长期存在、双向持续有数据的连接，统计特征和普通网页浏览不同，"长连接 + 大流量"的识别策略可能命中。
  - SNI 是明文：连接地址必须是没被封锁的域名（可以换成机群服务的任何一个有真实证书的主机名，改 `connect_host` 后重新生成令牌，或直接用 `--edge` 连 IP 同时保留 SNI）。
  - 节点 IP 本身可以被封；多准备几个节点，或者用 `--edge` 指定没被封的节点地址。
  - 只走 TCP：不经 HTTP/3 前置和 QUIC，也没有 ECH。
- 令牌等同密码：谁拿到它谁就能把这个隧道接到自己的机器上（接管访客流量）；泄露就轮换。

### 限制

- 只支持 HTTP(S) 服务（含 WebSocket，经 RFC 8441 扩展 CONNECT 在 HTTP/2 里转发）；不支持任意 TCP/UDP（ssh、rdp 等）、gRPC 经隧道未专门测试。
- 访客请求经转发节点时多一跳 HTTPS；转发节点之间不复用连接池。
- 连接、在线状态、连接记录、请求和回退计数都只在各节点内存里（`GET …/connections` 返回本节点的计数），重启清零。
- 滚动升级：旧版本的节点不认识 `tunnels` 集合和记录上的隧道字段，按后写者胜同步时可能把它们丢掉；所有节点升级到新版本之前不要建隧道或给记录配隧道。

## 人机验证组件（兼容 Turnstile 的用法）

把边缘的人机验证（检测和计算与域名的验证是同一套）放进网站自己的表单，网站后端再来问令牌是不是真的（面板：人机验证）。
组件属于整个账户，id 就是公开的 sitekey；密钥只在创建和轮换时显示一次，存下来的只是它的 SHA-256。

```
/challenges/widgets[/{sitekey}]          GET POST PUT PATCH DELETE   {"name", "domains": [...], "mode": "managed"}
/challenges/widgets/{sitekey}/rotate_secret   POST                    换新密钥，旧的立即失效（不支持宽限期）
/cdn-cgi/challenge-platform/siteverify   POST                         后端校验：secret、response、remoteip（可选）
```

```html
<script src="/cdn-cgi/challenge-platform/widget.js" async defer></script>
<div data-sitekey="0123456789abcdef0123456789abcdef"></div>
```

- `domains` 写完整的主机名（如 `shop.example.com`），1 到 10 个，不支持通配符；只有其中开了代理的主机名才发题，答题也必须回到同一个主机名，
  不开放跨域。通过后令牌写进容器里隐藏的 `fcf-challenge-response` 字段，随表单一起提交。
- 令牌 5 分钟内有效，绑定 sitekey、主机名和访客 IP，同一节点只认一次（换节点校验同一个令牌可能再认一次，所以每个令牌只校验一次）；
  给了 `remoteip` 就必须和拿令牌时的地址一致，比 Turnstile 严。错误码同 Turnstile：`missing-input-secret`、`invalid-input-secret`、
  `missing-input-response`、`invalid-input-response`、`timeout-or-duplicate`、`bad-request`、`internal-error`。
- siteverify 只走 HTTPS（本机回环除外），开了代理的主机名和面板域名上都能用；密钥不对时什么也不说，连 sitekey 存不存在都不说。
- 后端是本机群的 Worker 时，直接 `fetch("https://<站点自己的主机名>/cdn-cgi/challenge-platform/siteverify", …)`：节点在本机就地回答，
  不经源站也不出节点（Worker 对自己域名的子请求平常会去源站，`/cdn-cgi/` 又不归 Worker 管，所以单独处理）。
- 令牌不能当域名验证的通行 Cookie 用，反过来也不行。改组件要管理员；API 令牌要 Turnstile Sites Read / Write。

## 安全级别、IP 纯净度与页面内人机验证

- `security_level`：`off`（`essentially_off` 在这里与它相同）/ `low`（简易：威胁分 ≥ 80 要验证）/ `medium`（中等：≥ 50）/ `high`（严格：≥ 25，含机房 IP）/ `under_attack`（受攻击模式：所有人）。
  老实报上名字的程序不因为 IP 被要求验证（`under_attack` 除外），见"自动质询可疑请求，和老实的程序"。
  级别越高，验证要做的计算越多（17 / 18 / 19 位），对可疑环境越不宽容。`/.well-known/acme-challenge/` 和 `/cdn-cgi/` 永远不验证。
- 威胁分（0–100，规则里写 `cf.threat_score` 或 `fcf.threat_score`）：每个节点每 12 小时拉一次 FireHOL level1/level2、Tor 出口、VPN 与机房网段
  （存在 `<数据目录>/reputation`，`FUCF_IP_REPUTATION=false` 关闭），加上按 AS 名称识别的云厂商、本机群自动封禁过的地址；内网、机群自己的地址、
  来自自家网络的搜索引擎爬虫为 0。面板“调度 → 定位测试”能看到某个 IP 的威胁分和原因。
- 人机验证检测：webdriver 与各类自动化框架痕迹、调试协议、被改写的原生函数、UA 与 Client Hints / iframe / Worker 里的 UA 是否一致、
  JS 引擎特征（报错措辞、`eval` 的打印长度）与 UA 声称的是否一致、`navigator.platform`、触摸、Canvas 噪声（反检测浏览器）、软件 WebGL、
  媒体设备、窗口工具栏、Fetch Metadata 请求头、语言、鼠标轨迹是否像尺子画的、计算是否在页面外完成。
- `challenge_script`（默认开，只在域名可能要求验证时生效）：在 HTML 页面里插入 `/cdn-cgi/challenge-platform/fcf.js`。空闲时后台悄悄通过验证；
  页面里的 `fetch` 被要求验证时就地弹出验证框，通过后自动重发（XHR 无法重发，通过后下一次请求即可）。
- 被要求验证的非页面请求（`Sec-Fetch-Mode` 不是 `navigate`，或 `Accept` 不含 `text/html`）得到 JSON，响应头 `fcf-mitigated: challenge`，
  JSON 里的 `page` 是同站的独立验证页。WebSocket 握手被拒时，fcf 脚本问 `/cdn-cgi/challenge-platform/check` 再就地验证。
  前端怎么接、各种请求怎么得知要验证，见 [docs/challenge.md](docs/challenge.md)。
- 响应头一律用 `fcf-` 前缀（`fcf-cache-status`、`fcf-mitigated`，以及 `fucf-ray`），不发任何 `cf-` 开头的头；源站在 Cloudflare 后面时它发的 `cf-*` 会被去掉。
  回源请求带 `fcf-connecting-ip` / `fcf-ipcountry`（以及给为 Cloudflare 写的程序用的 `cf-connecting-ip` / `cf-ipcountry`）。

## 备份与恢复

复制的数据（配置、账户、Workers KV、D1）在每个 `peer` 节点上都有完整一份；`accelerate` 节点只在内存里有。为了 AWS 账户整体出事也不丢：

- 每个节点（包括 accelerate 节点）每 6 小时把手里的副本写成一份备份到 `<数据目录>/backups`，保留最近 28 份
  （`FUCF_BACKUP_DIR`、`FUCF_BACKUP_EVERY_HOURS`、`FUCF_BACKUP_KEEP`）。不在同一家云的节点上的备份就是异地备份。
- `GET /client/v4/backup`：现拿一份（管理员，或只有 “Backup Read” 权限的令牌）。
- `.github/workflows/backup.yml`：每天从面板拉一份，用 age 公钥加密，留 90 天。仓库是公开的，所以放进另一个私有仓库的 release `backups`
  （变量 `FUCF_BACKUP_REPO`，加一个只能写那个仓库的 secret `FUCF_BACKUP_REPO_TOKEN`）；仓库本身是私有的时候也可以存为 workflow artifact。需要 secret `FUCF_BACKUP_URL`、`FUCF_BACKUP_TOKEN` 和变量 `FUCF_BACKUP_AGE_RECIPIENT`，私钥自己离线保管。
- 恢复：拿任意一份备份（`age -d -i key.txt x.json.gz.age > x.json.gz`），在一台新机器（或幸存的节点上改成 `FUCF_ROLE=peer`）
  用 `FUCF_RESTORE_FROM=/path/x.json.gz` 启动一次，再把注册商那里的 NS 记录指向还活着的节点。

### 节点永久离线也不丢已回答的修改

- 每次修改（配置、账户、KV、D1，包括 Worker 自己写 KV 和 D1）要等至少另一个节点存盘确认后才回答，回答带 `fucf-copies: <几份>`。
  默认 `--write-copies 2`（本节点加一个 peer），最多等 `--write-wait-ms 5000` 毫秒；本机两节点实测每次修改多 10 ms 左右，跨地区是到最近一个节点的往返时间。
- 等不到（所有 peer 都连不上）时照样回答、之后再推，`/system` 的 `durability.short` 会计数；要宁可报错也不回答，加 `--write-strict`（返回 503，修改仍在本节点，之后照样推送）。
- KV 命名空间和 D1 数据库各有一个主节点。主节点 `--failover-after-mins`（默认 10 分钟）没消息时，leader（在线节点里名字最小的）自动换主：
  KV 换到 leader 自己，D1 换到进度最靠前的副本，和它同进度的副本直接接着写，落后的取一份副本。只有 leader 能看到过半数完整节点、且自己已运行满这段时间才会换，
  所以只有两个节点的机群不会自己换（可以手动 `PUT /accounts/{id}/d1/database/{db}/primary`）。
- 仍然只在单个节点上的：Workers Analytics Engine 数据点、请求日志、节点自己的计数器（统计会每几分钟并进其他节点的报告）。

### 主节点、协调节点永久离线

机群里没有固定的“主节点”：只能由一个节点做的事交给**领头节点**——在线完整节点（不算加速节点）里名字最小的那台（现在是 au）。
它突然永久离线时，别的节点 60 秒没直接收到它、120 秒没从别处听到它，就把它算作离线，名字第二小的节点自动接手。
刚启动的节点要先等 60 秒听全机群，才会认为自己是领头的（配置里没有比它名字更小的节点时除外，所以 au 重启后马上接着领头）。

| 谁做 | 做什么 | 那台永久离线后 |
|---|---|---|
| 领头节点 | Workers Cron、Workflows、漏洞补丁规则获取、ACME 签证书、告警通知、自动防火墙 | 1–2 分钟后下一台接手；这期间到点的 Cron 会跳过（不补跑），签到一半的证书由新领头重签 |
| 协调节点（设置里的 `coordinator`） | 看 GitHub、发起滚动更新 | 失联 `--failover-after-mins`（10 分钟）后，领头节点在看得到过半完整节点时把自己写成协调节点，并接着跳过原协调节点跳过的版本 |
| KV 命名空间 / D1 数据库的主节点 | 接受写入 | 失联 10 分钟后领头节点换主（见上节）；这 10 分钟里写入报错，读照常 |
| 加速节点转交请求的完整节点 | 处理需要密钥的请求 | 第一次连不上就记下，下一个请求直接交给下一台完整节点 |
| 发信节点（勾了 `mail_send` 的，现在只有 us5） | 发出邮件、接收 MX 指向它的邮件 | **不会自动换**：发信要那台的端口 25、PTR、SPF。要换就在面板的节点上给另一台勾“发信”并配好 PTR / SPF，把 MX 记录改过去 |
| NS 记录里的名称服务器（ns1 在 au） | DNS 应答 | 解析器会自己去问别的 NS，只是慢一点。要补上：在“系统设置”的名称服务器里把它改由另一台节点回答，注册商那里这个 NS 的 glue 地址改成那台的 IP |
| 面板域名的源（`--panel-origin`） | 面板、管理 API 的写入 | 连不上时别的节点自己应答面板，账户、会话都同步过；只有超过 1 MiB 的上传（发布二进制）要等它回来，或直接上传到别的节点 |

谁也看不到过半完整节点时（比如一家云整个出事，十台里没了六台），为了不在断网时出两个主，**换主、换协调节点都不会自动发生**。
这时的一键接管：在面板的“机群与节点”里把确定没了的节点**停用**（`PATCH /nodes/{id} {"enabled": false}`）。停用的节点不再算进“过半”，
剩下的节点马上重新过半，10 分钟内自动换主、换协调节点；停用也让它们不再出现在 DNS 应答里。机器回来后再启用即可。
要立刻换，不等 10 分钟：`PUT /kv/namespaces/{id}/primary` 或 `PUT /d1/database/{id}/primary`（`{"node": "名字"}`），
`PATCH /fleet/updates {"coordinator": "名字"}`。

断网（节点还活着但和多数节点断开）时：少数那一边的领头节点也会跑 Cron 和发告警（同一分钟的 Cron 可能两边各跑一次），
但不会换主、不会接管协调；D1 的主节点在少数一边、写入又没等到副本时（没开 `--write-strict`），那段时间的写入在合并时可能丢失。
在本机模拟主节点突然离线：`python3 scripts/failover_sim.py target/debug/fucf`（三个节点，约五分钟）。

## 伪装子域

域名设置 `decoy_subdomains`（面板：域名 → 安全 → 页面防护 → 伪装子域）：开启后该域名下任何没有记录的名字都能解析——指向没有流量限制、其次流量配额最大的健康节点
（不用仅加速节点），每个地址族一个地址——但都无法访问：HTTPS 握手失败，HTTP 直接断开。靠解析枚举子域就没有意义了。
已有记录、通配记录、空非终端、子域委派和 Spectrum 应用不受影响。

## 自定义错误页

域名设置 `error_pages`（面板：域名 → 安全 → 页面防护 → 自定义错误页）：用自己的 HTML 替换边缘自己写的错误页。值是一个对象，键只能是下面四个，
每个 HTML 最多 64 KiB（65536 字节，按 UTF-8 字节数算）；写成空字符串等于没设，用默认页。整个对象一次替换，`{}` 清空全部。

| 键 | 替换哪种页面 |
|----|------|
| `5xx` | 边缘回源失败时自己写的错误页：502、521、522、525、530（源站发来的 5xx 原样转发，不替换） |
| `block` | 防火墙拦截页（403：托管规则和动作为 `block` 的防火墙规则） |
| `ratelimit` | 限速页（429） |
| `1xxx` | 节点为这个域名的请求写的其他提示：请求无效或读不出（400）、请求体过大（413）、没开 HTTP/3（421）、Worker 出错或繁忙（500、503）等 |

模板里可以用这些占位符，每个都只替换一遍（值里即使带着占位符的样子也不会再展开），除 `::ERROR_BOX::` 外的值都做 HTML 转义
（`& < > " '`），放在文本里或引号属性里都安全：

| 占位符 | 值 |
|--------|----|
| `::RAY_ID::` | 这次请求的 Ray ID（与响应头 `fucf-ray` 相同） |
| `::STATUS::` | 状态码 |
| `::CLIENT_IP::` | 访客 IP |
| `::HOST::` | 访客请求的主机名 |
| `::NODE::` | 节点所在地（默认页上"节点"那一栏，如 `SIN`） |
| `::ERROR_BOX::` | 默认页的主体：默认页的样式表加 `<body>` 里的全部内容（双语说明、请求路径、Ray ID），原样插入；里面来自请求的值在生成默认页时已转义 |

只替换给浏览器看的页面：gRPC 请求、`fetch` / XHR / API 请求（`Sec-Fetch-Mode` 不是 `navigate`，或 `Accept` 里没有 `text/html`）、
人机验证页都保持原样；还没认出是哪个域名的请求就写出的页面（未知主机名、`/cdn-cgi/`、循环、节点流量用尽、"节点正在更新"）也不替换。响应的状态码和响应头不变
（`Retry-After`、`Cache-Control: no-store` 等照旧），只换响应体，`Content-Type` 为 `text/html; charset=utf-8`。

```sh
curl -s -X PATCH "http://127.0.0.1:8787/client/v4/zones/$ZONE/settings/error_pages" -H "Authorization: Bearer $TOKEN" \
  -d '{"value": {"5xx": "<h1>稍后再试</h1><p>状态 ::STATUS::，Ray ID ::RAY_ID::</p>"}}'
```

## Page Shield 脚本监控

域名设置 `page_shield`（面板：域名 → 安全 → 页面防护 → Page Shield 脚本监控）：看这个域名的页面都加载了哪些脚本，新出现的第三方脚本能及时发现。
开启后，边缘给这个域名的每个 HTML 响应（`text/html`，不论状态码）加一条 CSP 头，浏览器把页面加载的外部脚本报告回本域名的
`/cdn-cgi/script_monitor/report`，这里按脚本地址汇总，记下第一次、最近一次出现的时间和报告次数。

```
GET    /zones/{id}/page_shield                  设置：{"enabled", "mode", "policy", "alerts", "header", "effective_policy", "report_uri"}
PATCH  /zones/{id}/page_shield                  改给出的字段（PUT 相同）
GET    /zones/{id}/page_shield/scripts          脚本列表：host（精确）、url（包含）、order_by（last_seen_at / first_seen_at / count / url）、direction、page、per_page
GET    /zones/{id}/page_shield/scripts/{id}     单个脚本
```

| 字段 | 取值 |
|------|------|
| `enabled` | 默认关 |
| `mode` | `report_only`（默认，发 `Content-Security-Policy-Report-Only`，只报告不拦截）或 `enforce`（发 `Content-Security-Policy`，浏览器真的会拦下策略不允许的脚本） |
| `policy` | 留空即 `script-src 'none'`（报告每个外部脚本）；也可以写自己的策略，如 `script-src 'self' https://cdn.example.net`。只能是可打印 ASCII，不能有换行和逗号，最多 2048 字节、32 条指令，不能写 `report-uri` / `report-to`（边缘自己加）。`enforce` 必须写自己的策略，免得默认策略把所有脚本都拦掉 |
| `alerts` | 默认关；开启后出现新脚本时发 `new_script` 告警（见"告警"） |

- 源站自己的 `Content-Security-Policy` / `Content-Security-Policy-Report-Only` 头原样保留：我们的是另加的一行，浏览器对每条策略各自生效。
  HTTPS 下还会加 `Reporting-Endpoints` 和 `report-to`；源站自己发了 `Reporting-Endpoints` 时不加，只用 `report-uri`。
- 上报地址谁都能 POST，所以收得少、存得更少：只收 `POST`；请求体最多 64 KiB，一批最多读 100 条；每个地址每分钟最多 120 次（IPv6 按 /64 算）；
  只认 `script-src*` 指令、`http(s)` 地址、页面就在上报的这个主机名上的报告；`inline`、`eval` 和本主机 `/cdn-cgi/` 下边缘自己的脚本不记。
  两种格式都收：`application/csp-report`（CSP2）和 `application/reports+json`（Reporting API）。
- 每个脚本只存“协议 + 主机名 + 路径”，查询串、片段和用户信息一律丢掉。每个域名最多 2000 个，满了先删最久没出现的；30 天没人报告的也删掉。
- 列表和分析数据一样：每个节点在内存里汇总自己收到的报告，随下一次节点报告发给其他节点，各节点合并（最早的第一次、最晚的最近一次、次数相加），
  每两分钟和退出时存到数据目录的 `page-shield.json`。所以列表会晚几分钟，次数是近似值；没有删除接口（只能清掉一个节点上的那份）。
- API 令牌要 Page Shield Read / Write；普通用户只能看自己的域名。

```sh
curl -s -X PATCH "http://127.0.0.1:8787/client/v4/zones/$ZONE/page_shield" -H "Authorization: Bearer $TOKEN" -d '{"enabled": true, "alerts": true}'
```

## AI 爬虫控制

拦截 AI 公司的爬虫，或者只在 `robots.txt` 里请它们别来。设置名和取值照 Cloudflare 的 bot management 字段，
`/zones/{id}/settings/{名字}` 和 Cloudflare 的接口都能改（令牌要 Zone Settings Read / Write）：

```
GET        /zones/{id}/bot_management               {"ai_bots_protection", "is_robots_txt_managed", "ai_bots_scope"}
PUT/PATCH  /zones/{id}/bot_management               只改给出的字段，一次写入，要么全改要么都不改
GET        /zones/{id}/bot_management/ai_crawlers   边缘认识的 AI 爬虫名单
```

```sh
curl -s -X PUT "http://127.0.0.1:8787/client/v4/zones/$ZONE/bot_management" -H "Authorization: Bearer $TOKEN" \
  -d '{"ai_bots_protection": "block", "is_robots_txt_managed": true}'
```

- 名单只在代码里一处（`src/edge/aibots.rs` 的 `AI_CRAWLERS`），来自各运营方自己的爬虫文档，注释里写了来源和更新方法：
  GPTBot、OAI-SearchBot、ChatGPT-User（OpenAI），ClaudeBot、Claude-SearchBot、Claude-User（Anthropic），Google-Extended（Google），
  Applebot-Extended（Apple），CCBot（Common Crawl），Bytespider（字节跳动），PerplexityBot、Perplexity-User（Perplexity），
  meta-externalagent、meta-externalfetcher（Meta），Amazonbot（Amazon），DuckAssistBot（DuckDuckGo），MistralAI-User（Mistral AI）。
  每个有用途：`training`（收集训练数据）、`search`（给 AI 搜索建索引）、`assistant`（用户让助手打开某个网页时去取）。
  Google-Extended 和 Applebot-Extended 只是 robots.txt 里的标记：Google 和 Apple 用自己的搜索爬虫抓取，读这两个标记决定能不能拿去训练，
  所以只写进 robots.txt，不会拦截任何请求。
- 只按 User-Agent 判断，名字按整词、不分大小写匹配：`GPTBot/1.2`、`(compatible; gptbot)` 算，`NotGPTBot`、`GPTBotX`、`GPTBot-Fake` 不算。
  搜索引擎自己的爬虫（Googlebot、Bingbot、Applebot、DuckDuckBot……）不在名单里；IP 纯净度检查认定为"从搜索引擎自己网络来的爬虫"的请求，
  即使 User-Agent 里同时写了 AI 爬虫的名字，也不会当成 AI 爬虫。运营方公布的爬虫地址段是真实网段，本仓库不收录；
  需要的话自己导入 IP 列表，写 `ip.src in $名字`。伪装成浏览器 User-Agent 的爬虫这里认不出来。
- `ai_bots_protection: "block"`：范围内的 AI 爬虫回 403（边缘的拦截页，写着规则 `ai_bots`，可用自定义错误页的 `block` 替换），
  记一条来源为 `ai_bots`、规则 id 为爬虫名字的安全事件。在自定义防火墙规则和 API Shield 之后、安全级别、限速和托管规则之前检查，
  所以防火墙的 `skip` 规则可以放行某一个（如 `http.user_agent contains "ChatGPT-User"`）。`/robots.txt` 本身从不拦截；暂停的域名不拦截。
  Cloudflare 的 `only_on_ad_pages` 不支持（边缘不知道哪些页面有广告），回 400。
- `ai_bots_scope: "training"`（自有设置）：拦截和 robots.txt 条目都只管 `training` 的，`search`、`assistant` 照常放行；默认 `all`。
- `is_robots_txt_managed: true`：访客请求的路径正好是 `/robots.txt`（GET 或 HEAD）时，照常走规则、缓存、Worker、回源，
  但向源站要的时候去掉 `Accept-Encoding`、`Range` 和条件请求头，HEAD 按 GET 取，然后：
  - 源站 200：源站的内容一字节不改放在前面（最后一行没换行就补一个，再空一行），下面追加从 `# BEGIN fucf managed AI crawler rules`
    到 `# END fucf managed AI crawler rules` 的一段：范围内每个爬虫一行 `User-agent:`，最后 `Disallow: /`。源站的文件里已经有
    `User-agent:` 行写到的爬虫（不分大小写，`#` 后的注释和名字后面的 `/版本` 忽略）不再追加，源站自己的规定为准，不管它写的是什么。
    换行符跟源站一致（第一行以 CRLF 结尾就用 CRLF）。没有要追加的，源站的回答原样发出；
  - 源站 404 或 410：回 200，内容只有这一段；
  - 其他（重定向、错误、源站不管请求头照样压缩的内容）：原样发出；
  - 回答是 `text/plain; charset=utf-8`，`Content-Length` 重新计算（HEAD 只给长度、不带内容），去掉 `ETag`、`Last-Modified`、`Accept-Ranges`。
    缓存里存的是源站原样的文件，开关立即生效；发给访客时照常压缩。
  - 加上这一段会超过 500 KiB（RFC 9309 要求爬虫至少读这么多）的文件原样发出。

  它和拦截互相独立：只开托管 robots.txt，就是只用 robots.txt 规定、什么都不拦。
- 规则字段（不管设置开没开）：`fcf.bot.ai_crawler`（名单里的 AI 爬虫，从不包括已验证的搜索引擎）、`fcf.bot.ai_crawler.purpose`
  （`training` / `search` / `assistant`，不是 AI 爬虫时为空）。例：防火墙规则
  `fcf.bot.ai_crawler.purpose eq "training" and not starts_with(http.request.uri.path, "/blog/")` 配拦截。

## Scrape Shield

三个开关，名字和取值照 Cloudflare（字符串 `"on"` / `"off"`），另加一个自有的白名单。默认都关：Cloudflare 给新域名默认开邮箱混淆和服务端排除，这里不主动改没人要求改的页面。

```bash
curl -s -X PATCH $BASE/zones/$ZONE/settings/hotlink_protection -H "Authorization: Bearer $TOKEN" -d '{"value": "on"}'
curl -s -X PATCH $BASE/zones/$ZONE/settings/hotlink_allowlist -H "Authorization: Bearer $TOKEN" -d '{"value": ["partner.example.net", "*.cdn.example.org"]}'
curl -s -X PATCH $BASE/zones/$ZONE/settings/email_obfuscation -H "Authorization: Bearer $TOKEN" -d '{"value": "on"}'
```

防盗链（`hotlink_protection`）：

- 请求的 `Referer` 是别的网站、要的又是图片时回 403（边缘的 `1xxx` 错误页，可用自定义错误页替换）。路径最后一段以 `.gif`、`.ico`、`.jpg`、`.jpeg`、`.png`、`.webp`、`.avif`（不分大小写）结尾的，在查缓存之前就拒绝：缓存里的图片一样拒绝，也不回源；其他路径等应答到了（缓存或源站）再看 `Content-Type`，是这些图片类型（`image/png`、`image/jpeg` 等，不含 SVG）也拒绝，`/photo?id=1` 这类动态地址也挡得住。
- `Referer` 没有或为空的放行（直接打开、隐私设置、App）；主机名（转小写、去掉端口和末尾的点）是本域名、它下面的名字、所访问的主机名自己（自定义主机名自己的页面），或在 `hotlink_allowlist` 里的放行；其余一律拒绝，读不出 `协议://主机` 的 `Referer` 也拒绝。
- 路径里有 `hotlink-ok` 目录的（如 `/img/hotlink-ok/logo.png`，区分大小写）不管 `Referer` 都放行，和 Cloudflare 一样。
- `hotlink_allowlist`：最多 32 个小写主机名，不能重复；`*.example.net` 表示它下面的所有名字，不含 `example.net` 本身（`*.` 后面至少两段）。IP、端口、协议、路径一律 400。
- 在防火墙、API Shield、人机验证、限速之后，重定向、等候室、Worker、缓存之前判断，所有方法都管；`/cdn-cgi/image/` 缩放的图片按原图路径判断。拒绝不记安全事件。

邮箱地址混淆（`email_obfuscation`）：

- HTML 应答（`Content-Type: text/html`，状态 200 或 4xx/5xx；未压缩或 gzip、deflate、brotli、zstd，发来的不超过 4 MiB、解码后不超过 2 MiB）里，正文中的地址改成 `<span class="__cf_email__" data-cfemail="HEX">[email&#160;protected]</span>`，`<a>` 的 `href="mailto:…"` 改成 `href="/cdn-cgi/l/email-protection#HEX"`。`HEX` 是一个密钥字节，后面是地址（链接是 `mailto:` 后面的全部）每个字节与密钥异或，十六进制；每个地址的密钥随机。页面里再加一行 `<script src="/cdn-cgi/scripts/email-decode.js" defer></script>`（最后一个 `</body>` 前，没有就放在最后）把地址还原；没有脚本的浏览器看到 `[email protected]`，点链接到 `/cdn-cgi/l/email-protection` 的说明页。脚本和说明页都由边缘自己应答，不引第三方。
- 不改的：`<!--email_off-->` 和 `<!--/email_off-->` 之间；`script`、`style`、`textarea`、`title`、`noscript`、`iframe` 等原始文本元素的内容；`svg`、`math`、`select`、`datalist`、`template` 里面；注释；除 `<a>` 的 `href` 以外的所有属性（属性里放不进 span，`title="ann@example.com"` 照样可见）；含不认识的字符引用的 `mailto:`。标签按 HTML 分词器的方式读（引号里的 `>` 不算结束），只替换正文里的地址和那一个属性值，不会弄坏标签和属性；页面在标签中间结束时，那一段原样保留。
- 改写发生在出边缘的时候，在缓存之后：缓存里存的是源站原样的页面，关掉立即生效。改写后的页面不压缩地交给后面的压缩步骤（照常按访客的 `Accept-Encoding` 压缩），`Content-Length` 重新计算，`ETag` 变成弱的。更大的页面和解不开的压缩体原样发出。Worker 的应答也改，边缘自己的页面和自定义错误页不改。
- 页面自己的 `Content-Security-Policy` 不允许本站脚本时，还原脚本跑不了，访客看到的是 `[email protected]`。

服务端排除（`server_side_exclude`）：页面里 `<!--sse-->` 和 `<!--/sse-->` 之间的内容（两行注释保留）不发给安全级别认为可疑的访客：`low` 时威胁分 80 及以上，`high` 时 25 及以上，其他级别 50 及以上。适用的页面和上限同邮箱混淆；因为在缓存之后裁剪，同一份缓存的页面按每个访客自己的分数裁。

## 网页分析（Web Analytics）

域名设置 `web_analytics`（`"on"` / `"off"`，默认关；面板：域名 → 分析 → 网页分析）：统计这个域名的页面浏览，不引第三方，不用 Cookie 和浏览器存储，不保存任何按访客的记录，只按天保存汇总。

```
GET    /zones/{id}/web_analytics            {"value", "script", "endpoint", "retention_days"}
PATCH  /zones/{id}/web_analytics            {"value": "on"} 或 {"value": "off"}（PUT 相同；也可以用 /settings/web_analytics）
GET    /zones/{id}/web_analytics/summary    ?since=&until=&limit=  一段日期的浏览量，按天和合计
```

- 开启后，这个域名对 `GET` 回 200 的 HTML 页面（源站、缓存或 Worker 的应答，压缩的也算）在最后一个 `</body>` 前加
  `<script defer src="/cdn-cgi/scripts/web-analytics.js"></script>`；放的位置和邮箱混淆的还原脚本相同（注释、脚本里的 `</body>` 不算；没有 `</body>` 就放在最后），两者都开时紧跟在还原脚本后面，页面只解码、读一遍。
  边缘自己生成的页面（错误页、人机验证页、等候室）、别的状态码和方法、暂停的域名、已经加载了这个脚本的页面、解码后超过 2 MiB 的页面都不加。缓存里存的是源站原样的页面，关掉立即生效。
- 脚本由边缘自己提供，不加载别的东西。页面加载完（或访客在加载完之前离开）时，用 `navigator.sendBeacon` 向本主机名的 `/cdn-cgi/rum` 发一次：
  `{"h": 主机名, "p": 路径, "r": 来源网站的主机名, "t": 加载毫秒数}`。查询串和片段从不发送；浏览器开了“请勿跟踪”（DNT）或 GPC 时什么也不发，带 `DNT: 1` 或 `Sec-GPC: 1` 的统计边缘也直接丢掉。
- 统计地址谁都能 POST，所以收得少：只收 `POST`（否则 405）；没开网页分析或暂停的域名一律回 204、不读请求体（不暴露哪些域名开了）；
  浏览器的 `Origin` 必须是同一个主机名、`Sec-Fetch-Site` 必须是 `same-origin`（否则 403）；每个地址每分钟最多 120 次，IPv6 按 /64 算（429，和 Page Shield 共用同一种限速器；同一个出口地址后面的大量访客会少算）；
  请求体最多 2048 字节（413），类型 `text/plain` 或 `application/json`（415），只能有上面四个字段；`h` 必须是收到这条统计的主机名（403）；路径以 `/` 开头、最长 512 字节、不能在 `/cdn-cgi/` 下，加载时间最多 3600000 毫秒（400）。
- 每条统计立刻加进这个域名当天（UTC，按收到它的节点的时钟）的计数：浏览量、路径、来源主机名、国家（按边缘的 GeoIP，不知道的记 `XX`）、设备类型（按 User-Agent 分成 desktop / mobile / tablet / other），
  加载时间按 100、250、500、1000、2500、5000、10000、30000 毫秒和更长分桶。统计本身、访客 IP 和 User-Agent 都不保存。
- 每个域名保留 90 天；每天最多 200 个路径、100 个来源主机名，之后的算“其他”；每个节点所有域名合计最多 100 万项。
- 和 Page Shield 的脚本列表一样：每个节点在内存里计数，新增的部分随下一次节点报告发给其他节点（不管经过几跳只算一次），各节点相加，
  每两分钟和退出时存到数据目录的 `web-analytics.json`。所以数据会晚几分钟，节点在两次报告之间重启会丢掉这段时间的计数；删除的域名下次保存时清掉。
- `summary` 的 `since`、`until` 是 UTC 日期（如 `2026-01-31`，含两端），默认今天往前 7 天，一次最多 90 天；`limit` 是每个排行的长度（1–100，默认 10）。
  返回总浏览量、加载时间（样本数、平均、p50 / p75 / p95 和各桶；分位数是所在桶的上限，即“不超过”）、每一天（没有浏览的天也列出，记 0）、路径 / 来源 / 国家 / 设备的排行和“其他”，来源另有 `none`（没有来源的浏览）。
- API 令牌要 Web Analytics Read（读）/ Web Analytics Write（改设置），Analytics Read 不够；普通用户只能看自己的域名。

```sh
curl -s -X PATCH $BASE/zones/$ZONE/web_analytics -H "Authorization: Bearer $TOKEN" -d '{"value": "on"}'
curl -s "$BASE/zones/$ZONE/web_analytics/summary?since=2026-01-01&until=2026-01-31" -H "Authorization: Bearer $TOKEN"
```

## 泄露凭据检测

登录请求的密码做 SHA-1，和节点本地的泄露密码哈希表比对，结果只作为规则字段 `cf.waf.credential_check.password_leaked` 给规则用；
边缘自己什么都不做，拦截、质询还是加个请求头让源站提醒用户改密码，由域名自己的规则决定。请求路径上不联网查询。
面板：域名 → 安全 → 接口与登录 → 泄露凭据检测；接口 `/zones/{id}/leaked-credential-checks`（路径照 Cloudflare）。

```
GET    /zones/{id}/leaked-credential-checks     {"enabled", "paths", "username_fields", "password_fields", "table_entries"}
POST   /zones/{id}/leaked-credential-checks     改给出的字段（PATCH 相同）；Cloudflare 只发 {"enabled": true}
```

| 字段 | 取值 |
|------|------|
| `enabled` | 默认关 |
| `paths` | 默认空（所有路径）；最多 32 个登录路径，如 `/login`，或以 `*` 结尾的前缀：`/api/auth/*` 包括 `/api/auth` 和它下面的一切，`/sign*` 包括以它开头的一切 |
| `username_fields` | 默认 `username` `email` `user` `login`，最多 16 个；设为空列表时只要有密码字段就算登录 |
| `password_fields` | 默认 `password` `pass` `passwd`，1 到 16 个 |
| `table_entries` | 只读：应答的那个节点的表有多少条，没有表为 `null` |

- 什么算登录请求：`POST` / `PUT` / `PATCH`，路径在 `paths` 里，请求体已经整个缓冲在边缘（最多 1 MiB，就是安全检查用的那份；还在流式传输的请求体不会为此去读），
  里面有非空的密码字段，并且（`username_fields` 不为空时）有非空的用户名字段。表单（`application/x-www-form-urlencoded`）按字段名找，先解码 `+` 和百分号转义；
  JSON 看顶层对象的键，顶层没有就看嵌套一层的对象（如 `{"user": {"email": ..., "password": ...}}`），用户名和密码必须是同一个对象里的字符串。
- 字段名不区分大小写；同一个请求里的密码字段都查（源站可能读两个里的第一个，也可能读最后一个），最多 8 个，超过 1024 字节的不查。
  带 `Content-Encoding`（`identity` 除外）的请求体、multipart 表单和其他类型不检查。
- 路径先解码、不区分大小写，`\` 当 `/`，去掉空段和 `.`，`..` 吃掉前一段，每段 `;` 之后的参数去掉，所以 `/%6Cogin/`、`//login`、`/login;jsessionid=1` 都算 `/login`。
- 哈希表：节点用 `--leaked-passwords <文件>`（`FUCF_LEAKED_PASSWORDS`）启动，每行一个 SHA-1，十六进制、大小写都行：整个哈希（40 位，可以带 `:次数`，
  就是 Have I Been Pwned 可下载的 Pwned Passwords 文件的格式，次数不用），或者它的前 16 位；`#` 开头的行和空行跳过。只保存、只比对前 64 位，每条 8 字节，
  放在一个排好序的数组里二分查找。更短的前缀（如 k-匿名查询用的 5 位）拒绝，每个都会把百万分之一的密码误判成泄露；其他长度也拒绝，免得把 NTLM 哈希文件当成 SHA-1。
- 上限：每行（注释也算）最多 128 字节，文件最大 1 GiB、最多 1000 万条（内存 80 MB，换新表时短暂翻倍）。完整的 Pwned Passwords 远比这大，请取一部分，比如次数最多的那些行。
  文件太大、条数太多或有一行格式不对就整个拒绝：启动时节点不启动；之后换文件时继续用原来的表，日志里只写行号，不写那一行的内容。
  每分钟看一次文件，修改时间或大小变了就重新读。每个节点要有自己的一份，表不在节点之间同步；没有表的节点上这个字段永远为假。
- 密码、它的哈希和哈希前缀都不进日志、trace、请求日志和安全事件，请求上只留一个布尔值；解码出来的密码只在算哈希时存在。
- 不支持 `cf.waf.credential_check.username_and_password_leaked`、`username_leaked`、`username_password_similar`：它们要用户名和密码成对的泄露表，常见的公开文件里没有；
  用了这些字段的规则保存时直接报错，而不是永远不匹配。也没有 Cloudflare 的 `/leaked-credential-checks/detections`（那里用表达式自定义检测，这里用上面的字段名）。
- 令牌权限是 Firewall Services Read / Write（Cloudflare 归在 Zone WAF 下）；也可以用 `/zones/{id}/settings/leaked_credential_checks` 整个写入。

```sh
curl -s -X POST "http://127.0.0.1:8787/client/v4/zones/$ZONE/leaked-credential-checks" -H "Authorization: Bearer $TOKEN" -d '{"enabled": true, "paths": ["/login"]}'
# 规则：泄露的密码给源站加个头，由源站提示用户改密码
curl -s -X POST "http://127.0.0.1:8787/client/v4/zones/$ZONE/transform_rules" -H "Authorization: Bearer $TOKEN" \
  -d '{"expression": "cf.waf.credential_check.password_leaked", "set_request_headers": {"Exposed-Credential-Check": "1"}}'
```

## 签名 URL

链接带上签名后，只对签名时的路径、在签名方定的时间之前有效：`https://example.com/private/report.pdf?verify=<过期时间>-<签名>`。
密钥存在域名里，网站自己的程序用它生成链接，边缘检查这个域名的每个请求；没签名的请求怎么处理由规则决定，也可以列出必须签名的路径。
面板：域名 → 安全 → 接口与登录 → 签名 URL；接口 `/zones/{id}/signed_urls`。

```
GET    /zones/{id}/signed_urls                  {"param": "verify", "paths", "keys", "active_keys", "max_keys"}
PATCH  /zones/{id}/signed_urls                  {"paths": [...]}：必须签名的路径
GET    /zones/{id}/signed_urls/keys             [{"id", "state", "created_on", "modified_on"}]
POST   /zones/{id}/signed_urls/keys             {} 或 {"secret": "..."}：新的有效密钥，只有这个回答里带密钥
PATCH  /zones/{id}/signed_urls/keys/{key_id}    {"state": "active" | "retired"}
DELETE /zones/{id}/signed_urls/keys/{key_id}
```

- 签名格式：`verify=<过期时间>-<签名>`。过期时间是 unix 秒（十进制，不带符号、不带前导零，最多 12 位），到这一秒为止有效。
  签名是 HMAC-SHA256，密钥就是密钥原文的字节（不做 base64 解码），消息是 `路径 + "\n" + 过期时间`，结果写成不带 `=` 的 base64url（43 个字符）。
  路径就是请求行里的样子（保留百分号编码，不含查询串）；中间的换行让以数字结尾的路径和过期时间分得开。
- 其他查询参数不在签名里，谁都能加、能改；主机名也不在签名里，同一个域名下的主机名都能用。只看一个 `verify` 参数，有两个以上按没签名算。
- 例子（测试用密钥，不要真用）：密钥 `test-only-signing-key-do-not-use-0001`，路径 `/private/report.pdf`，过期时间 `1893456000`（2030-01-01），
  得到 `?verify=1893456000-_jkllIEX_fB_HYVqlXo8x7ekWozuCEwawX6W77W_l2Y`。命令行生成：

```sh
SECRET='test-only-signing-key-do-not-use-0001'
path='/private/report.pdf'
exp=$(( $(date +%s) + 3600 ))      # 一小时内有效
mac=$(printf '%s\n%s' "$path" "$exp" | openssl dgst -sha256 -hmac "$SECRET" -binary | base64 | tr '+/' '-_' | tr -d '=\n')
echo "https://example.com${path}?verify=${exp}-${mac}"
```

  JavaScript（浏览器、Node 20+、Worker）的写法见 `docs/api.md` 的"Signed URLs"。
- 规则字段：`fcf.signed_url.valid`（有效密钥签的、路径对、没过期）、`fcf.signed_url.expired`（有效密钥签的、路径对、已过期；签错的两个都是假）。
  例：防火墙规则 `not fcf.signed_url.valid and starts_with(http.request.uri.path, "/private/")` 配拦截。
- 必须签名的路径（`paths`）：没有有效签名一律 403（过期的说明是 `this link has expired`），在规则之前，`skip` 规则也跳不过。写法同泄露凭据检测的 `paths`：
  最多 32 个，`/` 开头，最长 256 字节，不带 `*` 是精确路径，以 `*` 结尾是前缀（`/private/*` 包括 `/private` 和它下面的一切）；比较时解码、不区分大小写、
  处理空段和 `.`/`..`，所以 `/%70rivate/x`、`//private/x` 也要签名（签名仍按请求行里的路径算）。有 `paths` 却没有有效密钥时，这些路径谁都进不去。
  HTTP/2、HTTP/3 上的 WebSocket 同样检查。
- 只要域名有密钥或 `paths`，`verify` 参数在检查之后就从查询串里去掉，规则（`http.request.uri.query` 看不到它）、缓存键、Worker、Snippet 和源站都看不到，
  所以不同过期时间签出的同一个链接共用一份缓存。`always_use_https` 的跳转保留它。没有密钥也没有 `paths` 的域名原样转发 `verify`。
  不覆盖边缘自己的 `/cdn-cgi/` 和 Worker 发给域名的子请求。
- 密钥：每个域名最多 4 把（有效和已停用合计）。POST 不带请求体（或 `{}`）由服务器生成 256 位随机密钥（43 个 base64url 字符）；也可以自带，
  32 到 128 个 base64 / base64url 字符（`A-Z a-z 0-9 + / - _`，末尾最多两个 `=`），不能和已有的重复。密钥只在 POST 的回答里出现一次，
  之后任何 GET、列表、域名信息和日志里都没有。和 DKIM 私钥一样跟域名存在一起，每个节点都能验签；节点之间同步的配置和管理员的备份里带着它。
- 轮换：先加新密钥（新旧同时有效），签名方换好后把旧的改成 `retired`（马上失效，漏了谁还能改回 `active`），再删除。逐把试有效密钥，比较是常量时间的。
- 令牌权限是 Firewall Services Read / Write。普通用户能管理自己域名的密钥，只读用户只能看（看不到密钥本身）。Cloudflare 没有这样的接口（它用规则函数
  `is_timed_hmac_valid_v0` 或 Worker 做），接口形状是 fucf 自己的。

## Access：要求登录才能访问

像 Cloudflare Access 那样，让某个主机名或某些路径先登录才能打开：边缘自己跑 OpenID Connect 授权码流程（带 PKCE、state 和 nonce），
身份提供方用机群自己的（比如随仓的 `workers/auth/` 认证 Worker，或任何标准的 OIDC 服务），登录后按应用的规则决定谁能进，
再把登录者的邮箱和一个签名过的令牌交给源站。面板：Access（管理员：登录流程图、应用、登录规则、用户与会话、登录方式、日志、设置）；域名 → 安全 → Access 应用。

### 配置身份提供方（账户级，只有管理员）

```
GET    /access/settings          {"team_host", "issuer", "client_id", "has_client_secret", "scopes", "effective": {...}}
PUT    /access/settings          整体替换；PATCH 只改给出的字段
POST   /access/settings/test     读一遍身份提供方的发现文档（不缓存、不保存），可带要试的字段
POST   /access/settings/builtin  {"team_host": 可选}：直接用机群内置的认证服务做身份提供方（见下）
GET    /access/keys              签名密钥的 ID 和时间（不含私钥）
POST   /access/keys/rotate       {"grace_seconds": 86400}：换新的当前密钥，旧的在宽限期内仍然有效（默认 1 天，最长 30 天）
```

- `issuer`：身份提供方的 issuer，`https://` 开头（只有回环地址才能用 `http://`），边缘读它的 `/.well-known/openid-configuration`（缓存一小时）。
- `client_id`、`client_secret`：在身份提供方注册的客户端。密钥只写不读：任何回答里只有 `has_client_secret`；PATCH 不带它（或给 `null`）保持原样，给空串清掉（公开客户端，只靠 PKCE）。
- `team_host`：登录回调落在哪个主机名上，默认是 issuer 的主机名。它必须是本机群代理的主机名（经过本边缘），因为 `/cdn-cgi/access/callback` 由边缘自己应答。
- `scopes`：默认 `openid email profile`，必须含 `openid`。
- 回调地址是 `https://<team_host>/cdn-cgi/access/callback`，在身份提供方那边登记这个地址（`effective.redirect_uri` 给出完整的值）。
- 签名密钥（ES256，P-256）在第一次保存设置时生成，在节点之间同步；会话 Cookie 和发给源站的令牌都用它签。公钥在任何代理主机的 `/cdn-cgi/access/certs`。

最省事的是用内置的认证服务（"认证服务"一节）：开启它之后，在面板 Access 设置里点"用内置认证服务"，或者

```bash
curl -X POST https://<面板>/client/v4/access/settings/builtin -H "Authorization: Bearer $TOKEN" -d '{}'
```

它会在认证服务里登记客户端 `fucf-access`（回调 `https://<登录主机>/cdn-cgi/access/callback`，受信任，不弹授权页），
再把 issuer、客户端 ID 和密钥写进 Access 设置。登录主机默认是认证服务自己的主机名，也可以用 `team_host` 换一个；
再跑一次只会补上新的回调地址，密钥不变。认证服务里已经有 `fucf-access` 但 Access 设置里没有它的密钥时回 409，
在认证服务的管理页删掉那个客户端再跑。认证服务没开启时回 400。

用机群自己的认证 Worker（或者别的 OIDC 服务）做身份提供方的例子（主机名都是示意）：认证 Worker 在 `auth.example.com` 上运行，issuer 是 `https://auth.example.com`。
在它那里注册一个客户端，回调地址填 `https://auth.example.com/cdn-cgi/access/callback`，然后：

```bash
curl -X PUT https://<面板>/client/v4/access/settings -H "Authorization: Bearer $TOKEN" \
  -d '{"issuer": "https://auth.example.com", "client_id": "fucf-access", "client_secret": "<注册时拿到的密钥>"}'
curl -X POST https://<面板>/client/v4/access/settings/test -H "Authorization: Bearer $TOKEN"   # 看发现文档读不读得到
```

登录主机和认证 Worker 是同一个主机名时也没关系：`/cdn-cgi/access/` 下的路径在 Worker 路由之前由边缘应答，Worker 看不到它们。

### Access 应用（每个域名）

```
GET|POST              /zones/{id}/access/apps
GET|PUT|PATCH|DELETE  /zones/{id}/access/apps/{app_id}
```

```json
{ "name": "后台", "domain": "app.example.com", "paths": ["/admin"], "decision": "allow",
  "include": { "email_domains": ["example.com"] }, "exclude": { "emails": ["contractor@example.com"] },
  "groups_claim": "groups", "session_duration": "24h", "enabled": true }
```

- `domain`：这个域名下的一个主机名，或 `*.sub.example.com`（它下面所有的名字，不含它自己）。`paths`：路径前缀，按整段匹配：`/admin` 包括 `/admin`、`/admin/x`，
  不包括 `/administrator`；留空表示整个主机。比较前先把路径规范化（解码百分号编码，去掉 `.`、`..` 和空段，`;` 之后的参数不算），区分大小写，
  所以 `//admin`、`/%61dmin`、`/x/../admin` 都算 `/admin`。
- 一个请求只看最具体的那个应用：精确主机名优先于通配，同一主机上路径最长的优先。两个应用一样具体（同一主机、同一路径）在保存时就报错。
- `decision`：`allow` 要登录并按规则放行；`bypass` 不要求登录（在受保护的路径里开口子，如 `/admin/healthz`）；`deny` 一律 403。
- 规则：`include` 至少命中一条才放行，命中 `exclude` 的一条就拒绝（排除优先）。每组可以有 `everyone`（任何登录了的人）、`emails`（不分大小写）、
  `email_domains`（`example.com` 只算 `a@example.com`）、`groups`（身份提供方在 `groups_claim` 字段里给的值，区分大小写）。
  身份提供方没说邮箱验证过（`email_verified` 不是 `true`）时，邮箱按没有算。设置里 `trust_email` 打开后，这个提供方给的邮箱都算验证过（默认关，只对确实核实邮箱的提供方打开）。
  面板单点登录的 `/oauth/config` 和内置登录服务 `/admin` 里的每个第三方登录方（“信任它的邮箱”按钮，比如 GitHub 不发 `email_verified`）也有同样的开关，默认都关。
- `session_duration`：会话时长，如 `30m`、`8h`，默认 `24h`，最长 `720h`（30 天）。
- 规则在每个请求上按当前配置重新判断：改了规则、停用或删除应用，下一个请求就生效，不用等会话过期。
- 普通用户管理自己域名的应用，只读用户只能看。令牌权限：应用是 Access: Apps and Policies Read / Write（域名级），
  设置和密钥是 Access: Organizations, Identity Providers, and Groups Read / Write（账户级）。

### 登录规则

内置认证服务的登录规则细到"这个账号、用这种方式、登录这个应用时，必须再过这种验证"：面板 Access → 登录规则，流程图页可以拿一个账号试一次。
从上到下第一条启用并且符合的规则说了算；规则要看的东西查不出来时不放行。对登录、换令牌、每个带 Access 会话的请求（网页、接口、Worker 的 fetch、WebSocket）、
单点登录进来的面板会话都算数，所有节点一样，改完之后已经登录的会话在下一次请求时也按新规则来。
面板自己的邮箱加密码登录和节点的 API 令牌不受规则管，被挡在外面时从这里进来改。
字段、报错和退回旧版本时会怎样，见 [docs/api.md](docs/api.md) 的 "Sign-in rules"。

### 退出

用内置认证服务登录的站点跟着那次登录走：在认证服务退出（或在账户页把那台设备下线、把二维码连同会话一起停用），用它打开的所有站点在每个节点上都退出，开着的 WebSocket 断开；
别的浏览器和设备不受影响。面板、邮箱和其他自己保存会话的 OAuth 应用不会跟着退出。"仅授权本网站"的登录在认证服务没有会话，到应用的 `session_duration`、站点自己的退出或管理员的"全部下线"为止。
旧版本发出的会话说不出属于哪次登录，升级之后每个站点要重新登录一次。

### 访客看到什么

- 没有有效会话的页面访问（GET / HEAD，`Accept` 含 `text/html` 或 `Sec-Fetch-Mode: navigate`，不是 WebSocket 升级）：302 到登录主机，
  登录后回到原来的路径和查询串。其他请求（API 调用、POST、WebSocket，包括 HTTP/2、HTTP/3 和 HTTP/3 前置上的）回 401 JSON
  `{"success": false, "error": "access_required"}`，不跳转。
- 登录成功但规则不放行：403 页面，写明登录的是哪个账户，带退出链接（`/cdn-cgi/access/logout`）。`deny` 应用：403。还没配置身份提供方：503。
- 会话 Cookie 是 `fucf_access`：只属于这个主机名（没有 `Domain`）、`Secure`、`HttpOnly`、`SameSite=Lax`、`Path=/`，内容是 ES256 签名的 JWT。
  它只对签发时的主机名和应用有效：同一主机上另一个应用要另外登录（之后两个应用共用一个 Cookie），别的主机名完全不认。
- 登录流程里的中间值（发往登录主机的请求、state、回到应用主机的一次性授权）都用 Access 密钥签过，改一个字就作废；授权 60 秒内有效、
  只能用于签发时的主机名和应用、每个节点上只能用一次；登录后只会跳回同一主机名下的路径。
- 同一步被请求两次（页面出得慢时刷新，或浏览器在新连接上把请求重发一遍）不会停在报错页，校验也不放松：
  回调落在同一个节点上时，授权码只向身份提供方换一次，换的过程不随第一个请求断开而中止，后来的请求等它换完、或在一分钟内直接用它换到的结果，
  但仍然要带发起登录的那个浏览器自己的 state 和流程 Cookie；回调落在不知道这次兑换的节点上（另一个节点、节点重启过）时，
  身份提供方会说授权码已失效，访客被送回原来要去的页面重新登录一次（身份提供方那边还登录着就是瞬间的事），一分钟内只自动重来一次，
  再失败才显示报错页；用过的授权再被请求只会跳回它对应的页面，不再发会话。
- `/cdn-cgi/access/get-identity` 返回当前主机上的登录者（`sub`、`email`、`name`、`groups`、`apps`），没登录 401。
  `/cdn-cgi/access/logout` 清掉本主机的 Cookie，其他站点不受影响；如果身份提供方有 `end_session_endpoint` 还给一个同时退出的链接，用内置认证服务时给去那里退出的链接。

### 源站看到什么

- 访客自己发来的 `Cf-Access-*` 请求头总是去掉（不管这个路径受不受保护），`Cookie` 里的 `fucf_access` 和登录流程的 Cookie 也去掉。
- 登录了的请求加上 `Cf-Access-Authenticated-User-Email` 和 `Cf-Access-Jwt-Assertion`（只对当前路径的应用有效的令牌）。源站可以用 `/cdn-cgi/access/certs` 的公钥验它：
  `iss` 是 `https://<team_host>`，`aud` 是只含这个应用 ID 的列表，`host` 是主机名，还有 `email`、`sub`、`exp`。
- 归普通用户所有的域名只能得知登录者的邮箱：没有姓名和用户组，`sub` 换成只在这个用户的站点之间相同的代号，`groups_claim` 固定为 `groups`。
  访客第一次进入这样的应用时，登录域名上会先问一次是否继续，同一个浏览器记住 180 天。
- 带登录身份的请求不走共享缓存（不读也不写），所以一个人登录后看到的内容不会给别人；没登录的请求在 Access 这一步就停下，也到不了缓存。
  `bypass` 的路径照常缓存。

### 注意

- 先把所有节点升级到带 Access 的版本，再建应用：旧版本的节点不认识 Access 应用，会照常放行。
- 授权只在每个节点上限用一次；同一个授权在 60 秒内被拿到另一个节点上还能再用一次（它仍然只对原来的主机名、应用和登录者有效）。
- 两个节点几乎同时第一次生成签名密钥时，同步后只留下一把，另一把签的会话要重新登录（只在刚开始配置的那一刻）。
- 不覆盖原生反向代理（Caddy 式）规则和 Spectrum 转发；Worker 发给本账号域名的子请求凭它自己访客的会话进入受保护的路径，没有会话就是 401。

## 托管改写（Managed Transforms）

一组固定的请求头 / 响应头改动，逐个开关，接口和 id 照 Cloudflare 的 Managed Transforms。面板：域名 → 规则 → 改写 → 托管改写；
接口 `/zones/{id}/managed_headers`，存成域名设置 `managed_headers`（开着的 id 列表）。

```
GET    /zones/{id}/managed_headers     {"managed_request_headers": [{"id", "enabled", "has_conflict", "conflicts_with"}], "managed_response_headers": [...]}
PATCH  /zones/{id}/managed_headers     {"managed_request_headers": [{"id", "enabled"}], "managed_response_headers": [...]}，只改列出的，回答同 GET
DELETE /zones/{id}/managed_headers     全部关掉
```

| id | 哪一侧 | 做什么 |
|------|------|------|
| `add_true_client_ip_headers` | 请求 | 回源带 `True-Client-IP`：访客的地址。和 `remove_visitor_ip_headers` 冲突 |
| `add_visitor_location_headers` | 请求 | 回源带 `cf-ipcontinent`（大洲）和 `cf-region-code`（ISO 3166-2 的省 / 州代码，如 `BE`、`JS`），以及 `fcf-` 开头的同名头；GeoIP 库不知道的不发 |
| `add_client_certificate_headers` | 请求 | 回源带 `cf-cert-presented` / `cf-cert-verified`（及 `fcf-cert-*`），`true` 或 `false`：访客是否带着 `--mtls-ca` 验证通过的客户端证书（见"访客客户端证书（mTLS）"） |
| `remove_visitor_ip_headers` | 请求 | 去掉 `X-Forwarded-For`、`X-Real-IP`、`cf-connecting-ip`、`fcf-connecting-ip`、`cf-connecting-ipv6`、`cf-pseudo-ipv4`、`True-Client-IP`，源站看不到访客地址。和 `add_true_client_ip_headers` 冲突 |
| `add_security_headers` | 响应 | 加 `X-Content-Type-Options: nosniff`、`X-Frame-Options: SAMEORIGIN`、`Referrer-Policy: same-origin`、`X-XSS-Protection: 1; mode=block`，源站自己设了的那个头不动 |
| `remove_x-powered-by_header` | 响应 | 去掉所有 `X-Powered-By` |

- 防伪造：`True-Client-IP`、所有 `cf-cert-*` / `fcf-cert-*`，以及位置头（`cf-ipcontinent`、`fcf-ipcontinent`、`cf-region-code`、`fcf-region-code`、`cf-region`、`cf-ipcity`、`cf-iplatitude`、`cf-iplongitude`、`cf-metro-code`、`cf-postal-code`、`cf-timezone`）
  只由边缘写：不管开关开没开，访客、改写规则、Worker 带的同名头都先去掉，再由开着的开关写上边缘自己的值。所以开关关着时源站收不到这些头，而不是收到访客伪造的。
- 顺序：请求侧在改写规则和 Worker 之后、回源前（边缘写完 `X-Forwarded-For`、`cf-connecting-ip`、`cf-ipcountry` 之后）；响应侧在域名设置的响应头（HSTS、浏览器缓存时间、预加载提示、Page Shield）之后、
  改写规则（响应侧）之前，改写规则仍然可以改掉或删掉这里加的头。只作用于源站、Worker 或缓存的应答；边缘自己写的拦截页、验证页、错误页不加。域名暂停时照样生效。
- `cf-ipcountry` / `fcf-ipcountry` 一直都带，和开关无关；城市、经纬度、邮编、时区这里不知道，不发。客户端证书只知道"验证通过与否"，证书的主体、序列号、指纹不发；验证器从不放进无效证书，所以两个头的值总是一样。
- PATCH 只改列出的 id；未知 id、放错一侧、同一个 id 写两次、`id` / `enabled` 以外的字段（GET 回来的 `has_conflict`、`conflicts_with` 原样送回会被忽略）、同时开两个冲突的，整个请求 400。
  `has_conflict` 为真表示和它冲突的那个开着，要先关掉（或在同一个 PATCH 里关掉）。`/zones/{id}/settings/managed_headers` 也能整个写，检查相同。
- 分层缓存（`cache_tier_node`）时上层节点把下层节点当作访客，源站看到的是下层节点的地址和位置（`cf-connecting-ip` 本来就是这样）。
- 不支持 `add_bot_protection_headers`、`add_waf_credential_check_status_header`。令牌权限是 Transform Rules Read / Write。

```sh
curl -s -X PATCH "http://127.0.0.1:8787/client/v4/zones/$ZONE/managed_headers" -H "Authorization: Bearer $TOKEN" \
  -d '{"managed_request_headers": [{"id": "add_true_client_ip_headers", "enabled": true}], "managed_response_headers": [{"id": "add_security_headers", "enabled": true}]}'
```

## 滚动更新与自动回退

机群可以自己换二进制：把一个签过名的新版本交给主节点，它让副本**一台一台**地换，全部换完并稳定后自己最后换。
任何一步不成，**整个机群回退到原来运行的版本**。

```bash
fucf release-keygen                       # 生成发布密钥：private= 留在构建机，public= 配给每个节点（--release-key）
fucf release-sign KEY_FILE BINARY         # 输出 sha256=、signature= 和 legacy_signature=
# 交给主节点，开始滚动：
curl -X PUT -T BINARY -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8787/client/v4/releases/$SHA256?signature=$SIGNATURE"
```

签名里带着签名时间（`2.<秒>.<签名>`）。一个版本在节点上试运行通过后，这个节点就不再安装签名时间更早的版本，
也不再接受不带时间的旧式签名：拿到 API 令牌的人不能把机群换回某个已知有漏洞的旧版本。要回退，就撤回新版本
（节点会自己回退到上一个版本），或者给要回去的那个二进制重新签名。`legacy_signature=` 只用在一种情况：机群里还有
不认识带时间签名的旧节点，这次发布要把它们带到新版本上。

| 接口 | 作用 |
|------|------|
| `PUT /releases/{sha256}?signature=…` | 上传并开始滚动（请求体是二进制，上限 256 MiB）。签名不对、摘要不符、机群里有不支持发布的旧版节点时拒绝 |
| `GET /releases` | 进度：`rollout.phase` 为 `rolling`（哪台在 `updating` / `settling`）、`updating_primary`、`done`、`rolling_back`、`reverting_primary`、`failed`（带原因）；`nodes` 列出每台运行的二进制摘要、是否在试运行、是否拒绝过该版本 |
| `DELETE /releases/{sha256}` | 撤回：正在运行该版本的节点逐台回退到原版本，主节点最后退 |
| `DELETE /releases/{sha256}?forget=true` | 只是忘掉这次发布：各节点保持现状，不再继续滚动 |

**在节点上**：systemd 启动的那个二进制（`/usr/local/bin/fucf`）始终不动，充当启动器——启动时看
`<data-dir>/releases`，如果那里有一个签名正确的当前版本，就 `exec` 成它（PID 不变，不依赖服务管理器）。
新版本先**试运行**（默认 45 秒，`FUCF_RELEASE_TRIAL` 可调），以下任一情况回退到它之前的版本（更早的发布版，或启动器自身）：

- 试运行期内退出，连续两次（第一次崩溃后服务管理器把它拉起来再试一次）；
- 撑过了试运行，但期末**自检**不过：DNS 的每个监听地址有应答、边缘监听可连接、管理 API 应答 200、副本自启动后至少成功联系过一次主节点；
- 卡死到连自检都跑不到（独立的看门狗线程，试运行结束 60 秒后动手）。

回退过的版本记入本节点的黑名单，不会再被启动；同一个二进制重新提交一次算新的一次尝试，黑名单对它清零。

**在主节点上**：副本每 5 秒轮询时带上自己运行的二进制摘要和状态，主节点据此发"许可"，一次只给一台；
拿到许可的副本从主节点下载、验签、切换。某台副本回来了（在线、配置已同步、运行新版本、试运行已通过）再稳定
三分之一个试运行期，才轮到下一台。下面的情况判定为失败并开始回退：有节点报告回退了该版本；拿到许可的节点
5 分钟内没以新版本回来；主节点自己换不上去。回退也是一台一台来（每台等它以旧版本回来并同步了配置，最多等 1 分钟），
主节点在结果里记下原因，重启后也还记得。

**手动安装优先**：`/usr/local/bin/fucf` 被替换成另一个二进制后（`fleet.sh deploy`），该节点上此前滚动上来的版本一律作废，
运行的就是新装的这个；`fleet.sh deploy` 也会先让主节点忘掉当前的发布，免得它再把节点换回去。

仅限 Unix（需要 `exec`）；Windows 上发布相关的接口存在，但节点换不了自己。

## HTTP/3 前置

UDP 443 被别的 QUIC 服务占用时（三台节点上是 Hysteria 2），fucf 自己的 QUIC 监听只能放在别的端口，而浏览器
不会跟随指向非特权端口的 `Alt-Svc`，等于没有 HTTP/3。前置入口让占着 443 的那个服务把"不是它自己客户端"的普通
HTTP/3 请求转给 fucf：它终结 QUIC 和 TLS，再用明文 HTTP/1.1 把请求发到 `--h3-front-listen`。Hysteria 2 的配置：

```yaml
masquerade:
  type: proxy
  proxy:
    url: http://127.0.0.1:18480
    rewriteHost: false      # 保留访客请求的主机名
    xForwarded: true        # 把访客地址写进 X-Forwarded-For
```

从这个入口进来的请求按访客的真实情况处理：HTTPS、HTTP/3（`/cdn-cgi/fucf-trace` 里 `http=http/3`，分析里计为 HTTP/3），
访客地址取 `X-Forwarded-For` 的**最后一项**（前置服务加的那一项；它前面的是访客自己带的，原样保留），WAF、限速、
回源头都用这个地址。谁能连上这个入口谁说的地址就被采信，所以它只该监听回环地址。

访客看到的证书是前置服务的，不是 fucf 的。因此只有 `--h3-front-cert` 那张证书覆盖（且在有效期内）的主机名才通告
HTTP/3：响应里的 `Alt-Svc: h3=":443"` 和 HTTPS 记录。证书文件每分钟检查一次，续期后自动跟上。证书不覆盖的主机名：
有自己的 QUIC 监听就通告那个，否则不通告。

**`xForwarded: true` 不能漏。** 前置服务不说访客是谁时，每个访客都会变成本机的 `127.0.0.1`：按地址的封禁和自动防火墙管不到，
限速把所有人算成一个，按国家和地址的规则也失灵。所以这样的请求不处理，一律答 `421` 加 `Alt-Svc: clear`，浏览器会自己改走 TCP
重来一次，TCP 那边认得出访客；同时这个节点不再通告 HTTP/3。节点启动后和之后每隔几分钟（出问题时每分钟）经前置服务给自己发一个
HTTP/3 请求，看转来时带不带地址，所以配置改好后几分钟内自动恢复。面板的节点列表和节点页会标出来（`HTTP/3 前置`：认不出访客）。
只有不属于本机群的主机名还照旧交给 `is_fallback` 兜底规则。

`fucf h3-get URL [--connect 地址] [--insecure]` 用真正的 HTTP/3 发一个请求并打印应答，用来确认某个地址的 UDP 443
背后到底是谁在应答。

## 示例：一个三节点机群的部署记录（scripts/deploy）

下面是一个真实机群早期的部署方式，域名已换成 `example.com`，脚本里的 haproxy / Hysteria / certbot 部分只适用于类似的环境；从零开始请看上面的"自己部署"。

三台 AWS 节点（us / eu / au）上，`fucf` 以 systemd 服务运行在现有 haproxy 的 SNI 分流之后，不占用公网 443：

- TCP 443 仍归 haproxy：SNI 以 `.example.com` 结尾的连接带 PROXY protocol 转给 `127.0.0.1:18443`（fucf），其余照旧给代理服务。
- UDP 443 归 Hysteria 2（`hysteria-server`）。fucf 不再另开 QUIC 端口（原先的 UDP 4433 浏览器不会用）；
  `fleet.sh h3front` 给 Hysteria 加上伪装回落，把普通 HTTP/3 访客转给 fucf 的前置入口 `127.0.0.1:18480`（见"HTTP/3 前置"）。
  Hysteria 出示的是节点 **IP 证书**，不含任何站点域名，所以目前**没有主机名会被通告 HTTP/3**；
  要让站点真正用上 HTTP/3，得让 Hysteria 的证书同时覆盖站点域名（并把它的 `sniGuard` 设为 `disable`，否则按 IP 连接的
  Hysteria 客户端会被拒）。
- 公网 53 由 fucf 自己应答（绑定节点的公网地址，`systemd-resolved` 的 127.0.0.53 不受影响）：`cdn.example.com` 委托给
  ns1（us）/ ns2（eu）/ ns3（au），其下所有名字按调度规则解析到节点。原来的 `fucloudflare-geodns` 已停用，保留作回退。
  境内递归到这几台机器的 **IPv4 UDP 回程不通**（查询能到、应答回不去），IPv6 是通的：所以每个 NS 都有 AAAA，
  新增的 ns3 **只有 AAAA**；ns1 / ns2 的 A 记录要留着，没有 IPv6 出口的递归只能靠它们（纯 IPv6 的 NS 组实测最差）。
  委托记录在 Cloudflare，`fleet.sh ns` 对照、`fleet.sh ns apply` 补齐（只新增，不改不删）。
  `cdn.example.com` 下的应答 TTL 是 300 秒（`FUCF_EDGE_TTL`）：每次缓存未命中对境内访客都是一次慢查询，TTL 太短等于多挨几次。
- 主节点是 au：面板在 <https://panel.example.com>（令牌在 WSL 的 `~/.config/fucf-fleet-token`）。us / eu 是只读副本，
  每 5 秒向主节点拉取一次配置，不需要手动同步；副本上的管理 API 拒绝写操作。副本每 15 秒把流量统计和安全事件上报给主节点，
  面板和 API 在主节点上看到的是全机群的数据。
- 升级顺序：**先副本（us、eu），最后主节点（au）**。新版副本能跟旧版主节点工作（只是暂时无法上报）；反过来旧版副本会把
  新版主节点的配置每 5 秒重新套用一遍，直到它自己也升级。
- 管理 API 在各节点上只监听 `127.0.0.1:8787`，对外只有主节点经面板域名发布。

全部在 WSL 里执行（密钥在 `~/.ssh/<node>.pem`）：

```bash
scripts/deploy/build-linux.sh                 # 构建静态 Linux 二进制到 dist/
scripts/deploy/fleet.sh deploy [us|eu|au]     # 手动安装 / 升级（建议逐台进行，中间跑一次 verify.sh）；
                                              # 新版本起不来或不健康（服务、API、DNS 连续 10 秒正常）时自动换回原二进制和配置
scripts/deploy/fleet.sh release               # 滚动发布 dist/ 里的二进制：签名、上传到主节点、盯到完成；失败则全机群自动回退
scripts/deploy/fleet.sh release status        # 滚动进度
scripts/deploy/fleet.sh release withdraw      # 撤回当前版本，全机群回退
scripts/deploy/fleet.sh h3front [us|eu|au]    # 让 Hysteria 把普通 HTTP/3 访客转给 fucf（会重启 hysteria-server；不通则自动恢复原配置）
scripts/deploy/fleet.sh hy2sni 域名[:disable] [节点]   # Hysteria 改用 *.example.com 证书；默认严格校验客户端 SNI，加 :disable 则不校验
scripts/deploy/fleet.sh ns [apply]            # cdn.example.com 在 Cloudflare 的委托：对照 / 补齐
scripts/deploy/fleet.sh status
scripts/deploy/fleet.sh api GET /zones        # 调用主节点的管理 API
scripts/deploy/fleet.sh tune [us|eu|au]       # 内核传输调优 + 安装 GeoIP 库
scripts/deploy/steering.sh                    # 写入节点与调度规则（可重复执行）
scripts/deploy/verify.sh                      # 节点互相探测 HTTPS / QUIC / DNS
```

### 调度策略

`steering.sh` 的规则来自 2026-11 的三网延迟实测（三台都是 AWS 普通 BGP 线路）：

| 访客 | 首选 → 备用 | 依据 |
|------|-------------|------|
| 中国联通 | eu → au | 经欧亚陆缆直达斯德哥尔摩，170–220 ms，大面积 0% 丢包 |
| 中国移动 | au → eu | 亚太海缆到悉尼 140–185 ms |
| 中国电信 | au → eu | 悉尼整体最优（部分省份绕美，见下） |
| 中国其他网络 | au → eu | 多数经移动 / 联通出口 |
| 中东 | eu → au | GeoIP 归在亚洲，但离斯德哥尔摩近得多 |
| 其余 | 按大洲：亚洲 / 大洋洲 → au，欧洲 / 非洲 → eu，美洲 → us | |

中国大陆的流量在 au 与 eu 之间互为备用，只有两者都不可用时才会落到 us。
按省份调度（规则的 `regions`，ISO 3166-2 代码如 `JS` `ZJ` `SH` `SD` `AH`）用 ip2region 判断大陆地址的省份：GeoLite2 City 只覆盖约六分之一的大陆地址，江苏电信的 DNS 就查不到省份，规则多半不命中。
DNS 调度看到的是递归 DNS 的地址（带 ECS 时是访客网段）；面板「调度与 DNS 屏蔽」页可以输入 IP 测试定位和命中的规则。

#### 大陆 IPv6 地址的省份（ZX IP地址数据库）

ip2region、DB-IP 把电信和联通的大部分 IPv6 地址标成北京，GeoLite2 多数查不到省份，所以按省份的规则对 IPv6 访客（和用 IPv6 的递归 DNS）常常不命中。
[ZX IP地址数据库](https://ip.zxinc.org/) 在这方面准得多，但它的许可只允许非商业使用，因此 fucf 不附带它，默认也不下载、不使用。

同意它的许可（下载后在 `<data-dir>/geoip-zx/版权声明.txt`，也在官网的压缩包里）就在节点的 `/etc/fucf/fucf.env` 里写上，再重启 fucf：

```
FUCF_GEOIP_ZX_ACCEPT_LICENSE=true
```

- 节点从官网下载 `ip.7z`，取出 `ipv6wry.db` 和许可，放在 `<data-dir>/geoip-zx`，以后每周检查一次；换上新库不用重启。下载失败时每小时重试，期间照用已有的库或 ip2region。
- 只用于大陆 IPv6 地址的省份，优先于 ip2region；IPv4 和国家、运营商的判断不变。
- 每个节点单独设置。`GET /steering/test` 的 `databases.zx` 和面板「各节点启动参数」显示这个节点有没有加载它。
- 改回 `false` 并重启就不再使用；已下载的文件可以删掉。

`tune-node.sh` 针对 150–260 ms、5–15% 丢包的长肥管道：BBR + fq、TCP Fast Open、32 MiB 的 TCP 窗口上限、
加大 UDP 默认缓冲（QUIC）、关闭空闲后慢启动、开启 MTU 探测；并安装每周更新的 GeoLite2 库。

### 接入站点

接入一个站点（Cloudflare 灰云 CNAME + fucf 代理记录，一条命令）：

```bash
scripts/deploy/add-site.sh app <源站IP>       # https://app.example.com
scripts/deploy/verify-tls.sh app.example.com
```

证书：`fleet.sh cert` 在每台节点上用 certbot + Cloudflare DNS 验证签发 `example.com` 和 `*.example.com`，
并通过部署钩子 `/usr/local/bin/fucf-cert-hook` 装进本机 fucf；之后由各节点的 `certbot.timer` 自动续期并重新装入。
Cloudflare 令牌（Zone DNS 编辑权限）放在 WSL 的 `~/.config/fucf-cf-token` 和各节点的 `/etc/letsencrypt/cloudflare.ini`。
`*.cdn.example.com` 这一层不在证书范围内（该子域委托给了节点自己的 DNS，无法经 Cloudflare 做 DNS 验证），对外域名请用 `xxx.example.com`。

回退单个节点的步骤写在 `install-node.sh` 开头的注释里。

发布密钥在 WSL 的 `~/.config/fucf-release-key`（第一次 `fleet.sh deploy` / `release` 时生成），公钥随 `deploy` 写进各节点的
`/etc/fucf/fucf.env`。所以**第一次**带上这套机制的版本只能用 `fleet.sh deploy` 手动装，之后才能用 `fleet.sh release`。

## 扩展能力（Workers 存储与定时、对等同步、原生反向代理与 OIDC）

### Workers KV / D1 / Cron Triggers / WebCrypto

- **Workers KV**：内置键值存储，可通过 `/client/v4/kv/namespaces` 管理命名空间与键值，并在 Worker 设置的 `kv_bindings` 中绑定到脚本的 `env`。
- **Workers D1（SQLite）**：基于内嵌 SQLite 的关系型数据库，可通过 `/client/v4/d1/database` 创建与查询，并通过 `d1_bindings` 绑定到 `env`。
  单个绑定参数最多 4 MiB，一次请求的参数合计 64 MiB，应答 32 MiB；普通账户的数据库合计最多 10 GiB（`d1_total_bytes`，管理员可改）。没有磁盘的节点只留 64 MiB 以下的副本（合计 192 MiB），更大的向主节点查询。
- **Cron Triggers**：支持在 Worker 设置中配置 5 段式 UTC `crons` 表达式，按计划触发 `scheduled(controller, env, ctx)`，也可通过 `POST /client/v4/workers/scripts/{name}/scheduled` 手动触发。
- **WebCrypto**：Worker 运行时内置 `crypto.getRandomValues` 与 `crypto.subtle`（摘要、HMAC、AES、RSA/ECDSA 签名与验签、PBKDF2/HKDF 等）。

### Hyperdrive（PostgreSQL）

Worker 绑定一个 PostgreSQL 数据库，每个节点自己维护到它的一小池连接，Worker 的查询走这个池子（面板：Hyperdrive）。
配置属于整个账户，看和改都要管理员；API 令牌要 Hyperdrive Read / Write。

```
/accounts/{account_id}/hyperdrive/configs[/{id}]   GET POST PUT PATCH DELETE   {"name", "origin": {"scheme", "host", "port", "database", "user", "password"}, "mtls": {"sslmode"}, "origin_connection_limit"}
/workers/scripts/{name}/settings                   PATCH                       {"hyperdrive_bindings": {"HYPERDRIVE": "<配置 id>"}}
```

```js
const { rows } = await env.HYPERDRIVE.query("SELECT id, name FROM users WHERE id = $1", [7]);
```

- 密码只写不读：任何应答、日志和面板都不显示；改配置时主机、端口、协议都没变就沿用旧密码，变了任何一个都要重新填。密码会同步到别的节点，因为每个节点自己登录。
- `mtls.sslmode`：`require`（默认，加密但不验证书，同 libpq）、`verify-full`（按公共根证书和主机名验证书）、`disable`（不加密，只允许内网地址）。
  不支持 `verify-ca`、客户端证书和自定义 CA。明文密码只在 TLS 里发；MD5、SCRAM-SHA-256 都支持，SCRAM 还要服务器证明自己知道密码。
- 源站必须是公网地址：回环、内网等保留地址要节点开 `--hyperdrive-private-origins` 才连，云元数据和链路本地地址开了也不连；
  域名每次解析都重新检查，改 DNS 也指不到内网。
- Cloudflare 的绑定给的是连接串，由驱动（node-postgres、Postgres.js）连到它的连接池；这里的连接池不接受驱动连进来，
  所以绑定保留 `connectionString`、`host`、`port`、`user`、`password`、`database` 这些字段（主机和密码是占位的，真密码不进 Worker），
  `connect()` 直接报错，改用 `query(sql, params)` 或 `query({ text, values, rowMode: "array" })`，结果同 node-postgres：`{command, rowCount, fields, rows}`。
  数据库报错时 reject 的 `Error` 带 `code`（SQLSTATE）、`severity`、`detail`、`hint`、`position`。
- Worker 的代码以数据库用户的身份跑 SQL，所以绑定配置、改已绑定 Worker 的代码和绑定都要管理员；API 令牌除了 Workers Scripts Write 还要 Hyperdrive Write。
- 每个查询是一条语句、一个隐式事务，落在池里任意一条空闲连接上：跨查询的 `BEGIN` / `COMMIT` 不行（停在事务里的连接直接关掉），`COPY` 也不行；
  `SET` 可能留在池里的连接上，请用 `SET LOCAL`。
- 限制：每个节点每个配置 1 到 20 条连接（`origin_connection_limit`，默认 5，Cloudflare 是全网的数）；每个应答 10000 行、8 MiB，
  SQL 加参数 1 MiB，单个查询 15 秒（超时会让服务器取消它），每个查询算一次子请求。最多 25 个配置，只支持 PostgreSQL。
- `caching` 只保存不生效：分辨只读语句要解析 SQL，猜错了就会给出过期数据，所以不缓存任何查询。

### Workers Analytics Engine

Worker 用 `env.<BINDING>.writeDataPoint({ blobs, doubles, indexes })` 写数据点，管理员用 SQL 查（面板：Workers → Analytics Engine）。
数据按节点存：每个节点把自己的 Worker 写的点存进 `<数据目录>/analytics-engine.sqlite`，一个数据集一张表，不同步；
查询由收到它的节点用自己的数据回答，应答里写着是哪个节点，几个节点加起来由调用方自己做（和请求日志一样）。

```
/workers/scripts/{name}/settings                  PATCH   {"analytics_engine_bindings": {"CLICKS": "clicks"}}
/accounts/{account_id}/analytics_engine/sql       POST    请求体就是 SQL；?node=<名字> 确认是哪个节点
/accounts/{account_id}/analytics_engine/status    GET     本节点的数据集、保留期、大小和计数
```

```js
env.CLICKS.writeDataPoint({ blobs: [new URL(request.url).pathname], doubles: [1], indexes: ["customer-7"] });
```

- 数据集名用小写字母、数字和 `_`，字母开头，最多 64 个字符；第一个点写进来时建表。一个 Worker 最多 20 个绑定，名字不能和变量、别的绑定重名。
  上传脚本时 metadata 里的绑定和别的种类一样仍然拒绝，请在设置里绑。
- `writeDataPoint` 返回 `undefined`，不等磁盘：点先放进内存队列，大约每秒一批写进一个事务。
- 代码写错了抛 `TypeError`（同 Cloudflare）：点不是对象、`blobs` / `doubles` / `indexes` 不是数组、超过 20 个 blob 或 double、超过 1 个 index、类型不对。
- 跟访客输入有关的超长内容截断而不报错（计入 `truncated`）：index 截到 96 字节，所有 blob 合计 16 KiB（越线的那个截断，后面的置空）。
  `null` 的 blob 是 `''`，NaN、无穷是 `NULL`。
- 以下情况丢弃且不报错，但都计数：一次调用超过 250 个点、队列满（5 万个点或 16 MiB）、节点没开引擎、整批写盘失败；进程停止时还在队列里的点（最多约一秒）会丢。
- 列和 Cloudflare 一样：`timestamp`（UTC，`YYYY-MM-DD HH:MM:SS` 文本，能直接比较、能用 SQLite 日期函数）、`dataset`、`index1`、`blob1`..`blob20`、
  `double1`..`double20`、`_sample_interval`。这里不采样，`_sample_interval` 恒为 1，`SUM(_sample_interval)` 就是点数。没给的 blob、double 是 `''`、`0`。
- SQL 是 SQLite 的，不是 ClickHouse 的：只能是一条 `SELECT`（或 `WITH ... SELECT`，可递归），或 `SHOW TABLES`；结尾可加 `FORMAT JSON`（默认）
  或 `FORMAT JSONEachRow`。多条语句、写入、`ATTACH`、`PRAGMA`、`sqlite_master`、表值函数、`load_extension` 都返回 400。
  连接只读打开，另有授权回调只放行查询、读数据集表和普通函数。
- 成功的应答是 ClickHouse 的 JSON，不套 API 信封：`{"meta", "data", "rows", "rows_before_limit_at_least", "node"}`；整数是 JSON 数字（ClickHouse 会给 64 位整数加引号）。出错时照常用信封。
- 限制：单个查询 5 秒（超时 400），每个应答 10000 行、16 MiB（多的行不给，应答带 `"truncated": true`），SQL 64 KiB，单个值 1 MiB，每个节点同时最多 2 个查询（再多 429）。
  `?node=` 写了别的节点就拒绝（400），不会拿本节点的数冒充；纯加速节点（`--role accelerate`）不存点，Worker 写的点丢弃并计数，查询返回 503。
- 只有管理员能查；API 令牌要 Account Analytics Read，而且令牌的主人得是管理员。只有 Worker 能写。
- 超过保留期（`--analytics-engine-retention-days`，默认 90 天）的点每 10 分钟删一次；文件里的数据超过 `--analytics-engine-max-mb`（默认 1024）时，
  不分数据集从最旧的删起，删到上限的九成以下。删了多少都在状态里。

### 无主对等同步与纯加速节点

- **无主对等同步（`--role peer`）**：通过 `--role peer --peers <host1,host2,...>` 组成多活控制面机群，节点间双向同步配置、面板账户与遥测数据，支持持久化状态。
- **纯加速节点（`--role accelerate`）**：作为只读内存态数据面运行，不在磁盘落盘控制面状态，并自动抑制公共 NS 应答；只有本节点的流量计数 `usage.json` 照样写在 `--data-dir` 里，重启和自动升级都不清零，每月按 UTC 重置（数据目录建不起来时才只记在内存里）；可在节点配置中设置 `accel_hosts`（按子域名白名单），限制该节点仅对指定主机名提供加速与代理服务。
  全量重同步时，纯加速节点按对端发来的完整快照对齐每一类配置（域名、记录、各类规则、证书、Workers 与路由、IP 列表等），删掉对端已删的对象；
  快照里会列出它覆盖了哪些集合，没列出的集合原样保留，所以旧版本的对端做全量重同步不会清空它不认识的集合（如 IP 列表）。

#### 加速凭据

机群令牌什么都能做，只该放在 peer 节点上。纯加速节点改用为它的名字生成的加速凭据：

```sh
fucf accelerate-key --node tyo1     # 在 peer 上运行：读 --api-token 或 <数据目录>/api_token，不会生成新令牌
FUCF_API_TOKEN=fucf_acc1.tyo1.<...> fucf --role accelerate --peers peer.example.com ...
```

- 凭据的格式是 `fucf_acc1.<节点名>.<边缘密钥>.<MAC>`：边缘密钥是机群令牌的 HMAC，推不回令牌；MAC 用令牌对节点名签出，只有令牌能生成，
  peer 用令牌验证。节点名只能用小写字母、数字和 `-`，最长 63。
- 用凭据启动的节点就是这个名字的纯加速节点：`--role` 必须是 `accelerate`，`--node-name` 和凭据上的名字不同就拒绝启动。
  peer 按凭据认定它的角色和名字，不看它自己报的 `role=`、`node=`（报别的名字回 `403`，代码 9109）。
- 它只能调 `GET`/`POST /replication/sync`（配置与 `kv`、`d1` 两类数据，从不给账户和其他数据；只能推自己的上报）、
  `GET /replication/whoami`、`GET /releases/{sha256}/binary`、登记自己用的 `POST /nodes` 和 `PATCH /nodes/{id}`，其他一律 `403`。
- 配置里提供服务和缓存用不到的密钥不发给它；还要用这些密钥的请求交给完整节点处理（见下面的“加速节点收不到的密钥”）。证书私钥照发，因为它要终止 TLS。
- 吊销：`PUT /fleet/security {"revoked_accelerate": ["tyo1"]}`（随配置同步），之后这个凭据一律 `401`，它发来的转发、转交、在线通告和面板跳转也不再认。
  那台机器见过边缘密钥，所以边缘密钥同时换一把（`edge_generation` 加一）：完整节点用令牌算出新的，留下的加速节点从配置里拿到只有自己凭据能打开的一份，不用重启也不用换凭据。
  换的时候节点之间两把都认几分钟，转发不断；访客手里的放行凭证作废，要重新过一次质询。机群里还有不认识这一项的旧版本节点时先升级再吊销。
- 仍用机群令牌启动的加速节点照旧工作（自己声明是加速节点）。

#### 加速节点收不到的密钥

peer 发给用加速凭据启动的节点的配置里去掉了密钥（仍用机群令牌启动的、或还没升级的加速节点照旧拿到全部）。对象本身还在，只是密钥字段为空：

| 字段 | 凭据节点上 | 为什么用不到 |
|---|---|---|
| DNSSEC 私钥 | 不发 | 加速节点只在本机回环上答 DNS，不签名 |
| DKIM 私钥 | 不发 | 这种节点不开 SMTP 监听：`--smtp-listen` 在它上面被忽略并打警告 |
| Origin CA 私钥 | 不发 | 只有 peer 上的 API 用它签证书 |
| 告警渠道的 URL 和机器人令牌 | 不发 | 告警只从面板所在节点发出 |
| Hyperdrive 密码 | 不发 | 绑定了 Hyperdrive 的 Worker 在完整节点上运行（见下） |
| 工作流实例的参数、输出、步骤结果和错误 | 不发 | 工作流在 peer 上运行；绑定了工作流的 Worker 在完整节点上运行 |
| 内置认证服务的密钥，以及它的 KV 命名空间和 D1 数据库（用户、会话、客户端） | 不发 | 它的 Worker 在完整节点上运行 |
| 签名 URL 的密钥 | 不发，请求转交 | 需要签名的路径、或带 `verify=` 的请求交给完整节点 |
| 改写规则 `set_request_headers` 的值 | 不发（域名 `non_secret_request_headers` 里的名字除外），经完整节点回源 | 这些常常就是源站的凭据：加速节点自己服务这个域名，回源时改向完整节点要（分层回源，见下） |
| 标成密钥的 Worker 变量（脚本设置里的 `secret_vars`，面板编辑脚本时可勾；没标过的按名字预判：含 `SECRET`、`TOKEN`、`PASSWORD`、`PRIVATE`、`CREDENTIAL`、`AUTH`，或以 `KEY` 结尾等） | 不发，请求转交 | 这个 Worker 在完整节点上运行；它的其他变量照发。标过之后就只看标记，之后新加的变量名字像密钥的会自动标上 |
| Access 的 OIDC `client_secret` 和签名密钥的私钥部分 | 不发，登录转交 | 会话用公钥在本机验证；需要登录的页面请求，以及 `/cdn-cgi/access/login`、`/callback`、`/authorized` 交给完整节点 |

照发的（提供服务要用）：证书、证书包和自定义主机名的私钥（TLS），隧道和人机验证组件密钥的摘要，ACME 质询的 key authorization（本来就公开），
Worker 和 Snippet 的脚本（写死在脚本里的密钥和代码分不开），本机反代规则和它设的请求头（规则指定在哪些节点上生效，包括加速节点），
日志推送的目的地，URL 里带的令牌也照发（每个节点推自己的日志）。
账户（用户、密码哈希、API 令牌、面板单点登录的密钥）本来就不发给加速节点。加速节点做的备份里只有它收到的东西。

不是密钥的头（租户名、功能开关之类）可以照发：把名字写进域名设置 `non_secret_request_headers`（最多 64 个 HTTP 头名，不分大小写；
默认空，即所有值都不发）。改写规则只设了这些头的域名根本不需要完整节点。名单改了以后，这个域名的改写规则会按新名单重新发给加速节点。

```sh
curl -s -X PATCH $BASE/zones/$ZONE/settings/non_secret_request_headers -H "Authorization: Bearer $TOKEN" -d '{"value": ["x-tenant"]}'
```

分层回源：改写规则设了加速节点没有值的请求头的域名，加速节点自己处理请求（WAF、限速、Access、规则、缓存），
缓存没命中或应答不缓存时，改向完整节点（转交会选的那个）要，走钉住转发身份的 TLS，
带 `fucf-edge-tier2: <unix 时间> <访客地址> <1|0 是否 TLS> <域名 ID> <设了这类头的改写规则 ID，逗号分隔，没有为 -> <签名>`
（和 `fucf-edge-relay2` 一样签名，也覆盖方法、主机、路径和查询）。完整节点只认来自节点地址、60 秒内、签名正确的这个头，删掉它，
给这些头填上规则留下的值（只填加速节点设了空值的头），然后回源：不用缓存，也不经域名的 `cache_tier_node`；
访客那一套在完整节点上不再跑（没有 WAF、限速、请求日志和统计，这些都在加速节点上跑过了）。加速节点像缓存源站应答一样缓存结果。
只有没有请求体、没有 Worker、Snippet 或 Access 应用涉及的 `GET`/`HEAD` 这样处理，其余照旧整个转交。
还没升级的完整节点对分层回源回 `508`：加速节点这时改为整个转交，之后 10 分钟内这个节点的此类请求直接整个转交（这种请求的 WAF 和限速在两个节点上各算一次）。
连不上完整节点时，缓存里有的照样返回，没有的回 `502`。完整节点替分层回源回源时不再经过别的节点，加速节点也不接分层回源，所以不会绕圈。

整个转交的方式：在域名的任何规则跑之前，加速节点把访客的请求原样交给按名字排第一个、启用且在线的完整节点，走钉住转发身份的 TLS，
带 `fucf-edge-relay2: <unix 时间> <访客地址> <1|0 是否 TLS> <签名>`（边缘密钥派生的 HMAC，也覆盖方法、主机、路径和查询）。
完整节点只认来自节点地址、60 秒内、签名正确的这个头，然后把请求当作访客的来处理：域名的规则（包括 WAF 和限速，按访客地址算）、缓存、Worker、源站。
别人带来的 `fucf-edge-relay2` 被删掉并忽略。响应原样返回；WebSocket 升级（HTTP/1.1）直接接通。没有在线的完整节点时访客得到 `502`。
转交的请求不在加速节点上缓存，域名的 mTLS 客户端证书到不了完整节点，两个节点都会记这条请求的日志。
需要密钥的 Worker 如果是规则改写请求之后才命中的，在加速节点上回 `502`。

凭据节点报告的配置版本（它那份去掉密钥的配置）和 peer 自己的不同。peer 算出它应有的版本（`withheld_version`），报这个版本的节点算作已同步，
所以 `/system`、节点列表和告警都不会显示不同步，也不会让它反复全量重同步。

升级：先升级所有 peer 和完整节点，再升级加速节点，最后才用凭据重启加速节点（顺序见下面“边缘密钥与节点之间的转发”）。
用凭据重启之前它照旧拿到全部配置。凭据节点只把请求转交给完整节点；还没升级的完整节点会用自己的密钥处理请求，
但把来源当作加速节点的地址（它的 WAF 和日志看到的是那个地址）。

#### 边缘密钥与节点之间的转发

整个边缘都要用的密钥改由边缘密钥派生，不再直接用令牌：隧道转发、在线通告和 `NODE` / `origin_node` 转交的签名密钥、转发身份、
面板跳转和直连同步的封印、WAF 放行凭证（质询、Turnstile 令牌、等候室准入）和 SRS 地址。

- 节点之间的转发（隧道转发、`POST /cdn-cgi/tunnel/presence`、`NODE` 与 `origin_node` 转交）走钉住转发身份的 TLS：一把由边缘密钥派生的
  Ed25519 密钥，客户端提供 ALPN `fucf-relay/1` 时节点出示它。中间人既看不到也改不了转发的请求（包括请求体）。
  请求头（`fucf-tunnel-relay2`、`fucf-tunnel-presence2`、`fucf-node-relay2`、`fucf-edge-relay2`、`fucf-edge-pass`、`fucf-edge-reopen`）用边缘密钥派生的密钥签名。
  `fucf-edge-pass` 是一个节点拿着人机验证的通行去问发证的节点（见 docs/challenge.md 的“一张通行两个地址”），不管对方是完整节点还是加速节点；`fucf-edge-reopen` 同样，问的是断了的 WebSocket 能不能免验证重连（同一篇的“断线重连免验证”）。
  收到 `NODE` 转交的节点只连自己配置里有的源站：某条指向本节点的 `NODE` 记录的地址，加上那条记录的端口（没写就是协议的默认端口）
  或者这个域名的回源规则设的端口；别的地址和端口一律 403，所以拿到边缘密钥的加速节点也不能借它去连任意地址。
- 加速节点转来的东西只在它能服务的范围内算数：主机名要在它的 `accel_hosts` 里（或有指名它的反向代理规则），隧道要是这个主机名的记录指的那一条，
  地址受 Access 保护时还要带着这个主机名下登录者的令牌，否则 403；转交时报的访客地址不能是内网地址。加速节点也可以拿着隧道连接，但只有没有完整节点拿着同一条隧道时才找它。
- `strict_relays` 关掉时（2026 年 12 月之前的版本还在机群里才需要），升级后的完整节点同时发送和接受旧版本用令牌签名的请求头（`fucf-tunnel-relay`、`fucf-tunnel-presence`、
  `fucf-node-relay`）；对方节点从没出示过转发身份时，60 秒内对它退回不校验证书的 TLS；出示过一次的节点不再退回，日志里有警告。
- `strict_relays` 打开时（默认，`PUT /fleet/security` 可改，随配置同步到所有节点）：只走钉住的 TLS 和边缘密钥签名，忽略令牌签名的请求头。
  没升级的节点之后既不能转发给别的节点，也收不到别的节点的转发。
- 升级前用令牌做的放行凭证，完整节点仍然认；新做的用边缘密钥，没升级的节点不认，所以升级期间访客被换到旧节点上可能要重新过一次质询。SRS 地址只由完整节点做，用令牌签名；用边缘密钥签过的认到 2027-02-15。

升级顺序：1）升级所有 peer 节点；2）升级所有加速节点（仍用令牌）；3）在 peer 上为每个加速节点运行 `fucf accelerate-key --node <名字>`，
用凭据代替令牌重启它。升级期间要先 `PUT /fleet/security {"strict_relays": false}`，全部升级后再打开。接口见 `docs/api.md` 的“Between nodes”。

### 原生反向代理、Hysteria 2 回落、`/cdn-cgi/*` 与节点内回源

- **原生反向代理**：通过 `--proxy-listen`（HTTP/1.1 + h2c）、`--proxy-tls-listen`（TLS + HTTP/2 + HTTP/1.1）与 `--proxy-h3-listen`（QUIC / HTTP/3）直接承担反代；支持 HTTP/2 WebSocket（RFC 8441 Extended CONNECT）与 HTTP/3 WebSocket（RFC 9220）。
- **从 Caddy 迁过来**：规则支持 Caddy 式的附加匹配（`match`：方法、请求头、查询参数、访客 IP、路径通配和正则、`not`）、占位符（`{host}`、`{remote_host}`、`{re.1}` 等）、`try_files`、Basic 认证、`forward_auth` 和按站点的访问日志；`fucf caddy-import /etc/caddy/Caddyfile [--node 名字] [--priority 100]` 把整份 Caddyfile 转成规则（JSON 数组，转不过来的写在 stderr），面板“反向代理”页也能粘贴导入（先预览再保存）。`fucf hash-password` 从标准输入读密码输出 bcrypt 哈希。对照表见 [docs/caddy-parity.md](docs/caddy-parity.md)，还缺什么见 [docs/caddy-migration-gaps.md](docs/caddy-migration-gaps.md)。
- **Hysteria 2 回落与 QUIC SNI 分流**：支持与 Hysteria 2 共存——既可通过 `--quic-fallback` 与 `--quic-fallback-sni` 在同一 UDP 443 端口解密 QUIC Initial SNI 并分流非托管流量，也可通过 `/client/v4/proxy/rules` 配置 `is_fallback: true` 兜底规则为 Hysteria 2 masquerade（`--h3-front-listen`）或未匹配的反代主机提供回落响应。
- **`/cdn-cgi/*` 可定制路由**：内置 `/cdn-cgi/fucf-trace`、`/cdn-cgi/limit/*` 与 `/cdn-cgi/fucf-warp`（配置 `--warp-upstream` 时可同时路由 `/cdn-cgi/warp` 至本地流式后端）；此外，`/client/v4/proxy/rules` 优先于内置 `/cdn-cgi/*` 处理器匹配，可按主机与路径前缀自定义任意 `/cdn-cgi/*` 路由。
- **CDN 节点内回源**：`NODE` 记录把名字回源到指定节点的 127.0.0.1 / ::1 或指定地址（见“内部回源”）；回源规则的 `origin_node` 把匹配流量经由指定节点回源。两者都只限管理员的域名。

### OAuth 2.0 / OIDC 认证服务与 Kumo 主题界面

- **OAuth 2.0 / OIDC 认证服务（`workers/auth/`）**：随仓提供的自托管认证程序，基于 KV、D1 与 WebCrypto 实现完整的 OIDC Discovery / JWKS / Authorization Code + PKCE 流程，支持 Passkeys（WebAuthn）、Linux.do Connect / GitHub / Google 等第三方登录，以及与管理面板集成的 SSO（`/client/v4/oauth/config`、`/client/v4/auth/oauth/login`）。应用跳来登录时可以勾“仅授权本网站”：这次登录只用来授权那个应用，不在认证站留下登录状态，下一个应用会重新要求登录。登录页可以用手机扫码登录（已登录的手机扫一下，输入电脑上显示的两位数字再同意）；账户页还能做固定的“授权二维码”，新设备扫它请求登录，每次都要主人在已登录的设备上同意；主人可以给某一张打开“免确认”，那张扫了就直接登录（默认关，拿到图的人都能登录）。登录页也能用本机摄像头或一张图片扫这种二维码，可以配合“仅授权本网站”。停用或换新时可以勾选同时退出用它登录的会话（细节和限制见 `docs/api.md` 的 Sign-in by QR code）。它既能当普通 Worker 部署，也内置在二进制里（下一条）。
- **内置认证服务**：`workers/auth/worker.js` 编进二进制，作为系统脚本 `builtin:auth` 跑在机群自己的 Workers 运行时上，代码随二进制更新，行为和 JS 测试与单独部署时相同。设置是账户级的一个对象（随配置同步）：开关、主机、变量、密钥（只写不读，接口只列名字）和它专用的 KV 命名空间与 D1 数据库（都叫 `fucf-auth (built-in)`，开启时自动创建，在 KV 和 D1 数据库页能看到，服务存在时删不掉）。主机必须在本机群托管的域名里，绑定方式与 Worker 自定义域相同（代理的 `AAAA 100::` 记录、没有证书覆盖时自动申请、同样的“替换已有记录”选项和拒绝条件）；主机的全部路径都交给它，先于路由，`/cdn-cgi/` 仍归边缘。脚本拿到的 `env`：`ISSUER`（默认 `https://主机`）、`PANEL_ORIGIN`（首次保存设置的节点的面板地址）、变量、密钥，以及绑定 `AUTH_KV`、`AUTH_DB`。只有管理员（面板登录、节点令牌或管理员的 Global API Key）能看和改，API 令牌一律不行。面板入口：账户导航里的“认证服务”。接口见 `docs/api.md` 的 “The built-in auth service”。
- **认证服务登录一次写几回存储**：KV 和 D1 的每次写入都要送到主节点并等第二份副本，离主节点远的节点上每回是几百毫秒，登录的人都得等。已经登录、应用受信任（或以前同意过）时，`/authorize` 直接发码，不再把请求存一份又删掉（只写授权码一回）；`/token` 先只读地校验，再用一次 D1 批量写同时记下“授权码已用”和刷新令牌（要么都写要么都不写），加上刷新令牌本身一回 KV。一次登录从八回写入减到三回。授权码的 KV 条目不再主动删除，留到过期（5 分钟），所以用过的码再来换会得到“code already used”而不是“invalid or expired code”；一次性仍由 `spent_tokens` 的唯一键保证，校验没通过的尝试同样把码作废。新隔离环境启动时只在有账户缺邮箱记录时才写 `user_emails`。
- **从 Worker 迁移到内置服务**：`POST /client/v4/auth_service/migrate`。来源 Worker 要有 `AUTH_KV` 和 `AUTH_DB` 两个绑定（缺哪个就报哪个）。默认只预演（`dry_run`），列出要复制的 KV 键数、每张表的行数、变量和密钥的名字、主机怎么改，什么都不动。正式执行：复制 KV 里没过期的键（值、过期时间、元数据）和整个 D1 数据库（表、索引、触发器、视图、所有行，一次事务，像普通写入一样同步到对端），再在同一次配置变更里写入变量（名字含 `SECRET`、`PASSWORD`、`TOKEN`、`PRIVATE` 或以 `_KEY` 结尾的变成密钥）并把主机改指内置服务（原来是自定义域的原地改指，记录不断；原来走路由的删掉路由、建自定义域，挡路的记录要 `override_existing_dns_record`）。内置存储里已有数据时要 `overwrite` 才执行。旧 Worker、它的 KV 和 D1 都不动；`POST /client/v4/auth_service/rollback` 在一次变更里关掉内置服务、把主机交还给旧 Worker（默认是迁移来源）。复制和切换之间发生的登录、刷新令牌会丢（写进了旧存储），请挑空闲时迁移。
  - 迁移步骤：1）预演 `{"from_script": "auth"}`，核对键数、行数和主机；2）执行 `{"from_script": "auth", "dry_run": false}`；3）检查 `https://主机/.well-known/openid-configuration` 的 issuer、登录一次、试一次面板单点登录；4）有问题就 `rollback`，旧 Worker 原样接手（迁移后在内置服务里产生的新数据不会回到旧存储）。
  - 混合版本：开启前所有节点都要升级到带内置服务的版本。旧节点不认识 `builtin:auth`，它的主机在旧节点上会回 500（自定义域找不到 Worker），也会丢掉它不认识的 `auth_services` 设置。
  - 性能：运行时每个请求都新建 JS 上下文、重新解析编译整个脚本（约 123 KB），没有缓存编译结果。调试构建下实测解析约 160 ms、`/healthz` 约 230 ms、`/.well-known/jwks.json` 约 300 ms 一个请求（发布构建会快很多，但没有实测）。登录这类低频请求可以接受，不适合当高频接口用。
- 给别的模块用的 `auth_service::ensure_client`：确保内置服务的 `oauth_clients` 表里有某个机密客户端（`client_secret_hash` 与 worker.js 一样是密钥的 SHA-256 十六进制），新建时返回唯一一次可见的密钥，已存在时只补上缺的回调地址。
- **面板单点登录的交接**：回调换到令牌后不再把会话令牌放进地址栏（会进浏览器历史、可能随 Referer 泄露），而是写一个只有发起登录的浏览器才有的一次性交接码 Cookie（`fucf_handoff`，HttpOnly、只发往 `/client/v4/auth/oauth/handoff`、60 秒有效），面板拿它 `POST /auth/oauth/handoff` 换会话。登录失败时地址栏是 `/#/?oauth_error=<代码>`，面板把代码翻成中文说明（授权码已失效、回调地址不匹配、PKCE 校验失败、连不上认证服务等），详情写进节点日志；代码表见 `docs/api.md`。
- **自托管认证 Worker 在本机群上时**：授权码存在浏览器所到节点的 Workers KV 里，面板节点换令牌时可能被解析到另一个节点，那里要等同步（约 3 秒一轮）才看得到这个码。回调遇到我们自己的认证 Worker 回答"invalid or expired code"时会在约 8 秒内重试几次（Access 的回调只等约 2 秒，之后让访客重新登录一次）；码没找到就没被用掉，重试不放松一次性校验。用过的码认证 Worker 回答"code already used"，不重试。
- **Cloudflare Kumo 风格界面**：管理面板采用 Cloudflare Kumo 视觉风格，支持亮色 / 暗色主题切换。

## 测试

```powershell
cargo test                # 单元 + 集成测试（真实源站、真实监听器）
cargo build; python scripts\e2e.py   # 针对真实二进制的端到端检查（滚动更新 / 回退那一段只在 Linux 上跑，约多 2 分钟）
python scripts\dnsq.py 127.0.0.1 53 www.example.com A   # 手动查询 DNS
```

### 兼容性验证（草稿）

`.github/workflows/compat.yml` 用照 Cloudflare 写的真实工具检验 API 的兼容性。它只能在 Actions 页面手动启动（`workflow_dispatch`），
不随推送或 PR 运行，也不用任何仓库密钥。先编译一次 fucf，之后每个工具一个互不依赖的作业：各自在本机启动一个临时 fucf，
通过 API 建管理员和只带所需权限的 API 令牌，让工具指向 `http://127.0.0.1:8787/client/v4`，最后用 curl + jq 经 API 核对结果。

| 作业 | 工具 | 做什么、核对什么 |
|---|---|---|
| `terraform` | Terraform + cloudflare provider v5 | 建域名、两条记录、两个阶段的规则集（Rulesets API）；核对对象、边缘确实拦截；再 `plan` 必须没有差异；`destroy` 后域名不在 |
| `wrangler` | wrangler | `wrangler deploy` 一个 Worker；核对存下的是脚本本身，加路由后边缘返回它的输出 |
| `dns01` | lego（cloudflare DNS 插件）+ 本地 pebble | 走完整的 DNS-01：TXT 经 API 写入、由 fucf 的 DNS 应答、pebble 验证、lego 删除；核对证书已签发、记录已删 |
| `ddns` | ddclient（cloudflare 协议） | 经边缘的 HTTPS 面板主机（自签证书）更新一条 A 记录；核对 API 和 DNS 里都是新地址 |

工具版本都钉死（Terraform 和 ddclient 校验 SHA-256，Go 模块经校验和数据库，npm 包经 registry 的完整性哈希），
示例数据只用 `example.com` / `example.net` / `*.test` 和文档地址段。这份工作流是在没有运行过的情况下写的，
第一次实际运行后还要按日志调整（各作业的日志作为 artifact 上传）。之前已知会失败的两处（wrangler 要读的 `/workers/services/{name}`、ddclient 请求的带结尾斜杠的 `/zones/?name=…`）已在 T14 补上，还没在 CI 上实际跑过；同名 Worker 第二次 `wrangler deploy` 要走 versions 接口，fucf 不支持。

## 已知限制

- 多节点：对等节点之间双向同步，冲突按混合逻辑时钟后写者胜（同一对象几乎同时在两处修改时，只留下一处的修改）；缓存是各节点各自的内存状态，限速计数各节点各算、只近似地合计其他节点的计数（见"限速的计数方式"）。
  分析数据和安全事件每 2 分钟及退出时落盘，进程被强杀会丢最后这一段；对端保留各节点上报的时间有限（6 小时、16 MiB），离线更久的节点回来后拿不全。
  纯加速节点不落盘、不能修改配置，所有对等节点都联系不上时按最后一次拿到的配置服务。
  ACME 签发和续期由在线对等节点里选出的一个负责（租约），没有在线的对等节点时不会续期。
- 调度：健康检查只到 TLS 握手为止，不发 HTTP 请求；GeoIP 精度到国家、ASN 和（中国大陆，需 ip2region 库）省份，没有城市级调度。
- 证书：ACME 客户端只支持 ECDSA P-256 账户和证书密钥，不支持 External Account Binding（需要它的 CA 如 ZeroSSL 用不了）；
  对真实 CA 只实测过 Let's Encrypt（staging 和正式）的 TLS-ALPN-01；DNS-01 和 HTTP-01 目前只有模拟 CA 的自动化测试；HTTP/3 (QUIC) 监听不应答 TLS-ALPN-01（CA 只走 TCP，不影响签发）。
- 滚动更新：自检只查本机（监听、API、DNS 有应答，副本联系得上主节点），查不出"能应答但答错了"的版本；主节点换自己时
  面板和 API 中断几秒，期间副本按已有配置继续服务；被判定卡住的节点（收到回退许可 1 分钟没动静）不再等它，要人工处理；
  发布的二进制在主节点内存里过一遍（上传和下载各一份），小内存机器上注意 `MemoryMax`。
- HTTP/3 前置：经前置入口进来的 gRPC 不按 gRPC 处理（中间那一跳是 HTTP/1.1，带不了 trailers）；WebSocket 不经过它
  （HTTP/3 没有升级）；请求和响应都多一次本机转发。
- DNS：区域传送只有 TCP 上的 AXFR（没有 IXFR、TSIG，按来源地址放行），开启 DNSSEC 的域名不能传送；查询统计只在各节点内存里，重启清零；DNSSEC 只支持在线签名（ECDSA P-256，算法 13，NSEC 用最小否定应答）；CNAME 拉平的外部目标靠系统解析器，拿不到 TTL，固定每分钟刷新、以 60 秒 TTL 应答，刚建好的记录要等第一次解析完成才有应答。
- 缓存：单个对象上限 32 MiB（未声明长度的 8 MiB），分片存放（`cache_chunking`）也一样；Range 请求只在缓存里已有这个对象时由缓存应答，不会为它去源站拉完整对象；多段 Range 返回整个对象；
  要入缓存的应答整份读完才开始发给访客，除非域名打开了 `cache_stream_miss`（只管声明了长度、256 KiB 以上的）。
- 0-RTT（TLS 1.3 early data）：HTTPS 和 HTTP/3 都不支持，也没有开关。会话票据是全机群通用的无状态票据，rustls 只在有状态的会话恢复下才接受 early data（防重放）；
  而 TCP 上的 TLS 库（tokio-rustls）总是握手全部完成后才把数据交给 HTTP 层，从不读出 early data，硬开的话被接受的 early data 会被丢掉、请求挂住，即使改成握手后再读也省不下任何往返。要做得自己驱动握手，留待以后。
- 到源站除 gRPC 用 HTTP/2 外主要为 HTTP/1.1（节点之间转交请求用 HTTP/2）。
- gRPC：经 Worker 路由的请求不走 gRPC 路径；请求侧的 trailers 不转发；WAF 不检查 gRPC 请求体。
- 节点限流：只计响应体字节（不含请求体、响应头、TLS 开销），WebSocket 升级后的数据和 Spectrum 不计量也不限速；
  没有手动清零用量的接口（调高上限即可解除）；改 `traffic_reset_day` 使周期起点后移时用量清零；
  DNS 避让受解析缓存 TTL 影响（`--edge-ttl`，默认 300 秒），不是立刻生效。
- 压缩：未知长度（流式）的响应不压缩。
- 源站：主动健康检查要给域名设了 `origin_check_path` 才有，各节点各查各的，只查已代理的 A/AAAA 地址（CNAME 指向的地址不查）；超时不会重发请求。
- 分析：按国家 / 主机名 / 路径的拆分只保留 7 天，每小时每个维度只留排名靠前的若干项（其余并入"(other)"）；DNS 查询数（`dns_analytics`）不进时间序列，也不在节点之间汇总。
- 封禁导出（`--ban-export`）：只导出动作为拦截的规则；规则里手写的 IPv4 网段和短于 /16 的 IPv6 网段不导出。
- WAF：托管规则是一组按位置加权打分的特征，不是完整的 OWASP CRS，也没有机器学习的攻击分数；请求体只检查前 1 MiB。
  `waf_relax_authenticated` 打开后，带像样 API 凭证的请求正文放宽检查，伪造一个看起来像真的 token 就能少被查正文（默认关）。
- Workers：只支持单文件脚本（最多 1 MiB），`wrangler deploy` 只能完成某个名字的第一次部署（已有的 Worker 要走 versions 接口，fucf 不保存版本，
  再部署要先 `--dry-run --outdir` 打包再用 curl 上传），不支持 workers.dev、secrets 和 `wrangler versions` / `rollback` / `delete`；
  没有 WebAssembly、R2、Queues、Durable Objects、Service bindings。脚本由解释器执行，同样的计算比 Cloudflare 慢，占的内存也多，重活放到别处。
- Access：只支持 OpenID Connect 身份提供方（没有 SAML、一次性 PIN、服务令牌和设备姿态）；授权的一次性只在单个节点上保证；不保护原生反向代理规则和 Spectrum。
- Spectrum：所有应用共用边缘 IP，同一协议端口只能被一个应用占用；UDP 会话空闲 60 秒回收。
- 隧道：只转发 HTTP(S) 和 WebSocket，不支持任意 TCP/UDP；只走 TCP 上的 TLS（指纹是 rustls 的），防封锁能力见"隧道"一节；连接和计数只在各节点内存里。

## 致谢

感谢 [LINUX DO 社区](https://linux.do) 对本项目的启发、交流与支持。
