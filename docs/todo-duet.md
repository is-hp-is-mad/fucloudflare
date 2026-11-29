# todo-duet.md：Duet 的规则与任务

先读完第 1、2 节再动手。任务在第 3 节，按顺序做；每做完一个，在本文件里勾选、在第 4 节写交接记录、然后提交。

## 0. 背景

fucf 是自托管的 Cloudflare 式边缘平台（Rust，单一二进制，见 `README.md`）。当前目标是继续对标 Cloudflare。
本文件里的任务归你；调度、DNS、TLS、缓存、同步、Tunnel、Workers 引擎由别人同时在 `next` 分支上做。

你只能操作这个 GitHub 仓库，没有编译器，也不能运行测试。所以要求是：**代码写到第一次就能编译**，测试照常写好，
编译、运行测试和合并由别人最后统一做。不要为了"验证"去触发或等待 CI。

## 1. 规则

### 1.1 分支与提交

- 只在 `duet` 分支上工作（不存在就从 `next` 创建）。**不要推送到 `master` 和 `next`**，不要强推，不要改写历史。
- 一个任务一个提交（大任务可以两三个）。提交信息用英文，格式照 `git log`：`feat: 一句完整的小写英文句子`，正文用 `- ` 列要点。
- 提交身份必须是仓库所有者的 GitHub noreply 身份
  `is-hp-is-mad <127638251+is-hp-is-mad@users.noreply.github.com>`。提交里不得出现机器主机名或私人邮箱。

### 1.2 这是公开仓库

- 代码、测试、文档里只用示例数据：域名用 `example.com` / `example.net` / `*.test`，
  地址用 `192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`、`2001:db8::/32`。不写任何真实 IP、真实域名、真实邮箱。
- 不写任何密钥或令牌。测试夹具必须一眼看得出是假的（如 `test-token`）；CI 对全部历史做 gitleaks 扫描，
  提交进去就永远留在历史里。

### 1.3 没有编译器时怎么写 Rust

- **不新增依赖**：不要改 `Cargo.toml` 和 `Cargo.lock`（CI 用 `--locked`，锁文件对不上就整个编译失败）。
  现有的够用：tokio、axum 0.8、serde / serde_json、uuid、chrono、regex、ring、rustls、hyper 1、bytes、base64、flate2、brotli、rusqlite 等。
- **签名照抄，不凭记忆**：调用任何已有函数、类型、字段之前，先在仓库里搜到它的定义，按定义写。每个 `use` 路径都要搜得到。
- **`await` 与借用**（之前最常见的编译失败）：`.await` 之前把要用的值克隆成自有值；`std::sync::Mutex` 的锁不得跨 `.await`；
  处理函数的 future 必须是 `Send`。新的处理函数照抄同文件里最相近的那个的写法。
- **零警告**：`cargo check --tests` 在 Windows 和 Linux 上都必须没有警告。不留未使用的 import、变量、函数；
  不用 `#[allow(dead_code)]` 掩盖。只在 Unix 上能做的事放在 `#[cfg(unix)]` 后面，并给其他平台一个对应实现。
- **axum 0.8**：路径参数写 `{zone_id}`；处理函数的请求体参数（`Bytes`）放最后；返回 `ApiResult`。
- **风格**：照所在文件的现有风格。每个新的类型和函数写英文文档注释，说明"为什么"；测试名用整句
  （如 `a_report_counts_once_whichever_ways_it_comes`）。不写 emoji。
- **读大文件用搜索**：`src/panel.html`、`src/api.rs`、`src/edge/mod.rs`、`src/store.rs`、`src/auth.rs` 都在 100 KB 以上，
  按下面给的锚点字符串搜索后读片段，不要整文件读。
- 拿不准的地方不要猜着写一大片：写最小可行的实现，把疑问记进交接记录。

### 1.4 不要碰的文件

`Cargo.toml`、`Cargo.lock`、`.gitignore`、`.github/workflows/ci.yml`、`scripts/deploy/`、
`src/dns/`、`src/sync/`、`src/reports.rs`、`src/fleet.rs`、`src/release.rs`、`src/limits.rs`、`src/handoff*.rs`、
`src/edge/{cache,tls,upstream,proxy,h3,quic_mux,front}.rs`、`src/workers/`。
这些有人在同时修改。任务需要它们配合时，只调用其现有的公开接口；需要它们改动的，写进交接记录。

### 1.5 每个任务的固定产出

1. 功能本体尽量放**新文件**；对热点文件（`api.rs`、`main.rs`、`store.rs`、`items.rs`、`edge/mod.rs`、`panel.html`）只做最小的接线改动。
2. 同文件内的单元测试（`#[cfg(test)] mod tests`），不依赖网络。
3. `docs/api.md`（英文，示例域名）补上新接口；`README.md`（中文）补一小节。
4. 面板里能配置它（照相邻功能的写法，用现有的 `btn(...)`、`openForm(...)`、`api(...)`）。
5. 本文件：勾选任务，第 4 节写 3 到 5 行交接记录。

## 2. 代码地图（接线位置，都用搜索定位）

| 要做的事 | 位置与锚点 |
|---|---|
| 加一个模块 | `src/main.rs` 顶部的 `mod` 列表；边缘相关的放 `src/edge/`，在 `src/edge/mod.rs` 顶部 `pub mod` 列表登记 |
| 加 API 路由 | `src/api.rs`，在 `.route("/zones/{zone_id}/analytics", get(analytics))` 之前。通用增删改查用 `crud::<T>("/zones/{zone_id}/…")` |
| API 辅助 | `src/api.rs`：`St`、`Params`、`Who`、`Caller`、`ApiResult`、`ok(...)`、`bad(...)`、`body(&bytes)`、`paginated(...)`、`ApiError` |
| 令牌权限 | `src/tokens.rs` 的 `pub fn need(path: &str) -> Need`：**没登记的路径一律拒绝令牌访问**。新路径要在这里映射到 `Area`；新 `Area` 要在 `groups!` 表里加读、写两个权限组（id 任取 32 位十六进制，不与已有重复） |
| Cloudflare 的账户级路径 | `src/api.rs` 的 `fn account_path`：把 `/accounts/{id}/…` 映射到内部路径 |
| 域名下的配置对象 | `src/items.rs`：实现 `Item`（照 `CacheRule`，含 `item_boilerplate!`）。`src/store.rs` 里搜 `cache_rules`，它出现的每一处都要给新字段照做一份 |
| 全局配置对象 | 照 `steering`：`src/items.rs` 的 `SteerRule`；`src/store.rs` 里搜 `steering`，每一处照做；API 照 `list_steering` / `create_steering` / `update_steering` / `delete_steering` |
| 区域设置项 | `src/items.rs` 的 `Settings`（搜 `browser_cache_ttl`，定义、默认值、校验各一处），README 的"区域设置"表 |
| 规则表达式 | `src/expr.rs`：`Expr::parse`、`ReqInfo`、`matches(&info)` |
| 请求处理链 | `src/edge/mod.rs` 的 `async fn process(`：`/cdn-cgi/` → 面板 → 节点限流 → 主机匹配 → `ReqInfo {` → `self.waf.check(` → 重定向 → 改写 → Worker → 缓存与回源 |
| 响应出口 | `src/edge/mod.rs` 的 `pub async fn respond(`：错误页（`fn page(`、`fn page_with(`、`PageCtx`、`EdgeError`）、统计（`edge.stats.record(`） |
| 人机验证 | `src/edge/challenge.rs`（`VERIFY_PATH`、`config`、`assess_at`、`verify`），脚本在 `src/edge/challenge-*.js`；签名用 `Waf::mac` / `mac_ok`（全机群同一密钥） |
| 只在面板所在节点跑的后台任务 | `src/main.rs` 里搜 `edge::autofw::spawn(`，新任务挂在同一个条件下 |
| 机群状态 | `st.fleet.status(node, version)`（含 `online`、`in_sync`）、`st.fleet.usage(node)`、`st.health.is_up(node)`、`st.store.list_nodes()` |
| 向外发 HTTP 请求 | 照 `src/edge/reputation.rs` 里 `async fn fetch(` 的做法（`Target::from_url` 加 `edge.upstream.send`） |
| API 测试 | `src/api.rs` 测试模块的 `make_test_state` 和 `call` |
| 边缘测试 | `src/edge/tests.rs` 的 `setup()`、`get(&env, host, uri)`、`send(&env, method, host, uri, extra_headers, body)` |

## 3. 任务

### [x] T1 文档与现状对齐（不改代码）

- `README.md` 的"已知限制"和开头的模块表已经过时。逐条对照代码核实后改正，不确定的不要改。已知过时的例子：
  写着没有 DNSSEC（实际有，`src/dns/dnssec.rs`）；写着配置单向同步（实际是对等同步，`src/sync/`）；
  响应头写的是 `CF-Cache-Status`（实际是 `fcf-cache-status`）；防火墙动作缺 `managed_challenge`；`security_level` 的取值不全。
- `docs/api.md` 只覆盖了一部分接口。对照 `src/api.rs` 里全部 `.route(` 和 `crud::<`，补成完整的接口参考（方法、路径、请求体字段、示例）。

### [x] T2 e2e 分层测试的静态对齐

- `scripts/e2e_tiers/`（T1 到 T4）里的接口路径和代码不一致，例如 `harness.py` 的
  `KV_NAMESPACES_PATH = "/workers/kv/namespaces"`（实际是 `/kv/namespaces`）、D1 的路径（实际是 `/d1/database`）。
- 只做能静态确定的修正：对照 `src/api.rs` 改路径常量；响应头名 `cf-*` 改成 `fcf-*`（`cf-connecting-ip` 除外，它仍然发给源站）。
- 不要动 `scripts/e2e.py` 里的 baseline 部分。其余失败原因留给能运行的人，在交接记录里列出你看到的疑点。

### [x] T3 Rulesets API（Terraform / cf-terraforming 兼容）

- 目标：在现有规则类型上加一层 Cloudflare Rulesets API 的映射，不引入新的存储。新文件 `src/rulesets.rs`。
- 阶段与现有类型的对应（字段以 `src/items.rs` 里的结构体为准）：

  | phase | 现有类型 | Cloudflare 规则里的字段 |
  |---|---|---|
  | `http_request_firewall_custom` | `FirewallRule` | `action`：block / js_challenge / managed_challenge / log / skip |
  | `http_ratelimit` | `RateLimit` | `ratelimit.requests_per_period`、`period`、`mitigation_timeout` |
  | `http_request_dynamic_redirect` | `RedirectRule` | `action_parameters.from_value.{target_url.value, status_code, preserve_query_string}` |
  | `http_request_transform` | `TransformRule` 的路径改写 | `action_parameters.uri.path.value` |
  | `http_request_late_transform` | `TransformRule` 的请求头 | `action_parameters.headers.{name}.{operation, value}` |
  | `http_response_headers_transform` | `TransformRule` 的响应头 | 同上 |
  | `http_request_cache_settings` | `CacheRule` | `action_parameters.cache`、`edge_ttl.default` |
  | `http_request_origin` | `OriginRule` | `action_parameters.{host_header, origin.host, origin.port, sni.value}` |

- 接口（都在 `/zones/{zone_id}/rulesets` 下）：列出各阶段的入口规则集；按 id 读取；
  `GET` / `PUT …/phases/{phase}/entrypoint`（`PUT` 整体替换该阶段的规则，顺序即优先级）；
  `POST …/{ruleset_id}/rules`；`PATCH` / `DELETE …/{ruleset_id}/rules/{rule_id}`。
  规则集 id 由域名 id 和阶段确定性地生成；规则 id 就是现有对象的 id。
- 一条 `TransformRule` 同时有路径、请求头、响应头时，它在三个阶段里各出现一次；经某个阶段修改时只动那一部分。
- 遇到映射不了的字段或动作，返回 400 并说明是哪个字段，不要静默丢弃。
- 权限：`need()` 里按 `phase` 映射到对应的现有 `Area`；不带阶段的路径用 `Area::Firewall`。
- 测试：每个阶段"Cloudflare JSON → 现有对象 → Cloudflare JSON"往返一致；`PUT` 替换后的顺序与删除；未知动作被拒绝。

### [x] T4 IP 列表

- 目标：可复用的地址列表，规则里写 `ip.src in $office`。
- 存储：全局对象 `IpList { id, name, description, items: [{ id, ip, comment }] }`，`ip` 是单个地址或 CIDR。名字只允许小写字母、数字、下划线。
- 接口（内部路径，并在 `account_path` 里把 Cloudflare 的 `/accounts/{id}/rules/lists…` 映射过来）：
  `/rules/lists` 列出、创建；`/rules/lists/{list_id}` 读、改、删；`/rules/lists/{list_id}/items` 列出、追加、整体替换、按 id 删除。
- 表达式：`src/expr.rs` 让 `in` 的右边可以是 `$名字`。规则在快照构建时编译，名字在那时解析成地址集合；
  找不到的名字不匹配任何地址。被规则引用的列表不许删除（返回冲突）。
- 权限：新 `Area::Lists`（账户级），读、写两个权限组。
- 测试：解析与匹配（IPv4、IPv6、CIDR）；列表改了以后规则跟着变；删除被引用的列表被拒绝。

### [x] T5 自定义错误页

- 目标：域名可以替换边缘自己产生的错误页。
- 区域设置 `error_pages`：键为 `5xx`、`block`、`ratelimit`、`1xxx`（节点自身的 4xx/5xx 提示）的映射，值是 HTML，每个不超过 64 KiB。
- 模板里可用占位符：`::RAY_ID::`、`::STATUS::`、`::CLIENT_IP::`、`::HOST::`、`::NODE::`、`::ERROR_BOX::`（替换成默认页的主体）。
  占位符的值要做 HTML 转义。
- 只替换给浏览器看的页面：gRPC、非页面请求（参见 `challenge::is_navigation`）、人机验证页保持原样。
- 测试：占位符替换与转义；没配置时与现在完全一致；超长被拒绝。

### [x] T6 告警

- 目标：出事时主动通知。新文件 `src/alerts.rs`。
- 通道：全局对象 `AlertChannel { id, name, kind, enabled, events, … }`，`kind` 为 `webhook`（POST JSON）或 `telegram`（机器人令牌加 chat id）。
  接口输出里把令牌和带密钥的 URL 打码（做法参见 `src/auth.rs` 里 `oauth_config` 对 `client_secret` 的处理）。
- 事件（第一版）：`node_offline`（节点连续 3 次检查不在线）、`sync_lagging`（在线但超过 5 分钟未同步）、
  `certificate_failing`（证书包签发失败，或 14 天内到期）、`traffic_limit`（节点流量到档）、
  `under_attack`（域名被自动切到受攻击模式）、`origin_errors`（某域名 5 分钟内回源错误事件达到阈值）。
- 行为：只在面板所在节点评估和发送；状态变化时发（触发和恢复各一次），持续触发时每 6 小时重发；进程启动后 2 分钟内不发 `node_offline`。
  状态只放内存。
- 接口：`/alerts/channels` 增删改查；`POST /alerts/channels/{id}/test` 发一条测试；`GET /alerts/active` 当前触发中的告警。
- 评估逻辑写成不依赖时钟和网络的纯函数（输入机群状态，输出告警集合），便于测试。
- 测试：各事件的触发与恢复；重发间隔；启动宽限期；打码。

### [x] T7 请求日志

- 目标：能看到最近的每一个请求，并能推送到外部。新文件 `src/edge/reqlog.rs`。
- 每个节点在内存里保留最近 5000 条：时间、ray、节点、域名、主机、方法、路径（不含查询串，最长 512 字节）、状态码、
  缓存标签、字节数、耗时、访客地址、国家、ASN、User-Agent（最长 256 字节）、协议版本、被拦截的动作。在 `respond(` 里 `edge.stats.record(` 旁边记录。
- 接口：`GET /zones/{zone_id}/logs/requests`，参数 `since`（序号游标）、`limit`、`status`、`host`、`path`、`ip`；只返回应答的这个节点上的日志。
- 面板：域名下加"实时日志"页，每 2 秒用游标拉取，可按状态码和路径过滤。
- 推送：全局对象 `LogJob { id, name, zone_id, destination, enabled, status_min, batch_seconds }`，每个节点把自己的日志按批以 NDJSON POST 到 `destination`；
  失败丢弃该批并记一条警告，不无限重试。
- README 里说明日志含访客地址，以及保留条数。
- 测试：环形缓冲的容量与游标；过滤；路径和 UA 的截断。

### [x] T8 Waiting Room

- 目标：源站扛不住时让访客排队。新文件 `src/edge/waiting.rs`，在 `process(` 里回源之前检查。
- 域名下的对象 `WaitingRoom { host, path_prefix, total_active_users, new_users_per_minute, session_minutes, enabled, … }`。
- 行为：已放行的访客带签名 Cookie（`Waf::mac`），在 `session_minutes` 内直接通过；名额满或进入速率超限时返回排队页
  （自动刷新，显示大致位置），先到的先放行。计数是每个节点各自的，文档里写明。
- 只对页面请求排队；`/cdn-cgi/`、已有 Cookie 的后续请求、防火墙 `skip` 的请求不排队。
- 测试：名额与速率；Cookie 的签名与过期；先到先放行；伪造 Cookie 无效。

### [x] T9 人机验证对外开放

- 目标：让任意页面嵌入我们的人机验证，并由后端校验结果（相当于 Turnstile）。
- 全局对象 `ChallengeWidget { id（即 sitekey）, name, domains, secret, … }`，`secret` 只在创建时返回一次。
- 前端：`/cdn-cgi/challenge-platform/widget.js`，在带 `data-sitekey` 的容器里渲染，复用现有的检测与计算逻辑，
  通过后把令牌写进隐藏字段 `fcf-challenge-response`。
- 后端：`POST /cdn-cgi/challenge-platform/siteverify`（表单或 JSON：`secret`、`response`、`remoteip`），
  返回 `{ success, challenge_ts, hostname, error-codes }`。令牌无状态、带签名、5 分钟有效、绑定 sitekey 与主机名；
  同一节点上同一令牌只接受一次。
- 测试：令牌的签发与校验；过期；主机名不在 `domains`；`secret` 错误；重复提交。

### [x] T10 转发邮件的 DKIM 签名

- 目标：经邮件路由转发出去的信带上本域名的 DKIM 签名。新文件 `src/dkim.rs`。
- 密钥由用户提供：域名的邮件设置里加 `dkim_selector` 和 `dkim_private_key`（RSA，PKCS#8 PEM），用 `ring` 的 `RsaKeyPair` 做 rsa-sha256 签名。
  面板显示用户需要添加的 TXT 记录内容。接口输出不返回私钥。
- 规范化用 relaxed/relaxed；签名的头至少包括 From、To、Subject、Date、Message-ID；在 `src/mail.rs` 转发出去之前加签。
- ARC 封装作为第二步，DKIM 部分完成并记录后再做。
- 测试：两种规范化对照 RFC 6376 的例子；用测试密钥签名后再用 `ring` 验证通过；没配置密钥时邮件不变。

### [-] T11 Access（已取消）

- 已取消：仓库所有者决定不做，OAuth Worker 已经覆盖了这个需求。

- 目标：在站点前面加登录。**这是安全功能：宁可少做，不可放宽任何现有检查。**
- 域名下的对象 `AccessApp { host, path_prefix, allow_emails, allow_email_domains, session_hours, enabled, … }`。
- 流程：未登录的请求被重定向到面板主机的登录页，用现有的面板账户（含通行密钥）登录，邮箱在允许范围内则签发短期令牌，
  带回站点后由边缘换成该主机的签名 Cookie。源站收到 `fcf-access-authenticated-user-email` 头；访客自带的同名头必须先去掉。
- 回跳地址只允许回到该应用自己的主机；令牌绑定应用 id 与主机，单次使用。
- 测试：未登录被重定向；不在名单被拒；Cookie 伪造和过期；回跳地址被篡改；访客伪造身份头被去掉。

### [x] T12 多租户：域名归属用户

- 目标：域名属于创建它的用户，普通用户只能看到和修改自己的域名。**同样是安全功能，规则同 T11。**
- `Zone` 加 `owner`（用户 id）；已有的域名归属为空，只有管理员可见，管理员可以改归属。
- 用一处统一的检查覆盖所有 `/zones/{zone_id}/…` 路径（在 `src/api.rs` 的 `auth` 中间件里，参见 `tokens.rs` 的 `sees_zone`），
  不要在每个处理函数里各写一遍。域名列表按归属过滤。账户级的对象（节点、调度、Workers、KV、D1 等）第一版仍只有管理员可写。
- 测试：两个普通用户互相看不到、改不了对方的域名（逐类接口各测一个）；管理员都能看到；令牌不能越过归属。

### [x] T13 兼容性验证的 CI 工作流（草稿）

- 新文件 `.github/workflows/compat.yml`，只在 `workflow_dispatch` 时运行：启动一个本地 fucf（做法照 `ci.yml` 的 UI 作业），
  然后用真实工具指向它：Terraform 的 cloudflare provider（建域名、记录、T3 的规则）、wrangler（部署一个 Worker）、
  一个 DNS-01 插件、一个 DDNS 客户端。每个工具一个作业，互不影响。
- 这份工作流需要实际运行后再调整，写清楚每一步预期什么即可。

### 第三批（T14 之后，2026-11-28 定）

- 这一批按 `docs/todo-duet-new.md` 第 0 节的规则做：核心文件可以小步改；依赖只在任务写明时才加，钉版本、选发布一周以上的版本。
- 已经排除、不做：DoH / Gateway、发信、Zero Trust、AI Gateway、Workers AI、Vectorize、Containers、Browser Rendering、Realtime、Pipelines。
- 顺序照编号做，每个任务一个提交；做不了的子项写明原因跳过。

### [x] T14 补上已知的接口缺口

- `GET /accounts/{id}/workers/services/{name}`：脚本不存在时回 Cloudflare 的错误码 10007（wrangler 也认 10090），存在时回 `default_environment.script` 里 wrangler 会读的字段（`tag`、`tags`、`last_deployed_from`）。照 N12 交接里从 wrangler 4 包里读到的调用顺序，查清 `wrangler deploy` 接下来还要哪些接口（secrets 检查、`/subdomain`、`/schedules`、路由），能用现有数据回答的就回答，回答不了的在文档写清。
- `GET /zones/`（带尾斜杠）和 `/zones` 一样回答，其他列表接口顺手检查一遍。
- `--ban-export` 不写 IPv6：autofw 存的是 /64 封禁，banset 只收单个地址，导出时 IPv6 一项都没有。导出里写出 /64 前缀（或说明只导出 IPv4），并加测试。
- 纯加速节点的 full_resync（`src/store.rs` 的 `merge_delta_data`）只保留区域、记录、Workers、节点、调度、IP 列表和 ACME 挑战，各条目集合（custom_hostnames、waiting_rooms、log_jobs、alert_channels、challenge_widgets、rules 等）会丢；老节点对新节点做 full_resync 时还会清空 ip_lists。改成全部保留，并加测试。

### [x] T15 API Shield

- 域名下的 API 端点清单（方法 + 路径模板，如 `GET /api/users/{id}`）；可选地上传 OpenAPI 3 文件生成清单（只取路径、方法、参数和请求体 schema，不支持的部分忽略并报告）。
- 模式校验：请求体是 JSON 时按 schema 的子集（type、required、enum、长度与数值范围）校验；不在清单里的端点可设为记录或拦截。
- 规则字段：`cf.api_gateway.request_violates_schema` 等，照 `src/expr.rs` 现有字段写法。
- 测试：模板匹配、schema 子集校验、未知端点的处理、清单大小上限。

### [x] T16 Page Shield

- 给 HTML 响应加 `Content-Security-Policy-Report-Only`（可配置），收 `/cdn-cgi/` 下的 CSP 报告，按脚本来源聚合成"页面加载的脚本清单"。
- 新出现的脚本来源可接 T6 的告警。报告体有大小和频率上限，来源只记主机名和路径，不记查询串。
- 测试：报告解析（两种 CSP 报告格式）、聚合、上限。

### [x] T17 泄露凭据检测

- 在登录类请求（可配置路径与表单字段名，默认识别常见的 `username`/`email` + `password`）里，把密码做 SHA-1 后取前缀，和本地的泄露哈希前缀表比对（表由运营者用文件提供，格式写清；不在请求路径上联网查询）。
- 结果只作为规则字段 `cf.waf.credential_check.password_leaked` 暴露，由用户自己的规则决定拦截或加头；密码和哈希不进日志、不进 trace。
- 测试：字段提取（表单和 JSON）、前缀比对、明文绝不出现在日志里。

### [x] T18 Snippets

- 比 Worker 轻的请求 / 响应改写：在现有 Workers 运行时上跑一段受限脚本（只能改请求头、URL、响应头，不能发子请求、不能用绑定），按规则表达式匹配。
- 资源上限比 Worker 小；属于区域对象，T12 的归属规则照用（普通用户能写自己区域的 Snippet，因为它拿不到账户级绑定；这一点在交接里写清）。
- 测试：只能做允许的改动、越界调用报错、超时。

### [x] T19 托管改写（Managed Transforms）

- 一组开关：去掉 `X-Powered-By`、加访客位置头（`cf-ipcountry` 已有的话核对）、加 `True-Client-IP`、加安全头组（`X-Content-Type-Options` 等）。
- 照 Cloudflare 的 `managed_headers` 接口形状。测试每个开关开和关。

### [x] T20 防盗链与 Scrape Shield

- 防盗链：图片等静态类型的请求，`Referer` 不是本域名（可配白名单）时回 403；空 Referer 放行。
- 邮箱混淆：HTML 里的邮箱地址改写成需要脚本还原的形式；`<!--email_off-->` 区块不改。
- 测试：Referer 判断、HTML 改写不破坏标签和属性。

### [x] T21 签名 URL

- 区域设置一组密钥（存法照 T10 的 DKIM 私钥），规则可要求请求带有效签名：`?verify=<过期时间>-<HMAC>`，签名覆盖路径和过期时间。
- 支持密钥轮换（新旧两把同时有效）。比较用常量时间。测试：有效、过期、篡改路径、错密钥、轮换。

### [x] T22 Cache Reserve

- 缓存的第三层：磁盘层淘汰的对象写到一个持久目录（可以是另一块盘），命中时回填到上层。
- 有总大小上限和最长保存期；清除要同样覆盖这一层（含 N6 的分片）。测试：淘汰后从这一层命中、清除、上限。

### [x] T23 AI 爬虫控制

- 区域开关：拦截已知 AI 爬虫（按 UA 和已验证爬虫的网络，名单放在代码里一处，写清来源和更新方法）；可选地只给它们回 `robots.txt` 规定。
- 托管 `robots.txt`：开启时在源站的 `robots.txt` 后面追加 AI 爬虫的禁止条目（源站没有就生成一份）。
- 测试：名单匹配、robots.txt 合并。

### [x] T24 Web Analytics

- 可选地往 HTML 里注入一个很小的统计脚本（自带，放在 `/cdn-cgi/` 下，不引第三方），收页面浏览、来源、路径、加载时间，不用 Cookie、不记 IP。
- 面板里按天展示。数据按天汇总后丢掉明细。测试：注入位置、上报解析、汇总。

### [x] T25 L3/4 DDoS 防护

- 在现有自动防火墙（`autofw`）和 nftables 导出的基础上：按源地址 / 网段的新连接速率、半开连接数、UDP 包速率做阈值，超过就进封禁集；QUIC 的无效初始包计数。
- 只写本进程能看到的指标，不改内核参数；阈值可配、默认保守。测试：阈值判断、封禁到期。

### [x] T26 Hyperdrive

- Worker 绑定一个数据库连接（先只做 PostgreSQL），边缘节点维护连接池，Worker 通过绑定发查询。
- 拿不准协议细节就先做连接池和绑定接口的骨架，查询走现有依赖能做到的范围；依赖需要新增时先停下写进交接。

### [x] T27 Workflows

- 多步骤、可重试、可睡眠的持久任务：每一步的结果存进 store，失败按退避重试，`step.sleep` 由定时器唤醒。建在现有 Workers 与 cron 上。
- 测试：步骤结果持久、重试次数、睡眠后继续、取消。

### [x] T28 Analytics Engine

- Worker 绑定 `writeDataPoint({blobs, doubles, indexes})`，按数据集存（SQLite，已有 rusqlite），带保留期；接口提供 SQL 子集查询（只读、限时、限行数）。
- 测试：写入、查询子集、保留期清理、恶意 SQL 被拒。

### [x] T29 Worker 自定义域名与面板上传

- 用户 2026-11-29 加的：可以直接把域名绑定到 Worker，自动添加对应的 DNS 记录（照 Cloudflare 的 Workers Custom Domains）。
- 接口照 Cloudflare 的 `/accounts/{id}/workers/domains`（列出、`PUT` 绑定、`GET`/`DELETE` 单个），字段 `hostname`、`service`、`zone_id`/`zone_name`、`environment`；绑定时在所属区域自动建一条代理的记录（AAAA `100::` 或照现有 Worker 路由的写法），整个主机名的请求都交给这个 Worker；解绑时删掉这条自动建的记录。已有同名记录时回 409，除非带 `override_existing_dns_record`；自动建的记录要能认出来（不让普通记录接口误删或改成别的，或者改了就解绑，二选一写清）。
- wrangler 的 `routes = [{ pattern = "...", custom_domain = true }]` 走这套接口（T14 里现在是 400），照 wrangler 4 的调用顺序回答。
- 证书：主机名在区域里，现有的证书或 ACME 流程能覆盖就用，不能就写清。
- 租户：Worker 是账户级对象，绑定是账户级写，只有管理员能做（T12 的规则不放宽）。
- 面板：Worker 页面可以直接选文件上传（单个脚本，或一个模块加附带模块，走 N12 的 multipart 上传），不必手打代码；上传大小上限写清，至少能传几百 KiB 的打包结果。面板里能给 Worker 绑定 / 解绑自定义域名。
- 测试：绑定建记录、解绑删记录、冲突 409、override、跨区域与不存在的区域、非管理员被拒、wrangler 形状、面板上传的 multipart。

## 4. 交接记录

每个任务完成后追加一段：加了什么文件、在哪里接的线、哪些地方没把握或需要第 1.4 节那些文件配合。

### T1

- 改了 `README.md`：模块表的多节点与 WAF 两行、`--role` / `--peers`（`--primary` 记为已不推荐）、`/system`、区域设置表（`security_level` 全部取值、`challenge_script`、`decoy_subdomains`、`auto_firewall*`）、防火墙动作加 `managed_challenge`、`fcf-cache-status` / `fcf-ipcountry`、账户在对等节点间同步、"已知限制"的多节点和 DNS 两条。
- `docs/api.md` 新增"Reference"一节，覆盖 `src/api.rs` 里全部 `.route(` 和 `crud::<`，含字段、取值范围和示例；节点之间用的 `/replication/*` 单列。
- 没把握所以没改：README 里"证书""滚动更新""节点限流""三节点部署"几节仍按主节点 / 副本描述（发布由哪个节点协调、限流状态由谁写入配置，需要看 `src/release.rs`、`src/fleet.rs` 的人确认）；`src/auth.rs` 顶部注释也还写着账户不同步给副本。

### 部署准备

- 按第 5 节加了 `.github/workflows/release.yml` 和 `scripts/deploy/node-upgrade.sh`（照原文，LF，可执行）。
- `ci` 的产物 `fucf-linux-x86_64` 只保留 30 天（`retention-days: 30`），超过 30 天的提交 `release` 取不到二进制，要先重跑一次 `ci`。

### T2

- `scripts/e2e_tiers/harness.py`：`KV_NAMESPACES_PATH` 改成 `/kv/namespaces`，`D1_DATABASES_PATH` 改成 `/d1/database`；补上被引用却没定义的 `WORKER_CRON_TRIGGER_PATH`（`/workers/scripts/{name}/scheduled`），新增 `PASSKEY_REGISTER_PATH`（`/account/passkeys`）。
- `tier1_features.py` / `tier2_boundaries.py`：浏览器里直接写的 D1 路径、`/account/passkeys/finish`（实际是 `POST /account/passkeys`）、T1-025 读的 `/schedules`（实际在 `GET …/settings` 的 `crons`）；`tier2` 里调 `/replication/sync` 时去掉了 `prefix=""`（路由在 `/client/v4` 下）。
- 响应头：分层测试里已经全是 `fcf-*`；射线头实际是 `fucf-ray`（`src/edge/mod.rs`），测试写的也是它，没改；顺手把 README 里写成 `fcf-ray` 的一处改正。
- 疑点（没改，留给能运行的人）：`OAUTH_CLIENTS_PATH = "/oauth/clients"` 在 `src/api.rs` 里没有这条路由，OAuth 客户端是 `workers/auth/` 那个 Worker 自己管的（D1 表 `oauth_clients`），T1-08x 和 T2 里注册客户端的几个测试应该改走 Worker 的管理接口；`PANEL_HOST` / `AUTH_HOST` 用的不是示例域名；`tier2` 里 `scheduledTime` / `dedup` 这两个请求体字段 `trigger_worker_scheduled` 不认识（它只读 `cron`）。

### T3

- `src/rulesets.rs`：八个阶段各是一种现有规则的另一种写法，不新增存储；规则集 id 是 SHA-256(域名 id、阶段) 的前 16 字节。整阶段替换走新加的 `Store::batch_items_async`（`src/store.rs`，在一次写入里做完，失败就全部不生效）。
- 除了任务里列的接口，为了 Terraform 的建、改、删还加了 `POST /rulesets`、`PUT` / `DELETE /rulesets/{id}`。`POST /rulesets` 路径里没有阶段，`need()` 按任务要求给 `Area::Firewall`，处理函数里另外用令牌按请求体里的阶段再查一次权限。
- 为了不放宽：只跳过一部分的 `skip` 被拒（这里的 skip 会跳过安全级别、限速和托管规则）；限速只按 `cf.colo.id` + `ip.src` 计数，别的 characteristics、`counting_expression`、`requests_to_origin` 都拒。自动防火墙的规则不显示也不会被替换。
- 拿不准、留给能连 Cloudflare 的人核对：重定向的 `status_code` 现在是必填（没查到 Cloudflare 的默认值，宁可要求写明）；规则集的 `version` 恒为 `"1"`、`name` 不保存，Terraform 是否在意没法在这里验证；共享的改写规则经一个阶段重排会影响它在别的阶段里的顺序；限速不能重排。
- 面板：域名的"规则"页最下面有 Rulesets 卡片，每个阶段可以按 Cloudflare JSON 查看和整体替换。

### T4

- `src/lists.rs`：全局对象 `IpList`，表达式 `ip.src in $name`（`src/expr.rs` 新增 `Expr::parse_with`），列表在 `Snapshot::build` 时解析一次；名字不存在的列表不匹配任何地址，但保存引用了不存在列表的规则直接 400。
- 被规则引用（停用的规则也算）的列表，删除或改名都回 409 并列出规则；带主机位的网段、IPv4 映射地址、同一请求里重复的地址一律拒绝。条目写操作照 Cloudflare 返回 `operation_id`，操作状态只在本节点内存里。
- 权限：账户级 `Area::Lists`（Account Filter Lists Read / Write）；`/accounts/{id}/rules/lists…` 经 `account_path` 映射。`account_path` 现在改写路径后清空 extensions，顺带修好了带 id 的账户路径（之前 KV namespace 这类会拿到 3 个路径参数）；以后在账户路径下加 WebSocket 要另想办法。
- 拿不准：Cloudflare 是否允许改名、重复追加时是否覆盖备注；权限组 id 不是 Cloudflare 的真实 id；条目没有游标分页。`ip_lists` 进了同步和全量对账：滚动升级时还没升级的节点若做全量对账的来源，可能把列表清掉，建议全部节点升级后再建列表。

### T5

- 新文件 `src/edge/errpages.rs`：区域设置 `error_pages`（键只能是 `5xx` / `block` / `ratelimit` / `1xxx`，每个最多 65536 字节，空字符串读入时丢掉；未知键读入时保留、`validate` 拒绝，免得新旧节点混跑时读不出区域）、`Kind` 标记、一遍扫描的占位符替换（值做 HTML 转义，`::ERROR_BOX::` 原样插入）和 `apply()`。
- 接线：`src/items.rs` 的 `Settings` 加字段并校验；`src/edge/mod.rs` 在 `process` 的拦截页、429 页上 `errpages::mark`，`respond` 里给 `Err` 页标记、匹配之后调一次 `errpages::apply`。gRPC 和 `challenge::is_navigation` 为假的请求不替换，人机验证页没有标记；没配置时字节和响应头完全不变。
- 对应关系：带回源故障的 `EdgeError`（502、521、522、525、530）对应 `5xx`，WAF 拦截对应 `block`，限速对应 `ratelimit`，其余认出域名之后写的错误页对应 `1xxx`；认出域名之前的页（未知主机、`/cdn-cgi/`、508、509、节点更新中）不替换。`::NODE::` 是默认页上显示的节点位置代码，不是内部节点名。
- 拿不准：旧版本节点改写区域设置时会丢掉 `error_pages`；`compress.rs` 里中途读不出源站响应体时的 502 没有接；模板会让 `GET /zones` 和配置快照变大（每个域名最多 256 KiB）。
- 面板："安全"页最下面的"自定义错误页"卡片。

### T6

- 新文件 `src/alerts.rs`：Webhook 和 Telegram 两种通道（全局集合 `alert_channels`，为空时不参与序列化），覆盖 6 种事件。判定 `evaluate` 是纯函数，只在面板节点上（和自动防火墙同一个条件）每 30 秒检查一次；触发、恢复各通知一次，持续触发每 6 小时再提醒，启动后 2 分钟内的离线检查不计数。
- 接口 `/alerts/channels`（增删改查）、`/alerts/channels/{id}/test`、`/alerts/active`。输出里令牌和 Webhook 地址打码，原样送回打码值保留原密钥；写操作只限管理员，令牌要新的账户级 Notifications Read / Write。Webhook 只接受 https 和公网地址，发送时也拒绝解析到内网的名字，不跟随跳转。
- 近似处理：Fleet 没有"上次同步时间"，`sync_lagging` 用"在线但连续 5 分钟未同步"；`origin_errors` 阈值固定为 5 分钟内 3 次；证书只看证书包，不看各节点自己的站点证书。
- 拿不准：多个 peer 都没设 `--panel-origin` 时，每个 peer 都满足条件，会各发一份；通道和其他全局密钥一样随配置同步、进备份；没有做 Cloudflare `/accounts/{id}/alerting` 的兼容路径。

### T7

- 新文件 `src/edge/reqlog.rs`：每个节点内存里一个 5000 条的环形缓冲（锁内只做入队出队和取 Arc），序号连续，游标就是序号。比最旧还旧的游标从最旧开始并返回 `gap: true`，比最新还新的游标返回空和当前最新游标。在 `respond(` 里 `edge.stats.record(` 旁边一行接入；method、ASN、UA 加进了 `Seen`。
- 接口 `GET /zones/{id}/logs/requests`（参数写错一律 400）；推送任务 `LogJob` 按 `Item` 存储，走 `/zones/{id}/logpush/jobs`（照 Cloudflare 的路径）。新的域名级令牌区域 `Logs`（Logs Read / Write），`Analytics Read` 看不到日志；面板里只有管理员能写推送任务。推送循环在所有节点上跑，NDJSON，10 秒超时，失败丢弃并记一条只含主机名的警告。
- 没把握：`bytes` 是响应声明的长度（流式无长度时为 null），`duration_ms` 只算到响应头；质询不区分 js_challenge 和 managed_challenge；推送目标禁止内网（局域网收集器用不了）；多个推送任务串行发送；没有对真实 HTTPS 收集器跑过；Logs Read 能看到推送目标地址（地址里若带令牌也看得到）。

### T8
- 新文件 `src/edge/waiting.rs`：域名对象 `WaitingRoom`（`/zones/{id}/waiting_rooms`，`Item`，接线照 `log_jobs`，Data 和 Tombstones 为空时不序列化）。`process(` 里在重定向之后、改写规则之前调用 `waiting::gate`，回源之后用 `waiting::stamp` 加 Cookie，缓存看不到这个 Set-Cookie。为了识别防火墙放行，`waf.rs` 新增 `Verdict::Skipped`。
- 放行 Cookie 和排队票都用 `Waf::mac` 签名、`mac_ok` 校验，只认规范写法；会话过半时打开页面会续期。排队按到达秒先到先放，120 秒没刷新或已经用过的票作废。排队页返回 200、`no-store`、`Retry-After: 20`。名额按节点各自计算，状态只在内存里且有上限。
- 只有 GET/HEAD 的页面请求排队；`/cdn-cgi/`、`skip` 放行、暂停的域名不排队。路径先解码百分号转义、合并连续的 `/` 再匹配前缀，`/%73hop`、`//shop` 绕不过 `/shop`。令牌新开 `Waiting Rooms Read / Write`，面板在 网络与协议 → 等候室。
- 没把握：字段名没有照 Cloudflare（`path` / `session_duration`）；Rulesets 的 skip 现在也会跳过等候室；前缀区分大小写；用编码路径访问的人带不上 Path 为前缀的 Cookie，会一直排队；多个节点时源站可能看到名额的节点数倍；给 `public` 的响应加 Set-Cookie 时没改 Cache-Control。

### T9
- 新文件 `src/edge/widget.rs` 和 `src/edge/challenge-widget.js`：组件对象、令牌和题目的签名（各有自己的前缀和标签，和域名自己的验证 Cookie 互不通用）、防重放、四个 `/cdn-cgi/challenge-platform` 端点和 siteverify，复用 challenge.rs 的检测和计算（challenge.rs 只把 3 个函数改成 `pub(super)`）。
- 接线照 `alert_channels`：store.rs 的 `challenge_widgets`，api.rs 的 `/challenges/widgets`（也认 `/accounts/{id}/challenges/widgets`，写操作只给管理员），tokens.rs 新开 Turnstile Sites Read / Write，面板导航加"人机验证"页。
- 密钥只存 SHA-256、只在创建和轮换时显示一次；令牌 5 分钟、绑定 sitekey、主机名和 IP，同一节点只认一次，记录满了就拒绝；只给开了代理、列在 domains 里的精确主机名发题，不开放跨域。
- 没把握：防重放按节点算，跨节点会多认一次；轮换没有宽限期；只支持 managed 模式；`remoteip` 不一致直接拒绝，比 Turnstile 严；`/cdn-cgi/` 不经过域名的 WAF 和限流；前端脚本只做了语法检查，没在浏览器里跑过。

### T10
- 新增 src/dkim.rs：私钥存在 `Zone.email_dkim`，不放在 settings 里，所以 API 永远不返回私钥。通过 `PATCH /zones/{id}/email` 设置 `dkim_selector` 和 `dkim_private_key`；私钥留空就保留原来的，选择器为 null 或空就移除。
- mail.rs 的 `hand_on` 在 send 之前给转发和 Worker 转发的信加签名（relaxed/relaxed，rsa-sha256，From 多签一次防止追加），退信不签；签名失败照常转发，只记一条不含密钥的警告。没配置的域名原样转发。
- GET 返回 `dkim_record` 等字段，公钥 TXT 没发布时会列进 `needed_records`；面板"电子邮件"卡片可以设置、更换和移除。
- 没把握：旧节点不认识 `email_dkim`，滚动升级期间可能被 LWW 覆盖掉。ARC 没做，私钥每封信都重新解析一次。

### T12
- 新文件 `src/tenancy.rs`：`Zone.owner` 记创建者的用户 id，没有归属的域名（之前就有的、用节点 API 令牌建的）只有管理员能看到。检查只有一处：api.rs 的 `auth` 中间件在令牌检查之后调用 `tenancy::check`，覆盖所有 `/zones/{id}/…`，别人的域名一律按"Zone not found"返回 404；路径里的 id 先按路由的方式百分号解码再查，`/zones/%61…` 绕不过去。`GET /zones` 和 `GET /analytics` 按归属过滤。
- 管理员用 `PATCH /zones/{id} {"owner": ...}` 改归属（未知用户 400，什么都不改），面板"管理"页有"归属"卡片。普通用户建的域名不能和别人的（含无归属的）同名、在其下或在其上（409），检查在 store 的写入里做。
- 账户级对象（Workers、KV、D1、IP 列表、调度、节点、人机验证组件等）对非管理员只读。额外收紧：非管理员不能建 Worker 路由，也不能建交给 Worker 的邮件规则（中间件读请求体判断），因为 Worker 是管理员的代码和绑定。令牌和 Global API Key 不会超出用户本人。
- 没把握：已有的 editor/viewer 升级后看不到任何域名，要管理员逐个分配；用户删除后他的域名变成只有管理员可见；滚动升级期间旧节点不检查归属，也可能经同步丢掉 `owner`（丢了就只有管理员可见）；用户之间不做域名所有权验证，谁先建谁拥有。

### T13
- 新增 `.github/workflows/compat.yml`（只有 `workflow_dispatch`，`contents: read`，不用仓库密钥）：`build` 编译一次，`terraform`、`wrangler`、`dns01`（lego + 本地 pebble，pebble 查 fucf 自己的 DNS）、`ddns`（ddclient，经边缘 HTTPS 面板主机、自签证书）四个作业互不依赖，各自用 `e2e/compat/start-fucf.sh` 起临时 fucf、建管理员和只带所需权限组的令牌，结果用 `e2e/compat/lib.sh` 的 `must`（curl + jq）核对。
- 版本全部钉死：Terraform 1.16.7（SHA-256）、cloudflare provider 5.25.0、wrangler 4.155.0、lego v4.35.2、pebble v2.10.1、ddclient v3.11.2（官方不发校验和，SHA-256 是写的时候自己算的）；actions 照 ci.yml 用大版本标签。
- 本地 debug 构建上手工试过：Terraform 会发的建域名、记录、两个阶段的规则集请求都正常，边缘 403 也对。已知必失败、需要改 `src/api.rs`：wrangler 先查 `/accounts/{id}/workers/services/{name}`（现在 404/7000，wrangler 只认 10007/10090），上传是 multipart（现在当成脚本原文，报语法错）；ddclient 请求 `/zones/?name=`（带斜杠，404）。
- 实际跑一次后还要调：Terraform v5 读回字段的差异（`plan` 必须无差异）、lego 的传播检查参数、provider 版本号；各作业日志都作为 artifact 上传。

### T14

- 补了 wrangler deploy 前后要问的接口（services、workers/workers、secrets、deployments、subdomain、schedules、PUT routes），都在新文件 `src/workers/services.rs`，`api.rs` 只加了路由和薄处理函数；脚本不存在时统一 404/10007，写入仍只限管理员，PUT routes 另按区域检查令牌，没有权限就回 403/10000。
- 同名再部署要走 versions 接口，没有实现，回 400 并说明改用 curl PUT；workers.dev、自定义域名、secrets 都不支持；`last_deployed_from` 固定为 `api`，wrangler 会提示确认，`--strict` 下会中止。
- 路径末尾的 `/` 在路由前统一去掉（KV 的 values 路径除外），租户检查看到的是同一路径；`--ban-export` 新增 `banned6net`（flags interval）导出 IPv6 /64，旧的两个集合声明不变，已加载旧文件的主机照样能 `nft -f`。
- 纯加速节点全量重同步现在对齐全部 25 类集合，快照带 `collections` 列表；旧版本对端没列出的集合只在非空时对齐（老的六类除外），不会再清空 ip_lists。以后新增集合要记得加进 `SNAPSHOT_COLLECTIONS`，漏了只是不对齐（偏安全）。

### T15

- 每个域名登记 API 接口（方法 + 主机名 + 路径模板，`{x}` 占一段、固定段优先），可带请求体 JSON schema（子集：type/required/enum/长度/数值范围等）。接口 `/zones/{id}/api_gateway/...`，令牌权限 API Gateway Read / Write。
- 请求在自定义防火墙规则之后、安全级别之前检查；`skip` 规则也会跳过它。规则字段 `cf.api_gateway.request_violates_schema`、`cf.api_gateway.fallthrough_detected`，区域设置 `api_shield_schema_action` / `api_shield_fallthrough_action`（none/log/block，默认 none）。
- OpenAPI 只读 JSON（依赖里没有 YAML），最大 2 MiB，只增改不删，不支持的部分列在 warnings 里；参数不校验，只校验请求体。超过 1 MiB 或流式的请求体按不合规处理。
- 上限：每域名 2000 个接口、单个 schema 64 KiB、合计 2 MiB、嵌套 32 层。接口条目加进了 T14 的 full_resync 集合清单。
- 拿不准：两个动作也能经通用的 `/zones/{id}/settings/...` 用 Zone Settings 写令牌改；自定义主机名不受保护；每次配置变动都会重编译全部 schema；路径里的 `%2F` 当作分段。

### T16

- 区域设置 `page_shield`：在 text/html 响应上追加 CSP（默认 Report-Only，`script-src 'none'`），从不覆盖源站自己的 CSP；`enforce` 模式必须写自己的策略。上报端点 `/cdn-cgi/script_monitor/report`，`application/csp-report` 和 `application/reports+json` 都收。
- 上限：请求体 64 KiB，每 IP（IPv6 按 /64）每分钟 120 次，每个区域 2000 个脚本、每节点 10 万个，满了淘汰最久没出现的，30 天过期；只存协议 + 主机 + 路径。
- 列表在各节点内存里，随 reports 通道同步，各节点存 `page-shield.json`，不进配置库；计数是近似值，没有删除接口。
- API：`/zones/{id}/page_shield`（GET/PATCH/PUT）和 `/scripts[/{id}]`，令牌组 Page Shield Read / Write；告警 `new_script` 需开启，每区域一小时最多通知一次；面板在 域名 → 安全。
- 拿不准：伪造的报告能塞进假条目、触发告警（公开端点本身如此，只靠限速和淘汰减损）；令牌组 id 是自编的。

### T17

- 新文件 `src/edge/credcheck.rs`：区域设置 `leaked_credential_checks`（`enabled`、`paths`、`username_fields`、`password_fields`），只看已经整个缓冲在边缘的 POST/PUT/PATCH 请求体（表单和 JSON，JSON 看顶层或嵌套一层）。密码做 SHA-1 后取前 64 位，在 `--leaked-passwords` 给的本地表里二分查找，结果只作为规则字段 `cf.waf.credential_check.password_leaked`；在 API Shield 之前算。
- 表格式：每行一个 SHA-1 十六进制，整 40 位（可带 `:次数`，即 HIBP Pwned Passwords 文件的格式）或前 16 位。上限 1 GiB、1000 万条、每行 128 字节。超出或有一行不对就整个拒绝：启动时直接退出，之后换文件时保留旧表，日志只写行号。每分钟按修改时间和大小重读。表不在节点间同步，每个节点各放一份。
- 接口 `/zones/{id}/leaked-credential-checks`（GET/POST/PATCH），令牌用 Firewall Services Read / Write，面板在 域名 → 安全。路径比较前先解码、忽略大小写、合并 `/`、去掉 `;参数`。
- 密码、哈希和前缀不进日志、trace、请求日志和安全事件，端到端测试抓了全部 tracing 输出来断言。
- 拿不准：`username_and_password_leaked` 等字段没有成对的表，直接拒绝；Cloudflare 的 detections 接口和 multipart 表单没做；`paths` 为空时每个表单或 JSON 写请求都会解析一次；也能经 `/settings/leaked_credential_checks` 用 Zone Settings 令牌改。

### T18

- Snippet（`src/workers/snippets.rs` + `snippet.js`），接口 `/zones/{id}/snippets`，面板在 域名 → 规则。每个 Snippet 有一个表达式和一段脚本，只能改请求头、请求的路径和查询串、响应头；上下文里没有宿主函数，fetch、定时器、请求体和绑定一用就抛错，边缘会把脚本留下的结果再检查一遍。
- 位置与策略：请求侧在改写规则之后、Worker 路由之前，响应侧在响应头改写之后、`inject_script` 之前。出错时按每个 Snippet 的 `on_error` 处理，默认 `fail` 回 500，`continue` 当作没匹配。
- 上限：每个 Snippet 每次 100 毫秒，循环每次调用 1 万次，调用深度 64，脚本 32 KiB，每个域名 25 个，每个节点 8 个名额、同一个所有者最多 4 个。
- 租户：非管理员所有者可以写自己域名的 Snippet，因为它拿不到账户级绑定，只能改本来就属于这个域名的请求和应答；只读用户只能看，别的用户拿到 404。新集合 `snippets` 已加进 full_resync 的集合清单（现在 27 个）。
- 拿不准：Boa 内置函数里跑的回调停不下来，Boa 也没有内存上限，只靠循环和大小上限间接限制；名额按节点算；令牌权限组 id 是自编的；API 形状和 Cloudflare 不同（代码和规则放在一起，没接 Rulesets）。

### T19

- 新文件 `src/edge/managedheaders.rs`：区域设置 `managed_headers`（开着的 id 列表），接口照 Cloudflare 的 `/zones/{id}/managed_headers`（GET/PATCH，另加 DELETE 全关），id 用 Cloudflare 的六个；`add_true_client_ip_headers` 和 `remove_visitor_ip_headers` 互相冲突，同时开回 400。令牌用 Transform Rules Read / Write，面板在 域名 → 规则 → 托管改写。
- 请求侧在 `Edge::fetch` 里边缘写完 XFF / cf-connecting-ip / cf-ipcountry 之后（改写规则和 Worker 之后）：`True-Client-IP`、`cf-cert-*`/`fcf-cert-*`、整套位置头不管开关都先去掉，再写边缘自己的值，访客、改写规则、Worker 都伪造不了。`cf-ipcountry` 照旧一直发，位置开关只加大洲和省 / 州代码（`ReqInfo` 新增 `region`）；证书头只有 presented / verified 两个。
- 响应侧在 HSTS、Page Shield 等设置之后、响应改写规则之前；安全头只在源站没设同名头时加（去掉了过时的 Expect-CT）。边缘自己的拦截页、错误页不加，区域暂停时照样生效。
- 行为变化：以前访客自带的 True-Client-IP 会透传到源站，现在开关关着也会去掉，比 Cloudflare 严。
- 拿不准：PATCH / DELETE 的回答形状和 Terraform v5 读回是否一致；X-XSS-Protection 用了 Cloudflare 的 `1; mode=block`；分层缓存时源站看到的是下层节点的地址和位置；bot 头和泄露凭据头没做。

### T20

- 新文件 `src/edge/scrape.rs`（加 `email-decode.js`）：区域设置 `hotlink_protection` / `email_obfuscation` / `server_side_exclude` 照 Cloudflare 用 `"on"`/`"off"`，默认全关（Cloudflare 后两个默认开，这里不悄悄改已有区域的页面）；另加自有的 `hotlink_allowlist`（小写主机名，`*.x` 只管下级，最多 32 个）。
- 防盗链在防火墙等之后、重定向和缓存之前按扩展名拒（缓存里的图也拒、不回源），应答到了再按图片 Content-Type 补一道；空 Referer、本域名及子域、所访问主机名、白名单放行，读不出的 Referer 拒；`hotlink-ok` 目录放行；403 用 `1xxx` 页，不记安全事件。
- 邮箱混淆和 SSE 在缓存之后、Snippet 响应侧之后、出边缘时改写（`inject_script` 改成通用的 `rewrite_page`，与 fcf.js 注入共用一次解码）：按分词器读标签，只改正文和 `<a>` 的 mailto，原始文本元素、svg/select/template、`email_off` 不动，解码后超过 2 MiB 原样发；SSE 按安全级别的威胁分线（80/50/25）裁。
- 留给能跑的人：真实浏览器里看还原脚本和面板卡片；SSE 没有端到端测试（测试环境威胁分恒为 0）；源站在 Cloudflare 后面时 Cloudflare 自己的解码脚本路径仍是 404；下游共享缓存可能存下裁过的页面。

### T21

- 新文件 `src/edge/signedurl.rs`：密钥存在 `Zone.signed_urls`（仿 DKIM，不进 settings，随区域同步），每个域名最多 4 把（`active` / `retired`），只在 POST 的回答里显示一次，`Debug`、GET、日志都没有；接口 `/zones/{id}/signed_urls[/keys[/{key_id}]]`，令牌用 Firewall Services Read / Write，面板在 域名 → 安全 → 签名 URL。
- 格式 `?verify=<过期 unix 秒>-<base64url HMAC>`，HMAC-SHA256(密钥原文, 原样路径 + "\n" + 过期时间)，`ring::hmac::verify` 常量时间比较；中间的换行防止"以数字结尾的路径"和过期时间拼接撞车。规则字段 `fcf.signed_url.valid` / `fcf.signed_url.expired`；另有 `paths`（写法同泄露凭据检测）在规则之前直接 403，暂停的域名也照样检查。
- `process()` 里在 `always_use_https` 之后把 `verify` 从查询串去掉，规则、缓存键、Worker、源站都看不到，不同过期时间的链接共用一份缓存；HTTP/2、HTTP/3 的 WebSocket 同样检查。只有有密钥或 `paths` 的域名才去掉。
- 拿不准：查询串和主机名不在签名里；`/cdn-cgi/` 和 Worker 子请求不检查；滚动升级时旧节点可能经同步丢掉 `signed_urls`，丢了等于放开必须签名的路径，全部节点升级完再启用。

### T22

- 新文件 `src/edge/reserve.rs`：内存、磁盘之下的第三层；节点用 `--cache-reserve-dir`（另有 `--cache-reserve-mb` 10240、`--cache-reserve-max-object-mb` 32、`--cache-reserve-days` 30）开启，要有磁盘层；区域设置 `cache_reserve`（`off`/`on`，默认 off，另有 Cloudflare 的 `GET/PATCH /zones/{id}/cache/cache_reserve`，令牌按 Zone Settings）。磁盘层淘汰的文件在写线程里改名放到一边、交给 reserve 线程移进目录（可跨盘复制），排队满 1024 就直接删；命中后回填磁盘和内存，按原来的新鲜度和过期规则应答。
- 照 Cloudflare 只收新鲜期至少 10 小时的对象，保留期按"上次使用"算（文件 mtime，重启时由文件本身重建索引，不另存索引文件）；过期超过 24 小时又没有校验值的不收。满了先删最久没用的。
- 所有清除（URL、前缀、主机名、标签、全部、节点清空、单键 remove）都覆盖这一层，含 N6 的分片和元数据条；用一个清除计数让清除时还在路上的交接和读取作废。文件名是键的哈希，不来自 URL。关闭设置只停止读写，不删已存的。
- 拿不准：磁盘层原有的"写入排在清除之后"竞态会带到 reserve；节点离线期间记录的清除重启后不补做（原有问题，reserve 保留 30 天，影响更大）；滚动升级旧节点会丢掉这个设置；跨盘移动和大目录启动扫描的速度没实测。

### T29

- Worker 自定义域名：`PUT /accounts/{id}/workers/domains` 绑定整个主机名，自动建代理的 `AAAA 100::` 记录，解绑时一起删；已有 A/AAAA/CNAME 回 409，带 `override_existing_dns_record` 才替换；这条记录受保护，普通记录接口改不了，绑定的名字上也不能再建 A/AAAA/CNAME。还有自定义域名的 Worker 删不掉，先解绑。
- wrangler 4 的 `custom_domain = true` 走 changeset 预演，再 `PUT .../scripts/{name}/domains/records`；在边缘自定义域名优先于路由（`/cdn-cgi/` 仍归边缘）；只有管理员能写，令牌还要 Workers Scripts Write 和涉及区域的 Workers Routes Write、DNS Write。
- 证书：区域里没有证书包或上传的证书覆盖这个名字时，在同一次修改里自动申请一个只含这个名字的证书包（`validation_method: auto`），`WorkerDomain.cert_pack_id` 记下它，解绑时只删它。只有完全托管的区域会自动申请（DNS-01）；部分托管的区域不申请，`cert_note` 说明原因。域名视图新增 `cert_status`（pending/active/failed/custom/none）和 `cert_auto`。
- 面板 Workers 页加了"上传文件"（wrangler 形状的 multipart）和"自定义域名"卡片；脚本上限 1 MiB（store 原有），请求体 2 MiB（超过回 413）；附带模块仍照 N12 只收一个模块，多了回 400。
- 拿不准：证书包没有数量上限，名字多时会撞 CA 的频率限制，建议用 `*.区域`；令牌不需要额外的 SSL 写权限（与 Cloudflare 一致）；旧节点不认识记录保护，滚动升级时可能删掉自动记录，重新绑定即可恢复；同时在两台节点绑定同一个名字可能留下多余记录。

### T23

- 新文件 `src/edge/aibots.rs`：名单 `AI_CRAWLERS` 只在这一处（名字、运营方、用途 training/search/assistant、是否出现在 UA 里，注释写来源和更新方法）；Google-Extended、Applebot-Extended 只写进 robots.txt，不拦截。按 UA 整词、不分大小写匹配；IP 纯净度检查认定的"从自家网络来的搜索引擎爬虫"永远不算 AI 爬虫，字节跳动网络里的 Bytespider 照拦。
- 区域设置 `ai_bots_protection`（disabled/block）、`ai_bots_scope`（all/training，自有）、`is_robots_txt_managed`；接口 `/zones/{id}/bot_management`（GET/PUT/PATCH，一次写入）和 `/bot_management/ai_crawlers`，令牌用 Zone Settings。拦截在 WAF 里自定义规则和 API Shield 之后（`skip` 可放行），403 + 安全事件 `ai_bots`，`/robots.txt` 不拦；规则字段 `fcf.bot.ai_crawler`、`fcf.bot.ai_crawler.purpose`。
- 托管 robots.txt：照常走缓存和回源（去掉压缩、Range、条件头，HEAD 按 GET 取），源站内容一字节不改放前面，追加带起止标记的一段，源站已写的爬虫不重复、换行跟源站，404/410 生成一份，超过 500 KiB 原样发。
- 没做：真实 IP 段（公开仓库只能用示例地址，建议把各家公布的网段导入 IP 列表再写规则）、`cf.verified_bot_category`；Cloudflare 是把自己的段放在源站内容前面，这里照任务写在后面；名单要有人对照各家文档的最新版再核一遍。

### T24

- 新文件 `src/edge/webanalytics.rs` 和 `src/edge/web-analytics.js`：区域设置 `web_analytics`（默认 off）开启后，GET 200 的 HTML 页面在最后一个 `</body>` 前加 `<script defer src="/cdn-cgi/scripts/web-analytics.js">`，和 Scrape Shield 的还原脚本共用一次 rewrite_page 解码（`scrape::rewrite_with`）；边缘自己生成的错误页、质询页、等候室不加，Worker 响应也加。
- 浏览器用 sendBeacon 发到 `/cdn-cgi/rum`：最多 2048 字节，每 IP 每分钟 120 次（复用从 Page Shield 抽出来的 `pageshield::PerIpRate`），主机名必须和区域一致，尊重 DNT/GPC；只存按天汇总（路径、来源主机、国家、设备类、加载时间分桶），不存 IP、UA 和查询串，保留 90 天，每天最多 200 个路径、100 个来源。
- 数据和 T16 一样在节点内存里，随 reports 同步，存 `web-analytics.json`，没有新增 store 集合；接口 `/zones/{id}/web_analytics`（GET/PATCH/PUT）和 `/web_analytics/summary`，令牌权限组 Web Analytics Read / Write（id 是自拟的）。面板在域名的分析页加了网页分析卡片（按天表格和排行表）。
- 已有测试 `cdn_cgi_is_the_edge_itself` 里 `POST /cdn-cgi/rum` 的期望从 404 改成 204。
- 拿不准：上报接口是公开的，限额内能伪造；同一 NAT 后的大量访客会被少算；滚动升级时老节点会丢掉这个设置和上报字段；解码后超过 2 MiB 的页面不加脚本；节点重启会丢还没上报的部分；天按收到上报的节点 UTC 算；区域自己的 CSP 不允许同源脚本时统计不到。

### T25

- 新文件 `src/edge/ddos.rs`：在还不知道域名的时候，按来源（IPv4 地址、IPv6 /64）和网段（/24、/48）以 10 秒窗口数新 TCP 连接、半开连接（TLS 握手失败或超时、连上 15 秒不发请求）、UDP 包（HTTP/3 套接字、QUIC 分流器、Spectrum UDP）和无效 QUIC 初始包；超过阈值就进本节点内存里的封禁集，再犯时封禁时间翻倍到上限，到期自动解除。配了 `--ban-export` 时一起写进 nftables 文件（新增 `banned4net` 和三个 `udpbanned*` 集合，旧集合声明不变，区间集合里被更大网段包住的不写）。
- 默认开启（`--ddos`/`FUCF_DDOS`，设成 false 关掉）。默认阈值：每个来源每秒 500 个新连接、10 秒 500 个半开、每秒 5 万个 UDP 包、10 秒 1000 个无效初始包，网段是来源的 10 倍；封禁从 600 秒起，最长 86400 秒。各项都能用 `--ddos-*` 改，设 0 不计。
- 计数表是固定大小的组相联表（32768 格，约 2 MiB），被挤掉的格子从 0 重新数，只会漏封不会误封；封禁最多 8192 条。机群节点、`--edge-ip`、`--ddos-allow`（网段或 `$IP列表`，配置一变就重读并解封）和非公网地址永不封，含它们的网段也不封；开 `--proxy-protocol` 时按 PROXY 头里的地址算。
- UDP 源地址能伪造，所以只由 UDP 指标触发的封禁只挡 UDP，写进单独的 `udpbanned*` 集合，主机要自己加规则才生效。节点状态 `status.ddos`，机群页每个节点卡片多一行"四层防护"，日志每分钟最多 10 条。
- 没做或拿不准：直连 HTTP/3（没开 `--quic-fallback`）只能数不足 1200 字节的初始包；HTTP/3 前置、SMTP、DNS TCP 没接；封禁重启就丢，也没有手动解封的接口；没有区域级的安全事件；默认阈值要有人在真实的大 NAT 和办公网流量下核对。

### 登录与手机布局修复

- 2026-11-29 仓库所有者报的面板问题，一起修了。API 令牌登录现在先用这个令牌请求一次 `/account`，不对就提示"API 令牌不对"并停在令牌表单；只有之前能用的令牌被拒才说"登录已失效"。
- OAuth 登录有三个问题：一是面板读不到 `#/?oauth_token=`（`URLSearchParams` 把键读成了 `/?oauth_token`），换令牌成功了也停在登录页；二是自托管认证 Worker 把授权码存在浏览器所到节点的 KV 里，面板节点换令牌时可能连到另一个节点，KV 要等约 3 秒一轮的同步才看得到这个码，于是 `invalid_grant` → `token_exchange_rejected`；三是会话令牌放在地址栏里，会进历史记录和 Referer。
- 改法：新文件 `src/oauth.rs`。回调遇到我们 Worker 的"invalid or expired code"时在约 8 秒内重试几次（码没找到就没被用掉，PKCE、state 和一次性校验都没放松）；会话改用只发往 `/client/v4/auth/oauth/handoff` 的一次性 HttpOnly Cookie 交接，60 秒有效，全机群只能用一次，不再设 `fucf_session`；错误代码只含固定词（如 `token_exchange_rejected:invalid_grant:expired`、`token_exchange_failed:timeout`），详情进 warn 日志，面板翻成中文。
- 手机布局：登录页的网格轨道改成 `minmax(0,1fr)`，OAuth 按钮能换行；顶栏在 600px 以下只留图标，域名选择框能收窄并显示省略号。环境里没有浏览器，只按 CSS 推算过，要有人在 375 和 412px 上实看一下。
- 不需要改配置。留待验证：线上哪两个节点处理了 `/authorize` 和 `/token`、KV 实际同步时间、Android Chrome 下交接 Cookie 的表现。如果重试后还出现 `invalid_grant:expired`，可以考虑让 KV 写入立即触发同步推送（没做，会影响所有 Worker 的同步负载）；重试依赖 Worker 的原文"invalid or expired code"，改了那句重试就失效。

### T26

- 新目录 `src/workers/hyperdrive/`：手写的 PostgreSQL v3 协议（`wire.rs`）、SCRAM-SHA-256 和 MD5 登录（`scram.rs`，过 RFC 测试向量）、单连接（`conn.rs`，TLS 走 `crate::edge::tls`，SSLRequest 后只读一个字节，没验到服务端签名不认 AuthOk，没 TLS 不发明文密码）和每节点每配置的连接池（`pool.rs`，有大小、空闲、健康检查、寿命和单条查询的超时，超时发 CancelRequest）。没加新依赖。
- 配置放在新集合 `hyperdrive_configs`（已加进 SNAPSHOT_COLLECTIONS 和 `keep!`），接口 `/accounts/{id}/hyperdrive/configs`，形状照 Cloudflare；读写都只限管理员，密码只写不读，但会同步到各节点；改主机、端口或协议时要重填密码；有 Worker 绑着的配置不能删（409）。
- SSRF：私网地址要节点开 `--hyperdrive-private-origins`（`FUCF_HYPERDRIVE_PRIVATE_ORIGINS`）才能连，元数据和链路本地地址一律拒绝，每个解析出来的地址都查；`sslmode=disable` 只允许连私网。
- Worker 绑定 `env.X` 有 Cloudflare 的 `connectionString`、`host` 等字段，但这里 Worker 没有 TCP 套接字，主机和密码是占位的，`connect()` 直接报错；改用 `env.X.query(sql, params)`，参数照 node-postgres 编码，返回值按类型 OID 解码，每条查询算一次子请求。绑定配置、改已绑定 Worker 的代码或绑定，都要管理员，令牌还要 Hyperdrive Write。面板有管理员才看得到的 Hyperdrive 页和 Worker 编辑器里的绑定字段。
- 没做：查询缓存（`caching` 只存不用，分不清只读语句）、跨查询的事务、COPY、verify-ca、自定义 CA、客户端证书、MySQL。拿不准：没有 SASLprep，非 ASCII 密码可能登不上；连接池里的会话 `SET` 会留着；名字唯一只在单节点上查；`origin_connection_limit` 是每节点的；权限组 id 是自拟的。

### T27

- 新文件 `src/workers/workflows.rs`：Worker 导出继承 `WorkflowEntrypoint` 的类，`step.do` / `step.sleep` / `step.sleepUntil` 用重放实现：每次执行从头跑 `run`，已完成的步骤直接返回存下的结果，第一个没完成的步骤是这次唯一做的事，所以步骤外的代码每次重放都会再跑一遍（文档写了确定性要求）。结果存进新的复制集合 `workflows` / `workflow_instances`（已加进 SNAPSHOT_COLLECTIONS 和 `keep!`，现在 31 个）。
- 重试按 constant / linear / exponential 退避，`NonRetryableError` 不重试；调度器每个 peer 都有，但只在 cron 选中的节点上执行，实例带租约（节点 + 2 分钟到期），丢了租约的结果直接丢弃；同时最多 4 个实例，单次执行沿用 Worker 的 30 秒限制，连续 3 次整次失败实例就报错。
- `transform()` 现在认 `cloudflare:workers` 的 `WorkflowEntrypoint` 和 `cloudflare:workflows` 的 `NonRetryableError`，所有脚本的具名导出都收进 `globalThis.__exports`（`export const a = 1, b = 2` 只导出 a）。
- API 在 `/workflows`（以及 `/accounts/{id}/workflows`），写入只限管理员，只读用户看实例时数据打码，权限组沿用 Workers Scripts；绑定写在 settings 的 `workflow_bindings` 里，wrangler 上传的 workflow 绑定会保留；有工作流用着的 Worker 不能删（409）。面板 Workers 页新增 Workflows 标签页。合并时补了一处：workflow 绑定名和 Hyperdrive 绑定名互相查重。
- 容量：50 个工作流，每个 100 个实例、全部 200 个，256 步，单步结果 32 KiB，单个实例 128 KiB。没做 `waitForEvent` / `sendEvent`、版本、逐次尝试的历史。
- 拿不准：在一个节点上暂停或终止，可能和运行节点同时写入的步骤结果按"新的赢"合并时被覆盖；步骤回调至少执行一次（崩溃或网络分区时可能跑两遍）；步骤超时要等回调结束才判；`put_worker` 和改 settings 时脚本和 workflow 绑定分两次写，绑定被拒时前一半已经保存；wrangler deploy 对 workflow 的确切调用没核对过。

### T28

- 新文件 `src/workers/analytics_engine.rs`：Worker 调 `env.X.writeDataPoint({blobs, doubles, indexes})` 先进内存里的有界队列（5 万个点或 16 MiB），后台大约每秒一批（或攒够 1000 个）写进本节点的 `analytics-engine.sqlite`，一个数据集一张表，列照 Cloudflare（`timestamp`、`index1`、`blob1..20`、`double1..20`、`_sample_interval` 恒为 1）。类型写错抛 TypeError；超长的截断（index 96 字节，blob 合计 16 KiB）；每次调用超过 250 个点、队列满、加速节点上的点丢弃并计数。
- 查询 `POST /accounts/{id}/analytics_engine/sql`（以及 `/analytics_engine/status`，自有），只给管理员或管理员持有的 Account Analytics Read 令牌；每个节点只回答自己的数据并在结果里写节点名，`?node=` 写别的节点回 400。SQL 是 SQLite 方言，不是 ClickHouse。
- 安全：词法检查只放行一条 SELECT / WITH / SHOW TABLES；只读连接加 DEFENSIVE、query_only、ATTACHED 限制为 0 和授权回调（拒 load_extension、fts3_tokenizer、sqlite_master、dbstat）；进度回调 5 秒超时；最多 1 万行、16 MiB；每节点同时最多 2 条查询。
- 保留期和大小上限：每 10 分钟清理过期的点，超过上限从最旧的删到 90%；参数 `--analytics-engine-retention-days`（默认 90）和 `--analytics-engine-max-mb`（默认 1024）。没有新增 store 集合，绑定存在 `WorkerScript.analytics_engine_bindings`，和 var、KV、D1、Hyperdrive、Workflows 绑定互相查重。面板 Workers 页新增 Analytics Engine 标签页，Worker 编辑表单加了绑定字段。
- 拿不准：进程停止时最多丢约 1 秒还在队列里的点；超长截断而不是报错，不确定 Cloudflare 是否抛错；数据集名不收大写；上传元数据里的绑定照旧拒绝，要走 settings；跨节点的汇总要自己逐个节点查。

## 5. 部署（通过 Komari）

本节覆盖第 0 节"不能运行测试"的说法中与上线有关的部分：代码仍然由 CI 编译和测试，你通过 Komari 的远程执行把
**CI 测过的那个二进制**换到节点上。除本节写明的两条命令外，不在节点上执行任何其他命令。

### 5.1 什么可以部署

- 只部署 `master` 上、`ci` 工作流全部作业（check / test、musl 构建、UI、gitleaks）都通过的提交。`duet`、`next` 上的提交不部署。
- `duet` 的内容进 `master` 走 PR：PR 上的 `ci` 就是你的编译器，失败就读日志修，直到全绿。这一步可以等 CI。
  合并要所有者同意。只改文档的提交不触发 `ci`，部署时取最近一个有绿色 `ci` 的提交。
- 每一轮部署前，先向所有者说明要部署哪个提交、哪些节点，得到同意后再开始。一次同意只管这一轮。
- 部署记录、节点地址、Komari 的地址和令牌一律不写进仓库。

### 5.2 发布产物

新增 `.github/workflows/release.yml`（手动触发，把 `ci` 测过的二进制原样发布成 Release，节点才能不带令牌下载），内容见该文件。

### 5.3 节点上的脚本

新增 `scripts/deploy/node-upgrade.sh`（第 1.4 节里 `scripts/deploy/` 的唯一例外；LF 换行），内容见该文件。

### 5.4 一轮部署的步骤

1. 取要部署的提交 `SHA`（完整 40 位）。手动触发 `release` 工作流，得到标签 `build-<SHA 前 12 位>`；
   从 Release 的 `fucf-linux-x86_64.sha256` 里读出二进制的 `SHA256`（64 位十六进制）。
2. 顺序固定，**一次只动一个节点**：`my` → `sgp` → `eu` → `us2` → `us` → `jp` → `au`（`au` 运行面板，永远最后）。
3. 在该节点上用 Komari 远程执行（把三个尖括号换成实际值，整条是一行）：

   ```
   curl -fsSL -o /tmp/node-upgrade.sh https://raw.githubusercontent.com/is-hp-is-mad/fucloudflare/<SHA>/scripts/deploy/node-upgrade.sh && nohup setsid bash /tmp/node-upgrade.sh deploy build-<SHA前12位> <SHA256> > /tmp/node-upgrade.log 2>&1 < /dev/null &
   ```

   升级在后台进行，不受远程执行超时影响。约 90 秒后在同一节点执行 `cat /tmp/node-upgrade.log`：
   最后两行必须是 `OK running <SHA256 前 12 位>` 和 `exit 0`。还没有 `exit` 行就再等。
4. 出现 `!!!!` 或 `exit` 不是 0：**立即停止，不要继续下一个节点，也不要重试**，把日志原样交给所有者。
   脚本在不健康时已经自己换回了之前的版本。
5. 每个节点成功后，在 `au` 上执行 `bash /tmp/node-upgrade.sh status`（`au` 上没有脚本时先用第 3 步的 `curl` 部分下载）：
   所有节点应为 `online` 和 `in sync`。升级后一分钟内配置版本会变动几次，出现 `DIFFERENT` 时隔 60 秒再看一次，
   连续两次都是才算有问题。确认无误再做下一个节点。
6. 全部完成后向所有者报告：部署的提交、每个节点的结果。

### 5.5 回滚

脚本失败时自动回滚。事后需要人工回滚某个节点（要所有者同意）：

```
install -m 0755 /usr/local/bin/fucf.prev /usr/local/bin/fucf && systemctl restart fucf
```

`fucf.prev` 只保留上一次升级之前的那个版本。

### 5.6 禁止

- 不修改 `/etc/fucf/fucf.env`、systemd 单元，不运行 `install-node.sh` 和 `fleet.sh`（它们会重写节点配置）。
- 不动节点上的其他服务（haproxy、hysteria、xray、sing-box、caddy），不安装软件，不重启机器。
- 不输出 `/etc/fucf/fucf.env` 的内容，不在命令里写令牌。
- 不同时升级两个节点，不跳过第 5 步的检查。
