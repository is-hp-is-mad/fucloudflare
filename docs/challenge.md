# 浏览器怎么知道要做人机验证

fucf 的人机验证（防火墙规则的 `js_challenge` / `managed_challenge`、安全级别、自动质询可疑请求）
只给能显示验证的请求出验证。这里写的是浏览器的各种请求怎么得知“要验证了”，以及站点自己的前端怎么接。

## 谁会被要求验证

| 请求 | 被拦下时得到什么 |
|------|------------------|
| 打开网页（`Sec-Fetch-Mode: navigate`，或没有 Fetch Metadata 但 `Accept` 要 HTML） | 403 验证页，通过后自动重新加载这一页 |
| 网页里的 `fetch` / XHR（有 `Sec-Fetch-Mode`、`X-Requested-With`，或 UA、`Accept-Language`、TLS 指纹三样都像同一个浏览器） | 403 JSON，见下面的“统一信号” |
| WebSocket 握手 | 握手被拒（浏览器只看到连接关闭）。页面里的 fcf 脚本会去问一次，见“WebSocket” |
| 不像浏览器的客户端（探针、RPC、API 客户端、curl） | 自动质询可疑请求永远不给它们出验证：露馅的（无头浏览器、TLS 指纹和 UA 不符、分数低于门槛）直接 403 拒绝，其余放行；在 User-Agent 里老实报上名字的，分数只在严格档算。抓取限制（`scrape_limit`）对它们也不出验证：读页面太多时回 `429`，接口、WebSocket 和 POST 照常。防火墙规则写了验证的，照规则给 JSON |

判断“像不像浏览器”不只看 `Sec-Fetch-*`：这些头好抄，但抄了也只换来一次验证，换不来放行。
没有 Fetch Metadata 时，要 UA 是浏览器、带 `Accept-Language`、且 TLS 握手（JA4）正是 UA 自称的那个内核，才当它是浏览器。

## 统一信号

非页面请求被要求验证时：

```
HTTP/1.1 403 Forbidden
content-type: application/json
fcf-mitigated: challenge
fcf-challenge: /cdn-cgi/challenge-platform/v

{
  "success": false,
  "errors": [{ "code": 1020, "message": "a human check is needed: ..." }],
  "challenge": { "t": "<票据>", "s": "/cdn-cgi/challenge-platform/s/<票据>", "k": "<登记名>", "c": false, "w": 10000, "o": "<规则 ID>" },
  "page": "/cdn-cgi/challenge-platform/page?to=%2Fapi%2Flogin",
  "ray": "<Ray ID>"
}
```

- 判断标准只有一条：响应头 `fcf-mitigated: challenge`（验证页本身也带它）。不发任何 `cf-` 开头的头。
- `challenge` 是给 fcf 脚本做验证用的（`c: true` 表示要点一下，`w` 是等脚本和回答的毫秒数，`o` 只在每次都要验证的规则拦下时才有，是那条规则的 ID）。
- `page` 是同站的独立验证页，通过后回到 `to` 指的路径（只接受本站路径，`//别的站` 一律回到 `/`）。
  没装 fcf 脚本的前端，看到 `fcf-mitigated: challenge` 时 `location.href = j.page` 就行。
- 通过后得到 `fucf_clearance` Cookie（HttpOnly，只对当前主机名，30 分钟）。点过的通行还在时，页面里的脚本悄悄再过一次后台验证，得到的是另一个 `fucf_clearance_js`，只够 JS 质询用，不顶掉点过的。每次都要验证的规则另发一次性 Cookie，只管下一次请求。通行认地址，见“一张通行两个地址”。

## 每张票据一份脚本

验证的逻辑不在 fcf.js 里，而在 `challenge.s` 这份脚本里：边缘按票据现做，每次请求都重新混淆一遍。

- 每张票据的题不一样：排版题（盒模型、flex、grid、calc、绝对定位，要真的排版才算得出）、选择器题、`encodeURIComponent`、一串整数运算，都写成代码而不是数据下发；
- 回答的格式也每张票据不一样：字段名、要带的暗号、加密用的混合函数、请求体的形状、回答的路径（`/cdn-cgi/challenge-platform/v/…`）都是票据自己的；报告用各题答案折出来的密钥加密，答错一道，边缘就读不出来（`bad_answer`，票据作废并记一次失败）；
- 收集信息、做题、工作量证明、回答这几步的先后也不同，有的票据（中等 30%、高 60%、受攻击时每张）答对后还会再下发第二份脚本，之前点过的那一下会带过去；
- 每次拉取脚本，变量名、字符串表的编码方式、函数顺序和掺进去的假函数都换一遍，同一张票据拉两次读起来也不一样；
- 票据只给发给的那个浏览器（IP 和 UA 都对得上），只能回答一次，过期就没了。做到一半浏览器从 IPv6 换到 IPv4（或反过来）照样能回答，同一种 IP 里换了地址不行。

所以只抓协议、按格式拼请求过不去：没有跑过这张票据的脚本，就拿不出它要的回答。代码是开源的，用真浏览器去跑脚本的自动化依然要过浏览器信号、点击和 TLS 指纹这几关，这部分和以前一样。

旧版页面用的 `/cdn-cgi/challenge-platform/verify` 会回 `stale`，刷新页面就会拿到新的。

### 超时跟着负载走

票据的有效期和浏览器等待的时间不是写死的：边缘看自己的负载（每个 CPU 的一分钟负载）和最近访客握手的往返时间，节点忙或者网络慢时放宽，最多放宽到 5 倍。自动验证的票据基础 3 分钟、要点击的 5 分钟，最长 20 分钟；浏览器基础等 10 秒。

## 一张通行两个地址

双栈网络里，浏览器打开网页常走 HTTP/3 的 IPv4，开 WebSocket 却走 TCP 的 IPv6，还可能落到另一台节点。所以每张通行有两个位置，IPv4 和 IPv6 各一个（`src/edge/passes.rs`）：

- 通过验证时用的地址填进自己那个位置，另一个先空着；第一个从另一种 IP 带着这张通行来的地址填进去，之后两个都不再变。同一种 IP 里换了地址、换了浏览器（UA），都要重新验证。
- 位置记在发证的那台节点的内存里，Cookie 里只有它名字的一段校验码，看不出是哪台、什么地址。请求到了别的节点，那台会去问发证的节点（走节点之间认身份的 TLS，签了名，最多等 2 秒）。普通通行问到了就记住，不再问；发证节点不认识的，10 秒内不再问。
- 每次都要验证的规则发的一次性通行，用掉也由发证节点记：别的节点收到都要先问，所以整个机群里只能用一次。网页自己的 `fetch` 多半还走通过验证的那条连接，到的就是发证节点，不用等。
- 发证节点问不到（断线、刚重启、太慢、还是旧版本）时，另一种 IP 不放行；原来那个地址照旧放行（一次性的每台节点各认一次）。
- WebSocket 在另一种 IP 上被拒，网页却从原来的地址去问，光看地址是没问题的。所以脚本在连接被拒之后问 `check` 会带上 `&r=1`，边缘再向发证节点确认：第二个位置被别人占了，或者那台已经不记得这张通行，就出一次新的验证。
- 普通通行的第二个位置放在旁边的 `fucf_clearance_pair` 里，原来的 `fucf_clearance` 没变，旧版本节点照样认得。

## fcf 脚本

区域开着 `challenge_script`（默认开）且可能出验证时，HTML 页面会自动插入 `/cdn-cgi/challenge-platform/fcf.js`，它会：

- 空闲时在后台悄悄通过 JS 验证（不弹框），大部分请求根本碰不到验证；
- 后台验证拿到的通行不够用时（要点一下的、每次都要验证的规则），等它做完再单独做一次该做的，不会当成已经通过；
- 接住被要求验证的同站 `fetch`：弹出验证框（需要点击时），通过后自动重发，页面代码无感；
- XHR 不能重发：就地验证，通过后触发 `fcf:passed` 事件，下一次请求就能过；
- WebSocket：见下一节。

也可以在自己的页面里手动引入：`<script src="/cdn-cgi/challenge-platform/fcf.js?v=5" async></script>`。

脚本提供：

```js
// 发请求或开 WebSocket 之前先问一次；要验证就当场做完，返回能不能走
const ok = await fcf.ready("/api/rpc2");          // ws:// / wss:// 开头的地址按 WebSocket 问
const ok2 = await fcf.ready("/api/x", { ws: false });

// 自己拿到了 403 JSON（比如用的不是 fetch 的库），交给脚本做验证
const res = await fetch("/api/x");
if (res.headers.get("fcf-mitigated") === "challenge") await fcf.solve(await res.json());

// 任何一次验证通过后
addEventListener("fcf:passed", () => reconnect());
```

## WebSocket

握手被拒时浏览器不给页面看响应，所以：

1. fcf 脚本包了一层 `window.WebSocket`：一个连接还没打开就关了，脚本去问
   `GET /cdn-cgi/challenge-platform/check?u=<路径>&r=1`：这个访客、这个路径的 WebSocket 会不会被拦（`r=1` 表示刚被拒过一次）。
2. 要验证就弹框做完，然后发 `fcf:passed` 事件，页面重连一次就过（大多数前端本来就有断线重连）。
3. 想一次都不失败，开连接前 `await fcf.ready("wss://本站/路径")`。每次都要验证的规则，手上还有没用过的通行时直接返回可以走，不会再弹一次。

`check` 用的是这一页的 Cookie、TLS、IP 和 UA，模拟浏览器会发的握手去过一遍防火墙规则、安全级别、AI 爬虫和自动质询可疑请求，
不记事件、不消耗一次性通行，也不看限速和托管规则。回答：

- `200 {"ok":true}`：不会被拦；
- `403` 加上面那份统一信号：会被要求验证，`challenge` 拿去做；
- `403 {"ok":false,"blocked":true}`：会被直接拦，验证也没用。

被“自动质询可疑请求”拦的 WebSocket，`check` 回答的是验证而不是拦截：页面能做验证，通过后同一个连接就放行了。
不在页面里的客户端（探针 agent 等）不会去问；老实在 User-Agent 里报上名字的（很多 WebSocket 库不带 User-Agent，没有 `Origin` 的握手也算），“自动质询可疑请求”的宽松、中等两档和安全级别也不拦它
（受攻击模式、严格档和你自己写的规则除外）。

`check` 只问同一个主机名上的路径。WebSocket 在另一个子域名上时，通行 Cookie 带不过去，
请把页面和 WebSocket 放在同一个主机名下，或者在那个主机名的页面上做验证。
