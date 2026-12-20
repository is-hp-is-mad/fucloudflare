# fucf webhook：带密钥调用就发一封提醒邮件

一个 Worker，只有两样东西：

- `POST /send`：调用接口。带上密钥发一个请求，Worker 就给管理页里设好的收件人发一封纯文本邮件
- `/admin`：管理页和它的接口，放在 fucf Access 后面。在这里设收件人、发件人名称，建和停用密钥，发测试邮件，看最近的调用

其他路径一律 404。

- `src/worker.js` 是 Worker 本身，`src/admin.html`、`src/admin.css`、`src/admin.js` 是管理页
- `worker.js` 是把它们合成的一个文件，上传的就是它（`node workers/webhook/build.mjs`，CI 会检查它是不是最新的）

## 调用

```sh
curl -X POST https://hook.example.com/send \
  -H "Authorization: Bearer whk_xxxxxxxxxx_..." \
  -H "Content-Type: application/json" \
  -d '{"title": "备份完成", "body": "今天的备份已经做完"}'
```

- 密钥放在 `Authorization: Bearer 密钥` 里，也可以用请求头 `X-Webhook-Key: 密钥`。不接受放在网址里的密钥（网址会进日志）
- 请求体可以是 JSON：`title`（或 `subject`）是标题，`body`（或 `text`、`message`、`content`）是正文。也可以直接是一段文字（`curl -d '磁盘快满了'`），这时标题取 `?title=`，没有就取正文第一行
- 请求体最多 64 KiB，标题最多 200 字，正文最多 32768 字
- 成功：`200 {"ok": true, "id": "<Message-ID>", "recipients": 2, "remaining": 29, "build": "<版本>"}`，`remaining` 是这个密钥本小时还能发几封，`build` 见“核对版本”

| 状态 | `error` | 含义 |
| --- | --- | --- |
| 401 | `unauthorized` | 没有密钥、密钥不对或已停用，回答完全一样 |
| 400 | `bad_json` / `empty` | 请求体不是 JSON 对象；标题和正文都是空的 |
| 400 | `recipient_not_allowed` | 请求里带了 `to`，但这个密钥不允许指定，或指定了它收件人之外的地址 |
| 413 | `too_large` | 请求体超过 64 KiB |
| 429 | `rate_limited` | 超过上限。`scope` 是 `key`（这个密钥的每小时上限）或 `all`（全部密钥合计），`Retry-After` 是还要等的秒数 |
| 502 | `send_failed` | 邮件没发出去，或者多个收件人里有一个被对方拒收（其余的可能已经送达）。原因只记在管理页的日志里，不回给调用方 |
| 503 | `not_configured` / `try_later` | 还没有收件人、发件地址或发信绑定；D1 暂时写不了 |

## 收件人只在管理页里定

调用方不能让邮件发到任意地址。收件人是管理页里的列表（最多 10 个）；一个密钥可以只发给其中几个；只有勾了“允许调用方指定”的密钥，才能在请求里用 `to` 从它自己的收件人里挑，挑别的地址是 400。

调用方写的内容不会被当成邮件头或 HTML：标题去掉换行后编码成一行，正文用 base64 放进 `multipart/alternative` 邮件的两个部分，一份纯文本，一份转义过的简单 HTML（没有图片和外部资源），信尾写明是哪个主机、什么时间、哪个密钥发的，以及在哪里管理。只有一两行纯文本的信，Gmail 对新域名更容易判成垃圾信。

## 密钥

- 256 位随机数，形如 `whk_<标识>_<随机部分>`，只在创建时显示一次。数据库里只存它的 SHA-256，比较时不会因为差在第几位而快慢不同
- 每个密钥有自己的每小时上限（默认 30）。计数在 D1 的主节点上用一条语句完成，同时到达的调用也不会多发
- 全部密钥合计每小时还有一个上限（默认 100，按日志估算），防止密钥一多把发信额度用光
- 没有有效密钥的请求不写任何存储。超限的密钥每小时只在日志里记一行
- 可以停用、修改、删除；日志保留最近 300 次调用（时间、密钥名、结果、标题前 80 字、来源地址），失败原因里的邮箱和 IP 会打码

## 管理页怎么保护

1. 在面板里给这个域名的 `/admin` 路径建一个 Access 应用（只保护 `/admin`，`/send` 仍然只凭密钥调用）
2. Worker 自己不只看路径。边缘会删掉访客自带的所有 `Cf-Access-*` 请求头，只有通过 Access 的请求才带上 `Cf-Access-Jwt-Assertion`（登录凭证）。Worker 对每个 `/admin` 请求都要求这个凭证，并且重新检查：签名（ES256，用变量 `ACCESS_JWKS` 里的公钥）、域名、有效期；设了 `ACCESS_AUD` 就还要求凭证属于那个 Access 应用；设了 `ADMIN_EMAILS` 就只放行名单里的邮箱
3. 所以 Access 应用被删掉、停用或路径配错时，管理页自己会关上（401），不会裸露
4. 改动类请求还要过三关：`Origin` 必须是本站、`X-CSRF-Token` 必须是这次登录对应的值（由登录凭证算出，别的网站拿不到）、请求体必须是 JSON

`ACCESS_JWKS` 要手工填，是因为 Worker 里的 `fetch` 到不了边缘自己的 `/cdn-cgi/access/certs`。在面板里轮换 Access 签名密钥后，要把这个变量更新成新的公钥，否则管理页会提示“签名密钥换过了”并保持关闭（调用接口不受影响）。

## 部署

用面板或 API（`$BASE`、`$TOKEN` 见 docs/api.md）：

1. 建一个 D1 数据库：`POST /d1/database {"name": "webhook"}`
2. 上传：`curl -X PUT $BASE/workers/scripts/webhook -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/javascript" --data-binary @workers/webhook/worker.js`
3. 给域名加一条代理记录，加路由 `hook.example.com/*` 指向这个 Worker（或用 Worker 自定义域名）
4. 建 Access 应用：`POST /zones/{zone}/access/apps`
   ```json
   { "name": "webhook 管理页", "domain": "hook.example.com", "paths": ["/admin"], "decision": "allow",
     "include": { "emails": ["you@example.com"] } }
   ```
   记下回答里的 `id`
5. 取公钥：`curl https://hook.example.com/cdn-cgi/access/certs`
6. 设置（`PATCH /workers/scripts/webhook/settings`）：
   ```json
   {
     "d1_bindings": { "HOOK_DB": "<d1 id>" },
     "send_email_bindings": { "SEND_EMAIL": { "allowed_sender_addresses": ["alerts@example.com"] } },
     "vars": {
       "FROM": "alerts@example.com",
       "ACCESS_JWKS": "<第 5 步得到的整段 JSON>",
       "ACCESS_AUD": "<第 4 步的应用 id>",
       "ADMIN_EMAILS": "you@example.com"
     }
   }
   ```
   `ACCESS_AUD` 和 `ADMIN_EMAILS` 可以不设，设了更严。发信绑定换名字时用变量 `SEND_BINDING` 指出
7. 打开 `https://hook.example.com/admin`，登录后填收件人，建密钥，点“发送测试邮件”

发件地址 `FROM` 所在的域名要在 fucf 里有 DKIM 密钥。管理员的 Worker 可以发给任意地址；普通用户的 Worker 只能发给该用户已验证的目标地址。表是第一次打开管理页时建的。

## 核对版本

Worker 会对自己的源码文本（运行时原样保留的那一份）算 SHA-256，显示在管理页底部的“版本”和调用成功时回答里的 `build`。`node workers/webhook/build.mjs --id` 打印的是仓库里这一版应有的值。两者相同，说明线上跑的和仓库里的 `worker.js` 一字不差；不同，说明上传时内容被改动过（比如粘贴时丢了字符）。

## 测试

```sh
node --test workers/webhook/worker.test.mjs               # 鉴权、收件人、限流、防注入、Access 校验、CSRF
node --test scripts/ui/webhook-admin.test.mjs             # 管理页（需要 jsdom，CI 里会装）
python3 workers/webhook/local_test.py target/release/fucf # 在真实的 fucf 上从头到尾跑一遍：Access 登录、建密钥、调用、收信
```
