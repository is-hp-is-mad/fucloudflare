# fucf API

The management API speaks Cloudflare's v4 dialect: same paths where Cloudflare has them, the same
envelope (`{"success", "errors", "messages", "result", "result_info"}`), the same field names. Tools
written for Cloudflare (certbot-dns-cloudflare, acme.sh `dns_cf`, lego, Terraform, DDNS scripts) work
once they are pointed at your panel instead of `api.cloudflare.com`.

Throughout this page, `panel.example.com` stands for your panel's host name and `example.com` for one
of your zones.

```
BASE=https://panel.example.com/client/v4
```

A path with a trailing slash is the same path without it (`GET $BASE/zones/?name=example.com` lists zones
like `GET $BASE/zones?name=example.com`), for every method, and is checked as that path: who may see a zone
does not depend on the slash. The one exception is Workers KV, where a key is part of the path
(`.../values/{key}`) and may itself end in `/`.

## For agents

What a program, or an AI agent, needs to use this API without a person reading along:

- Base URL: `https://panel.example.com/client/v4` (on a node itself, `http://127.0.0.1:8787/client/v4`).
  Bodies and answers are JSON (`Content-Type: application/json`) unless a route says otherwise
  (a Worker's source, a KV value, a BIND zone file).
- Authentication: `Authorization: Bearer <API token>`. Give an agent a token of its own with only the
  permission groups it needs (see [API tokens](#api-tokens)); it can never do more than its owner's
  panel role either. The Global API Key headers and panel sessions work too.
- Envelope: every answer is `{"success": true|false, "errors": [{"code", "message"}], "messages": [...],
  "result": ...}`. `success` and the HTTP status agree.
- Pagination: lists take `page` (from 1) and `per_page` (1 to 5000) and answer
  `"result_info": {"page", "per_page", "count", "total_count", "total_pages"}`. The KV key list and the
  request log page with a `cursor` instead (their sections say how).
- What each route needs: `GET /api_catalogue` (below) gives, for every route, the token permission
  group, the lowest panel role and the section of this document that describes it. The tests of the
  server check that the catalogue, the router and this document name the same routes.
- Idempotency: `GET` only reads. `PUT`, `PATCH` and `DELETE` can be repeated with the same outcome (a
  second `DELETE` answers 404). A `POST` that creates makes one more object each time it is sent: after
  a timeout, list before you send it again. There is no `Idempotency-Key` header. `POST`s that are
  actions (`purge_cache`, a D1 query, an Analytics Engine query) do what they say each time.
- Changes reach every node through replication within seconds. An accelerate node answers every write
  with 409 (code 1003): make changes on a peer.

Errors (HTTP status, `errors[].code`):

| Status | Code | Means |
| --- | --- | --- |
| 400 | 1004 | the body or a parameter does not check out; the message names the field |
| 401 | 10000 | no credentials, or not valid ones |
| 403 | 9109 | the API token's policies do not allow this route (or this zone) |
| 403 | 2010 | the panel role does not allow it (viewers only read; some things are the administrators') |
| 403 | 2016 | the user must change their password first |
| 404 | 1001 | no such zone, or not one you may see |
| 404 | 1002, 81044 | no such object, no such DNS record |
| 404 | 7000, 7003 | no such route; an account id that is not this panel's |
| 409 | 1003 | this node is read-only (accelerate) |
| 409 | 81057 | a conflict, such as a name already taken |
| 413 | | the body is too large for the route |
| 429 | 2002 | too many attempts: wait a minute |
| 500 | 1000 | the change could not be saved |

A panel session token (`fucf_s_…`) that is not taken is answered 401, code 10000, with two
headers: `fucf-session` says why (`unknown`: this node holds no such session, never had it or it
was signed out; `no_accounts`: the node holds no accounts, an accelerate node; `expired`; `idle`:
unused for a week; `user`: its user is gone or disabled) and `fucf-session-node` names the node
that answered. Other 401s (code 2001, 2003, 2004: a wrong password or code, a challenge that ran
out) are about the request they answer, not the session; the panel signs out only on code 10000,
after asking `/account` once more.

```
GET    /api_catalogue                     every route: method, path, permission, summary and section; ?method=, ?search=
                                          (words found in the path, summary or section), page, per_page; any valid token
POST   /mcp                               the MCP endpoint (below); an agent's grant only, each tool call checked as itself
GET    /mcp  DELETE                       405 (Allow: POST): no event stream, no sessions
POST   /mcp/register                      an MCP client registers (no credentials)
GET    /mcp/authorize                     the page where the owner signs in again and allows the agent
POST   /mcp/authorize/approve             allow or turn away, with a panel session at most ten minutes old
POST   /mcp/token                         the code and its verifier for the agent's grant (no credentials)
```

```sh
curl -s "$BASE/api_catalogue?search=dns+records&method=POST" -H "Authorization: Bearer $TOKEN"
# {"success":true,"result":[{"method":"POST","path":"/client/v4/zones/{zone_id}/dns_records",
#   "summary":"Create a DNS record",
#   "permission":{"credentials":"token","token":"DNS Write","role":"editor","scope":"com.cloudflare.api.account.zone"},
#   "section":"Zones and DNS records","doc":"fucf://docs/api.md#zones-and-dns-records"}, ...],"result_info":{...}}
```

`permission.credentials` is `token` (tokens, keys and sessions), `session` (a panel session only:
`token` is then `null`) or `none` (signing in). `role` is the lowest panel role that may make the
request, `scope` the kind of resource a token's policy has to name. `doc` is the section of this
document, as the MCP resource names it (the part after `#` is the heading's anchor here).

### MCP

`POST /client/v4/mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server built into
every node: the Streamable HTTP transport, protocol version `2025-06-18` (`2025-03-26` is agreed to
when a client asks for it), answering each POST with one JSON body (no event stream).

It takes only an agent's grant, which the agent's owner gives by signing in to the panel again,
whatever session they already have, two-step verification included. A panel session, an API token,
the Global API Key and the fleet token are all answered `401` with `WWW-Authenticate: Bearer
resource_metadata="<base>/.well-known/oauth-protected-resource/client/v4/mcp"`, which MCP clients
follow (OAuth 2.1 with PKCE, as the MCP authorization spec has it):

```
GET  /.well-known/oauth-protected-resource[/client/v4/mcp]     resource, authorization_servers
GET  /.well-known/oauth-authorization-server[/client/v4/mcp]   the endpoints below; S256 only, no client secret
POST /mcp/register             {"client_name", "redirect_uris": [...]}  (RFC 7591; 201, the client_id)
GET  /mcp/authorize            ?response_type=code&client_id&redirect_uri&code_challenge&code_challenge_method=S256&state
POST /mcp/authorize/approve    {the same, "decision": "allow" | "deny"}  with a panel session
POST /mcp/token                grant_type=authorization_code&code&code_verifier&client_id&redirect_uri
```

- `<base>` is `https://` and the panel's host (`--panel-host`), else the host asked for (`http://` only
  for `localhost` and `127.0.0.1`).
- Registration keeps nothing: the `client_id` is the registration itself, sealed with the fleet's own
  key, so every node knows it. `redirect_uris` are `https://` addresses, or `http://` to `localhost`,
  `127.0.0.1` or `[::1]` (any port there, RFC 8252), one to five, no user part or fragment.
- `/mcp/authorize` is a page of the node's own: it checks the client and the redirect first (an error
  there is shown on the page, nothing goes back), names the agent and where it goes back to, and has
  the owner sign in again: password and the second step, a passkey, or single sign-on (with
  `prompt=login&max_age=0`, back to the page). Then it asks to allow the agent. The page cannot be
  framed and runs no inline script.
- Allowing takes a panel session opened in the last ten minutes (an API token, an agent's grant or an
  older session gets 403); the page signs that session out again and sends the browser back with
  `code` and `state` (or `error=access_denied`). The code lasts two minutes and is good for one try,
  for that client, that `redirect_uri` and that verifier.
- `/mcp/token` answers `{"access_token", "token_type": "Bearer", "expires_in"}`: the grant, an API
  token of the owner's named `Agent: <client name>`, good for 90 days. It is shown with the other API
  tokens; there it may be renamed, paused, narrowed with policies (then it does no more than those) or
  deleted, but not rolled or made to last longer. When it runs out, the agent asks again the same way.
  There is no refresh token.
- The grant is taken by the MCP endpoint and by the API requests its tool calls make (and
  `/user/tokens/verify`), never by the API directly. Through tools it does what its owner may, except
  their sign-in and credentials (`/account/*`, `/user/tokens`), the panel's users, `/oauth`,
  `/backup`, replication, and of `/auth_service` only `/auth_service/clients`.

- Methods: `initialize`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/read`
  (and `resources/templates/list`, empty). Notifications (`notifications/initialized`, ...) and
  responses are answered `202` with no body. Batches (2025-03-26) of up to 32 messages are taken.
- `Mcp-Session-Id` is neither given nor needed: every request stands alone. An
  `MCP-Protocol-Version` header naming a version not spoken is a 400.
- A body that is not JSON is a 400 with JSON-RPC error `-32700`; a message that is not JSON-RPC 2.0
  (no `"jsonrpc": "2.0"`, an `id` that is not a string or an integer, no method) a 400 with
  `-32600`; an unknown method `-32601`; an unknown tool or malformed params `-32602`; an unknown
  resource `-32002`. A message is at most 4 MiB (413).
- `Origin`: a request a browser sends must come from the panel's own host (`--panel-host`) or from
  the node itself (`localhost`, `127.0.0.1`, `[::1]`); any other is refused with 403, so a page whose
  name was pointed at a node (DNS rebinding) cannot use it. Programs send no `Origin`.

A tool call is one API request, made through the API's own router with the caller's credentials: the
grant's policies, if any, the owner's panel role, who owns the zone and every check of the body apply
exactly as to a request from outside, and nothing can be done through MCP that the owner cannot do
directly.
The answer becomes a tool result of two text parts: a one-line summary (status, how many items, which
page of how many) and the API's `result` as JSON (text as it is, such as a Worker's source; base64
for bytes that are not UTF-8). A refusal or failure is a result with `"isError": true`, carrying the
HTTP status and the API's `errors` (codes as above), not a JSON-RPC error. Results longer than 48 KiB
are cut, and the summary says so and how to ask for less. Arguments that do not fit the tool's schema
come back the same way, so the agent can correct them.

| Tool | Request | Hints |
| --- | --- | --- |
| `fucf_zones_list` | `GET /zones` (name, status, page, per_page) | read-only |
| `fucf_zone_get` | `GET /zones/{zone_id}` | read-only |
| `fucf_zone_activation_check` | `PUT /zones/{zone_id}/activation_check` | idempotent |
| `fucf_dns_records_list` | `GET /zones/{zone_id}/dns_records` (type, name, content, proxied, search, params, page, per_page) | read-only |
| `fucf_dns_record_create` | `POST /zones/{zone_id}/dns_records` (record) | |
| `fucf_dns_record_update` | `PATCH /zones/{zone_id}/dns_records/{record_id}` (changes) | destructive, idempotent |
| `fucf_dns_record_delete` | `DELETE /zones/{zone_id}/dns_records/{record_id}` | destructive, idempotent |
| `fucf_cache_purge` | `POST /zones/{zone_id}/purge_cache` | destructive, idempotent |
| `fucf_cache_prefetch` | `POST /zones/{zone_id}/cache/prefetch` (files, nodes) | |
| `fucf_cache_analysis` | `GET /zones/{zone_id}/cache/analysis` (fleet) | read-only |
| `fucf_zone_settings_get` | `GET /zones/{zone_id}/settings` | read-only |
| `fucf_zone_setting_patch` | `PATCH /zones/{zone_id}/settings/{name}` (value) | destructive, idempotent |
| `fucf_waf_score` | `POST /zones/{zone_id}/firewall/waf/score` (url, method, headers, body, waf_sensitivity, waf_relax_authenticated, waf_exceptions) | idempotent |
| `fucf_firewall_rules_list` | `GET /zones/{zone_id}/firewall/rules` | read-only |
| `fucf_firewall_rule_create` | `POST /zones/{zone_id}/firewall/rules` (rule) | |
| `fucf_firewall_rule_update` | `PATCH /zones/{zone_id}/firewall/rules/{item_id}` (changes) | destructive, idempotent |
| `fucf_firewall_rule_delete` | `DELETE /zones/{zone_id}/firewall/rules/{item_id}` | destructive, idempotent |
| `fucf_rulesets_list` | `GET /zones/{zone_id}/rulesets` | read-only |
| `fucf_ruleset_get` | `GET /zones/{zone_id}/rulesets/phases/{phase}/entrypoint` | read-only |
| `fucf_ruleset_put` | `PUT /zones/{zone_id}/rulesets/phases/{phase}/entrypoint` (rules) | destructive, idempotent |
| `fucf_workers_list` | `GET /workers/scripts` | read-only |
| `fucf_workers_limits` | `GET /workers/limits` | read-only |
| `fucf_workers_limits_update` | `PATCH /workers/limits` | changes (administrators) |
| `fucf_worker_get` | `GET /workers/scripts/{name}` | read-only |
| `fucf_worker_upload` | `PUT /workers/scripts/{name}` (script: the JavaScript source) | destructive, idempotent |
| `fucf_worker_routes_list` | `GET /zones/{zone_id}/workers/routes` | read-only |
| `fucf_worker_route_create` | `POST /zones/{zone_id}/workers/routes` (pattern, script) | |
| `fucf_worker_route_delete` | `DELETE /zones/{zone_id}/workers/routes/{item_id}` | destructive, idempotent |
| `fucf_worker_domains_list` | `GET /workers/domains` | read-only |
| `fucf_worker_domain_attach` | `PUT /workers/domains` (hostname, service, zone_id, override_existing_dns_record) | destructive, idempotent |
| `fucf_worker_domain_detach` | `DELETE /workers/domains/{domain_id}` | destructive, idempotent |
| `fucf_kv_keys_list` | `GET /kv/namespaces/{ns_id}/keys` (prefix, limit, cursor) | read-only |
| `fucf_kv_get` | `GET /kv/namespaces/{ns_id}/values/{key}` | read-only |
| `fucf_kv_put` | `PUT /kv/namespaces/{ns_id}/values/{key}` (value, expiration_ttl, expiration, metadata) | destructive, idempotent |
| `fucf_kv_delete` | `DELETE /kv/namespaces/{ns_id}/values/{key}` | destructive, idempotent |
| `fucf_d1_query` | `POST /d1/database/{db_id}/query` (sql, params) | destructive |
| `fucf_analytics_summary` | `GET /analytics` (since) | read-only |
| `fucf_zone_analytics` | `GET /zones/{zone_id}/analytics` (since, step) | read-only |
| `fucf_fleet_status` | `GET /fleet` | read-only |
| `fucf_system_info` | `GET /system` | read-only |
| `fucf_tunnels_list` | `GET /cfd_tunnel` | read-only |
| `fucf_email_addresses_list` | `GET /email/routing/addresses` | read-only |
| `fucf_email_address_add` | `POST /email/routing/addresses` (email) | sends the address a mail |
| `fucf_tunnel_create` | `POST /cfd_tunnel` (tunnel) | |
| `fucf_certificates_list` | `GET /zones/{zone_id}/ssl/certificate_packs` | read-only |
| `fucf_request_logs` | `GET /zones/{zone_id}/logs/requests` (since, limit, status, host, path, ip) | read-only |
| `fucf_vuln_patches_list` | `GET /vuln_patches/rules` (search, cve, kev, action, hits, page, per_page) | read-only |
| `fucf_vuln_patch_override` | `PATCH /vuln_patches/rules/{rule_id}` (changes) | destructive, idempotent |
| `fucf_auth_clients_list` | `GET /auth_service/clients` | read-only |
| `fucf_auth_client_update` | `PATCH /auth_service/clients/{client_id}` (changes) | destructive, idempotent |
| `fucf_auth_client_policy_update` | `PATCH /auth_service/clients/{client_id}/policy` (changes) | destructive, idempotent |
| `fucf_api_catalogue` | `GET /api_catalogue` (search, method, page, per_page) | read-only |
| `fucf_api_request` | any route: method, path (starting with `/client/v4/`), query, body | destructive |

`fucf_api_request` takes a path below `/client/v4/` only (the account-level form
`/client/v4/accounts/{account_id}/...` included), with no `.` or `..` segment, empty segment, query
or fragment in it, encoded or not, and never the MCP endpoint itself. Each tool's description names
the route, the permission it needs and its section here. Path arguments (ids, a KV key) are encoded
as one path segment each.

Resources: `fucf://docs/api.md` (this document, `text/markdown`) and `fucf://api/catalogue.json` (what
`GET /api_catalogue` answers, every route, as one JSON array).

```sh
curl -s -X POST $BASE/mcp -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fucf_dns_records_list","arguments":{"zone_id":"<zone id>","type":"A"}}}'
# {"jsonrpc":"2.0","id":1,"result":{"content":[
#   {"type":"text","text":"GET /client/v4/zones/<zone id>/dns_records: HTTP 200, 2 item(s); page 1 of 1, 2 in all"},
#   {"type":"text","text":"[{\"id\":\"…\",\"type\":\"A\",\"name\":\"www.example.com\",\"content\":\"192.0.2.10\",…}]"}],"isError":false}}
```

For clients that only start a process and speak MCP over stdio, `fucf mcp --url
https://panel.example.com/client/v4/mcp` bridges: it reads JSON-RPC lines from stdin, POSTs each to
the endpoint with the grant, and writes the answers to stdout, one per line. Run it once with
`--login` to get the grant: it prints the authorize page's address, takes the browser back on
`127.0.0.1` and keeps the grant in `$XDG_CONFIG_HOME/fucf/mcp-grant` (else `~/.config/fucf/mcp-grant`,
readable only by its owner); `FUCF_MCP_TOKEN`, when set, is used instead. It refuses `http://` except to the node itself, so the token does not cross the
network in clear text. An HTTP error that is not JSON-RPC (a 401 of the API, say) becomes a JSON-RPC
error (`-32000`) for that request.

## Authentication

| How | Header | For |
| --- | --- | --- |
| API token | `Authorization: Bearer <token>` | Tools. Scoped by policies, see below. |
| Global API Key | `X-Auth-Email: you@example.com` + `X-Auth-Key: <key>` | Old tools. Everything its owner may do, except `/account/*`. |
| Panel session | `Authorization: Bearer fucf_s_...` | The panel itself. |
| Fleet token | `Authorization: Bearer <FUCF_API_TOKEN>` | The fleet's own tooling (node-local, `127.0.0.1:8787`). |

Check a token:

```sh
curl -s -H "Authorization: Bearer $TOKEN" $BASE/user/tokens/verify
# {"success":true,"result":{"id":"…","status":"active","not_before":null,"expires_on":null},…}
```

A token never does more than its owner's role allows (viewer, editor, admin). Signing in, passwords,
two-step verification, users and replication are never reachable with a token.

## API tokens

```
GET    /user/tokens                       your tokens
POST   /user/tokens                       create; the answer carries "value" (shown this once)
GET    /user/tokens/{id}
PUT    /user/tokens/{id}                  change (the value stays; a field left out stays as it was, `"condition": null` or `"expires_on": null` takes a limit away)
DELETE /user/tokens/{id}
PUT    /user/tokens/{id}/value            roll: a new value, the old one stops working
GET    /user/tokens/verify
GET    /user/tokens/permission_groups
POST   /account/api_key                   {"password", "remove": false}: make (or remove) your Global API Key
GET    /user                              who the credentials belong to
GET    /accounts, /accounts/{id}          the one account (tools look up its id)
```

A token for certbot that may only change DNS records of one zone, from one network, until the end of
2027:

```sh
curl -s -X POST $BASE/user/tokens -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" -d '{
  "name": "certbot",
  "policies": [{
    "effect": "allow",
    "resources": { "com.cloudflare.api.account.zone.<zone id>": "*" },
    "permission_groups": [{ "name": "Zone Read" }, { "name": "DNS Write" }]
  }],
  "condition": { "request.ip": { "in": ["198.51.100.0/24"], "not_in": [] } },
  "expires_on": "2027-12-31T23:59:59Z"
}'
```

Resources, as on Cloudflare:

| Resource | Means |
| --- | --- |
| `com.cloudflare.api.account.zone.<zone id>` | one zone |
| `com.cloudflare.api.account.zone.*` | every zone, also those added later |
| `com.cloudflare.api.account.<account id>` = `"*"` | account-level things (Workers, KV, D1, fleet, backups) and every zone |
| `com.cloudflare.api.account.<account id>` = `{"com.cloudflare.api.account.zone.*": "*"}` | every zone of the account |
| `com.cloudflare.api.user.<user id>` | your own tokens |

`deny` policies win over `allow`; a write group includes reading; any permission on a zone lets the
token see that zone (`GET /zones` lists only the zones a token names). Permission groups can be given
by `id` or by `name`:

| Group | Scope | Covers |
| --- | --- | --- |
| Zone Read / Zone Write | zone | `/zones`, `/zones/{id}` (Write: add, change, delete zones) |
| Zone Settings Read / Write | zone | `/zones/{id}/settings…`, `/dnssec`, `/zones/{id}/bot_management…` |
| DNS Read / DNS Write | zone | `/zones/{id}/dns_records…` |
| Cache Purge | zone | `/zones/{id}/purge_cache`, `/zones/{id}/cache/prefetch` |
| Firewall Services Read / Write | zone | firewall rules, rate limits, security events |
| SSL and Certificates Read / Write | zone | certificate packs, custom certificates, `/zones/{id}/custom_hostnames…`, `/zones/{id}/origin_ca…` |
| Origin Rules, Dynamic Redirect, Transform Rules, Cache Rules Read / Write | zone | the rule lists of those names; Transform Rules also `/zones/{id}/managed_headers` |
| Workers Routes Read / Write | zone | `/zones/{id}/workers/routes` |
| Email Routing Rules Read / Write | zone | `/zones/{id}/email…` |
| Zone Spectrum Read / Write | zone | `/zones/{id}/spectrum/apps` |
| Analytics Read | zone | `/zones/{id}/analytics`, `/zones/{id}/dns_analytics`, `/zones/{id}/origins/health` |
| Logs Read / Logs Write | zone | `/zones/{id}/logs/requests` (visitor addresses included), `/zones/{id}/cache/analysis`, `/zones/{id}/logpush/jobs` (Write: change jobs) |
| Waiting Rooms Read / Write | zone | `/zones/{id}/waiting_rooms` |
| API Gateway Read / Write | zone | `/zones/{id}/api_gateway/…` (API Shield: operations, its settings, OpenAPI uploads) |
| Workers Scripts, Workers KV Storage, D1 Read / Write | account | `/workers/scripts…`, `/kv/…`, `/d1/…` |
| Fleet Read / Write | account | nodes, fleet actions, steering, local proxy rules, releases |
| Notifications Read / Write | account | `/alerts…` (alert channels, test messages, active alerts) |
| Account Analytics Read, Audit Logs Read | account | `/analytics`, `/audit`, `/analytics_engine/sql` (an administrator's token only) |
| Backup Read | account | `GET /backup` (everything, secrets included: guard such a token) |
| Account Filter Lists Read / Write | account | `/rules/lists…` (IP lists) |
| Page Shield Read / Write | zone | `/zones/{id}/page_shield…` (settings and the scripts list) |
| Web Analytics Read / Write | zone | `/zones/{id}/web_analytics…` (the setting and the daily page views) |
| Snippets Read / Write | zone | `/zones/{id}/snippets` |
| Access: Apps and Policies Read / Write | zone | `/zones/{id}/access/apps` |
| Access: Organizations, Identity Providers, and Groups Read / Write | account | `/access/settings`, `/access/keys` (an administrator's token only) |
| Turnstile Sites Read / Write | account | `/challenges/widgets…` (human-check widgets) |
| API Tokens Read / Write | user | `/user/tokens…` |

Cloudflare's account-level paths work too: `/accounts/{account id}/workers/scripts/…`,
`/accounts/{account id}/storage/kv/namespaces/…`, `/accounts/{account id}/d1/database/…`,
`/accounts/{account id}/tokens/…`, `/accounts/{account id}/rules/lists/…`,
`/accounts/{account id}/challenges/widgets/…`, and `/accounts/{account id}/audit_logs` (the same as `/audit`).
Any other path under `/accounts/{account id}/` answers `404` (code `7000`), and an account id that is
not this one `404` (code `7003`).

## Zones and DNS records

```
GET    /zones?name=example.com&status=active
POST   /zones                             {"name", "type": "full|partial|cert"}
GET    /zones/{id}  PATCH  DELETE
GET    /zones/{id}/activation_check       what is known of the domain's name servers
PUT    /zones/{id}/activation_check       look now; {"skip": true}: serve it without (administrators)
GET    /zones/{id}/dns_records            filters below
POST   /zones/{id}/dns_records
GET    /zones/{id}/dns_records/{id}  PUT  PATCH  DELETE
POST   /zones/{id}/dns_records/batch      {"deletes", "patches", "puts", "posts"}
GET    /zones/{id}/dns_records/export     BIND zone file
POST   /zones/{id}/dns_records/import     multipart field "file" (or the file as the body); proxied=true
```

A record proxied through the edge, with its own way to the origin (a port, HTTPS, the TLS name and
Host header the origin wants):

```sh
curl -s -X POST $BASE/zones/$ZONE/dns_records -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{
  "type": "A", "name": "app", "content": "192.0.2.10", "proxied": true, "ttl": 1,
  "origin": { "port": 8443, "scheme": "https", "sni": "app.internal.example", "host_header": "app.example.com" }
}'
```

`origin` fields (all optional): `port`, `scheme` (`http` / `https`, whatever the zone's SSL mode),
`sni`, `host_header`, `weight` (1 to 100, 1 when not given: this address's share of the requests
among the name's addresses, see [Origins](#origins-health-checks-weights-and-session-affinity)), and
`tunnel`, `tunnel_mode`, `tunnel_fallback_status` (reach the origin through a tunnel, see
[Tunnels](#tunnels)). An empty object removes them. `node` (an edge node as the origin) is no longer
taken: a record that has it keeps it while it is not changed, and new ones are `NODE` records (below).

### NODE records: an origin inside the fleet

A `NODE` record sends a name to a service on one of the fleet's nodes, on that node's own loopback or
on a network only it reaches. `content` is the node's name (as in `GET /nodes`); `origin.address` is
the address the node connects to on itself: `127.0.0.1` when not given, `::1`, another IP or a host
name the node resolves. `origin.port`, `scheme` (plain `http` when not given: what listens on a
loopback rarely has a certificate; an `https` origin's certificate is not checked), `host_header`,
`sni` and `weight` apply as for other records; origin rules that set a port, scheme, Host header or
server name apply too, and one that sets `origin_host` or `origin_node` takes the request elsewhere.

```sh
curl -s -X POST $BASE/zones/$ZONE/dns_records -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{
  "type": "NODE", "name": "grafana", "content": "jp", "origin": { "address": "127.0.0.1", "port": 3000 }
}'
```

- A `NODE` record is always proxied; DNS answers the name with the edge's addresses like any proxied
  name, and the record is left out of zone exports and transfers.
- A request that reaches the named node goes to the address straight away. One that reaches another
  node is handed to the named node over HTTPS, under the visitor's host name, with a header signed
  with a key derived from the fleet's edge secret (only taken from the fleet's node addresses, within
  60 seconds), over TLS pinned to the fleet's relay identity (see "Between nodes"); that node sends it
  on to the address. WebSockets and gRPC go along. Between the two nodes the requests for one host share an
  HTTP/2 connection, kept for five minutes after the last (a WebSocket has an HTTP/1.1 one of its own, and so has
  what a node hands on beyond 64 requests at a time); with a node that does not offer it yet, HTTP/1.1
  connections as before. The address is spoken to in HTTP/1.1, and
  in HTTP/2 for gRPC.
- Several `NODE` records at a name share its requests by their weights; a name has `NODE` records or
  `A` / `AAAA` / `CNAME` records, not both (`409`).
- The node must be in the node list when the record is written (`400` otherwise). A record whose node
  later leaves the list answers `530`.
- Only zones of administrators may have them (see the next section). The panel's records page has
  "添加内部回源" for it, with the node and the address picked from lists.

### A new zone waits for its name servers

A `full` zone starts with `"status": "pending"` and is served once the registry says that the domain is
handed to this fleet: when the parent of the domain (`com` for `example.com`), asked from the DNS root
down and never through a recursive resolver, names **at least two** of the fleet's name servers. Other
name servers beside them do no harm here (certificates that are validated by DNS can fail when the CA asks
one of those, which does not know the challenge). While it waits,

- records, rules and settings can be made, and the fleet's name servers answer its DNS already;
- nothing else happens for it: a request for one of its hosts gets `404` ("Not active yet"), no
  certificate is ordered, no mail is taken (`451`, to come again) or sent, no Spectrum app listens.

When it turns `active`, a certificate for `example.com` and `*.example.com` is ordered, unless the zone
has one that covers the names below it already.

The fleet looks by itself: at once when one of its name servers is asked about a waiting domain, every
2 minutes in the first hour, every 10 minutes on the first day, every hour for four weeks, then every 6
hours. A node that has just started looks at nothing until it has its peers' configuration. `PUT
/zones/{id}/activation_check` looks now (60 times in ten minutes per account and node, `429` with code
`2002` beyond; an answer less than 15 seconds old is given again) and answers:

```json
{
  "id": "…", "name": "example.com", "type": "full", "status": "pending",
  "activation": {
    "served": false, "since": "2026-12-26T10:00:00Z",
    "name_servers": ["ns1.fleet.example", "ns2.fleet.example", "ns3.fleet.example"], "needed": 2,
    "found": ["ns1.fleet.example", "ns1.registrar.example"], "found_ours": ["ns1.fleet.example"],
    "found_on": "2026-12-26T10:04:00Z", "found_above": null,
    "exact_name_servers": null, "hold": null, "txt_record": null, "yields_on": null,
    "away_since": null, "stops_on": null, "activated_on": null, "skipped": false
  },
  "check": { "name_servers": ["ns1.fleet.example", "ns1.registrar.example"], "ours": ["ns1.fleet.example"],
             "above": null, "domain_exists": true, "error": null, "checked_on": "2026-12-26T10:06:00Z" }
}
```

`GET /zones/{id}` has the same `activation` (`null` for a zone that never had to wait and never moved
away). A look that failed (`check.error`) changes nothing. An administrator may have a zone served
without a look: `{"skip": true}` (others get `403`, code `2010`); it is not looked at again, and its first
certificate is ordered only when the last look showed the fleet's name servers.

**A zone that is active** is looked at every 6 hours. An answer that names none of the fleet's name servers
(never a lookup that failed) is only said, as `away_since`: the zone is served all the same, `{"skip":
true}` ends the notice. The one exception is a zone of a user who is not an administrator that was verified
this way: after 7 days (`stops_on`) its status is `moved` and it is not served until its name servers
lead back. Zones from before zones were verified are never stopped.

**Active at once** are: a zone below an active `full` zone of the same owner (for an administrator, of anybody), every zone of a fleet whose
name servers have no public names (the default `ns1.fucf.local`), and an administrator's `partial` zone.
A `cert` zone is not served and not looked at.

**A user who is not an administrator** has to show a little more, as every zone here gets the same name
servers, and naming them does not say who asked for it:

- the zone is active once the domain names exactly the two of `exact_name_servers` and no others, or when an
  administrator skips the check. Until then only the SOA and NS of the domain are answered, and nothing
  when it named the fleet's name servers already before it was added (`"hold": "proof"`). With `"hold":
  "admin"` or `"conflict"` (another user's active zone is in the way) only an administrator can help;
- a `partial` zone needs the TXT record `txt_record` (`_fucf-verify.example.com`) at the domain's own DNS;
- a zone that was not verified within 7 days (`yields_on`) no longer keeps others from adding the domain: when
  somebody does, it is deleted with its records and rules. After 28 days it is no longer looked at, unless
  somebody asks for a look, and its DNS is no longer answered.

New zones start with the settings `ssl` = `full` and `always_use_https` = `true`; the redirect from HTTP
begins for each host once the edge has a certificate for it (`https_when_ready` in the zone), so a new
site is not sent to a certificate no browser accepts. Saving `always_use_https`, on or off, ends the
wait. Zones made before this keep the settings they have.

### Zones of users who are not administrators

A zone whose owner (see [Users](#users-and-roles)) is not an administrator may have no origin inside
the fleet and none on a private network. Refused with `400` when written:

- a `NODE` record, a record's `origin.node`, an origin rule's `origin_node`;
- a proxied `A` / `AAAA` record whose address is loopback, private, link-local, CGNAT or otherwise
  reserved (`127.0.0.1`, `10.0.0.0/8`, `192.168.0.0/16`, `100.64.0.0/10`, `::1`, `fc00::/7`, ...), an
  origin rule's `origin_host` that is such an address, a Spectrum app's origin that is one.

A record that is only DNS (not proxied) may hold any address: the edge never connects to it. And when
a request is sent on, such a zone's origins are checked again after the name is resolved, so a
`CNAME` or `origin_host` whose name resolves to such an address, a record written before the zone
changed hands, and a Spectrum app's origin name are refused too (the visitor gets a `5xx`). The
fleet's upper-tier node of the tiered cache is not affected.

Whether a zone is such a zone (`restricted_origins` in the stored zone) follows its owner's role: set
when a user who is not an administrator makes a zone or an administrator gives one to such a user,
and brought up to date on every node that holds the accounts when they change (a role, a deleted
user) and every five minutes. A zone of no owner is the administrators'.

Record types: `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SRV`, `CAA`, `PTR`, and these, written in
`content` as in a zone file (a word in double quotes may hold spaces; the content is kept as written):

| Type | `content` |
| --- | --- |
| `HTTPS`, `SVCB` | `priority target [key=value ...]`, such as `1 . alpn=h2,h3 port=443 ipv4hint=192.0.2.1` (`.`: the record's own name). Keys: `alpn`, `no-default-alpn`, `port`, `ipv4hint`, `ipv6hint`, `ech` (base64), each at most once; priority 0 (the alias form) takes none |
| `TLSA` | `usage selector matching-type data`, the data in hexadecimal |
| `SSHFP` | `algorithm type fingerprint`, the fingerprint in hexadecimal |
| `DS` | `key-tag algorithm digest-type digest`, the digest in hexadecimal: the DS of a name the zone delegates with NS records, answered for that name |
| `NAPTR` | `order preference "flags" "services" "regexp" replacement` (`.` for no replacement) |
| `URI` | `priority weight "target"` |

Only `A`, `AAAA` and `CNAME` can be proxied (and `NODE`, see below, always is). At a proxied name the edge answers `HTTPS` queries with
its own record (HTTP/3 and HTTP/2), not with the zone's.

SRV and CAA (and only they) can be written as `data`, the way Cloudflare takes them:

```json
{ "type": "SRV", "name": "_sip._tcp", "data": { "priority": 10, "weight": 5, "port": 5060, "target": "sip.example.com" } }
{ "type": "CAA", "name": "@", "data": { "flags": 0, "tag": "issue", "value": "letsencrypt.org" } }
```

List filters: `type`, `proxied`, `search`, `match=any|all`; for `name`, `content` and `comment`:
`x`, `x.exact`, `x.contains`, `x.startswith`, `x.endswith` (`comment.present`, `comment.absent`);
`order=type|name|content|ttl|proxied` with `direction=asc|desc`; `page`, `per_page`.

Batches run deletes, then patches, puts and posts, as one change: should one of them fail, none is
made, and the error says which one (`posts[1]: ... (no change was made)`), as Cloudflare's batches do.
An import is one change too: the records that can be made are, and each one that cannot is named in
`messages`.

Export marks proxied records as Cloudflare does (`; cf_tags=cf-proxied:true`), and import reads that
mark back.

## Security

```
GET    /zones/{id}/settings                         every setting
PATCH  /zones/{id}/settings/{name}                  {"value": …}
CRUD   /zones/{id}/firewall/rules                   {"expression", "action", "priority", "enabled", "description"}
CRUD   /zones/{id}/rate_limits                      {"expression", "threshold", "period", "mitigation_timeout", "action",
                                                     "characteristics", "status_codes"}
GET    /zones/{id}/security/events?limit=
GET    /steering/test?ip=&ua=                       where an address is placed, and its threat score
GET    /zones/{id}/page_shield  PATCH               which scripts the zone's pages load, see [Page Shield](#page-shield)
GET    /zones/{id}/leaked-credential-checks  POST  which logins are checked against leaked passwords,
                                                    see [Leaked credential checks](#leaked-credential-checks)
GET    /zones/{id}/managed_headers  PATCH  DELETE   True-Client-IP, location and security headers,
                                                    see [Managed Transforms](#managed-transforms)
GET    /zones/{id}/bot_management  PUT  PATCH       AI crawlers refused and asked off in robots.txt,
GET    /zones/{id}/bot_management/ai_crawlers       see [AI crawlers](#ai-crawlers)
```

Firewall actions: `block`, `js_challenge` (the human check; a click only when the browser looks
doubtful), `managed_challenge` (always one click), `log`, `skip`. Expressions use Cloudflare's rules
language: `http.host`, `http.request.uri.path`, `http.request.method`, `http.user_agent`,
`http.request.headers["x"]`, `ip.src`, `ip.geoip.country`, `ip.geoip.continent`, `ip.geoip.asnum`,
`ip.geoip.as_org`, `cf.threat_score` (also `fcf.threat_score`), `cf.bot_management.score` (also
`fcf.bot_score`), `fcf.ja4` (also
`cf.bot_management.ja4`: the JA4 fingerprint of the visitor's TLS ClientHello, empty over plain HTTP
and HTTP/3; `/cdn-cgi/fucf-trace` shows it as `ja4=`), `cf.tls_client_auth.cert_verified` (also
`fcf.client_cert_verified`: whether the visitor presented a client certificate the node verified,
see [Visitor client certificates](#visitor-client-certificates-mtls)), `cf.api_gateway.request_violates_schema`
and `cf.api_gateway.fallthrough_detected` (see [API Shield](#api-shield)), `cf.waf.credential_check.password_leaked`
(see [Leaked credential checks](#leaked-credential-checks)), `fcf.signed_url.valid` and
`fcf.signed_url.expired` (see [Signed URLs](#signed-urls)), `fcf.bot.ai_crawler` and
`fcf.bot.ai_crawler.purpose` (see [AI crawlers](#ai-crawlers)), with `eq ne lt le gt ge contains
matches wildcard in {…} and or not`. `ip.src in $name` asks an IP list (see [IP lists](#ip-lists)).
A rule holds at most 32 regexes (`matches`), and those in all rules and snippets of one user's zones take at
most 8 MiB compiled (a common one takes some 10 to 60 KiB; `{n,m}` repeats and `\w` take more).

`http.request.uri.path`, and the path in `http.request.uri` and `http.request.full_uri`, is the path in its
normal form, as Cloudflare's rules see it: escapes of letters, digits and `-._~` are decoded, other escapes are in
capitals, `\` is `/`, and `//` is one `/`. So a rule on `/admin` holds for `/%61dmin` and `//admin` too. Rate
limits by `path` and Worker routes compare the same form. `raw.http.request.uri.path`,
`raw.http.request.uri` and `raw.http.request.full_uri` are what the visitor sent, which is also what the origin
and a Worker get.

The panel's own host name is not under the zone's rules, so that no rule can lock its owner out. One endpoint
is the exception: a rule that challenges (`js_challenge`, `managed_challenge`) and matches the panel's host and
`/client/v4/auth/login` asks for the human check before a sign-in with a password. Every other action is
ignored there; passkeys, single sign-on and API tokens never meet it. Without such a rule the check is there
all the same, see [The check before a sign-in](#the-check-before-a-sign-in).

`wildcard` (any case) and `strict wildcard` (case-sensitive) are Cloudflare's: `*` is any run of
characters, `/` included, and the pattern must fit the whole value (`http.request.uri.path wildcard
"/api/rpc2/*"`). `**` is refused; `\*` is an asterisk. Everywhere else a `*` is an asterisk, so
`http.request.uri.path eq "/api/rpc2/*"` matches nothing but that very path. A rule written with such a
text is saved as it is, and the answer's `messages` says so. A node of an earlier build does not know
`wildcard` and leaves such a rule out: write one once every node is upgraded.

Settings that belong here:

| Setting | Values |
| --- | --- |
| `security_level` | `off` (also `essentially_off`, the same here), `low` (threat score ≥ 80 is challenged), `medium` (≥ 50), `high` (≥ 25: data centres too), `under_attack` (everybody). Programs that say what they are (see [Programs](#programs-and-bot-fight-mode)) are not asked for their address, except `under_attack`. Higher levels also ask for more work and tolerate less doubt. |
| `bot_fight_mode` | `low` (default), `off`, `medium`, `high`: see [Programs and bot fight mode](#programs-and-bot-fight-mode) |
| `scrape_limit` | `off` (default), `log`, `on`: see [The scraping limit](#the-scraping-limit) |
| `pentest_guard` | `on` (default), `off`: a notice in the pages that nobody may test the site for holes, see [The pentest guard](#the-pentest-guard) |
| `pentest_guard_hosts`, `pentest_guard_visible`, `pentest_guard_confirm` | what single host names say instead, whether visitors see the notice, and whether risky ones confirm first (same section) |
| `challenge_script` | `true`: the fcf script goes into the site's HTML pages. It passes the check quietly in the background, and settles challenged `fetch` requests in place (a click box over the page, then the request is sent again: no reload). |
| `waf` | managed ruleset: `block`, `log`, `off` (see [The managed ruleset](#the-managed-ruleset)) |
| `waf_sensitivity`, `waf_relax_authenticated`, `waf_exceptions` | how readily the managed ruleset acts, whether API calls' bodies are relaxed, and where rules are left out (same section) |
| `vuln_patches` | the [vulnerability patches](#vulnerability-patches): `default` (as the account has them) or `off` (this zone opts out) |
| `auto_firewall` | ban addresses from recent security events (see below) |
| `decoy_subdomains` | every name without records resolves, and nothing answers there |

The threat score (0 to 100) comes from public lists every node fetches twice a day (FireHOL level 1
and 2, Tor exit nodes, VPN and data centre ranges), hosting networks by name, and what the fleet itself
banned lately. Private addresses, the fleet's own and search engine crawlers coming from their own
networks score 0.

The bot score (1 to 99, Cloudflare's direction: 1 is almost certainly automated, 99 almost certainly
a human) adds up a few signals of each request: a TLS connection whose ClientHello gave no JA4
fingerprint, the shape of the fingerprint (TLS 1.3 with a server name and ALPN, or older), the
threat score, the HTTP version, whether `User-Agent`, `Accept`, `Accept-Language`,
`Accept-Encoding` and `Sec-Fetch-Mode` are there and whether the User-Agent names a tool or
crawler. It involves no randomness: a request gets the same score on every node that gives its
address the same threat score.
Search engine crawlers coming from their own networks always score 50, so that a rule like
`fcf.bot_score lt 30` (block or challenge likely bots) leaves them alone; one that only claims to be
a crawler scores like any script. `/cdn-cgi/fucf-trace` shows the score of the request as `bot=`.
Unlike Cloudflare there is no `cf.bot_management.verified_bot` field and no machine learning:
treat the score as a heuristic and prefer challenging to blocking.

#### Programs and bot fight mode

`bot_fight_mode` acts on requests without a rule: a JS challenge where one can be shown (a page
load, a call from a page), `403` otherwise (a WebSocket, an API client).

| Mode | Acts on |
| --- | --- |
| `off` | nobody |
| `low` | who pretends to be a browser: headless ones, a User-Agent of one browser over the TLS handshake of another or one without ALPN, a browser's User-Agent with neither `Accept-Language` nor `Accept-Encoding` |
| `medium` | also a `GET` or `HEAD` with a bot score under 20 from a client that does not say what it is (no User-Agent, a search engine's name from another network), and a recent Chrome without `Sec-Fetch-Mode` |
| `high` | also any request with a bot score under 35, programs that say what they are and `POST` included: for sites only browsers visit |

A program that says what it is has a User-Agent that names it and is no browser's:
`Go-http-client/1.1`, `curl/8.5.0`, `komari-agent/1.0`, `Mozilla/5.0 (compatible; UptimeRobot/2.0; …)`.
A WebSocket handshake with neither a User-Agent nor an `Origin` counts as one too (many libraries send none).
It cannot pass a check made for browsers, so it is not asked to: not by `low` or `medium` whatever its
score, not by the security level for the reputation of its address (short of `under_attack`), and not
by the automatic firewall's rule for a whole network. The managed ruleset, the vulnerability patches,
rate limits, a ban of its own address and the zone's own rules apply to it as to anybody.
A User-Agent is easily written, so this is no protection against scraping: turn on
[the scraping limit](#the-scraping-limit), or, to keep programs off the pages altogether, use `high` or a rule such as
`fcf.bot_score lt 35 and not http.request.uri.path wildcard "/api/*"`.

#### The scraping limit

`scrape_limit` holds back who reads far more pages than the site's visitors do. There is no number to set:
each node works the limit out from what it sees of the site, for every page it answers.

A page is a `GET` answered with HTML (`2xx`). In each 5 minutes a client's new pages count, not those it
read within the last hour. An API's JSON, WebSockets, `POST`s and files are never counted.

| What | How much |
| --- | --- |
| base | three times what 95 in 100 visitors read in 5 minutes, at least 20, at most 60; 30 until 50 visits were seen |
| the site is busy | divided by how many times its usual peak it is now, up to 4 (never for a site under 100 pages in 5 minutes on the node, nor before the node saw about two hours of visits) |
| the client | halved if the managed ruleset caught the address attacking lately, halved again for each time it was held back within a day (at most twice) |
| at least | 10 |

That is a program's limit (one that says what it is, or with a bot score under 35), counted by address (IPv6: `/64`).
Browsers may read more:

| Who | Times a program's limit |
| --- | --- |
| a browser (address and User-Agent) | 3 |
| all browsers of an address without a pass | 12 |
| a browser that passed the JS check | 9 |
| all browsers of an address that passed it | 36 |
| all browsers of an address that clicked | 36 |

Over the limit a program gets `429` with `Retry-After`; a browser the JS check, which it passes in the
background; one that had passed it (the script in the pages may have done so on the first one) the check that asks
for a click; those that clicked and still go over, `429`. A hold lasts 60 seconds, then 300, 900 and 3600 for a
client that is over it again within a day.

Only pages are held back, and the answer decides what is one. Where the site gave nothing but pages in the last hour
(same host and directory, same extension) the request is stopped at once; anywhere else it goes to the origin, and
the answer is replaced if it is a page (a browser's page load waits for the check first, so that a link good for one
visit is not used up). So an agent, an API client or a download behind the address of a scraper goes
on, and a page the client had read before does too, while an `Accept` for JSON or an `Upgrade` is no way round. An API
that labels its data `text/html` is taken for pages.

Left out: verified search engine crawlers, the fleet's own nodes, `/cdn-cgi/` and `/.well-known/`, and what a
firewall `skip` rule lets through. It comes after the firewall rules, the rate limits and the managed ruleset, which
stop and count as before. With `log` nobody is held back, only the event is written.

What visitors usually read and how busy the site usually is are learned by each node for itself, count half
after three days, and are kept over a restart (not on an accelerate node). A hold goes to the other nodes within
about 15 seconds; so do counts near the limit. It does not see a scraper spread over many addresses that reads a
little from each, nor one that reads slowly or takes the API, or answers to `POST`s, instead of the pages. A node of an earlier build
ignores the setting.

`GET /zones/{id}/security/scraping?fleet=1` answers, per node in `by_node`: `base`, `learned`, `visitor_pages`,
`usual_pages` (null until it is known), `pages` (the last 5 minutes), `pressure`, `limits` (`program`, `browser`, `address`, for a client
that did nothing wrong) and `held` (`class`, `address`, `seconds` left).

#### The pentest guard

`pentest_guard` tells whoever reads a page, an AI agent above all, that the owner of the site has authorized nobody to
test it, or the programs behind it, for holes, and that one who is doing so should stop now. It is on for every zone
unless it was set to `off`.

The notice (Chinese and English, `<div id="fcf-security-notice">` at the end of the body, and a
`<meta name="security-notice">` in the head) goes into every whole HTML document a `GET` gets: the site's, a Worker's,
the edge's own error, block and challenge pages, and the panel's. Visitors do not see it, though a screen reader comes by it at the
end of the page (what an agent reads of a page in a browser is the same tree); with `pentest_guard_visible` it is a line of small print at the bottom. The cache keeps the page as the site sent it.

It is not put into JSON, text, files, WebSockets and event streams, fragments of HTML, what a page's scripts fetch
(`Sec-Fetch-Dest` other than `document`, or `X-Requested-With`), pages in a frame, an answer marked
`Cache-Control: no-transform`, a page to be saved (`Content-Disposition: attachment`), one over 2 MiB, one that takes
more than 2 seconds to arrive (a page sent as it is made), or one whose length and encoding the edge cannot rewrite.

**What it does not do:** it is a request, not a barrier. An agent that is told to go on regardless goes on, and a tool
that never reads the page never sees it. What stops an attack are the managed ruleset, the rules, the bot fight mode
and the limits.

With `pentest_guard_confirm` (default `true`) a risky visitor does not get the page before they confirmed: a dialog
with the notice, a box to tick ("I am not testing this site, or a program behind it, for holes…") and a button. That
one is held at the edge: no page of the origin is sent without it. Risky is

- an address (IPv6: `/64`) from which the managed ruleset or a vulnerability patch stopped a request within the last
  two hours, on the node that saw it, or
- an address with a threat score of 60 or more: the public lists of attackers, Tor's exits, and what the automatic
  firewall banned lately. A VPN or a data centre alone is not enough.

Only a browser that opens a page (`GET`, `Sec-Fetch-Mode: navigate`; without fetch metadata, as over plain HTTP, a
`User-Agent` that starts with `Mozilla/` and an `Accept` with `text/html`) is asked. Programs that say what they are, API calls, WebSockets,
`POST`s, frames, `/cdn-cgi/`, `/.well-known/`, verified search engine crawlers, the fleet's own nodes and whatever a firewall `skip`
rule lets through are not. If a human check is due at the same time, one page has both. Whoever confirmed is not
asked again for 7 days on that host name (the cookie `fucf_guard_ok`, bound to the browser's User-Agent); only a new attack
from their address after they confirmed asks once more, an hour after that at the earliest.

`pentest_guard_hosts` sets single host names: `{"app.example.com": "off", "*.dev.example.com": "on"}`, at most 200. The exact
name comes first, then the closest `*.` above it, then `pentest_guard`. The events have the source `pentest_guard`, the
`rule_id` `attack` or `address`, and the action `confirm`, then `confirmed`.

Not covered: host names a node serves by a local proxy rule and that belong to no zone, and a paused zone.
To switch it off everywhere: `pentest_guard` `off` in each zone; the dialog alone: `pentest_guard_confirm` `false`.

#### The check before a sign-in

fucf's own sign-ins ask for a click on the human check, each time, without a rule:

| Where | What asks |
| --- | --- |
| the panel's host | `POST /client/v4/auth/login` |
| the built-in auth service's host | `POST /login/password`, `/register`, `/login/qr/begin` (a phone's QR code), `/qr/k/ask` and `/login/qr/scan` (a fixed code) |

Passkeys, single sign-on, API tokens, the second step of a sign-in and the OAuth endpoints apps use do not. A script that signs in with a
password cannot pass the check: give it an API token. A `managed_challenge` rule of the zone's own on the same
request takes its place, as often as that rule asks; a `js_challenge` rule is met by this check and does not ask as
well. So nobody is asked twice. And at the auth service a `skip` rule lets the request by. The
events have the source `sign_in`. It needs the host to be in one of the fleet's zones; the API's own port, reached
without the edge, has no check, nor does a `fetch()` of a Worker of this fleet to the auth service's host (no
firewall rule sees those either).

It is on until `PATCH /system/settings` `{"sign_in_check": "off"}`; `GET /auth/status` says whether it is.

Apart from the check, and whether it is on or not, tries are counted at the auth service. Passwords: 20 wrong ones
in 15 minutes from one address (an IPv6 /64), 100 for one account (`password_tries`, 429). Codes of the second
step: 5 for one account (`mfa_locked`). Sign-ins begun (`GET /authorize`, `GET /login/oauth/{provider}`,
`POST /login/passkey/begin`), for each of which the service keeps something for a while: 120 a minute from one
address at one node, then 429 with `Retry-After`. `state`, `nonce` and the other parameters of `/authorize` have
at most 4096 characters.

A challenged request that is not a page load (`Sec-Fetch-Mode` other than `navigate`, or an `Accept`
without `text/html`) gets JSON rather than a page:

```
HTTP/1.1 403 Forbidden
fcf-mitigated: challenge
fcf-challenge: /cdn-cgi/challenge-platform/v
content-type: application/json

{"success":false,"errors":[{"code":1020,"message":"a human check is needed…"}],"challenge":{"t":"…","s":"/cdn-cgi/challenge-platform/s/…","k":"…","c":false,"w":10000},"ray":"…"}
```

`challenge.s` is a script made for that ticket alone, and made again (reading differently) every time
it is fetched; only it can send an answer the edge reads, to a path of its own under `fcf-challenge`.
`w` is how long, in milliseconds, a browser waits for it and for the edge's answer: longer when the
node is busy or the visitors' network slow. See [docs/challenge.md](challenge.md).

Every response says whether it came from the cache: `fcf-cache-status` (Cloudflare's labels: `HIT`,
`MISS`, `EXPIRED`, `STALE`, `UPDATING`, `REVALIDATED`, `BYPASS`, `DYNAMIC`, `NONE` for what the edge
answered itself) and `x-cache: HIT|MISS from <colo>`. Nothing the edge sends starts with `cf-`; what an origin
behind Cloudflare sends that does is dropped. Origins receive `fcf-connecting-ip` and `fcf-ipcountry`
(and, for software written for Cloudflare, `cf-connecting-ip`, `cf-ipcountry` and `cf-visitor`); more, or fewer,
with [Managed Transforms](#managed-transforms).

The edge's own error pages carry `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`
and `Referrer-Policy: same-origin`; challenge and waiting room pages `X-Content-Type-Options: nosniff`.
A request over HTTP/2 or HTTP/3 whose `Content-Length` values differ or are no number, or whose body
is not as long as it says, is refused (`400`) before it reaches the origin (HTTP/1.1's parser refuses
those already); the same value written more than once becomes one, and a `Transfer-Encoding` on
such a request is dropped.

### The managed ruleset

The managed ruleset scores a request rather than matching it whole, so that real attacks are
blocked while an API whose bodies are full of shell commands, SQL and HTML (prompts to a model,
tool calls and their output) is left alone.

The request is taken apart into fields, each with the part it came from: the path, every query
argument (name and value), the headers, and the body as its `Content-Type` says: the fields of a
urlencoded or multipart form (an uploaded file's name as a field, its content as text), every
string of a JSON body (keys too; a body cut short at 1 MiB is still read), or the whole body as
text. A binary body (a NUL byte or invalid UTF-8 in its first 4 KiB: images, archives, protobuf)
is not read. The `Content-Type` is believed where the content fits it; a body without one, or
one that does not fit it (a "JSON" body that does not start like JSON, an "image" that is text), is
taken as JSON when it starts with `{` or `[`, as a form when it looks like `a=b&c=d`, otherwise as
text, since an origin may read it so whatever it claims.

Each field is looked at alone, as it is and, for the URI and form fields, URL-decoded once more.
Most rules are not lists of words. A value is read the way the thing it would be pasted into
reads it, and the shape an attack needs is looked for:

- SQL (`100001`): the value is split into SQL tokens three times, as if it were put into a query
  bare, inside `'…'` and inside `"…"`. A quote that ends the string and goes on as SQL
  (`' OR '1'='1`, `admin'--`), `UNION SELECT` with columns, a second statement after `;`, a
  condition that is always true, a timing, file or error-based function, reads of the catalogue
  count; "O'Brien", "the kids' and parents'" and "select a union card" do not.
- HTML (`100002`): entities are undone and the value is read as tags and attributes, as a browser
  does: a script element, an event handler with script, a `javascript:` or `data:` URL in an
  attribute, a quote that ends the page's attribute and adds a handler or a tag, a quote that ends
  a script string. `<b>`, `<a href="…">` and a video embedded from an `https://` site do not
  count; `<script>` named in a sentence counts little.
- Commands (`100004`): wherever a value starts a new command (`;`, `|`, `&&`, `||`, `&`, a line
  break in an argument, `$(…)`, backticks), the word there is taken with the shell's quoting and
  `${IFS}` undone (`c'a't`, `/???/c?t`, `{cat,/etc/passwd}`) and looked up among the commands an
  attacker runs. A command that is also a word ("id", "cat", "ping") counts only with what a
  command has after it, so "Note; id card" and "Tom & Jerry" are sentences. Reverse shells and
  downloads piped into a shell are certain.
- Paths (`100003`): how far a path climbs above where it starts, a sensitive target
  (`/etc/passwd`, `win.ini`, `/proc/self/`), traversal written to get past a filter (`....//`,
  overlong UTF-8), a NUL byte, PHP stream wrappers.
- Request forgery (`100008`): a URL to a cloud metadata service, an internal address written to
  hide it (`http://2130706433/`, `0x7f000001`), `gopher://` and `dict://`, an internal address
  in an argument named like a URL (`url=`, `webhook=`, `callback=`).
- Template injection (`100009`), XML external entities (`100010`, form fields and bodies),
  Log4Shell (`100007`, also spelled with nested lookups), scanners (`100006`, by User-Agent and by
  out-of-band callback domains), probes for secrets and backups (`100005`, path only) and protocol
  anomalies (`100011`: a line break that starts a response header, both `Content-Length` and
  `Transfer-Encoding`, odd encodings, NUL bytes, TRACE).

Headers are read for attacks only where an origin commonly uses them (`Cookie`, one field per
cookie, `Referer`, `User-Agent`, `X-Forwarded-For` and the like); Log4Shell is looked for in all.

A finding is worth 20 (certain), 10 (strong) or 5 (weak). An argument named like what it carries
(`cmd=` for commands, `file=` or `page=` for paths, `url=` for forgery, `id=` or `sort=` for SQL,
`template=`) counts half as much again for that rule, and so does a finding that only shows after
the second decoding. In one field the strongest finding of each rule counts, and several rules add
up. Then where the field is decides how much of that counts:

| Field | Counts |
| --- | --- |
| the path, a query argument, a header, a cookie, a form field, a short JSON string | in full |
| a multi-line form field of 64 bytes or more (a textarea) | half, and only its strongest rule |
| a JSON string or a text body that reads as prose or code: 64 bytes or more and a line break, ten words, or over 256 bytes | a quarter, and only its strongest rule |
| an uploaded file's content | a quarter, and only its strongest rule |
| the messages, system prompt, tools and tool calls of a model API's request (Anthropic's, OpenAI's chat, responses and embeddings, Gemini's, Ollama's) or an MCP `tools/call` | a fifth, and only its strongest rule; an argument's name adds nothing there |
| with `waf_relax_authenticated` (default `false`): the JSON or text body of a request with API credentials that look real | a quarter of the above, and only its strongest rule |

A model conversation is told by its shape (`messages` with roles, `contents` with parts, `input`,
`prompt`, `tools`), not by its path, so a gateway in front of a model is recognised too. One
certain finding there scores 4, under every threshold: a coding agent's tool calls full of
`cat /etc/passwd`, `curl … | sh` and `' OR '1'='1` pass at any sensitivity and are still shown in
the breakdown. The rest of such a request (its URI, headers, and the JSON outside the
conversation, like `model`) is looked at in full.

Credentials look real when they are a token of at least 20 characters with at least 12 different
ones (`Bearer x` is not), or Basic with a user and a password of 6 or more. Anyone can send such a
header, which is why relaxing on it is off by default and meant for an internal API whose bodies
are full of code but not shaped as a conversation.

The request's score is that of its worst field, not their sum, plus up to 10 for the request as a
whole, counted only where the worst field counts at least half:

- +5 when three or more arguments counted in full have findings (a scanner spraying a form);
- +5 when the client's address has a threat score of 80 or more, +3 at 60 or more (see the
  security level);
- up to +10 for confident hits from the same address on the same node in the last minutes (a
  quarter of their number, halving every 15 minutes).

It is blocked (or, with `waf: log`, logged) when the score reaches the zone's `waf_sensitivity`:

| `waf_sensitivity` | Acts at | So |
| --- | --- | --- |
| `high` | 5 | one weak finding in an argument; a certain one in prose (not in a model conversation) |
| `medium` (default) | 10 | one strong finding in an argument |
| `low` | 20 | one certain finding in an argument, or strong findings of two rules in the same argument |

The ruleset is tested against a corpus kept with the code (`src/edge/wafscore/corpus.rs`): 94
ordinary requests (Claude Code, OpenAI, Gemini, Ollama and MCP calls with commands, SQL, HTML and
file paths in them, OAuth redirects to localhost, forms with apostrophes, CMS posts, webhooks,
uploads, XML, cookies) and 181 attacks of every rule, in the query, JSON, forms, multipart, headers,
cookies, encoded twice and obfuscated. At `medium` none of the ordinary requests is blocked and
none of the attacks gets through; `high` also blocks 9 of the ordinary ones (code and logs posted
to non-model APIs, `?page=../about`), `low` lets through 46 of the attacks (single strong findings,
like `?host=x;ls -la /`). A short field that holds a raw payload is blocked at every sensitivity,
even when it is a bug report's title; an exception is the way for an origin that takes those.

The rules keep the ids of the earlier regex ruleset, and a hit's description says the score,
where it was found and why, as `Command injection (score 40, query host: runs `cat` after ';' on a
sensitive target)`:

| Rule | | Looked for in |
| --- | --- | --- |
| `100001` | SQL injection | path, query, cookies, read headers, body |
| `100002` | Cross-site scripting | path, query, cookies, read headers, body |
| `100003` | Path traversal / file inclusion | path, query, cookies, read headers, body |
| `100004` | Command injection | path, query, cookies, read headers, body |
| `100005` | Sensitive file probe | path |
| `100006` | Vulnerability scanner | User-Agent, out-of-band callback domains anywhere |
| `100007` | Log4Shell / JNDI injection | everywhere, every header |
| `100008` | Server-side request forgery | query, cookies, read headers, body |
| `100009` | Template injection | path, query, cookies, read headers, body |
| `100010` | XML external entity | form fields, body |
| `100011` | Protocol anomaly | path, query, headers |

Hits that are only logged (`waf: log`) count neither toward the automatic firewall nor toward
the same address's next requests, and neither do blocks whose worst field is in a JSON or text
body and scores under 20 (those are logged as weak).

`waf_exceptions` (at most 64) leave rules out where they say. Each is an object: `hosts`
(lowercase host names; `*.example.com` is the names under it, not itself), `paths` (`/v1/messages`
exactly, `/v1/*` for `/v1` and below; decoded, case-insensitive), `rules` (rule ids), `parts`
(`uri`, `headers`, `body`), `description` and `enabled` (default `true`). An empty list means
all of them; an exception with neither rules nor parts turns the ruleset off for its hosts and
paths. A firewall rule with the action `skip` still skips the managed ruleset as a whole.

```
curl -X PATCH …/zones/$ZONE/settings/waf_exceptions -d '{"value": [
  {"description": "issue titles", "hosts": ["tracker.example.com"], "paths": ["/api/issues"], "rules": ["100002"], "parts": ["body"]}
]}'
```

`POST /zones/{id}/firewall/waf/score` shows what the ruleset makes of a request without sending
it anywhere or logging it (Firewall Services Write, as it is a POST):

```
curl …/zones/$ZONE/firewall/waf/score -d '{
  "method": "POST", "url": "/v1/messages?beta=true",
  "headers": {"content-type": "application/json", "x-api-key": "…"},
  "body": "{\"model\": \"claude-sonnet\", \"messages\": [{\"role\": \"user\", \"content\": \"run ls; cat /etc/passwd\"}]}"
}'
→ {"action": "pass", "rule_id": null, "description": null, "counts_for_auto_firewall": false,
   "evaluation": {"score": 4, "threshold": 10, "sensitivity": "medium", "relaxed": false, "conversation": true, "bonus": 0,
                  "fields": [{"part": "json", "name": "content", "rules": [["100003", 10], ["100004", 20]],
                              "why": ["names a sensitive system file", "runs `cat` after ';' on a sensitive target"],
                              "weight": 20, "context": ["an AI conversation: a fifth"], "score": 4}]}}
```

The same command in `GET /item?host=127.0.0.1;cat+/etc/passwd` scores 40 (20 for the command,
half again for an argument named `host`, 10 for naming `/etc/passwd`) and is blocked as
`100004` at any sensitivity. `fields` lists the fields that matched anything, worst first (at most
20), each with its rules' points before weighing, `why` for each rule, its weight in percent,
`context` saying why the weight and the points are what they are, and its score; `excepted` names
rules an exception left out there. `conversation` says the body was read as a model's
conversation, `relaxed` that it was weighed down for credentials, `bonus` and `signals` what the
request as a whole added.

`url` is a path with its query or a whole URL (its host then decides the exceptions), `headers`
an object or `[name, value]` pairs, `body` text or `body_base64` bytes (at most 1 MiB).
`waf_sensitivity`, `waf_relax_authenticated` and `waf_exceptions` try other settings than the
zone's. `action` is `block`, `log` or `pass`, as the zone's `waf` would have it.

### The automatic firewall

With `auto_firewall` on, every 30 seconds the zone's recent security events (managed rule blocks
it is sure of, firewall blocks, rate limit hits) are counted, and the zone's own rules are kept up to date:

| Rule | When | Does |
| --- | --- | --- |
| addresses (`managed_by: auto_firewall`) | `auto_firewall_threshold` attacks (default 10) within `auto_firewall_window` seconds (600) | `auto_firewall_action` (`block`, `managed_challenge` or `js_challenge`) for `auto_firewall_ban` seconds (86400), extended while it goes on; IPv6 by /64 |
| networks (`managed_by: auto_firewall_networks`) | `auto_firewall_networks` on and at least `auto_firewall_network_ips` (10) data centre / VPN / listed addresses of one ASN attacked | `managed_challenge` for the whole ASN (the fleet's own addresses and programs that say what they are excepted); home ISPs are never taken as a whole |
| security level | `auto_firewall_surge` (50; 0 off) different attackers within the window | `under_attack` for an hour after the surge was last seen, then back to the level before |

A managed rule block is sure enough when it was found in the path, a query argument, a header or
a form field, or was certain (20 or more) wherever it was: a prompt that only looked like an
attack, or one blocked at `high` in a JSON body, never gets its sender banned. Hits only logged
(`waf: log`) do not count either; an event carries `"weak": true` when it does not count.

Banned addresses also count against their threat score on every zone.

A node started with `--ban-export <file>` (`FUCF_BAN_EXPORT`) writes the addresses banned by rules
with the action `block` (not `managed_challenge`) into that file as an nftables script: three
sets of the table `inet fucf` (below), each element with the time its ban has left. It
is checked every 30 seconds and written again when the addresses change. The host loads it (`nft -f`)
and drops those addresses itself, with rules of its own choosing. IPv6 bans of the automatic firewall,
which are by /64, go into a third set, `banned6net`, as prefixes (`2001:db8:1:2::/64`); it is declared
with `flags interval`, which a set of prefixes needs, while `banned4` and `banned6` keep the flags they
had, so a host that loaded an older file loads the new one without deleting its sets first. A rule's own
key is read the same way: an address goes into `banned4` or `banned6`, an IPv6 network of /16 or longer
into `banned6net`; IPv4 networks and shorter IPv6 networks are not exported. A set can only be used by
rules of its own table, so the host's rules go into `inet fucf` too, for example:

```
nft add chain inet fucf input '{ type filter hook input priority -10; }'
nft add rule inet fucf input tcp dport { 80, 443 } ip saddr @banned4 drop
nft add rule inet fucf input tcp dport { 80, 443 } ip6 saddr @banned6 drop
nft add rule inet fucf input tcp dport { 80, 443 } ip6 saddr @banned6net drop
```

### L3/4 protection

Every node also watches the floods it can see on its own sockets, before any zone is known
(`src/edge/ddos.rs`). It counts per source (an IPv4 address, an IPv6 /64) and per prefix
(an IPv4 /24, an IPv6 /48), in windows of 10 seconds:

| Measure | Counted on | Flag (env) | Default per source |
| --- | --- | --- | --- |
| new TCP connections | HTTP, HTTPS, `--proxy-listen`, `--proxy-tls-listen`, Spectrum TCP | `--ddos-connections` (`FUCF_DDOS_CONNECTIONS`) | 500 a second |
| half-open connections | TLS handshakes that fail or take over 10 s; connections that send no request before the 15 s first-request timeout | `--ddos-half-open` (`FUCF_DDOS_HALF_OPEN`) | 500 per 10 s |
| UDP datagrams | the HTTP/3 sockets (`--http3-listen`, `--proxy-h3-listen`, the QUIC mux of `--quic-fallback`), Spectrum UDP | `--ddos-datagrams` (`FUCF_DDOS_DATAGRAMS`) | 50000 a second |
| invalid QUIC Initials | Initials under 1200 bytes (every HTTP/3 socket); on the QUIC mux also first-contact Initials that do not decrypt, ClientHellos without a server name, and holds that exceed what a ClientHello can be | `--ddos-quic-invalid` (`FUCF_DDOS_QUIC_INVALID`) | 1000 per 10 s |

A prefix may do `--ddos-prefix-factor` (10) times what one source may. A threshold of 0 switches
that measure off, a factor of 0 the prefixes; `--ddos false` (`FUCF_DDOS`) switches the whole thing
off. The defaults are meant never to hit a carrier-grade NAT address or a big office: browsers open
a handful of connections per site, and 50000 datagrams a second is an HTTP/3 upload of about
500 Mbit/s.

One source may also hold at most 2048 connections open at a time at a listener, 256 once half of the
listener's 20000 places are taken (HTTP/3: a quarter of that, of 4096 places), and a prefix four times as many. One
more is closed; nobody is banned for it. 500 places are kept for the nodes of the fleet and what `--ddos-allow`
lists. An HTTP/2 or HTTP/3 connection without a request for 3 minutes is ended, and so is one whose visitor reads
nothing of its answer for 5 minutes.

A source or prefix that reaches a threshold within one window is banned for `--ddos-ban` seconds
(600); each further ban of it lasts twice as long, up to `--ddos-ban-max` (86400), and a source is
forgotten that long after its last ban ran out. A banned source's new connections are closed at
once and its datagrams dropped; connections it already has are left alone. Bans are this node's
own (each node sees its own traffic), held in memory and lost when the process restarts.

UDP source addresses can be forged, so a ban from the two UDP measures keeps the source off UDP
only (browsers fall back from HTTP/3 to TCP); TCP-based bans cover both. Never banned: the
addresses of the fleet's nodes and `--edge-ip`, what `--ddos-allow` (`FUCF_DDOS_ALLOW`, comma
separated) names (addresses, CIDR networks, or IP lists as `$name`, read again whenever the
configuration changes, so adding an address to such a list lifts its ban; an entry that does not parse stops the node from starting, a list that does not exist is logged), and addresses that are
not public (loopback, private, link-local, `100.64.0.0/10`, ULA): behind a load balancer without
PROXY protocol every visitor has its address. With `--proxy-protocol` the address in the header is
the one counted. A prefix that holds a spared address is never banned as a whole.

The counters are a fixed table of 32768 slots (about 2 MiB); at most 8192 bans are kept, and when
that is not enough the bans that end soonest go first. A busy source keeps its slot against a
flood of single packets from forged addresses, and a slot taken over starts from zero, so the table
can forget a counter but never ban someone for counts they did not make.

With `--ban-export` the bans go into the same file. Addresses join `banned4` and `banned6net` (an
IPv6 source is a /64), IPv4 /24s go into a new set `banned4net`, IPv6 /48s into `banned6net`; bans
from UDP alone go into `udpbanned4`, `udpbanned4net` and `udpbanned6net`, which take effect only
where the host writes rules for them, for example
`nft add rule inet fucf input udp dport 443 ip saddr @udpbanned4 drop`. A network inside another
network of the same set is left out (interval sets refuse overlaps).

The node's status (`GET /fleet`, `nodes[].status.ddos`) shows the thresholds, what was counted and
refused since the start, how many slots count something now, and up to 50 bans in force:

```json
{
  "enabled": true,
  "window_seconds": 10,
  "thresholds": { "connections_per_second": 500, "half_open_per_window": 500, "udp_datagrams_per_second": 50000, "quic_invalid_per_window": 1000, "prefix_factor": 10, "ban_seconds": 600, "ban_max_seconds": 86400 },
  "counted": { "connections": 120450, "half_open": 312, "udp_datagrams": 9876543, "quic_invalid": 1204 },
  "quic_invalid": { "undecodable": 12, "no_sni": 1100, "oversized": 2, "undersized": 90 },
  "refused": { "tcp_connections": 5021, "udp_datagrams": 0 },
  "tracked": 412, "capacity": 32768, "spared_ranges": 3,
  "bans_total": 2, "remembered": 2, "active_bans": 1,
  "bans": [{ "source": "203.0.113.7", "reason": "connections", "udp_only": false, "until": "2026-11-29T10:20:00Z", "offences": 1 }]
}
```

Each ban is also logged (at most 10 a minute; the rest are counted in the next line).

## Backups

```
GET /backup        everything the fleet replicates (configuration, accounts, Workers KV, D1) as one
                   gzipped JSON bundle; admins, or a token with "Backup Read"
```

Every node also writes one every 6 hours into `<data dir>/backups` (the last 28 are kept;
`FUCF_BACKUP_DIR`, `FUCF_BACKUP_EVERY_HOURS`, `FUCF_BACKUP_KEEP`). A node started with
`--restore-from <bundle>` (`FUCF_RESTORE_FROM`) merges one in (what is newer there stays).
`.github/workflows/backup.yml` keeps an encrypted copy away from every node.

### A node lost for good loses nothing answered

A change (anything but `GET`/`HEAD`/`OPTIONS` that succeeds: configuration, accounts, Workers KV,
D1, also a Worker's own KV and D1 writes) is answered only once another node has saved it too. The
answer then carries `fucf-copies: <n>`, the number of nodes that hold it (this one included).

| Flag (env) | Default | |
|---|---|---|
| `--write-copies` (`FUCF_WRITE_COPIES`) | `2` | nodes that must hold a change before it is answered; `1` answers at once, as before |
| `--write-wait-ms` (`FUCF_WRITE_WAIT_MS`) | `5000` | how long a change waits for them; past it the change is answered anyway (it stays made, and is pushed as soon as a peer answers) |
| `--write-strict` (`FUCF_WRITE_STRICT`) | off | answer such a change `503` (code `1099`) instead; it is still made here and pushed later, so retrying it is safe only where it is idempotent |
| `--failover-after-mins` (`FUCF_FAILOVER_AFTER_MINS`) | `10` | after this long without a word from the primary node of a KV namespace or D1 database, the leader (the lowest-named node online) gives it another one: KV to itself, D1 to the copy furthest along; `0` never |

A change waits only when some peer answers at all: a node cut off from every other one answers at
once (counted in `durability.short`). Failover happens only on a leader that sees more than half of
the full nodes (configured, or heard of since it started) and has been running for the whole window,
so a fleet of two never fails over by itself (move a D1 primary by hand: `PUT
/accounts/{id}/d1/database/{db}/primary`).

`GET /system` → `durability`: `{copies, wait_ms, strict, held, short, max_wait_ms}` (`held`: changes
that had to wait and got their copy; `short`: those answered without one; `max_wait_ms`: the longest
wait).

Not replicated, so still lost with their node: Workers Analytics Engine points, request logs and
the node's own counters (analytics are merged into the peers' reports every few minutes).

## Reference

Every route below sits under `$BASE` (`/client/v4`). What a call needs beyond the route is given as
its JSON body; fields not named are left alone by `PATCH` and take their defaults on `POST` / `PUT`.

Conventions:

- `CRUD /x` means `GET /x` (list), `POST /x` (create), and `GET`, `PUT` (replace), `PATCH` (change the
  fields given), `DELETE` on `/x/{id}`. A delete answers `{"id": "…"}`.
- Lists take `page` and `per_page` (1 to 5000) and answer `result_info`
  (`page`, `per_page`, `count`, `total_count`, `total_pages`).
- Objects that belong to a zone carry `id`, `zone_id`, `created_on` and `modified_on`.
- Accelerate nodes (`--role accelerate`) answer every write with `409`.
- Errors: `400` for a body that does not check out (the message says which field), `404` for an
  unknown object, `409` for a conflict (a name taken, a node out of touch), `403` for what the
  credentials may not do.

### Signing in (no credentials needed)

```
GET    /auth/status                       {"initialized", "role", "writable", "panel_host", "sign_in_check"}
POST   /auth/setup                        {"token", "email", "password"}: the first administrator; only while there is none,
                                          and only with this node's API token
POST   /auth/login                        {"email", "password"}: a session, or {"second_step": {"ticket", "methods"}}
POST   /auth/second_step                  {"ticket", and one of "code" (TOTP), "backup_code", "passkey" (a WebAuthn assertion)}
POST   /auth/passkey/begin                a challenge for signing in with a passkey alone
POST   /auth/passkey/finish               the WebAuthn assertion
GET    /auth/oauth/login                  starts single sign-on with the OIDC provider set in /oauth/config
GET    /auth/oauth/callback               where the provider sends the browser back
POST   /auth/oauth/handoff                the session for the sign-in the callback just finished (see below)
```

#### Single sign-on: how the session reaches the panel

The provider's answer must say the address is verified (`email_verified: true`); an address it
does not say it checked opens no panel account, unless `/oauth/config` has `"trust_email": true`
(default false: set it only for a provider that does check its users' addresses).

`/auth/oauth/callback` trades the provider's code for its tokens (`{issuer}/token`, with the PKCE
`code_verifier`; `client_secret` only when one is set), reads the e-mail address from
`{issuer}/userinfo` (or the ID token) and then sends the browser to `/#/?oauth_handoff=1`. No
session token is ever put in an address. The callback leaves a single-use code in the cookie
`fucf_handoff` instead (`HttpOnly`, `SameSite=Lax`, `Path=/client/v4/auth/oauth/handoff`,
`Max-Age=60`, `Secure` over HTTPS), and the panel trades it with `POST /auth/oauth/handoff` for
`{"token", "user"}`, as `/auth/login` answers. The code works once on any node of the fleet and
for 60 seconds, and only the browser that started the sign-in holds it. A wrong, spent or
expired code (or no cookie) is answered with `401` and error `2004`; the cookie is cleared either
way.

A failed sign-in ends at `/#/?oauth_error=<code>`. The codes carry no token, code, secret or
response body; the details go to the node's log at `warn` level:

| Code | Meaning |
|---|---|
| `provider:<error>` | the provider sent the browser back with this OAuth `error` (`access_denied`, `login_required`, ...); `provider:provider_error` when it was not a plain word |
| `missing_code`, `missing_state` | the callback lacks `code` or `state` |
| `missing_oauth_cookie`, `invalid_or_expired_state` | the `fucf_oauth` cookie from `/auth/oauth/login` is gone, expired (10 minutes) or for another sign-in |
| `oauth_not_configured` | single sign-on is off or incomplete |
| `token_exchange_failed:<class>` | `{issuer}/token` could not be reached: `dns`, `connect`, `timeout`, `tls`, `read`, `url` or `other` |
| `token_exchange_rejected:<error>[:<detail>]` | `{issuer}/token` refused, with its OAuth `error` (`invalid_grant`, `invalid_client`, ...). For the texts of our own provider (`workers/auth`) a detail follows: `expired` (code unknown or expired), `used`, `redirect_uri`, `pkce`, `client`, `user`, `code` |
| `token_exchange_rejected:http_<status>` | refused without an OAuth error object |
| `invalid_token_response` | the token answer is not a JSON object |
| `userinfo_missing_email` | neither `/userinfo` nor the ID token names an e-mail address |
| `no_panel_account`, `account_disabled`, `account_error` | the address may not sign in here (no account and no auto-provisioning; disabled) |

When our own provider answers `invalid_grant` with "invalid or expired code", the callback asks
again a few times over about eight seconds: that provider keeps the code in Workers KV on the node
that served `/authorize`, and the node that asks may see it only once replication brings it over.
A code that is not found is not spent, so asking again weakens nothing; any other refusal is final.

### Your account (panel sessions only)

```
GET    /account                           who is signed in, sessions, passkeys, whether two-step verification is on
POST   /account/logout
POST   /account/password                  {"current", "new", "keep_tokens"?}: answers {"revoked_tokens"}
POST   /account/totp/begin                {"secret", "uri", "qr_svg"} for an authenticator app
POST   /account/totp/enable               {"code"}: answers ten {"backup_codes"}
POST   /account/two_factor/disable        {"password"}
POST   /account/backup_codes              {"password"}: ten new codes, the old ones stop working
POST   /account/passkeys/begin            registration options
POST   /account/passkeys                  the WebAuthn registration
DELETE /account/passkeys/{id}
DELETE /account/sessions/{id}             sign one session out
```

A panel session lasts 30 days, and ends sooner when unused for 7 days. A new password signs out every other session and revokes the user's API tokens and every grant
given to an agent, since whoever knew the old password may have made some. With
`"keep_tokens": true` the API tokens stay; the agents' grants go regardless. An administrator's
reset of someone's password revokes all of that user's tokens too. The Global API Key goes with the
API tokens: a new password removes it unless `keep_tokens` is given, a reset always.

### Users, single sign-on and the audit trail (admins)

```
GET    /users
POST   /users                             {"email", "role": "admin|editor|viewer", "password"}; without "password" one is
                                          made up and answered this once as "password"
PATCH  /users/{id}                        {"role", "disabled", "reset_password": true, "reset_two_factor": true}
DELETE /users/{id}                        the last administrator cannot be removed, demoted or disabled
GET    /oauth/config                      the OIDC provider for single sign-on; "client_secret" comes back as "***"
PUT    /oauth/config                      the whole configuration
GET    /audit                             the last 300 sign-ins, account and user changes, node actions
```

### Zones

See "Zones and DNS records" above. `PATCH /zones/{id}` takes `{"type": "full|partial"}` and
`{"paused": true|false}`.

#### Who a zone belongs to

A zone belongs to the user who made it. Users who are not administrators (editors and viewers)
see and change only their own zones: `GET /zones` and `GET /analytics` leave the others out, and
every path under `/zones/{id}` answers another user's zone with `404` (code `1001`, "Zone not
found"), the same as a zone id that does not exist. Zones that have no owner (those from before
owners existed, and those made with the fleet's own API token) are the administrators' only.
Administrators see every zone.

```
GET    /zones/{id}                        "owner": {"id": "<user id>" | null, "type": "user"}
PATCH  /zones/{id}                        {"owner": "<user id>"}, {"owner": {"id": "<user id>"}}, or
                                          {"owner": null} (administrators only): give the zone to that user,
                                          or to nobody; an unknown user id is 400 and changes nothing
POST   /zones                             a zone made by somebody who is not an administrator may not be
                                          at, below or above a zone of another user (409);
                                          "owner" may not be sent here (400)
```

On top of their role, users who are not administrators may only read account-level objects
(IP lists, steering, proxy rules, nodes, ...): any other method there is `403` (code `2010`).
Workers, workflows, KV namespaces and D1 databases are different: each belongs to an account, as a
zone does, and a user sees and changes only their own (see
[Workers accounts: owners, CPU time and quotas](#workers-accounts-owners-cpu-time-and-quotas)).
A user's API tokens and Global API Key reach no further than the user, whatever zones the token
names.

### Zone settings

```
GET    /zones/{id}/settings               [{"id": name, "value": …, "editable": true}, …]
GET    /zones/{id}/settings/{name}
PATCH  /zones/{id}/settings/{name}        {"value": …}
```

| Setting | Values (default first) |
| --- | --- |
| `ssl` | `flexible` (HTTP to the origin), `full` (HTTPS, certificate not checked; new zones start with it), `strict` (HTTPS, checked) |
| `mtls` | `off`, `on`: only visitors with a verified client certificate, see [Visitor client certificates](#visitor-client-certificates-mtls) |
| `always_use_https` | `false`, `true`: 302 from HTTP to HTTPS (new zones start with `true`, see [above](#a-new-zone-waits-for-its-name-servers)) |
| `waf` | `block`, `log`, `off`: the managed ruleset |
| `waf_sensitivity` | `medium` (score 10), `high` (5), `low` (20): see [The managed ruleset](#the-managed-ruleset) |
| `waf_relax_authenticated` | `false` (default), `true`: the JSON or text body of a request with API credentials that look real counts a quarter |
| `waf_exceptions` | `[]`: at most 64 of `{"hosts": [], "paths": [], "rules": [], "parts": [], "description": "", "enabled": true}` |
| `development_mode` | `false`, `true`: bypass the cache |
| `http2`, `http3` | `true`, `false` |
| `edge_nodes` | `[]` (every node) or node names |
| `security_level` | `medium`, `off`, `essentially_off`, `low`, `high`, `under_attack` |
| `bot_fight_mode` | `low`, `off`, `medium`, `high`: see [Programs and bot fight mode](#programs-and-bot-fight-mode) |
| `scrape_limit` | `off`, `log`, `on`: see [The scraping limit](#the-scraping-limit) |
| `pentest_guard` | `on`, `off`: see [The pentest guard](#the-pentest-guard), with `pentest_guard_hosts` (`{}`; host name or `*.name` to `on` or `off`), `pentest_guard_visible` (`false`) and `pentest_guard_confirm` (`true`) |
| `challenge_script` | `true`, `false` |
| `browser_cache_ttl` | `0` (leave the origin's headers alone) to `31536000` seconds |
| `hsts_max_age` | `0` (no header) to `63072000` seconds; `hsts_include_subdomains`: `false`, `true` |
| `grpc` | `true`, `false` |
| `email_routing` | `false`, `true` |
| `decoy_subdomains` | `false`, `true` |
| `auto_firewall` | `false`, `true`, with `auto_firewall_threshold` (10), `auto_firewall_window` (600), `auto_firewall_ban` (86400), `auto_firewall_action` (`block`, `managed_challenge`, `js_challenge`), `auto_firewall_networks` (`true`), `auto_firewall_network_ips` (10), `auto_firewall_surge` (50; 0 off); ranges: threshold 1 to 100000, window 60 to 86400 s, ban 60 to 2592000 s, network ips 2 to 100000, surge 0 or 5 to 1000000 |
| `auto_level_restore`, `auto_level_until` | `""`, `0`: kept by the automatic firewall while it holds the zone in `under_attack` (the level to go back to, and until when in unix seconds); not meant to be set by hand |
| `error_pages` | `{}`, or HTML templates by key: see "Custom error pages" below |
| `origin_check_path` | `""` (no checks), or a path such as `/healthz` (at most 256 bytes): see [Origins](#origins-health-checks-weights-and-session-affinity) |
| `origin_check_interval` | `30`: 10 to 3600 seconds between two checks of an address |
| `session_affinity` | `false`, `true`: requests from one visitor address start with the same origin address |
| `cache_tier_node` | `""`, or the name of a node (at most 64 bytes): tiered cache, see [Cache](#cache) |
| `non_secret_request_headers` | `[]`, or at most 64 header names (any case, each once): the request headers the zone's transform rules set whose values are no secret, so accelerate nodes started with their credential are sent them; see [What accelerate nodes are not sent](#what-accelerate-nodes-are-not-sent) |
| `cache_chunking` | `0` (off), or `524288` to `33554432` bytes: objects of at least this size are cached in 512 KiB chunks, see [Cache](#large-objects-in-chunks) |
| `cache_stream_miss` | `false` (default), `true`: a large file that is fetched to be stored is passed on to its visitors meanwhile, see [Large files passed on while they are stored](#large-files-passed-on-while-they-are-stored) |
| `origin_preconnect` | `false` (default), `true`: the connection to the origin is made while the visitor's TLS handshake goes on, see [Connections to origins](#connections-to-origins) |
| `cache_reserve` | `off`, `on`: what the disk tier lets go of the zone is kept in the nodes' Cache Reserve, see [Cache Reserve](#cache-reserve) |
| `cache_deception_armor` | `on` (default), `off`: Cache Deception Armor, see [Cache](#cache) |
| `cache_ignore_tracking_params` | `false` (default), `true`: tracking parameters (`utm_*`, `fbclid`, `gclid`, …) are left out of the cache key, see [Cache](#cache) |
| `cache_vary_headers` | `[]`, or at most 8 request header names (any case) an answer may name in its `Vary` and still be kept, one copy per value; `["origin"]` for files other sites load, see [Copies by request header](#copies-by-request-header) |
| `early_hints_links` | `[]`, or at most 16 `Link` header entries added to the zone's HTML pages: see [Preload hints](#preload-hints-instead-of-early-hints) |
| `image_resizing` | `false`, `true`: `/cdn-cgi/image/<options>/<path>` serves the zone's own images resized, see [Image resizing](#image-resizing) |
| `api_shield_schema_action` | `none`, `log`, `block`: what to do with a request whose body breaks its API operation's schema, see [API Shield](#api-shield) |
| `api_shield_fallthrough_action` | `none`, `log`, `block`: the same for a request to a host with API operations that matches none of them |
| `dns_transfer_to` | `[]`, or at most 16 addresses or networks (`192.0.2.53`, `2001:db8:53::/48`) that may transfer the zone: see [Zone transfers](#zone-transfers-axfr) |
| `page_shield` | `{"enabled": false, "mode": "report_only", "policy": "", "alerts": false}`: see [Page Shield](#page-shield) |
| `managed_headers` | `[]`, or the ids of the Managed Transforms that are on: see [Managed Transforms](#managed-transforms) |
| `hotlink_protection` | `"off"`, `"on"`: the zone's images refused (403) to other sites' pages, see [Scrape Shield](#scrape-shield) |
| `hotlink_allowlist` | `[]`, or at most 32 lower-case host names (`partner.example.net`, `*.cdn.example.org`) whose pages may show the images all the same (fcf's own) |
| `email_obfuscation` | `"off"`, `"on"`: e-mail addresses in the zone's HTML hidden from collectors |
| `server_side_exclude` | `"off"`, `"on"`: `<!--sse-->` blocks left out for suspicious visitors |
| `ai_bots_protection` | `"disabled"`, `"block"`: AI crawlers refused (403), see [AI crawlers](#ai-crawlers) |
| `ai_bots_scope` | `"all"`, `"training"`: which AI crawlers the block and the robots.txt entries cover (fcf's own) |
| `is_robots_txt_managed` | `false`, `true`: `/robots.txt` answered with entries for the AI crawlers below the origin's file |
| `web_analytics` | `"off"`, `"on"`: the zone's pages count their own views, see [Web Analytics](#web-analytics) |

```sh
curl -s -X PATCH $BASE/zones/$ZONE/settings/security_level -H "Authorization: Bearer $TOKEN" -d '{"value": "high"}'
```

#### Preload hints (instead of Early Hints)

No `103 Early Hints` answer is ever sent: hyper 1.x, which serves the visitors, has no way to send
an informational answer before the final one (its HTTP/1 encoder turns a 1xx into a 500, and a
request gets exactly one answer). In its place, `early_hints_links` lists `Link` header entries that
the edge joins into one `Link` header on the zone's `200` answers whose `Content-Type` is HTML. A
`Link` header from the origin is kept next to it; other answers (assets, redirects, errors, the
edge's own pages) get nothing. The hints arrive with the page's headers, so they help while the body
is on its way, not while the origin is still working on the page.

```sh
curl -s -X PATCH $BASE/zones/$ZONE/settings/early_hints_links -H "Authorization: Bearer $TOKEN" -d '{"value": [
  "</app.css>; rel=preload; as=style",
  "</fonts/a.woff2>; rel=preload; as=font; crossorigin",
  "<https://cdn.example.com>; rel=preconnect"
]}'
```

- Two forms only: `<URL>; rel=preload; as=TYPE` and `<URL>; rel=preconnect`, each optionally with
  `crossorigin` (bare, `=anonymous` or `=use-credentials`). Parameters are unquoted, in any order and
  case; they are sent written one way (`</app.css>; rel=preload; as=style`).
- `URL` is a path of the site (`/app.css`, not `//…`) or an `https://` URL, in printable ASCII
  without spaces, quotes, commas, semicolons, angle brackets or backslashes.
- `TYPE` is one of `audio`, `document`, `embed`, `fetch`, `font`, `image`, `object`, `script`,
  `style`, `track`, `video`, `worker`; `as` is refused on a preconnect.
- At most 16 entries of at most 512 bytes each, and at most 4096 bytes for the header they make.
  Anything else (another `rel`, an unknown parameter, a second link in one entry) refuses the whole
  value with `400`, naming the entry (`early_hints_links[1]: …`).
- Response header rules (transform rules) run after it and can remove or replace the header.

#### Image resizing

With `image_resizing` on, `https://<host>/cdn-cgi/image/<options>/<path>` answers with the zone's
own `<path>` (and the request's query), resized and encoded again. Off (the default), such a path
goes to the origin like any other.

```sh
curl -s -X PATCH $BASE/zones/$ZONE/settings/image_resizing -H "Authorization: Bearer $TOKEN" -d '{"value": true}'
curl -sI https://example.com/cdn-cgi/image/width=400,format=webp/photos/a.jpg
```

- The original is fetched as if the visitor had asked for `<path>` with `GET`: the firewall, rate
  limits, waiting rooms, rules, Workers and the cache all see that path, not `/cdn-cgi/image/…`
  (so a rule that blocks `/photos/` also blocks the resized copies). Conditional and `Range` headers
  are not passed on for the original; they apply to the result.
- `<path>` is a path of the site, or an `http(s)://` URL of the request's own host. Another host,
  `//…`, a user name in the URL, a bare `/` and the edge's own `/cdn-cgi/` paths answer `400`; the
  endpoint is no proxy for other sites. Methods other than `GET` and `HEAD` answer `405`.
- Options, comma separated; unknown options and unusable values are ignored:

  | Option | Values |
  | --- | --- |
  | `width`, `w` / `height`, `h` | pixels; larger values are taken as 4096 |
  | `fit` | `scale-down` (default: fit in the box, never enlarge), `contain` (fit in the box, enlarging if needed), `cover` (fill the box, cutting off what is over, enlarging if needed), `crop` (as `cover`, but an original smaller than the box is cut to it, not enlarged), `pad` (as `contain`, centred on a canvas of the box's size: white for JPEG, transparent otherwise) |
  | `quality`, `q` | 1 to 100, JPEG only (default 85) |
  | `format`, `f` | `jpeg` (or `jpg`), `png`, `webp`; `auto` and anything else keep the original's format |

  With one side given, the other follows the original's ratio. WebP is written lossless (the encoder
  is pure Rust and has no lossy mode). EXIF rotation is applied and an ICC profile is kept; other
  metadata is dropped.
- Only a `200` JPEG, PNG or WebP of at most 16 MiB and 50 megapixels (read from the image header
  before anything is decoded) is transformed; no side of a result is longer than 4096 pixels. Each
  node runs two transformations at a time on blocking threads; a request that waits more than
  10 seconds for its turn gets the original.
- Anything else goes to the visitor as it came, with `fcf-resized: original; <why>`, where `<why>` is
  `animated` (APNG, animated WebP), `unsupported` (another type), `unchanged` (no size and no other
  format or JPEG quality asked), `too-large`, `undecodable` or `busy`. Errors, redirects and other
  statuses from the original's pipeline pass through untouched, without the header.
- A result carries `fcf-resized: <width>x<height>`, its own `Content-Type`, `Content-Length` and
  `ETag` (`If-None-Match` answers `304`), and `fcf-cache-status: MISS` or `HIT`. It is cached under
  the original's bytes and the options, for as long as the cache may keep the original: an original
  the cache does not keep (`DYNAMIC`, `BYPASS`) is transformed on every request. The original still
  goes through the pipeline each time, so once the edge serves a new original (it expired or was
  purged), its results are made again.

#### Scrape Shield

Three settings named and valued as Cloudflare's (strings `"on"` / `"off"`, all `"off"` by default:
Cloudflare turns e-mail obfuscation and server-side excludes on for new zones, fucf does not change
pages nobody asked it to change), and the allowlist, which is fucf's own.

```sh
curl -s -X PATCH $BASE/zones/$ZONE/settings/hotlink_protection -H "Authorization: Bearer $TOKEN" -d '{"value": "on"}'
curl -s -X PATCH $BASE/zones/$ZONE/settings/hotlink_allowlist -H "Authorization: Bearer $TOKEN" -d '{"value": ["partner.example.net", "*.cdn.example.org"]}'
curl -s -X PATCH $BASE/zones/$ZONE/settings/email_obfuscation -H "Authorization: Bearer $TOKEN" -d '{"value": "on"}'
```

Hotlink protection (`hotlink_protection`):

- A request is refused with `403` (the edge's `1xxx` page, see [Custom error pages](#custom-error-pages))
  when its `Referer` is another site's and it asks for an image. An image is a path whose last
  segment ends in `.gif`, `.ico`, `.jpg`, `.jpeg`, `.png`, `.webp` or `.avif` (any case): that is
  decided before the cache, so an image the cache holds is refused all the same and nothing is fetched
  for the request. Any other answer is refused once it is there (from the cache or the origin) when its
  `Content-Type` is `image/gif`, `image/x-icon`, `image/vnd.microsoft.icon`, `image/jpeg`,
  `image/jpg`, `image/pjpeg`, `image/png`, `image/webp` or `image/avif`: this catches `/photo?id=1`
  and encoded paths. SVG is not counted (it is often a document).
- The `Referer` passes when it is missing or empty (typed URLs, privacy settings, apps), or when its
  host (lower case, port and final dot dropped) is the zone's name, a name below it, the host asked
  for (a custom hostname's own pages), or matches `hotlink_allowlist`. Anything else is refused,
  including a `Referer` that does not read as `scheme://host…` (a malformed one is never taken for the
  zone's own).
- A path with a `hotlink-ok` directory in it (`/img/hotlink-ok/logo.png`, case-sensitive) passes
  whatever the `Referer`, as on Cloudflare.
- `hotlink_allowlist`: at most 32 host names in lower case, each once; `*.example.net` covers every
  name below `example.net` but not `example.net` itself (at least two labels after `*.`). IP
  addresses, ports, schemes and paths are refused (`400`, naming the entry).
- It runs after the firewall, API Shield, the human check and rate limits (an attack is still counted
  and logged as such), before redirects, waiting rooms, Workers and the cache, for every method. A
  resized image (`/cdn-cgi/image/…`) is protected through its original. Refusals are not security
  events.

E-mail obfuscation (`email_obfuscation`):

- In HTML answers (`Content-Type: text/html`, status 200 or 4xx/5xx; uncompressed, gzip, deflate,
  brotli or zstd bodies of at most 4 MiB as sent and 2 MiB decoded), each address in the text becomes
  `<span class="__cf_email__" data-cfemail="HEX">[email&#160;protected]</span>`, and each
  `href="mailto:…"` of an `<a>` becomes `href="/cdn-cgi/l/email-protection#HEX"`. `HEX` is a key byte,
  then each byte of the address (for a link: everything after `mailto:`) XOR the key, in hex; the key
  is random per address. The page gets `<script src="/cdn-cgi/scripts/email-decode.js" defer></script>`
  (before its last `</body>`, else at the end), which puts the addresses back; a browser without
  scripts shows `[email protected]`, and a hidden link leads to a short page at
  `/cdn-cgi/l/email-protection` saying why. Both are served by the edge for any host.
- Left as they are: everything between `<!--email_off-->` and `<!--/email_off-->`; the content of
  `script`, `style`, `textarea`, `title`, `noscript`, `iframe`, `xmp`, `noembed`, `noframes` and
  `plaintext`; everything inside `svg`, `math`, `select`, `datalist` and `template`; comments; every
  attribute but `href` of `a` (a span cannot go into an attribute, so `title="ann@example.com"` stays
  visible); a `mailto:` whose value holds a character reference other than `&amp;`, `&lt;`, `&gt;`,
  `&quot;`, `&apos;`, `&commat;`, `&period;` or a numeric one. Tags are read as the HTML tokenizer reads
  them (quoted attributes may hold `>`), and only an address in text or that one attribute value is
  replaced, so no tag or attribute is ever broken; a page that ends inside a tag keeps that tail as it
  is.
- An address is `local@domain`: the local part of letters, digits and `. _ % + -` (at most 64), the
  domain of at least two labels with a top-level label of letters.
- Pages are rewritten as they leave the edge, after the cache: the cache keeps the origin's page, so
  turning the setting off takes effect at once. The answer goes out uncompressed (compressed again for
  the visitor as any other), with a new `Content-Length` and a weakened `ETag`. Larger pages and bodies
  the edge cannot decode go out unchanged. Worker answers are rewritten too; the edge's own pages and
  the zone's custom error pages are not.
- A page whose `Content-Security-Policy` does not allow scripts from its own origin keeps
  `[email protected]`: the decoder cannot run there.

Server-side excludes (`server_side_exclude`): what a page has between `<!--sse-->` and `<!--/sse-->`
is left out (the two comments stay) for a visitor the zone's security level takes for suspicious: a
threat score of 80 and up at `low`, 25 and up at `high`, 50 and up at every other level. The same
pages and limits as e-mail obfuscation apply; as the cut is made after the cache, a cached page is cut
for each visitor by their own score.

#### AI crawlers

A zone can refuse the crawlers of AI companies and ask them in its `robots.txt` not to come. The
settings are named and valued as Cloudflare's bot management fields, and can be set either through
`/zones/{id}/settings/{name}` or through Cloudflare's endpoint:

```
GET        /zones/{id}/bot_management               {"ai_bots_protection", "is_robots_txt_managed", "ai_bots_scope"}
PUT/PATCH  /zones/{id}/bot_management               the fields given change, all in one write or none
GET        /zones/{id}/bot_management/ai_crawlers   the crawlers the edge knows
```

```sh
curl -s -X PUT $BASE/zones/$ZONE/bot_management -H "Authorization: Bearer $TOKEN" \
  -d '{"ai_bots_protection": "block", "is_robots_txt_managed": true}'
curl -s $BASE/zones/$ZONE/bot_management/ai_crawlers -H "Authorization: Bearer $TOKEN"
# [{"token": "GPTBot", "operator": "OpenAI", "purpose": "training", "user_agent": true}, ...]
```

- Tokens need Zone Settings Read / Write, as for the settings themselves. `PUT` and `PATCH` both
  change only the fields they name. Any other field of Cloudflare's bot management (`fight_mode`,
  `enable_js`, `crawler_protection`, ...) is refused with `400` unless it is `null`: fucf has none of
  them, and taking `fight_mode: true` without doing it would mislead. `ai_bots_protection:
  "only_on_ad_pages"` is refused too (the edge cannot tell which pages carry ads).
- The list (`src/edge/aibots.rs`, `AI_CRAWLERS`, from each operator's own crawler documentation):
  GPTBot, OAI-SearchBot, ChatGPT-User (OpenAI); ClaudeBot, Claude-SearchBot, Claude-User
  (Anthropic); Google-Extended (Google); Applebot-Extended (Apple); CCBot (Common Crawl);
  Bytespider (ByteDance); PerplexityBot, Perplexity-User (Perplexity); meta-externalagent,
  meta-externalfetcher (Meta); Amazonbot (Amazon); DuckAssistBot (DuckDuckGo); MistralAI-User
  (Mistral AI). Each has a `purpose`: `training` (gathers training data), `search` (builds an AI
  search index) or `assistant` (fetches a page a person asked an assistant about).
  Google-Extended and Applebot-Extended are robots.txt tokens only (`"user_agent": false`): Google
  and Apple crawl with their search crawlers and read these tokens to know what they may train on,
  so they appear in the robots.txt entries and never block anything.
- Matching is by User-Agent alone, the token as a whole word in any case: `GPTBot/1.2` and
  `(compatible; gptbot)` match, `NotGPTBot`, `GPTBotX` and `GPTBot-Fake` do not. No search
  engine's own crawler (Googlebot, Bingbot, Applebot, DuckDuckBot, ...) is on the list, and a
  request the reputation check verified as a search engine's crawler (its User-Agent from that
  engine's own network) is never taken for an AI crawler, even if its User-Agent names one too. The
  operators that publish their crawlers' addresses do so as lists of real networks, which this
  repository does not carry; load them into an [IP list](#ip-lists) and write `ip.src in $name` if
  you want them. A crawler that sends a browser's User-Agent is not recognized.
- `ai_bots_protection: "block"`: a request from a listed crawler in scope gets `403` (the edge's
  block page, naming rule `ai_bots`; replaceable with the `block` custom error page) and a security
  event of source `ai_bots` whose rule id is the crawler's token. It is checked after the custom
  firewall rules and API Shield, before the security level, rate limits and managed rules, so a
  firewall `skip` rule lets a crawler in (`http.user_agent contains "ChatGPT-User"`). `/robots.txt`
  itself is never refused. Paused zones block nothing.
- `ai_bots_scope: "training"` (fcf's own) leaves the `search` and `assistant` crawlers out of both
  the block and the robots.txt entries; `"all"` (the default) covers every one.
- `is_robots_txt_managed: true`: a `GET` or `HEAD` for exactly `/robots.txt` (the path as the
  visitor sent it) is fetched through the normal pipeline (rules, cache, Worker, origin), asked of
  the origin without `Accept-Encoding`, `Range` or validators and as a `GET`, then:
  - a `200` gets, below the origin's bytes exactly as they came (plus a line break if the last line
    had none, then an empty line), a block from `# BEGIN fucf managed AI crawler rules` to
    `# END fucf managed AI crawler rules` with one `User-agent:` line for each crawler in scope and
    `Disallow: /`. Agents the origin's file already names in a `User-agent:` line (any case, a
    `# comment` ignored, a `/version` after the token ignored) are left out: the origin's own rules
    for them stand, whatever they say. Line breaks follow the origin's (CRLF if its first line ends
    with one). With nothing left to add, the origin's answer goes out as it is;
  - a `404` or `410` becomes a `200` with the block alone;
  - anything else (redirects, errors, a body the origin compressed anyway) goes out as it came;
  - the answer is `text/plain; charset=utf-8` with its own `Content-Length` (a `HEAD` gets the
    length and no body); `ETag`, `Last-Modified` and `Accept-Ranges` are dropped because the body
    is no longer the origin's. The cache keeps the origin's file, so a change of the setting takes
    effect at once; the edge compresses the answer for the visitor as any other.
  - A file that would pass 500 KiB with the block in it (RFC 9309's least size crawlers read) goes
    out unchanged.
  This is independent of the block: robots.txt entries alone ask politely and refuse nothing.
- Rule fields, whatever the settings: `fcf.bot.ai_crawler` (bool) is true for a request from a
  listed crawler (never a verified search engine), and `fcf.bot.ai_crawler.purpose` is `training`,
  `search`, `assistant` or empty. Example: a firewall rule
  `fcf.bot.ai_crawler.purpose eq "training" and not starts_with(http.request.uri.path, "/blog/")`
  with `block`.

#### Custom error pages

`error_pages` replaces the pages the edge writes by itself with the zone's own HTML. The value is an
object with at most these four keys (any other key is refused); each template is at most 64 KiB
(65536 bytes of UTF-8, longer is refused). An empty string is the same as leaving the key out and is
not stored. The whole object is replaced on every `PATCH`; `{}` removes every template.

| Key | Replaces |
| --- | --- |
| `5xx` | the edge's page for an error in reaching the origin: 502, 521, 522, 525, 530 (a 5xx the origin itself sends is passed on untouched) |
| `block` | the firewall's block page (403: managed rules and `block` firewall rules) |
| `ratelimit` | the rate limit page (429) |
| `1xxx` | any other page the edge writes for a request of the zone: unreadable requests (400), payload too large (413), HTTP/3 not enabled (421), worker failures (500, 503) |

Placeholders, each replaced in a single pass (a value that looks like a placeholder is not expanded
again). Every value but `::ERROR_BOX::` is HTML-escaped (`& < > " '`), so it is safe in text and in
quoted attributes.

| Placeholder | Value |
| --- | --- |
| `::RAY_ID::` | the request's Ray ID (as in the `fucf-ray` header) |
| `::STATUS::` | the status code |
| `::CLIENT_IP::` | the visitor's address |
| `::HOST::` | the host name the visitor asked for |
| `::NODE::` | the node's location code, as the default page shows it (`SIN`) |
| `::ERROR_BOX::` | the main part of the default page: its stylesheet and everything in its `<body>`, as is (what it takes from the request is escaped where the default page is built) |

Only pages meant for a browser are replaced. gRPC requests, requests that are not page loads
(`Sec-Fetch-Mode` other than `navigate`, an `X-Requested-With` header, or no `text/html` in
`Accept`) and the human check's pages are answered as before, and so are pages written before the
request is known to belong to the zone (unknown hosts, `/cdn-cgi/`, loops, the node's traffic limit,
the "node updating" page). The status code and the headers stay as they are (`Retry-After`,
`Cache-Control: no-store`, ...); only the body changes, with `Content-Type: text/html; charset=utf-8`.

```sh
curl -s -X PATCH $BASE/zones/$ZONE/settings/error_pages -H "Authorization: Bearer $TOKEN" \
  -d '{"value": {"5xx": "<h1>Back soon</h1><p>Error ::STATUS::, Ray ID ::RAY_ID::</p>::ERROR_BOX::", "ratelimit": ""}}'
```

### DNSSEC

```
GET    /zones/{id}/dnssec                 status, and the DS record to give the registrar
PATCH  /zones/{id}/dnssec                 {"status": "active|disabled"}
```

Records are signed online (ECDSA P-256, algorithm 13) with minimal NSEC answers.

### Zone transfers (AXFR)

A secondary name server at another provider keeps the zone resolving when the whole fleet is gone.
The zone setting `dns_transfer_to` lists who may transfer it: addresses, or networks written as
`address/prefix`, at most 16.

```sh
curl -s -X PATCH $BASE/zones/$ZONE/settings/dns_transfer_to -H "Authorization: Bearer $TOKEN" \
  -d '{"value": ["192.0.2.53", "2001:db8:53::/48"]}'
# from 192.0.2.53, against any node's DNS listener:
dig @ns1.example.net example.com AXFR
```

- Transfers are AXFR over TCP, on the DNS listener of every node (`--dns-listen`). A query from an
  address not listed, for a zone with DNSSEC on (it is signed per query, there is nothing to hand
  over) or of a class other than IN is answered `REFUSED`. There is no IXFR and no TSIG: the address
  is the only check, so list the secondaries' own addresses rather than wide networks.
- What is sent: the SOA, the zone's NS records, every record, and the SOA again. A proxied name
  (of a zone that is not paused) is sent as the addresses of every edge node that is not an
  accelerate node (TTL 300) in place of its A, AAAA and CNAME records: the origin stays hidden, and
  a secondary cannot steer visitors, so it answers with all the nodes.
- NOTIFY: about 2 seconds after the zone's serial changes, each node that is not an accelerate node
  sends a NOTIFY (UDP, port 53) to every single address in `dns_transfer_to` (networks get none),
  once, without waiting for an answer; the secondary then transfers the zone at once instead of at
  its next refresh. It is always on: there is no flag for it.

### DNS query counts

```
GET    /zones/{id}/dns_analytics          the queries the node answering this call answered for the zone;
                                           ?fleet=1 (or ?node=NAME): every node's (that node's), asked now and added up
```

```json
{ "total": 1520, "by_type": { "A": 900, "AAAA": 400, "HTTPS": 200, "MX": 20 }, "by_rcode": { "NOERROR": 1500, "NXDOMAIN": 20 } }
```

Each node counts on its own since it started, and the counts are not synced. With `fleet=1` the
answer is the sum, with `by_node` (`[{"node", "total", "since"}]`: each node's share and when it
started counting) and `nodes` (who answered); see [Views gathered on read](#views-gathered-on-read).

Every standard query of class IN for a name in the zone is counted, over UDP and TCP, by the type
asked (`TYPE<n>` for types without a name here) and by the answer (`NOERROR`, `NXDOMAIN`, `REFUSED`,
otherwise `RCODE<n>`; a name that does not exist counts as `NXDOMAIN` even where DNSSEC answers it
with a minimal NSEC). Zone transfers are not counted. The counts are kept in this node's memory
since it started, so they start again at zero after a restart and other nodes have their own; a zone
nobody asked about answers `{"total": 0, "by_type": {}, "by_rcode": {}}`.

### Cache

```
POST   /zones/{id}/purge_cache            {"purge_everything": true} | {"files": [url, …]} | {"prefixes": [url prefix, …]}
                                          | {"hosts": [host, …]} | {"tags": [tag, …]}
GET    /zones/{id}/purge_cache/{purge_id} what the purge took on each node, as the nodes tell it
POST   /zones/{id}/cache/prefetch         {"files": [url, …], "nodes": [name, …]}: the nodes fetch the URLs into their caches
GET    /zones/{id}/cache/analysis         what the cache did for the latest requests, and why the rest was not cached
                                          (fleet=1: on every node; node=NAME: on that one)
POST   /warp/purge_cache                  the same, for the edge's own /cdn-cgi/fucf-warp cache
GET    /warp/purge_cache/{purge_id}       the same
```

- `files`, `prefixes`, `hosts` and `tags` can be given together; everything any of them names goes.
  A body that names nothing (and no `purge_everything`) is refused. The answer is
  `{"id": "<zone id>", "purge_id": "<id>", "purged": <objects removed on this node>}`.
- `files` are whole URLs with their query (`https://www.example.com/app.js?v=2`), `prefixes` the
  start of URLs (`https://www.example.com/images/`); the scheme is ignored, so both the HTTP and the
  HTTPS copy go. A URL is matched as the cache keys it: the host in any case and with or without
  its default port, tracking parameters (`utm_*`, `fbclid` and the like) left out, so the copy kept
  for `/` also goes when its first visitor came with `?utm_source=…`. A URL without a query string
  also takes the copies of its path kept with one (`/app.js` takes `/app.js?v=3`).
- `GET …/purge_cache/{purge_id}`: every node applies a purge as it reaches it (within seconds) and
  tells what it took in its status (`"purges": [{"id", "objects", "at"}]`, the last 20), which
  reaches this node with its next report. The answer is `{"id", "objects": <removed on the nodes
  that told>, "applied": <nodes that told>, "waiting": <online nodes that have not yet>, "nodes":
  [{"node", "self", "online", "purged": <objects, or null>}]}`; a node out of touch applies it when
  it is back. The panel follows a purge this way for half a minute.
- `hosts`: everything of these host names (`www.example.com`; the zone's other names stay).
- `tags`: what the origin tagged with one of these in a `Cache-Tag` response header (comma
  separated, `Cache-Tag: product-1, listing`). Tags are compared exactly, case included. The header
  is kept with the copy and never sent to visitors.

A purge reaches every node through the configuration. An answer whose fetch began before a purge that
names it is not kept, in memory or on disk, so a purge is not undone by a request that was under way.

**Prefetch.** `POST …/cache/prefetch` has every node that serves the zone (or only `nodes`) fetch 1 to 30
whole URLs of the zone's proxied names now, so that the first visitor after a release or a purge finds
them. The answer comes when the nodes are done, after half a minute at most:

```json
{ "files": [{ "url": "https://www.example.com/app.js", "nodes": [
      { "node": "ams", "result": "stored", "reason": null, "status": 200, "bytes": 48213, "ms": 87 },
      { "node": "sgp", "result": "not_cached", "reason": "private", "status": 200, "bytes": 48213, "ms": 240 }] }],
  "nodes": [{ "name": "ams", "ok": true, "self": true }, { "name": "sgp", "ok": true, "self": false }] }
```

- `result`: `stored`, `fresh` (a copy was there), `not_cached` (`reason` as in the request log, below) or
  `failed` (`timeout`, `error`, `cut_off`, `purge_pending`, `not_this_zone`). Only what the zone's rules
  let into the cache is kept: a prefetch makes nothing cacheable.
- A node fetches as a visitor would, gzip, brotli and zstd accepted. Firewall rules, rate limits, the human
  check and the waiting room do not stop it, and it is not in the statistics or the log. What needs a
  sign-in (Access), a client certificate or a signature gives it nothing, and does not come into the cache.
  A Worker whose cache is off is not run (`worker`).
- A purge of the zone made in the last two minutes is waited for on each node first (up to 12 seconds).
- Each node fetches for itself, six URLs at a time and two calls at once; a node that is still at two
  earlier calls, or past its traffic limit, is `"ok": false, "error": "busy"` in `nodes`. With a
  tiered cache the nodes go through the upper tier as ever, but for a minute after a purge that may
  name the URL each asks the origin itself (the upper tier may not have heard of the purge yet).
- With an accelerate node, names it hands to a full node are not fetched (`failed`, status 503).

**Why not cached.** The request log's `cache_reason` ([Request log](#request-log)) says of every request that
the cache did not keep, why. `GET …/cache/analysis` reads the log the nodes have in memory (nothing is
counted or synced besides) and answers `{"since", "requests", "hits", "hit_ratio", "by_label": {label: n},
"by_reason": {code: n}, "paths": [{"host", "path", "reason", "count", "bytes", "avg_ms", "status", "method"}],
"more", "node", "nodes"}`: the 50 paths that cost the most trips past the cache, each with its reason.
What the edge answered by itself (a block, a redirect rule) is left out.

| `cache_reason` | Why |
| --- | --- |
| `not_static` | the path is no static file's, no cache rule caches it and the origin did not say `public` or `s-maxage` (nor give caches a lifetime of their own) |
| `page_as_file` | HTML, JSON or XML (not SVG) on a static file's path (Cache Deception Armor) |
| `no_store`, `private`, `no_cache` | the origin's `Cache-Control`, or the header for caches alone that stands in for it |
| `no_lifetime` | the rule caches only what the origin gives a lifetime (`bypass_by_default`), and it gave none; a Worker's answer without one |
| `expired` | a lifetime of 0, or an `Expires` already past |
| `set_cookie`, `vary` | the answer sets a cookie (and the rule does not take it off, or the visitor had one of that name already, see `strip_set_cookie`); its `Vary` names more than `Accept-Encoding`, the rule's `cache_key_headers` and the zone's `cache_vary_headers`, or it lets other sites' pages send cookies along (see [Copies by request header](#copies-by-request-header)) |
| `status` | a status that is not cached, or that the rule says not to |
| `encoding` | a `Content-Encoding` the visitor did not ask for |
| `range`, `too_large`, `stream` | a part of an object; over 32 MiB; `text/event-stream` |
| `purged` | a purge took it while it was fetched |
| `method`, `authorization`, `access` | the request: not GET or HEAD, or one that brings a body; with an `Authorization`; behind Access |
| `rule_bypass`, `dev_mode`, `long_key` | a cache rule with `cache: false`; development mode or a paused zone; the rule's key values are too long |
| `worker`, `not_public` | a Worker answered: its cache is off; its answer is not marked as public |
| `for_node` | fetched for another node, which keeps it |

(`by_reason` counts what would have been kept but was not there yet as `miss`.)

More of the cache:

- **A lifetime for the edge apart from browsers.** Where an answer has `Cloudflare-CDN-Cache-Control`, else
  `CDN-Cache-Control` (RFC 9213), the cache goes by that header alone: its `max-age`, `s-maxage`, `no-store`,
  `private`, `stale-while-revalidate` and the rest stand in for `Cache-Control`, and `Expires` is ignored. An
  empty one says nothing. A lifetime in it has any path cached, as `s-maxage` does. Browsers get the origin's own
  `Cache-Control` as it is (the zone's `browser_cache_ttl` leaves such an answer alone; a cache rule's
  `browser_ttl` still counts), without the `Age` once it is past their `max-age`. `CDN-Cache-Control` goes on to the visitor, for a CDN in front of this one;
  `Cloudflare-CDN-Cache-Control` does not. `Set-Cookie` and `Vary` keep an answer out as ever, and a cache rule's
  times come before the origin's. A `304` that leaves the header out keeps what the copy had, unless its
  `Cache-Control` changed: then that is what counts.

  ```
  Cache-Control: no-cache                       # browsers ask each time
  Cloudflare-CDN-Cache-Control: max-age=86400   # the edge keeps it for a day (purge it when it changes)
  ```
- The `Age` an answer comes with counts: `max-age=600` with `Age: 500` is kept for 100 seconds. An `Age` past
  the lifetime itself is ignored: the cache before this one keeps by other terms than it tells.
- A `304` that no longer lets the copy be kept (`private`, `no-store`) ends it: this visitor still gets it
  (`BYPASS`), the next request goes to the origin.
- A stream of events (`text/event-stream`) is passed on as it comes and never kept, whatever the rules say.

- `stale-while-revalidate=N` in the origin's `Cache-Control` (N at most a day): for N seconds past
  its freshness an expired copy is answered at once (`fcf-cache-status: UPDATING`) while one
  background request fetches a new one. Range requests, and requests made while the background queue
  is full, go to the origin as usual.
- How long a copy is kept: the cache rule's TTL, else the origin's `s-maxage`, else `max-age`, else
  its `Expires` counted from its `Date` (an `Expires` already past, or not a date, is not kept), else
  two hours for `200`.
- A miss the cache is likely to keep (a cache rule caches it, or its path is a file's) that asks for
  less than the object, `HEAD`, `Range: bytes=0-` (all of it, as browsers ask for media), or a
  revalidation (`If-None-Match`, `If-Modified-Since`), is fetched from the origin as a plain `GET`
  for the whole object and kept; the visitor gets what it asked for cut from it (`304` when its
  validators match, `206` with all of it, no body for `HEAD`), and such requests wait for one another's
  fetch like other misses. Any other `Range`, and pages, still go to the origin as asked.
- The memory tier is a segmented LRU: an object is stored on probation and becomes protected when it
  is asked for again (one read back from the disk tier is protected at once). Room is made from
  expired objects first, then those on probation, then protected ones, the least recently used
  first; protected objects take at most four fifths of the tier, beyond which the least recently
  used of them go back to probation. A crawler walking the site, or a burst of objects asked for
  once, pushes out other such objects, not the ones visitors keep asking for.
- The origin failing (unreachable, a timeout, `500`, `502`, `503`, `504`): a copy expired less than a
  day ago is answered (`STALE`), or less than N seconds ago with `stale-if-error=N` in its
  `Cache-Control`. A copy whose `Cache-Control` has `must-revalidate` or `proxy-revalidate` is never
  answered stale this way: the visitor gets the origin's error. A cache rule's `stale_if_error` and
  `stale_while_revalidate` set both times for what it matches, up to 7 days.
- A connection lost after the request was sent: `GET`, `HEAD` and `OPTIONS` (whose body, if any, is still at
  hand) are sent once more; anything else is not sent again, to this address or the next one, or through a fallback tunnel,
  since the origin may have acted on it (the visitor gets the error).
- Cache rules decide what is cached (see [Rules](#rules)); their `ignore_query` keeps one copy per path.
- Cache Deception Armor (zone setting `cache_deception_armor`, `on` by default; `off` caches as before
  and as Cloudflare does by default): an answer cached for its path's file extension alone (no
  `public` or `s-maxage` from the origin, no cache rule) is not kept when it is HTML or JSON
  (`text/html`, `application/xhtml+xml`, `application/json`, `application/ld+json`, `text/json`). The
  `;parameters` of the last path segment are not part of its name (`/account;x.css` has no extension),
  and a path with an encoded separator (`%2f`, `%5c`, `%3b`, `%3f`, `%23`, `%00`) is cached for its
  extension never. These are paths an origin reads as a page (`/account`) that would otherwise be kept
  as a file and handed to the next visitor.
- Tracking parameters stay in the key by default: the origin gets them and may write them into the
  page. With the zone setting `cache_ignore_tracking_params` on, `utm_*`, `fbclid`, `gclid`, `dclid`,
  `msclkid`, `yclid`, `mc_eid`, `_ga`, `igshid` and `spm` are left out of the key (the origin still
  gets them).
- Headers that frameworks build links, redirects or the method from, and that browsers never send,
  are taken off GET and HEAD requests the cache may answer (zone not paused, no development mode, no
  `Authorization`) before the zone's rules: `X-Forwarded-Host`, `X-Forwarded-Server`,
  `X-Forwarded-Scheme`, `X-Forwarded-Port`, `X-Forwarded-Prefix`, `X-Forwarded-SSL`, `X-Host`,
  `X-Original-Host`, `X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override`, `X-HTTP-Method`,
  `X-Method-Override` and `Forwarded`. They are not part of the key, so one visitor's values would end
  up in everybody's copy. A header a cache rule of the zone keys on (`cache_key_headers`) is kept, and
  transform rules, snippets and Workers may still set any of them for the origin.
- Tiered cache: with the zone setting `cache_tier_node` naming a node, every other node fetches the
  zone's GET and HEAD requests through that node (over HTTPS, the way a visitor would ask it), so
  its cache serves the whole fleet and only it asks the origin; pick one close to the origin. While
  that node has just failed, the origin is asked directly. The setting does nothing on the node it
  names, nor when it names no node of the fleet (it is not checked when saved), nor for requests
  that an origin rule or the record's `origin.node` already sends somewhere.

#### Large objects in chunks

With the zone setting `cache_chunking` at N bytes (524288 to 33554432; `0`, the default, is off), an
answer the cache stores that is a `200` of announced length (`Content-Length`) of at least N bytes,
sent without `Content-Encoding`, is kept in chunks of 512 KiB (524288 bytes) instead of as one copy:

- Visitors get the same answers as from a whole copy: the whole object, single ranges (`206`),
  `If-Range`, `304` to `If-None-Match` / `If-Modified-Since`, `HEAD`, `416`. A range request reads only
  the chunks it covers.
- The memory and disk tiers keep and drop chunks one by one like any other object, so a large object
  does not have to fit in a tier whole (the disk tier takes no single object over an eighth of its
  size). Node status counts chunks as objects.
- A chunk that was dropped while the copy is fresh is fetched again by itself: one request to the
  origin for the missing chunks, with `Range`, `If-Range` (the copy's strong `ETag`, else its
  `Last-Modified`) and `Accept-Encoding: identity`. Its answer is used only if it is a `206` for exactly
  those bytes of an object of the same length, `ETag` and `Last-Modified`
  (`fcf-cache-status: MISS`). A `200` (the origin ignores ranges, or the object changed) is used as the
  answer and stored whole this once; any other answer drops the copy and the request goes to the
  origin as it would without chunks. A copy with no validator (or only a weak `ETag`) is fetched again
  whole when a chunk is missing.
- Chunks of two versions are never served together: every fill is marked, and a chunk is only used
  with the copy it was cut for.
- An expired copy is answered stale (`stale-while-revalidate`, `UPDATING`; the origin failing,
  `STALE`) only when every chunk the request needs is still there.
- An expired copy is not fetched again while the object is the same. Otherwise the origin is asked with
  the copy's `ETag` or `Last-Modified`, for the whole as for a range; its `304` renews the copy
  and the visitor is answered from the chunks (`REVALIDATED`). When chunks the request needs are gone,
  the request for just those (above) asks both things at once: given as chunks of that version, they
  renew the copy too. An object that changed is fetched anew and kept in chunks again; a range of it is
  the origin's own `206`, which is not kept.
- Purges by URL, prefix, host, tag or everything take the chunks with the copy; `purged` counts the
  object once.
- Turning the setting off makes copies kept in chunks misses; they are replaced by whole ones.

What has not changed: no object over 32 MiB is cached; the origin's answer is read whole before the
visitor gets its first byte (unless `cache_stream_miss` is on, next); answers without `Content-Length`
are kept whole; a range request for an object that is not cached still goes to the origin as it is,
and its answer is not kept.

An expired copy kept whole is asked after for a range request too (`REVALIDATED`, a `206` cut from it), and
stands in for a failing origin (`STALE`) there as elsewhere.

#### Large files passed on while they are stored

An answer that is to be stored is read whole before its visitor gets the first byte. With the zone setting
`cache_stream_miss` on, one of announced length from 256 KiB (up to the 32 MiB that are cached) is passed on
as it comes and stored at the end:

- The visitor's label is `MISS` or `EXPIRED` as before. Requests for the same object meanwhile do not
  wait for it nor go to the origin: they get it from the start, from the same fetch (`HIT`).
- It is read from the origin as fast as that sends it, whatever the visitors' own pace (within the 128 MiB a
  node sets aside for answers being stored; past that an answer is passed on without being stored).
- An origin that breaks off in the middle is seen as a download that breaks off (the length was announced),
  where it would have been a `502`. Nothing is stored then, nor when all its visitors leave before the end.
- A purge while it comes: it is not stored, and who asks after the purge is not given it.
- Smaller answers, those without `Content-Length`, and what is fetched with no visitor waiting
  (`stale-while-revalidate`) are stored first, as before.

#### Cache Reserve

```
GET    /zones/{id}/cache/cache_reserve    {"id": "cache_reserve", "value": "off", "modified_on": …, "editable": true}
PATCH  /zones/{id}/cache/cache_reserve    {"value": "on"} | {"value": "off"}
```

The zone setting `cache_reserve` (also at `/zones/{id}/settings/cache_reserve`; Cloudflare's path
and answer shape; tokens need Zone Settings Read / Write) puts a third tier below memory and disk on
the nodes that have one. A node has one when it is started with `--cache-reserve-dir` (it needs the
disk tier and may be on another disk; give it a directory of its own, other than the disk tier's: `.c`,
`.k` and `.tmp` files there that are not cache files are deleted); without it the setting does nothing there.

- What the disk tier evicts of a zone with the setting `on` is moved into the reserve's directory
  instead of being deleted. A request that misses memory and disk is answered from there and the
  object is put back on disk and in memory; `fcf-cache-status` is what it would be for any cached
  copy (`HIT` when fresh; an expired one is revalidated or served stale by the usual rules).
- Only what the cache stored at all gets there: the same key (compression and cache rule parts
  included), the same headers, tags and freshness. A copy kept in chunks moves chunk by chunk.
- Like Cloudflare's, only objects fresh for at least 10 hours are taken (the origin's or the cache
  rule's TTL). Cloudflare also asks for a `Content-Length`; the cache knows the length of everything it
  stores, so that is not checked. Objects past serving stale (24 hours after expiry) without an `ETag`
  or `Last-Modified` are not taken either: they could only be fetched again.
- Caps, per node: `--cache-reserve-mb` (total, default 10240), `--cache-reserve-max-object-mb`
  (default 32; nothing over 32 MiB is cached anyway) and `--cache-reserve-days` (default 30, as
  Cloudflare's retention: an object not used for that many days goes). When it is full, the least
  recently used go first. It is kept over restarts: its files say what they are, and their
  modification time when they were last used.
- Every purge (by URL, prefix, host, tag, everything, and a node's "empty the cache") removes the
  matching objects from the reserve too, chunks included, whether the zone has it on or not. Unlike
  Cloudflare's, a purge by tag, host, prefix or everything deletes them at once.
- Turning the setting off stops writing and reading; what is kept stays until it ages out, is
  pushed out or is purged. There is no `cache_reserve_clear`: purge everything instead.
- Moving objects in is done in the background; when too many wait, evicted objects are simply
  deleted. Each node's `status` in `GET /fleet` shows `cache_reserve` (`bytes`, `objects`,
  `max_bytes`), `null` without one.

#### Compression

The edge compresses text answers (`text/*`, JSON, JavaScript, XML, SVG, WASM and the like) of 1 KiB
to 8 MiB with a known length on the way out, when the visitor's `Accept-Encoding` takes one of
`br` (brotli, quality 4), `zstd` (level 3) or `gzip` (level 5). The order is fixed, whatever the
q-values above zero say: brotli, then zstd, then gzip, so a browser that sends
`gzip, deflate, br, zstd` keeps getting brotli; `zstd` is used for clients that take it but not
brotli. A coding with `q=0` is never used. Answers already compressed by the origin, ranges, non-`200`
answers and `Cache-Control: no-transform` are left alone; the answer gets `Vary: accept-encoding` and
a strong `ETag` becomes weak. Nothing to configure.

The visitor's `Accept-Encoding` goes to the origin as it is, so an origin may answer compressed
itself. The cache keeps such a copy under the codings the visitor takes, out of `br`, `gzip` and
`zstd` (by q-value, as above), and only ever serves it to visitors that take exactly the same set:
a visitor without `zstd` never gets the copy an origin compressed with zstd for another one. A
compressed answer in a coding the visitor did not take (zstd or deflate to a client that did not
ask for it, several codings, or anything to a client that sent no `Accept-Encoding`) is passed on as
it came but not stored. An uncompressed answer is kept once for every client, as before.

Pages that get the challenge script put in (zone setting `challenge_script`) may come from the
origin as gzip, deflate, brotli or zstd; a zstd page with a window over 8 MiB is passed on as it is.

### Origins: health checks, weights and session affinity

```
GET    /zones/{id}/origins/health         what this node's checks say about the zone's origins;
                                           ?fleet=1 (or ?node=NAME): every node's own checks, asked now:
                                           {"origins": [{"name", "address", "healthy", "down_on": [node],
                                           "checks": [{"node", "healthy", "failures", "checked_at", "detail"}]}], "nodes"}
                                           ("healthy": no node that checked it finds it down); see
                                           "Views gathered on read"
```

```json
[{ "name": "app.example.com", "address": "192.0.2.10", "healthy": false, "failures": 2,
   "checked_at": "2026-11-28T12:00:00.000000Z", "detail": "HTTP 503" }]
```

- With `origin_check_path` set, every node asks each address of the zone's proxied A and AAAA
  records (wildcard names aside) for that path every `origin_check_interval` seconds: a GET for that
  name, reaching the address the way a request for the name would (the record's origin options, the
  zone's origin rules and SSL mode), with a 5 second timeout and the User-Agent
  `fucf-health/<version>`. Addresses an origin rule sends elsewhere, and paused zones, are not asked.
- A 2xx or 3xx status passes. After two failures in a row (no answer in time, an error, any other
  status) the address goes last for that name; one pass brings it back. `failures` counts the
  failures in a row, `detail` says what the last check got (`HTTP 200`, or why there was no answer),
  `checked_at` is empty until a first check is done. An empty array: nothing is checked.
- The answer is the checks of the node that answers the call: each node checks for itself, since
  what it can reach is what it sends requests to.
- A name with several proxied addresses takes them in turn by their `origin.weight` (1 when not
  given: weights 3 and 1 give the first address three requests of every four). With the zone
  setting `session_affinity`, the turn comes from the visitor's address, so the same visitor starts
  with the same origin address while the name's addresses stay the same. Addresses that fail their
  check, or refused a connection in the last 10 seconds, go last either way; only addresses reached
  the same way (the same origin options, the weight aside) stand in for each other.

#### Connections to origins

- Two address families: a name with IPv4 and IPv6 addresses, or a host with proxied A and AAAA records, is
  connected to at both as browsers do (RFC 8305): the second address is tried beside the first after
  250 ms, and the first connection that stands is used. An address that lost this way goes last for five
  minutes. (One that refuses is not waited out: the next address of the name, or the next record, has its
  turn at once.) A and AAAA records are taken as one server's two addresses
  unless a record of the host has a `weight`, `session_affinity` is on, or the other address fails its checks.
- `origin_preconnect`: when a visitor's TLS handshake for a host of the zone begins (over TCP or QUIC) and no
  connection to its origin is open that a request could use, one is made at once, TLS included, and the
  request that follows goes over it. One at a time per origin and server name, and four at most to one address;
  one that no request takes is closed after 5 seconds, and not made again for another 5. The origin rules are asked as for `GET /`. Not for gRPC,
  tunnels, `NODE` records on other nodes, or requests an accelerate node hands on. An origin that can only
  serve one connection at a time (a single-process development server, a synchronous worker without a proxy
  in front) is held up by a connection that says nothing: leave it off there.

### WebSockets

No setting and no API of their own: a WebSocket is a request of the zone like any other.

- Visitors open one over HTTP/1.1 (`Upgrade: websocket`), HTTP/2 (extended CONNECT, RFC 8441) or
  HTTP/3 (extended CONNECT, RFC 9220). All three take the same way: firewall rules, the WAF, rate
  limits, Access, origin rules, tunnels and `NODE` records apply, and the request counts in the
  zone's stats and security events. `Sec-WebSocket-Protocol` and `Sec-WebSocket-Extensions` go to
  the origin as they came, and its choice comes back.
- The origin is always asked with an HTTP/1.1 upgrade (a `GET` with `Connection: Upgrade`,
  `Upgrade: websocket`, `Sec-WebSocket-Version: 13` and a fresh `Sec-WebSocket-Key`), which any
  WebSocket server understands. Its `101` becomes the `200` an HTTP/2 or HTTP/3 visitor expects; a
  refusal (403, 426, ...) reaches the visitor as the origin wrote it; a 2xx that does not switch
  protocols becomes a 502.
- The edge follows the frames (RFC 6455). A side quiet for 30 seconds gets a Ping, whose Pong stays
  at the edge; a side that answered before and then says nothing for 90 seconds is gone, and both
  sides get a Close frame. Both sides quiet for 5 minutes: the connection ends with Close frames.
- When one side goes away without a Close frame, the other gets one: `1014` (bad gateway) for the
  visitor when the origin goes, `1001` (going away) for the origin when the visitor goes.
- When the process hands over to a new binary (`SIGUSR2`, a restart from the panel) open WebSockets
  get `1012` (service restart: reconnect now, the next process is listening), and `1001` when it
  stops; it waits for them to close, at most 2 seconds.
- TCP connections, the visitor's and the origin's, have keepalive on (probes after 60 seconds
  without traffic); HTTP/3 connections send a QUIC keepalive every 20 seconds.
- Bytes that are not WebSocket frames (another protocol under the same name) pass as they come,
  with the 5 minute idle limit only. Pings and Close frames are only added on the node that faces
  the visitor; nodes in between (`NODE` records reached through another node, tunnels) pass frames
  on.

### Certificates

```
GET    /zones/{id}/ssl/certificate_packs
POST   /zones/{id}/ssl/certificate_packs           {"hosts": [], "validation_method": "auto|dns|tls-alpn|http"} (a user's: at most 20 an hour, else 429)
GET    /zones/{id}/ssl/certificate_packs/{id}
PATCH  /zones/{id}/ssl/certificate_packs/{id}      try again now (at most every 10 minutes: else 429)
DELETE /zones/{id}/ssl/certificate_packs/{id}
CRUD   /zones/{id}/custom_certificates             {"certificate": PEM, "private_key": PEM, "hosts": []}
```

Without `hosts`, a certificate is for the apex and its wildcard. A zone has at most 50 packs unless
an administrator orders them. Trying again keeps the count of failures in a row, so the pause after
the next failure is as long as it would have been. A pack answers `status`
(`pending`, `active`, `failed`), `error`, `issued_on`, `expires_on`, `attempts`, `next_attempt`, and,
when the edge has a `--cname-base`, `dns_delegation`: the CNAME records a zone hosted elsewhere adds
once so that DNS-01 can be answered here. Private keys are never answered.

#### Visitor client certificates (mTLS)

A node started with `--mtls-ca <file>` (`FUCF_MTLS_CA`: one or more PEM CA certificates) asks every
visitor on its HTTPS and HTTP/3 listeners for a client certificate signed by one of them. It does not
require one: a visitor without a certificate goes on as before. A certificate that does not verify
(another CA, expired, not made for client authentication) fails the TLS handshake, for any host of
that node. Without the flag, nothing is asked and TLS is as before. Every node that serves such a zone
should have the same CA file.

A zone with the setting `mtls` at `on` answers 403 to every request without a verified certificate,
before its `/cdn-cgi/` paths, rules and origin. Plain HTTP, the HTTP/3 front (`--h3-front-listen`) and any
other way in that cannot see a verified certificate count as without one, so on a node without
`--mtls-ca` such a zone refuses everyone. The panel's own host and the answers to the fleet's ACME
HTTP-01 challenges are not affected. Rules can test `cf.tls_client_auth.cert_verified` (also
`fcf.client_cert_verified`) whatever the setting, and `/cdn-cgi/fucf-trace` shows
`client_cert=verified` or `client_cert=none`.

The CA is the node's, not the zone's: a certificate it signed passes every zone with `mtls` on.

#### Origin CA

```
GET    /zones/{id}/origin_ca          {"present": false}, or {"present": true, "certificate": PEM, "common_name",
                                      "created_on", "expires_on"}; never the CA's private key
POST   /zones/{id}/origin_ca          make the zone's CA (409 if it has one already)
DELETE /zones/{id}/origin_ca          remove it with its key; certificates it signed no longer chain to a new one
POST   /zones/{id}/origin_ca/sign     {"hostnames": [...], "days": 365}: sign a certificate for the origin
```

A zone can have its own private CA that signs certificates for its origin servers, so an origin can
serve HTTPS without a public CA. The CA is valid for 20 years, is constrained to the zone's names and
signs server certificates only (extended key usage `serverAuth`), so its certificates do not pass as
[visitor client certificates](#visitor-client-certificates-mtls). Its private key is kept with the zone,
like a DKIM key, so any node can sign; no answer ever holds it. There is one CA per zone: to rotate it,
`DELETE` it and `POST` a new one.

Signing takes `hostnames` (or `names`): 1 to 50 names, each the zone itself or a name below it, a
wildcard only as a leading `*.`, no IP addresses; and `days` (or `requested_validity`, required): 1 to
5475. A certificate that would outlive the CA is refused. The answer holds `certificate`,
`private_key` (made for this certificate and kept nowhere: it is shown this once), `ca_certificate`,
`hostnames`, `requested_validity` and `expires_on`. An origin serving such a certificate works with
`ssl` at `full`; `strict` checks against the public CAs only and refuses it.

```sh
curl -s -X POST $BASE/zones/$ZONE/origin_ca -H "Authorization: Bearer $TOKEN"
curl -s -X POST $BASE/zones/$ZONE/origin_ca/sign -H "Authorization: Bearer $TOKEN" \
  -d '{"hostnames": ["example.com", "*.example.com"], "days": 365}'
```

#### Custom hostnames (SSL for SaaS)

```
GET    /zones/{id}/custom_hostnames
POST   /zones/{id}/custom_hostnames          {"hostname": "shop.example.net", "custom_origin_server": "app.example.com"}
GET    /zones/{id}/custom_hostnames/{id}
PATCH  /zones/{id}/custom_hostnames/{id}     {"custom_origin_server": ...}: the only thing that changes
DELETE /zones/{id}/custom_hostnames/{id}
```

A custom hostname is a name that belongs to somebody else (a customer of a SaaS that runs on this
zone) served as this zone, with a certificate the fleet obtains for it. Requests for it go through the
zone's own pipeline: its firewall, rules, cache and settings apply, `http.host` is the
custom hostname, and cache entries are kept per host name. They reach the origin of
`custom_origin_server`, a host of the zone with a proxied record (empty: the zone apex), with the
custom hostname as `Host`. The token permission is `SSL and Certificates Read` / `Write`.

`hostname` is lowercased and stored without a trailing dot. It is refused (400) when it is not a public
DNS name a CA could certify: empty, longer than 253 characters, an IP address, a wildcard, non-ASCII
(use the `xn--` form), a reserved or private name (`.test`, `.local`, a single label, ...). It is refused
(409) when it is a zone of this fleet, a name below one or above one, whoever owns that zone; when it
is already a custom hostname of any zone; or when it is a name the fleet keeps for itself. It cannot be
renamed: delete it and create the new name. A zone has at most 100. Certificate-only zones have none,
and a zone whose DNS is hosted elsewhere has none unless the fleet has a `--cname-base` (see below).

Everything else in the answer is the server's and is ignored in a request body:

| Field | Meaning |
|-------|---------|
| `status` | `pending`, `active` or `failed` |
| `verify_txt` | a random label made for this custom hostname; part of its DCV delegation |
| `dcv_delegation` | `{"type": "CNAME", "name": "_acme-challenge.<hostname>", "content": "_acme-challenge.<verify_txt>.<zone>"}` (zone hosted elsewhere: `_acme-challenge.<verify_txt>.<zone>.<cname base>`); `null` when the fleet could not answer it |
| `cname_target` | where the owner points the name itself (`custom_origin_server`, or the zone) |
| `seen_at` | when a visitor first asked for it |
| `error`, `attempts`, `last_attempt`, `next_attempt` | the last failure and when the next order may start |
| `issued_on`, `expires_on`, `certificate` | the certificate in use; its private key is never answered |

The name's owner adds two records at their DNS: the name itself as a CNAME to `cname_target` (or an
address of the fleet), and `dcv_delegation`. The second one is the proof. The fleet makes no DNS
lookups of its own, and it cannot see other people's DNS; it orders the certificate with a DNS-01
challenge whose answer it publishes only at the delegation target of this one custom hostname. The CA
follows the owner's CNAME, so it validates only when the owner pointed the delegation at this zone's
custom hostname. HTTP-01 and TLS-ALPN-01 are never used for custom hostnames: they would only show that
the name reaches some node of the fleet, which is just as true when it points at another user's zone.
Authorizations the CA remembers from an earlier order are withdrawn, and the attempt fails, so that a
name proven for one zone never hands its certificate to another one.

Status changes:

- `pending`: created. Nothing is ordered until a visitor asks for it (a TLS handshake with its server
  name, or an HTTP request with its Host, at any node but an accelerate one), which shows that the
  name points here. A name that is not a created custom hostname never leads to an order, and never
  writes anything.
- `pending` or `failed` → `active`: the CA validated the delegation and issued. The name is served from
  then on.
- `pending` or `failed` → `failed`: the order failed (for example, no delegation yet); `error` says why.
  It is tried again after 10 minutes, doubling up to a day. A `failed` custom hostname is not served.
- `active`: renewed in the last third of the certificate's lifetime, whether or not anybody visits. A
  failed renewal keeps the certificate and the status, with the reason in `error`.

Orders are limited to 10 per zone and 30 for the whole fleet per hour (renewals included), and to 3
per pass (every minute and on every configuration change), one after the other, on the node holding
the fleet's ACME lease. When two nodes accept the same name for two zones at the same moment, the
older custom hostname keeps it on every node and the other one is neither served nor ordered. A zone created later at or above the name takes it over: the custom hostname is then
neither served nor renewed. Deleting a custom hostname, or its zone, deletes its certificate.

```sh
curl -s -X POST $BASE/zones/$ZONE/custom_hostnames -H "Authorization: Bearer $TOKEN" \
  -d '{"hostname": "shop.example.net", "custom_origin_server": "app.example.com"}'
# answer: "dcv_delegation": {"type": "CNAME", "name": "_acme-challenge.shop.example.net",
#                            "content": "_acme-challenge.0f3c...e9.example.com"}
```

#### Key exchange

Every TLS configuration of the process (the HTTPS and HTTP/3 listeners, origin pulls, ACME and the
outbound probes) is built from one crypto provider, aws-lc-rs. Next to `X25519`, `secp256r1` and
`secp384r1` it offers the post-quantum hybrid `X25519MLKEM768`. In TLS 1.3 the edge takes the group
the visitor's client prefers, so a browser that offers the hybrid gets it, and TLS 1.2 or a client
without it gets `X25519`; nothing to configure. Origin pulls offer the hybrid first, with a plain
`X25519` share alongside, so an origin without it costs no extra round trip.
`/cdn-cgi/fucf-trace` names the group of the connection as `kex=` (for example
`kex=X25519MLKEM768`); it is empty over plain HTTP and HTTP/3.

#### 0-RTT (early data)

Not offered, on HTTPS nor HTTP/3, and there is no switch for it. Session tickets are stateless,
sealed with keys each node makes at random, keeps in memory only and replaces every few hours (a
visitor resumes on the node that served it; another node shakes hands in full), and rustls only accepts early data with stateful,
single-use resumption, as a guard against replays. Over TCP the TLS layer also hands the connection
to HTTP only once the whole handshake is done and never reads early data out, so accepting it would
lose the request, and reading it after the handshake would save no round trip. Doing it soundly
means driving the handshake ourselves. Until then the tickets the edge hands out do not allow early
data, so clients resume with a normal 1-RTT handshake.

### Rules

All rule lists take an `expression` (empty matches every request), `description`, `enabled` (true)
and, where it applies, `priority` (lower first).

```
CRUD   /zones/{id}/firewall/rules         {"expression", "action", "challenge_every_time", "reconnect_seconds",
                                           "priority", "enabled", "description"}
CRUD   /zones/{id}/rate_limits            {"expression", "threshold", "period", "mitigation_timeout", "action",
                                           "characteristics", "status_codes", "enabled"}
CRUD   /zones/{id}/redirect_rules         {"expression", "target_url", "status_code", "preserve_query_string", "priority"}
CRUD   /zones/{id}/transform_rules        {"expression", "rewrite_path", "set_request_headers", "remove_request_headers",
                                           "set_response_headers", "remove_response_headers", "priority"}
CRUD   /zones/{id}/cache_rules            {"expression", "cache", "edge_ttl", "ignore_query", "cache_key_headers",
                                           "cache_key_cookies", "bypass_by_default", "stale_while_revalidate",
                                           "stale_if_error", "browser_ttl", "status_code_ttl", "strip_set_cookie",
                                           "priority"}
CRUD   /zones/{id}/origin_rules           {"expression", "origin_host", "origin_node", "origin_port", "origin_scheme",
                                           "host_header", "sni", "priority"}
CRUD   /zones/{id}/snippets               {"name", "expression", "script", "on_error", "priority"}: see [Snippets](#snippets)
```

| List | Fields |
| --- | --- |
| firewall rules | `action`: `block`, `js_challenge`, `managed_challenge`, `log`, `skip`. `challenge_every_time` (false): the two challenges ask on every matching request, whatever was passed before. `reconnect_seconds` (0 to 3600, default 0 = off), with it: a WebSocket that was let in and then broke may be opened again by the same browser for so long without a new check, up to 24 hours after the last one; one the visitor closed may not. Rules kept by the automatic firewall carry `managed_by`. |
| rate limits | `threshold` (≥ 1) requests per client per `period` (1 to 86400 s); `mitigation_timeout` 0 to 86400 s; `action`: `block` (default), `log`; `characteristics` and `status_codes`: see below |
| redirect rules | `target_url`: an `http(s)://` URL or a path; `status_code`: 301, 302 (default), 303, 307, 308 |
| transform rules | at least one action; `rewrite_path` starts with `/` and has no query; `host`, `content-length`, `transfer-encoding`, `connection` and `upgrade` cannot be set or removed. Every matching rule applies. |
| cache rules | `cache`: `true` caches whatever the file type, `false` never caches; `edge_ttl` 1 to 31536000 s; `ignore_query`: `true` keys the cache on the path alone, one copy whatever the query string (the origin still gets the query of the request that fetches it); `cache_key_headers` / `cache_key_cookies`: one copy per value of these request headers / cookies (see below); how long, see "A cache rule's times" below. The first matching rule wins. |
| origin rules | at least one of the overrides; `origin_scheme`: `http`, `https`; `origin_node`: an edge node to go through (zones of administrators only, as a private `origin_host`, see [Zones of users who are not administrators](#zones-of-users-who-are-not-administrators)) |

A cache rule's times (all optional; they count only with `cache: true`):

- `edge_ttl`: everything it matches is kept that long, whatever the origin says (`private` and `no-store`
  included; an answer with `Set-Cookie` is not kept, but see `strip_set_cookie`). Without it the origin's lifetime counts, and
  two hours for a `200` that has none; `bypass_by_default: true` (not together with `edge_ttl`) does not
  keep those that have none.
- `status_code_ttl` (at most 16): `[{"status_code": 404, "value": 60}, {"status_code_range": {"from": 500, "to":
  504}, "value": 5}]`, `from` or `to` may be left out. Seconds, before `edge_ttl`; the first entry that covers the
  status counts; 0 or -1 does not keep it. Server errors are kept 60 seconds at most, and `206`, `304`,
  `401`, `403`, `407` and `429` never. Statuses it does not name are cached as without it (`200`, `301`, `308`,
  `404`, `410`).
- `stale_while_revalidate` (0 to 604800 s): an expired copy goes out for that long while a new one is fetched in
  the background, in place of the origin's own directive; 0 never. `stale_if_error` (0 to 604800 s): the same
  while the origin fails, in place of the usual day. The origin's `must-revalidate` stands against both unless
  the rule has an `edge_ttl`. Both are read when a copy is found, so a change counts for what is kept already.
- `browser_ttl` (0 to 31536000 s): the `Cache-Control` visitors get (`public, max-age=N`; for 0 `public, max-age=0,
  must-revalidate`), `Expires` and `Age` taken off; before the zone setting `browser_cache_ttl`. It is for
  visitors alone: the copies on the nodes keep the origin's lifetime.
- `strip_set_cookie` (`false`): an answer that is not kept only because it sets a cookie has its `Set-Cookie` taken
  off and is kept. No visitor gets the cookie then, the first one included. The cookie stays on, and the answer
  is not kept, where it turns out too large to be, where the visitor came with a cookie of that name already (a session that is renewed: the page may
  be theirs), and on everything that would not be kept anyway: `private` or `no-store` without an `edge_ttl`,
  statuses that are not cached, `Vary: Cookie`, requests that are no `GET`. What a page says to a signed-in visitor
  is not looked at: do not let the rule match pages that differ by who asks, or that hold a form's one-time code.
- Set these once every node runs a build that knows them: an earlier node drops a
  field it does not know when it reads the rule, and caches as without it.

A rate limit's clients:

- `characteristics` (at most 4) say what tells one client from another: `ip` (alone when none is
  given), `asn`, `country`, `host`, `path`, `header:NAME`, `cookie:NAME` (names of letters, digits,
  `-` and `_`, at most 64). They are taken case-insensitively and kept in lower case, cookie names
  with their case. Several make one key: `["ip", "path"]` counts each address on each path apart.
  A request without the header or cookie counts under an empty value, so all such requests share
  one count; add `ip` to keep them apart. `asn` and `country` need the GeoIP databases.
  `ip` is the IPv4 address or the IPv6 /64 (one visitor has a whole /64 to choose from).
- `status_codes` (at most 20, 100 to 599, as numbers or strings): only requests answered with one of
  these count (`[401, 403]` against password guessing). They are counted once the answer is there,
  so the client that goes over is stopped from its next request on. Empty: every matching request.
- Counting is per node, with an approximate share of the other nodes' counts weighed in (see below).
  A client that one node holds back for 10 seconds or more is held back by the other nodes too, once
  they hear of it with the reports.
- Through the Rulesets API these are the `characteristics` and `counting_expression` of
  `http_ratelimit`: see [Rulesets](#rulesets). A cache rule's `ignore_query`, `stale_while_revalidate`,
  `stale_if_error` and `strip_set_cookie` are not shown there, and a change of the rule through its phase leaves them as they are.

Across the fleet a rate limit is approximate, not exact. With the reports the nodes send each other
anyway (every 15 to 60 seconds), each node tells the others its hottest counts: the clients whose
count in the current window passed half of the rule's `threshold`, at most 64 of them, each with
the end of the window it was counted in. A request is then judged by its count on the node that
serves it plus half the sum of the other nodes' counts for the same rule and client. A client
spread evenly over N nodes is then held back after about N/2 times its limit (4/3 of it on two
nodes) instead of N times, report lag aside.

- A node's count stops weighing in when its window ends; a node that tells the same client again
  in the same window replaces its count (a report that comes twice adds nothing), and a node never
  counts its own reports, which come back through the peers.
- It can let through more than the limit (a client under half of it on every node is never told,
  and reports lag) and, briefly, hold back a client a little early (the nodes' windows do not line
  up). For a hard limit, send the clients to one node.
- Memory is bounded: a node keeps at most 1024 of its own hot counts and 4096 clients of the
  others; clients whose key is longer than 512 bytes are counted on their node only.
- The key that is sent is what the rule tells clients apart by: visitor addresses, header and
  cookie values. It travels only inside the fleet's own authenticated report channel (`rate` in the
  reports of the `reports` sync domain) and is never logged. A node of an earlier build ignores it,
  so a fleet in the middle of a rolling upgrade counts as before on the nodes not yet upgraded.

```sh
curl -s -X POST $BASE/zones/$ZONE/rate_limits -H "Authorization: Bearer $TOKEN" -d '{
  "expression": "http.request.uri.path eq \"/login\"", "threshold": 5, "period": 60,
  "mitigation_timeout": 600, "characteristics": ["ip"], "status_codes": [401, 403]
}'
curl -s -X POST $BASE/zones/$ZONE/firewall/rules -H "Authorization: Bearer $TOKEN" -d '{
  "expression": "http.request.uri.path contains \"/admin\" and not ip.src in {198.51.100.0/24}",
  "action": "managed_challenge", "priority": 10, "description": "admin pages"
}'
curl -s -X POST $BASE/zones/$ZONE/redirect_rules -H "Authorization: Bearer $TOKEN" -d '{
  "expression": "http.host eq \"old.example.com\"", "target_url": "https://www.example.com/", "status_code": 301,
  "preserve_query_string": true
}'
```

#### Custom cache keys

By default a cached copy is keyed by scheme, host, path and query (tracking parameters such as
`utm_*` too, unless the zone setting `cache_ignore_tracking_params` is on) and the compressions the
client takes. A cache rule can add the values of some request
headers and cookies, for an origin that answers differently by them (a language, a device class, an
A/B variant held in a cookie): each value then gets a copy of its own.

```sh
curl -s -X POST $BASE/zones/$ZONE/cache_rules -H "Authorization: Bearer $TOKEN" -d '{
  "expression": "starts_with(http.request.uri.path, \"/shop/\")", "cache": true, "edge_ttl": 600,
  "cache_key_headers": ["Accept-Language"], "cache_key_cookies": ["variant"]
}'
```

- At most 8 names in each list, none empty or longer than 64 characters. Header names may hold
  letters, digits, `-` and `_` and are stored in lower case; cookie names may hold the token
  characters of RFC 6265 (letters, digits and ``!#$%&'*+-.^_`|~``) and keep their case
  (`Sess` and `sess` are two cookies). A name listed twice is refused.
- A header or cookie the request does not carry counts as an empty value. A header sent more than
  once counts as its values joined by commas; a cookie named more than once counts as its values
  joined by semicolons. Control characters in values are written `%XX`.
- A key that grows past 2048 bytes this way is neither looked up nor stored: such a request goes to
  the origin and is answered `fcf-cache-status: BYPASS`, so long header values cannot fill the
  cache. Rules without these fields key exactly as before, with no length limit.
- Purges find every copy: by URL or prefix they match the URL, whatever the header and cookie values.
- An origin's `Vary` may name `Accept-Encoding` and the headers in `cache_key_headers`, which the
  key already holds, and those of the zone's `cache_vary_headers` (next); a `Vary` on anything else
  (`Cookie` and `*` included) still keeps the response out of the cache. Each name multiplies the copies kept of every matching URL, so name only what
  the origin really varies on.

#### Copies by request header

A font, a script or an image that other sites load comes with `Vary: Origin` and an
`Access-Control-Allow-Origin` that names the asking site, so by default it is never kept. The zone setting
`cache_vary_headers` names the request headers an answer may vary on and still be kept: each value of them then
has a copy of its own.

```sh
curl -s -X PATCH $BASE/zones/$ZONE/settings/cache_vary_headers -H "Authorization: Bearer $TOKEN" -d '{"value": ["origin"]}'
```

- Only answers that say so are kept apart: one without `Vary` stays one copy for everybody. (`cache_key_headers`
  of a cache rule splits every answer it matches.) A `Vary` that also names a header not listed still keeps the
  answer out of the cache.
- `origin` covers `Access-Control-Request-Method` and `Access-Control-Request-Headers`, which servers name beside
  it. With it listed, a request that carries an `Origin` never gets a copy made for one without, nor leaves its own
  to others, unless the answer has `Access-Control-Allow-Origin: *`: S3 and servers like it speak of other sites
  only to requests that have an `Origin` they know.
- An answer with `Access-Control-Allow-Credentials: true` may be made for the visitor whose cookies came along: it
  is kept only where the origin says `public`, `s-maxage` or gives caches a lifetime of their own, or a cache rule
  caches it.
- At most 8 names. Refused: `*`, headers that tell visitors apart one by one (`Cookie`, `Authorization`,
  `User-Agent`, `Referer`, …), those the edge sets (`CF-*`, `X-Forwarded-*`, …) and `Accept-Encoding`, which is
  handled by itself. A URL keeps at most 16 copies by these values, the oldest going first.
- Purges by URL, prefix, tag or zone find every copy. A prefetch fetches the copy of requests without these
  headers. Workers' answers (their own cache) are not kept this way.
- A node on a build before this setting ignores it: such answers are not kept there. Before going back to such a
  build, switch it off and purge the zone: the old build would give the copy ordinary visitors left to every page.

### Rulesets

The same rules as Cloudflare rulesets, for Terraform's `cloudflare_ruleset`, cf-terraforming and
scripts written for Cloudflare. Nothing is stored twice: each phase's entrypoint ruleset is a view of
one of the lists above, its id is derived from the zone and the phase (the same on every node, for
good), and a rule's id is the id of the object behind it.

```
GET    /zones/{id}/rulesets                                   the phases that have rules (without the rules)
POST   /zones/{id}/rulesets                                   {"phase", "kind": "zone", "name", "rules": [...]}: a phase without rules yet
GET    /zones/{id}/rulesets/phases/{phase}/entrypoint         one phase (an empty one answers with no rules)
PUT    /zones/{id}/rulesets/phases/{phase}/entrypoint         {"rules": [...]}: the phase becomes these rules, in this order
GET    /zones/{id}/rulesets/{ruleset_id}
PUT    /zones/{id}/rulesets/{ruleset_id}                      as the entrypoint PUT
DELETE /zones/{id}/rulesets/{ruleset_id}                      the phase loses all its rules
POST   /zones/{id}/rulesets/{ruleset_id}/rules                one rule, last unless "position" says otherwise
PATCH  /zones/{id}/rulesets/{ruleset_id}/rules/{rule_id}      the top-level fields given change, the rest stays
DELETE /zones/{id}/rulesets/{ruleset_id}/rules/{rule_id}
```

Changes answer with the whole ruleset. In a PATCH, an `action_parameters` given replaces the old one
whole, and a new `action` starts without the old action's parameters. `position` is `{"before": id}` (`""` for the top), `{"after": id}`
(`""` for the bottom) or `{"index": n}` (from 1).

| Phase | List | Actions and parameters |
| --- | --- | --- |
| `http_request_firewall_custom` | firewall rules | `block`, `js_challenge`, `managed_challenge`, `log`, `skip` |
| `http_ratelimit` | rate limits | `block`, `log`; `ratelimit`: `requests_per_period`, `period`, `mitigation_timeout`, `characteristics`, `counting_expression` (see below) |
| `http_request_dynamic_redirect` | redirect rules | `redirect`; `action_parameters.from_value`: `target_url.value`, `status_code` (required), `preserve_query_string` |
| `http_request_transform` | transform rules (path) | `rewrite`; `action_parameters.uri.path.value` |
| `http_request_late_transform` | transform rules (request headers) | `rewrite`; `action_parameters.headers.{name}`: `{"operation": "set", "value"}` or `{"operation": "remove"}` |
| `http_response_headers_transform` | transform rules (response headers) | as above |
| `http_request_cache_settings` | cache rules | `set_cache_settings`; `action_parameters.cache` (required), `edge_ttl`: `{"mode": "override_origin", "default"}`, `{"mode": "respect_origin"}` or `{"mode": "bypass_by_default"}`, each with an optional `status_code_ttl`; `browser_ttl`: `{"mode": "override_origin", "default"}` or `{"mode": "respect_origin"}`; `cache_key.custom_key`: `header.include`, `cookie.include` (`check_presence` only empty) |
| `http_request_origin` | origin rules | `route`; `action_parameters`: `host_header`, `origin.host`, `origin.port`, `sni.value` |

- Whatever a rule says that this server cannot do is refused with a 400 that names the field
  (`rules[2].action_parameters.uri.query is not supported by this server`), never dropped. A PUT
  either lands whole or not at all.
- An expression of `true` is every request (stored as an empty expression, shown as `true`).
- A rate limit's `characteristics` must hold `cf.colo.id` (requests are counted on each node) and
  may add `ip.src` (the default), `ip.src.asnum`, `ip.geoip.country`, `http.host`,
  `http.request.uri.path`, `http.request.headers["name"]` and `http.request.cookies["name"]`, at most
  four besides `cf.colo.id`; they are the rate limit's own `characteristics` (`ip`, `asn`, `country`,
  `host`, `path`, `header:NAME`, `cookie:NAME`). `counting_expression` can only be the rule's own
  expression and the response code, `<expression> and http.response.code in {401 403}` (bracketed
  when the expression has an `or` or `xor`; the code alone for a rule of every request); it becomes
  `status_codes`. `requests_to_origin` is refused.
- A `skip` here skips the remaining custom rules, API Shield's actions, the security level, rate limits and the managed rules,
  so its `action_parameters` must say at least `"ruleset": "current"`, `"phases": ["http_ratelimit",
  "http_request_firewall_managed"]` and `"products": ["securityLevel"]` (or be left out). A narrower
  skip is refused rather than widened.
- A transform rule with a path, request headers and response headers shows in all three transform
  phases. A change through one phase touches only its part; the expression, description and
  `enabled` are shared, so changing them through one phase is refused while the rule is in others
  (change them with `/transform_rules`). Reordering one phase can change the order of a shared rule
  in the others, since the rule has one priority.
- Rate limits run in the order they were made: new ones can be added last, reordering is refused.
- The automatic firewall's rules are not shown and never replaced. An origin rule's `origin_node` and
  `origin_scheme` have no Cloudflare words: they are not shown and stay as they are.
- The ruleset's `name` and `description` are accepted and not kept (every entrypoint is `default`);
  `version` is always `"1"`, and a rule's `ref` is its id.
- Tokens: a path that names a phase (by name or by ruleset id) needs that phase's permission
  (Firewall Services for the first two, then Dynamic Redirect, Transform Rules, Cache Rules, Origin
  Rules); the list and `POST /rulesets` need Firewall Services, and the POST also the phase's own.

```sh
curl -s -X PUT $BASE/zones/$ZONE/rulesets/phases/http_request_late_transform/entrypoint \
  -H "Authorization: Bearer $TOKEN" -d '{
  "rules": [{
    "expression": "starts_with(http.request.uri.path, \"/api/\")", "action": "rewrite",
    "action_parameters": { "headers": { "x-from-edge": { "operation": "set", "value": "1" } } }
  }]
}'
```

### IP lists

Named lists of addresses and networks for the whole account, used in the rules of any zone as
`ip.src in $name`, as Cloudflare's account lists (also under `/accounts/{account id}/rules/lists…`).

```
GET    /rules/lists                                   every list, by name
POST   /rules/lists                                   {"name", "description", "kind": "ip"}
GET    /rules/lists/{list_id}
PUT|PATCH /rules/lists/{list_id}                      {"name", "description"}: what is given changes
DELETE /rules/lists/{list_id}                         refused (409) while a rule uses the list
GET    /rules/lists/{list_id}/items?search=           every item; search: in the address or the comment
POST   /rules/lists/{list_id}/items                   [{"ip", "comment"}, …]: added
PUT    /rules/lists/{list_id}/items                   [{"ip", "comment"}, …]: the list holds exactly these afterwards
DELETE /rules/lists/{list_id}/items                   {"items": [{"id"}, …]}
GET    /rules/lists/{list_id}/items/{item_id}
GET    /rules/lists/bulk_operations/{operation_id}    {"id", "status": "completed", "completed"}
```

A list answers `id`, `name`, `description`, `kind` (`ip`), `num_items`, `num_referencing_filters` (the
rules that use it, in every zone), `created_on`, `modified_on`; an item `id`, `ip`, `comment` (when
there is one), `created_on`, `modified_on`. The three item changes answer `{"operation_id"}`, as on
Cloudflare; here the change is done by then, and polling `bulk_operations` says `completed`.

- `name`: lowercase letters, digits and `_`, 1 to 50 of them, unique. Only `kind` `ip` is kept:
  hostname, ASN and redirect lists are refused.
- `ip`: one IPv4 or IPv6 address, or a network in CIDR form. A network is written with its host bits
  clear (`192.0.2.0/24`, not `192.0.2.1/24`: refused, the message says which network was meant); an
  address is kept without its `/32` or `/128`; IPv6 is kept in its short lowercase form; IPv4-mapped
  IPv6 addresses (`::ffff:192.0.2.1`) are refused: write them as IPv4. A visitor coming over an
  IPv4-mapped address is matched as IPv4.
- At most 100 lists and 10000 items a list; `description` and `comment` at most 500 characters.
- A body that names an address twice is refused. `POST` of an address the list has already keeps its
  item (and id); a `comment` given replaces the old one. `PUT` keeps the ids of the addresses that
  stay. A `DELETE` naming an id the list does not have is refused whole. Each change lands whole or
  not at all.
- Rules name lists, so a list a rule uses (enabled or not, in any zone) can be neither deleted nor
  renamed (`409`, naming the rules); change those rules first. A rule naming a list that does not
  exist is refused (`400`). Should a name still have no list behind it (a peer that has not caught up),
  `ip.src in $name` matches no address, so `not ip.src in $name` matches every one.
- A change to a list reaches the rules that use it at once: they are compiled again with the new
  addresses.

```sh
L=$(curl -s -X POST $BASE/rules/lists -H "Authorization: Bearer $TOKEN" \
  -d '{"name": "office", "kind": "ip", "description": "office networks"}' | jq -r .result.id)
curl -s -X POST $BASE/rules/lists/$L/items -H "Authorization: Bearer $TOKEN" \
  -d '[{"ip": "198.51.100.0/24", "comment": "head office"}, {"ip": "2001:db8:10::/48"}]'
curl -s -X POST $BASE/zones/$ZONE/firewall/rules -H "Authorization: Bearer $TOKEN" -d '{
  "expression": "http.request.uri.path contains \"/admin\" and not ip.src in $office",
  "action": "block", "description": "admin only from the office"
}'
curl -s -X DELETE $BASE/rules/lists/$L/items -H "Authorization: Bearer $TOKEN" \
  -d '{"items": [{"id": "<item id>"}]}'
```

### Security events

```
GET    /zones/{id}/security/events?limit=100      newest first (at most 5000), from the whole fleet
GET    /zones/{id}/security/events/search         filtered and paged: ?since=24h&source=&action=&country=&asn=&node=
                                                  &ip=&host=&q=&page=1&per_page=25, with facets for each filter
GET    /zones/{id}/security/bans?board=ips        who the automatic firewall banned or blocked, ranked by ips, asns
                                                  or countries: ?since=&country=&asn=&q=&all=1&page=&per_page=
POST   /zones/{id}/firewall/waf/score             score a request with the managed ruleset (see The managed ruleset)
GET    /zones/{id}/security/scraping              how many pages a client may read at this moment, and who is held back
                                                  (?fleet=1: on every node; ?node=NAME), see The scraping limit
GET    /steering/test?ip=&ua=                     where an address is placed, and its threat score
```

An event's `source` is `firewall`, `api_shield`, `ai_bots`, `ratelimit`, `security_level`,
`bot_fight` (its `rule_id` is the sign, its `description` the mode, the bot score and what took points
off it), `scraping` (its `rule_id` is `program`, `browser` or `address`, its `description` how many pages
were read, the limit and what made it so; the automatic firewall does not count these), `pentest_guard` (see
[The pentest guard](#the-pentest-guard)), `sign_in` (see [The check before a sign-in](#the-check-before-a-sign-in)), `vuln_patch` (its `rule_id` is the CVE, see [Vulnerability patches](#vulnerability-patches)),
`managed` or `origin`.

`search` leaves out origin errors unless `source=origin` is asked for; `ip` matches a prefix, `host`
matches the name or a subdomain of it, and `q` every word in the ray ID, address, host, path, rule
or description. `bans` counts, per address, network or country, the attacks the automatic firewall
saw and the requests its bans blocked, among the newest 5000 events; `all=1` also lists attackers it
never banned.

### Vulnerability patches

WAF signatures that keep themselves up to date from public disclosures. One node at a time (the
leader among the online peers, as for ACME and Workers cron triggers) checks, every
`interval_minutes` (15 by default):

- CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
  catalogue (JSON; a work of the US government, public domain): which CVEs are exploited in the wild,
  and since when;
- the CVE templates of ProjectDiscovery's
  [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) (MIT licence): first their
  index (`cves.json`), then the template of each CVE wanted.

Each template's requests become signatures of the exploit *request*, never of the response: the
method, the path (a template variable becomes a part that may be anything but `/`) and up to three
fragments of the query, the body or a header that mark an exploit (`../`, `${jndi:`, `<?php`, an
OGNL expression, a shell command, ...). Paths and fragments are compared decoded once and twice,
lowercase and without white space. A template that cannot be turned into such a signature with
confidence is skipped, with the reason in the status: one that only reads a version (a readme, a
`compare_versions` matcher), one on a path every site has (`/`, `/login`, `/wp-login.php`, ...)
without an exploit marker, one whose only test is in the response. Signatures with an exploit
marker on a specific path are of `high` confidence, the others `medium`.

The rules are one replicated, versioned set, stored once for the fleet (not per zone), and evaluated
in the managed-rules step of every zone whose `vuln_patches` setting is not `off`, before the managed
ruleset (independently of the `waf` setting). A hit is a security event with the source `vuln_patch`
and the CVE as its `rule_id`; a rule that blocks answers 403, as the firewall does. What a rule does:

- CVEs in the KEV catalogue whose signature is of high confidence: `kev_action` (default `block`);
  every other rule: `other_action` (default `log`);
- a rule new to the set only logs for `probation_hours` (default 24, 0: its action at once) before a
  `block` applies, so that a bad signature shows in the security events before it blocks anybody.
  Watch the events of the `vuln_patch` source after a fetch brought new rules;
- an override of one rule disables it or gives it an action of its own, at once (no probation).

```
GET    /vuln_patches                         the settings, the feeds' status and the node that fetches
PATCH  /vuln_patches                         {"enabled", "kev_action", "other_action", "kev_urls", "index_url",
                                              "templates_url", "interval_minutes", "probation_hours",
                                              "include_non_kev", "max_rules"}
GET    /vuln_patches/status                  last attempt and success, node, counts, skipped templates, errors
POST   /vuln_patches/refresh                 fetch now (the fetching node picks it up within a minute)
GET    /vuln_patches/rules?search=&cve=&kev=&action=&hits=&on_probation=&page=&per_page=
GET    /vuln_patches/rules/{rule_id}         one rule: signatures, provenance, action, hits
PATCH  /vuln_patches/rules/{rule_id}         {"enabled": false} | {"action": "block" | "log" | "default"}
```

- Settings: `enabled` (default `true`: fetch and apply), `kev_action` and `other_action` (`block` or
  `log`), `kev_urls` (1 to 4 URLs tried in order; CISA's own and its copy on GitHub by default),
  `index_url` and `templates_url` (nuclei-templates on GitHub by default; the template's
  `file_path` is appended to `templates_url`, which ends with `/`), `interval_minutes` (5 to 10080;
  0 or never set: the default, 15, which later releases may change; `interval_default` says whether
  it is the default. A value sent back unchanged keeps the default. `interval_hours`, 1 to 168, is
  still taken, and shown, a fraction when the interval is not whole hours),
  `probation_hours` (0 to 720), `include_non_kev` (default `false`: only CVEs in the KEV catalogue;
  `true` adds every CVE template, with `other_action`), `max_rules` (1 to 10000, default 2000; KEV
  CVEs first, the newest listed first, then by severity). Feed URLs are `https://` without a user name
  or password.
- A rule: `id` (the template's id, which is the CVE id), `cve`, `description`, `severity`, `kev` and
  `kev_date`, `confidence`, `template`, `source` (the URL it was read from), `added` and
  `probation_until`, `default_action`, `enabled`, `action` (what it does now), `on_probation`,
  `override`, `signatures` (`method`, `path` with `*` for a variable part, `fragments`), `hits` and
  `last_hit` (in the security events the answering node keeps, of the zones the caller may see).
- Reading needs the Account WAF Read permission (any panel role); changing the settings, an
  override or asking for a fetch is for administrators (Account WAF Write).
- The feeds are untrusted input: downloads are capped (16 MiB for the catalogue, 32 MiB for the
  index, 256 KiB per template), time-limited (30 s each, 15 minutes a run), go only to public
  addresses (checked after DNS resolution) and follow no redirect. Templates are read by a bounded
  YAML reader; nothing of them is executed, and no regular expression of theirs is ever compiled:
  the edge's patterns are built from literal pieces, escaped, with the linear-time `regex` crate and
  size limits. Rules, signatures (16 per rule), fragments (3 per signature, 64 bytes each) and paths
  (512 bytes) are capped, and so is the number of templates read per run (1500).
- Traffic: the node that fetches asks for gzip and keeps each file it read with its `ETag` or
  `Last-Modified`; the next check of that file is a conditional request, answered `304 Not
  Modified` (a few hundred bytes) while it has not changed. A changed file costs its compressed size
  (the KEV catalogue about 0.2 MB, the index about 0.55 MB). A server that ignores conditional
  requests (or gives neither header) is asked again only every 6 hours. A check that changed nothing
  is not written to the replicated store (no traffic between nodes), except every 6 hours, when the
  status is refreshed; a fetch asked for with `POST /vuln_patches/refresh` is always written. What
  was kept is lost when the fetching node restarts or another node takes over: its first check
  downloads the files again.
- A fetch that fails keeps the last good rules; so does an index that shrank to less than half of the
  last one. A template is read again a week after it was last read; a skipped one is not looked at
  again for as long.
- Matching stays cheap: signatures are filed by the first segment of their path, the method is
  compared first, then the path, and only then the fragments.

What it does not do: it is no replacement for patching. A signature only catches requests that look
like the published exploit (an attacker who changes the path or the encoding beyond what is
normalized here gets through), templates that need several steps are matched step by step, and
nothing is known of vulnerabilities without a public nuclei template. Keep the software behind the
edge up to date.

### Page Shield

Page Shield lists the scripts that the zone's pages load. When it is on, every `text/html` answer of
the zone (whatever its status) carries a Content Security Policy that reports each script the
browser loads. By default the policy is report-only, so nothing is blocked. Browsers post their
reports to the zone's own host, and the edge keeps one row per script.

```
GET    /zones/{id}/page_shield                    {"enabled", "mode", "policy", "alerts",
                                                   "header", "effective_policy", "report_uri"}
PATCH  /zones/{id}/page_shield  PUT              the fields given change; answers as GET
GET    /zones/{id}/page_shield/scripts            [{"id", "url", "host", "added_at", "first_seen_at",
                                                   "last_seen_at", "count"}], paged (per_page 100)
GET    /zones/{id}/page_shield/scripts/{id}       one of them
POST   https://{zone host}/cdn-cgi/script_monitor/report    where browsers send reports (not an API path)
```

| Field | Values (default first) |
| --- | --- |
| `enabled` | `false`, `true` |
| `mode` | `report_only` (sends `Content-Security-Policy-Report-Only`) or `enforce` (sends `Content-Security-Policy`: the browser really blocks what the policy does not allow) |
| `policy` | `""`, which means `script-src 'none'` (every script is reported), or your own policy, such as `script-src 'self' https://cdn.example.net`. It is printable ASCII only: no newlines, control characters or commas. It is at most 2048 bytes and 32 directives, and directive names are letters, digits and `-`. It must not contain `report-uri` or `report-to`, because the edge adds them. `enforce` needs a policy of your own, so that the default cannot block every script by mistake. `null` in a PATCH means `""`. |
| `alerts` | `false`, `true`: a script seen for the first time raises the `new_script` alert, see [Alerts](#alerts) |

Cloudflare's `use_cloudflare_reporting_endpoint` and `use_connection_url_path` are accepted and have
no effect. Any other field is refused. The same value can also be written whole through
`/zones/{id}/settings/page_shield`.

The header. The edge sends `<policy>; report-uri /cdn-cgi/script_monitor/report`. Over HTTPS it
also adds `; report-to fucf-page-shield` and a `Reporting-Endpoints:
fucf-page-shield="/cdn-cgi/script_monitor/report"` header (`effective_policy` shows the HTTPS form).

The origin's own headers:

- An origin's own `Content-Security-Policy` or `Content-Security-Policy-Report-Only` is never
  replaced or changed. Ours is one more header line, and browsers apply each policy they get on its
  own.
- When the origin sends its own `Reporting-Endpoints`, ours is left out, and `report-to` with it, so
  that reports still arrive through `report-uri`.

The report endpoint takes `application/csp-report` (CSP level 2: `{"csp-report": {"document-uri",
"blocked-uri", "effective-directive" | "violated-directive", …}}`) and `application/reports+json`
(the Reporting API: `[{"type": "csp-violation", "url", "body": {"documentURL", "blockedURL",
"effectiveDirective", …}}]`). `application/json` is read by its shape. Since anybody can post to the
endpoint, it takes little and keeps less:

- Only `POST` is taken (405 otherwise). For a zone without Page Shield the endpoint answers 204
  without reading the body.
- A body is at most 64 KiB (413), in one of the types above (415), and readable JSON of the right
  shape (400). Only the first 100 reports of a batch are read.
- Each address may post at most 120 times a minute, counting an IPv6 /64 as one address (429).
- Only violations of `script-src`, `script-src-elem` and `script-src-attr` count. They must be on a
  page of the same host the report was posted to; reports about other pages are ignored. So are
  `inline`, `eval` and anything that is not an `http` or `https` URL, and the edge's own scripts
  under the host's `/cdn-cgi/`.
- Of a script only `scheme://host[:port]/path` is kept. The query, the fragment and any user info
  are dropped, the host is lowercased and the default port is dropped. URLs over 1024 bytes are not
  kept.
- A zone keeps at most 2000 scripts. A new script makes room by letting go of the one seen longest
  ago. A script nobody has reported for 30 days is let go.
- A good report is answered 204 with an empty body, even when nothing in it was kept.

Where the list lives. Each node counts what its visitors report, in memory, and sends what changed
with its next report to its peers, the way the analytics travel. Every node merges what it gets:
the earliest first sight, the latest last sight, the counts added up. It saves the list to
`page-shield.json` in its data directory every two minutes and at shutdown. The lists can lag a
few minutes behind, and `count` is approximate: a node that cannot reach any peer keeps what it
has for its next report, but a restart in between loses it. There is no DELETE, since it could
only clear one node's copy. A deleted zone's scripts go at the next save.

Token permissions: Page Shield Read for the GETs, Page Shield Write to change the settings. Panel
users see the scripts of their own zones, as with any other zone path.

`GET /zones/{id}/page_shield/scripts` takes these query parameters:

- `host`: exact match.
- `url`: a substring, case-insensitive.
- `order_by`: `last_seen_at` (default), `first_seen_at`, `count` or `url`.
- `direction`: `desc` (default) or `asc`.
- `page` and `per_page`.

Other parameters are refused. `added_at` is the same as `first_seen_at`.

```sh
curl -s -X PATCH $BASE/zones/$ZONE/page_shield -H "Authorization: Bearer $TOKEN" \
  -d '{"enabled": true, "alerts": true}'
curl -s "$BASE/zones/$ZONE/page_shield/scripts?host=cdn.example.net&order_by=first_seen_at" -H "Authorization: Bearer $TOKEN"
```

### Leaked credential checks

The rule field `cf.waf.credential_check.password_leaked` is true when the password of a login
request is in a table of leaked password hashes that the operator gives each node. The edge does
nothing with it by itself: the zone's own rules decide, such as a firewall rule that blocks or
challenges, or a transform rule that adds a request header for the origin to act on (ask for a new
password, say). Nothing is looked up on the network while a request waits.

```
GET    /zones/{id}/leaked-credential-checks       {"enabled", "paths", "username_fields",
                                                   "password_fields", "table_entries"}; ?fleet=1 adds "tables"
                                                   ([{"node", "table_entries"}]: every node's table, asked now)
                                                   and "nodes" (see "Views gathered on read")
POST   /zones/{id}/leaked-credential-checks  PATCH  the fields given change; answers as GET
```

| Field | Values (default first) |
| --- | --- |
| `enabled` | `false`, `true` |
| `paths` | `[]` (every path), or up to 32 login paths such as `/login`, or prefixes ending in `*`: `/api/auth/*` covers `/api/auth` and everything under it, `/sign*` everything that starts so. Each starts with `/`, is at most 256 bytes, printable ASCII with no spaces, `?` or `#`. |
| `username_fields` | `["username", "email", "user", "login"]`; up to 16 names of 1 to 64 printable characters. `[]`: a password field alone makes a login. |
| `password_fields` | `["password", "pass", "passwd"]`; 1 to 16 names, as above |
| `table_entries` | read only: the entries of the table of the node that answered, `null` when it has none |

`null` for a list in a POST or PATCH puts its default back. Cloudflare's body is `{"enabled": true}`;
the other fields are fucf's. Unknown fields are refused, and so is Cloudflare's
`/leaked-credential-checks/detections` (custom detections are expressions there; here they are the
field names above). The same value can also be written whole through
`/zones/{id}/settings/leaked_credential_checks`.

Which requests are checked: a `POST`, `PUT` or `PATCH` to one of `paths`, whose body the edge holds
whole (at most 1 MiB, the security checks' buffer; a body still streaming is never read for this),
that has a password field and, unless `username_fields` is empty, a username field, both non-empty:

- `application/x-www-form-urlencoded`: the fields by name, `+` and percent escapes decoded;
- JSON (`application/json`, `*/*+json`): the keys of the top-level object, or else of one object
  nested in it (`{"user": {"email": "ann@example.com", "password": "…"}}`); the username and the
  password are strings of the same object.

Field names are compared without regard to case. Every password field of a request is looked up (an
origin may read the first or the last of two), at most 8 of them, and none longer than 1024 bytes.
Bodies with a `Content-Encoding` other than `identity`, multipart forms and other types are not
checked. Paths are compared percent-decoded and without regard to case, with `\` read as `/`, empty
and `.` segments dropped, `..` taking away the segment before it and `;params` cut from each segment,
so `/%6Cogin/`, `//login` and `/login;jsessionid=1` are all `/login`.

The table. A node started with `--leaked-passwords <file>` (`FUCF_LEAKED_PASSWORDS`) loads a file
of SHA-1 hashes of leaked passwords, one per line in hexadecimal, either case:

```
# comments and empty lines are skipped
5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493
5baa61e4c9b93f3f
```

A line is a whole hash (40 digits), optionally followed by `:count` as in the downloadable Pwned
Passwords files of Have I Been Pwned (the count is not used), or its first 16 digits. Only those
first 64 bits are kept, eight bytes an entry in one sorted array. Shorter prefixes (such as the five
digits of k-anonymity range queries) are refused, because each would mark a millionth of all
passwords as leaked, and so are other lengths, so that a file of NTLM hashes is not taken for SHA-1.
A line, comments included, is at most 128 bytes. The file is at most 1 GiB and 10 million entries (80 MB of memory, twice that while a new table
replaces the old one). The full Pwned Passwords list is far larger: use part of it, such as the
lines with the highest counts.

A file that is too large, has too many entries or has one line of another form is refused whole.
At start, the node does not start; later, the table loaded before stays and the node logs a warning
with the line number (never the line). The node looks at the file every minute and loads it again
when its modification time or size changed. Every node needs its own copy: the table is not
replicated. Without a table the field is always false.

What is never kept: the password, its hash and the hash's prefix are not logged, traced, written to
the request log or the security events, or kept with the request (only the boolean is). The decoded
password is held only while it is hashed.

Not supported: `cf.waf.credential_check.username_and_password_leaked`,
`cf.waf.credential_check.username_leaked` and `cf.waf.credential_check.username_password_similar`.
They need a table of username and password pairs (or of usernames), which no common public file
provides; rules that use them are refused rather than never matching.

Token permissions: Firewall Services Read for the GET, Firewall Services Write to change the
settings (Cloudflare files this under Zone WAF).

```sh
curl -s -X POST $BASE/zones/$ZONE/leaked-credential-checks -H "Authorization: Bearer $TOKEN" \
  -d '{"enabled": true, "paths": ["/login", "/api/auth/*"]}'
curl -s -X POST $BASE/zones/$ZONE/firewall/rules -H "Authorization: Bearer $TOKEN" \
  -d '{"expression": "cf.waf.credential_check.password_leaked", "action": "block"}'
```

### Signed URLs

A link can carry a signature that makes it good for one path until a time its signer chose:
`https://example.com/private/report.pdf?verify=<expiry>-<mac>`. The zone keeps the keys; the
site's own code (or anyone it gave a key to) signs links with them, and the edge checks every
request of the zone. Rules decide what an unsigned request gets, or a list of paths can require a
signature outright.

```
GET    /zones/{id}/signed_urls                  {"param": "verify", "paths", "keys", "active_keys", "max_keys"}
PATCH  /zones/{id}/signed_urls                  {"paths": [...]}: the paths that need a signature; answers as GET
GET    /zones/{id}/signed_urls/keys             [{"id", "state", "created_on", "modified_on"}]
POST   /zones/{id}/signed_urls/keys             {} or {"secret": "..."}: a new active key, answered with its secret
GET    /zones/{id}/signed_urls/keys/{key_id}    one key, without its secret
PATCH  /zones/{id}/signed_urls/keys/{key_id}    {"state": "active" | "retired"}
DELETE /zones/{id}/signed_urls/keys/{key_id}
```

The signature. `verify=<expiry>-<mac>`, where:

- `<expiry>` is the last second the link works, in unix seconds: decimal digits, no sign, no
  leading zero, at most 12 digits. The link is valid while the time is at most `<expiry>`.
- `<mac>` is HMAC-SHA256 of the message `<path>` + newline (`\n`, one byte 0x0a) + `<expiry>`,
  written in base64url without padding (43 characters). The HMAC key is the secret text itself,
  its bytes as given (not base64-decoded).
- `<path>` is the path exactly as it is in the request line: still percent-encoded, without the
  query string. A link signed for `/a%20b` works for `/a%20b`, not for `/a b` sent otherwise.
  The newline keeps a path that ends in digits apart from the expiry.

Other query parameters are not signed: anyone holding the link can add or change them. The
host is not signed either: a link is good on every host name of the zone. One `verify` parameter
is looked at; a request with two or more counts as unsigned. Parameter names and values are
percent-decoded before they are read.

Worked example (the secret is a test value, never use it): secret
`test-only-signing-key-do-not-use-0001`, path `/private/report.pdf`, expiry `1893456000`
(2030-01-01T00:00:00Z). The message is `/private/report.pdf\n1893456000` and the link is

```
https://example.com/private/report.pdf?verify=1893456000-_jkllIEX_fB_HYVqlXo8x7ekWozuCEwawX6W77W_l2Y
```

Signing in a shell (OpenSSL):

```sh
SECRET='test-only-signing-key-do-not-use-0001'
path='/private/report.pdf'
exp=$(( $(date +%s) + 3600 ))      # good for an hour
mac=$(printf '%s\n%s' "$path" "$exp" | openssl dgst -sha256 -hmac "$SECRET" -binary | base64 | tr '+/' '-_' | tr -d '=\n')
echo "https://example.com${path}?verify=${exp}-${mac}"
```

In JavaScript (browsers, Node 20+, Workers):

```js
async function signUrl(secret, url, expiry) {
  const u = new URL(url);
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(`${u.pathname}\n${expiry}`)));
  const b64url = btoa(String.fromCharCode(...mac)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  u.searchParams.set("verify", `${expiry}-${b64url}`);
  return u.toString();
}
// signUrl(secret, "https://example.com/private/report.pdf", Math.floor(Date.now() / 1000) + 3600)
```

What the edge does with it, for every request of a zone that has keys or paths:

- Rule fields: `fcf.signed_url.valid` is true for a signature made by an active key for this path
  whose expiry has not passed; `fcf.signed_url.expired` is true for a signature made by an active
  key for this path whose expiry has passed (a wrong or malformed signature is neither). For example,
  a firewall rule `not fcf.signed_url.valid and starts_with(http.request.uri.path, "/private/")`
  with the action `block`.
- `paths`: a request for one of them without a valid signature is answered 403 ("this URL needs a
  valid signature", or "this link has expired") before the zone's rules run, `skip` rules
  included. The syntax is that of the leaked-credential `paths`: up to 32, each starting with `/`,
  at most 256 bytes, exact (`/report.pdf`) or a prefix ending in `*` (`/private/*` covers
  `/private` and everything under it); compared percent-decoded, without regard to case, with
  empty, `.` and `..` segments resolved, so `/%70rivate/x` and `//private/x` are covered too (the
  signature still has to be for the path as sent). A zone with `paths` and no active key refuses
  every request for them. WebSocket requests over HTTP/2 and HTTP/3 get the same check.
- The `verify` parameter is taken off the query after the check, before the rules
  (`http.request.uri.query` never shows it), the cache key, Workers, Snippets and the origin, so
  links signed until different times share one cached copy and the origin sees the URL as it
  would unsigned. The plain-HTTP redirect of `always_use_https` keeps it. Zones without keys or
  paths pass `verify` on untouched.
- Not covered: the edge's own `/cdn-cgi/` endpoints, and requests a Worker sends to a zone.

Keys. A zone has at most 4 keys, active and retired together. `POST` without a body (or with
`{}`) makes a secret of 256 random bits (43 base64url characters); a secret of the owner's may be
given instead: 32 to 128 characters of the base64 or base64url alphabets (`A-Z a-z 0-9 + / - _`,
up to two `=` at the end), and not one the zone already has. The answer to the `POST` is the only
one that holds the secret: no `GET`, list, zone answer or log line shows it, nor does the
`Debug` form of the stored value. Like the zone's DKIM key, the secrets are kept with the zone, so
every node can check signatures; the configuration that nodes of the fleet exchange and the
administrators' backup carry them.

Rotation: add a second key (both are active, links by either work), move the signers to it,
`PATCH` the old one to `retired` (its links stop working at once; it can be made `active` again if
a signer was missed), then `DELETE` it. The edge tries every active key; comparing is
constant-time.

Token permissions: Firewall Services Read for the GETs, Firewall Services Write for the rest. Zone
owners manage the keys of their own zones; viewers read them (never the secrets). Cloudflare has no
API of this shape (it offers the `is_timed_hmac_valid_v0` rule function and Workers instead); the
paths are fucf's.

```sh
curl -s -X POST $BASE/zones/$ZONE/signed_urls/keys -H "Authorization: Bearer $TOKEN"
curl -s -X PATCH $BASE/zones/$ZONE/signed_urls -H "Authorization: Bearer $TOKEN" -d '{"paths": ["/private/*"]}'
curl -s -X PATCH $BASE/zones/$ZONE/signed_urls/keys/$KEY -H "Authorization: Bearer $TOKEN" -d '{"state": "retired"}'
```

### Access

Hosts and paths that only signed-in visitors reach, the way Cloudflare Access does it. The edge
runs the OpenID Connect authorization code flow itself (PKCE, `state`, `nonce`) against the
account's own identity provider, applies the application's rules to whoever signed in, and
tells the origin who it is. Panel: Access (administrators); zone → 安全 → Access 应用.

#### Settings (administrators only)

```
GET    /access/settings          {"team_host", "issuer", "client_id", "has_client_secret", "scopes", "trust_email",
                                  "effective": {...}}
PUT|PATCH /access/settings        PUT replaces the settings; PATCH changes only the fields given
POST   /access/settings/test     fetches the provider's discovery document now (uncached, nothing saved);
                                 the body may carry fields to try before saving them
POST   /access/settings/builtin  {"team_host": optional}: use the fleet's built-in auth service as the
                                 provider: registers the client fucf-access there (redirect URI
                                 https://<team host>/cdn-cgi/access/callback, no consent screen) and saves
                                 issuer, client_id and secret; run again it adds the redirect URI and
                                 keeps the secret; 409 if that client exists with a secret these
                                 settings do not hold, 400 while the auth service is off
GET    /access/keys              {"keys": [{"kid", "created_on", "current", "retires_at"}]}, never a private key
POST   /access/keys/rotate       {"grace_seconds": 86400}: a new current key; the one it replaces
                                 stays valid for the grace (default 1 day, at most 30 days)
```

- `issuer`: the provider's issuer URL, `https://` (plain `http://` only on a loopback address),
  without query or fragment. Its `/.well-known/openid-configuration` is read and cached for an hour.
- `client_id`, `client_secret`: the client registered at the provider. The secret is
  write-only: answers carry `has_client_secret` instead. A body that leaves `client_secret` out
  (or sends `null`) keeps the stored one; an empty string clears it (a public client, PKCE only).
- `team_host`: the host the provider sends the browser back to; by default the issuer's host. It
  must be a host this fleet proxies, because the edge itself answers
  `/cdn-cgi/access/callback`. Register `https://<team_host>/cdn-cgi/access/callback` as the
  redirect URI at the provider (`effective.redirect_uri` spells it out).
- `scopes`: space-separated, must include `openid`; default `openid email profile`.
- Unknown fields are refused. The fields GET adds (`has_client_secret`, `effective`) may be sent
  back and are ignored.
- The signing key (ES256 on P-256) is made when the settings are first saved, and replicated to
  every node. It signs the session cookies, the `Cf-Access-Jwt-Assertion` header and the sealed
  values of a sign-in. Its public keys are at `/cdn-cgi/access/certs` on any proxied host.
- Token permissions: Access: Organizations, Identity Providers, and Groups Read / Write
  (account scope). Editors and viewers get 403 on all of these.

#### Sign-in rules (administrators only)

What somebody who signs in at the built-in auth service in a given way has to pass besides, down
to "this account, with a password, to this app: an authenticator code first". Panel: Access →
登录规则.

```
GET    /access/rules             {"version", "active", "rules", "groups", "enroll", "ended", "nodes_without_rules", ...}
PUT    /access/rules             {"version", "rules", "groups", "confirm"}: replaces the list
POST   /access/rules/check       {"rules", "groups"}: who would be affected how; nothing is saved
POST   /access/rules/test        {"user_id", "app", "method", "steps", "ip", "country", "rules"?, "groups"?}:
                                 {"effect", "rule", "missing", "lack", "rules", ...}; nothing is saved
GET    /access/people            the auth service's accounts, with what each can show, and its providers
GET    /access/people/{id}/sessions
POST   /access/people/{id}/end      ends everything the account has open
POST   /access/people/{id}/enroll   {"seconds": 3600} (or "1h"; 0 closes it; at most 7 days)
GET    /access/log               the latest decisions: ?fleet=1 of every node, ?node=NAME, ?uid=, ?limit= (at most 500)
```

```json
{ "rules": [
  { "name": "alice needs a code after a password", "apps": ["client:dashboard-fucloudflare"],
    "who": ["user:5b0c..."], "methods": ["password"], "action": "require", "steps": ["totp"] },
  { "name": "only from here", "apps": ["*"], "who": ["group:family"], "from": ["country:JP", "ip:203.0.113.0/24"],
    "from_outside": true, "action": "block" } ],
  "groups": [ { "id": "family", "name": "family", "members": ["email:bob@example.com", "domain:example.com"] } ] }
```

- The first enabled rule that fits decides (`apps`, `who` without `except`, `methods` and `from`
  all fit; within a list any one does). Where none fits, nothing changes: an app's own sign-in
  settings and an Access application's own policy hold besides, always.
- `apps`: `*`, `client:<client_id>` (an app of the auth service; `client:fucf-access` is all of
  Access), `access:<application id>`, `auth` (the auth service's own account and admin pages).
- `who`, `except`: `everyone`, `user:<id>`, `email:<address>` (verified ones), `domain:<name>`,
  `role:admin`, `role:user`, `group:<id>`.
- `methods`: `password`, `passkey`, `oauth` (any provider), `oauth:<provider>`, `qr` (any code),
  `qr:phone` (a code confirmed on a phone), `qr:code` (a fixed code), `qr:auto` (a fixed code that
  asks nothing). Left out: whatever way.
- `from`: `country:<CC>`, `ip:<address or network>`; `from_outside`: anywhere but there.
- `action`: `allow`, `block`, or `require` with `steps` (`totp`, `passkey`, `password`, `oauth`,
  `oauth:<provider>`), one of them or with `steps_all` all; `step_max_age` (seconds): how long a
  passed step counts. What the sign-in itself was made with is no step, except a passkey.
- **Asked where**: at the sign-in to an app, when its code or refresh token is traded and when its
  access token is shown; for the auth service's own pages; at every request with an Access session
  (page, API call, a Worker's fetch) on every node; for open WebSockets when the rules change; at
  every request of a panel session that came through single sign-on. A new rule reaches whoever is
  signed in already with their next request.
- **Not knowing is no**: a rule that asks for something nobody can tell (the country of an address
  no database has, how a session from before there were rules was opened) lets nobody in; signing
  in again settles the latter.
- **A step the account does not have**: refused, and it cannot be set up on the way in with a
  password alone, so a stolen password opens nothing. It can be set up by an account that signed
  in with a passkey or passed another step, or while an administrator's `enroll` lasts. The same
  goes for a passkey, a QR code or a linked account: every step a rule asks this account for, for
  any app and in any place, is to be passed before one is added.
- **Not locking yourself out**: `PUT` answers 409 (code 1210) with `result.problems` when no
  administrator could sign in any more (`no_admin`), when the auth service has none
  (`no_administrators`), when the accounts could not all be read
  (`people_unknown`) or when nodes run a build without rules (`nodes_without_rules`), and saves
  with `"confirm": true`. The way back in is under no rule: the panel's own e-mail and password
  sign-in, and the node's API token (`FUCF_API_TOKEN`) with
  `PUT /access/rules {"rules": [], "confirm": true}`. 409 with code 1211: the list was changed
  since `version`.
- **Not covered**: API tokens and MCP grants; what a third-party app keeps open by itself (the rule
  holds at its next sign-in or refresh); an answer already on its way. `step_max_age` is asked when a
  WebSocket connects, not while it is open. With another identity provider in the Access settings
  only `who` by address, `from` and `apps` can be told.
  A panel session opened by a build from before there were rules, through single sign-on *and* the
  panel's own second step, counts as one of the panel's own until it ends; sign that account out
  under Account to end it now.
- **Rolling back**: a build without rules would let everybody through, so while a rule is on, the
  auth service is stored as switched off for such a build: a node put back to one serves no
  sign-ins at the auth service (and accepts no Access session made since) until it is updated or
  somebody switches the service on there. Panel sessions that are open already it does accept, as
  it did before. Remove the rules first when a rollback is to keep
  sign-ins going.

#### How long a sign-in lasts, and signing out

- With the built-in auth service, a session on a site behind Access belongs to the session of the
  auth service it was opened with. Signing out there ends every site that was opened with it, on
  every node, within the second or so the configuration takes to reach it; open WebSockets are cut.
  Other browsers and devices of the same account stay signed in.
- The same happens when that session ends in any other way before its time: revoked on the auth
  service's account page, revoked together with a QR code, or replaced by another account's sign-in
  in the same browser. The cookie never outlives the auth service's own session (7 days at most).
- `POST /access/people/{id}/end` ends everything of an account, on all its devices. More than 50
  sessions of one account that ended early at a time are not told apart any more: everything it had
  open is over then.
- "This site only" (仅授权本网站) leaves no session at the auth service: it lasts for the
  application's `session_duration`, or until the site's own `/cdn-cgi/access/logout` or
  `people/{id}/end`.
- `/cdn-cgi/access/logout` signs out of that one site only; the auth service and other sites stay
  signed in.
- A session that does not say which sign-in it belongs to (given out by an older build) is over ten
  minutes after it was given out: after the update to this build, every site asks once more. While
  nodes still run an older build, a sign-out that one of those answers ends no site.
- A node that is cut off from the others hears of a sign-out when it is back in touch, like of any
  other change of the configuration.
- Another identity provider tells the edge of no sign-out: its sessions last for `session_duration`.
- Apps with a session of their own (the panel, Mail, any other OAuth client) keep it when somebody
  signs out at the auth service, as before.

#### Applications (per zone)

```
GET|POST              /zones/{id}/access/apps
GET|PUT|PATCH|DELETE  /zones/{id}/access/apps/{app_id}
```

```json
{ "name": "admin", "domain": "app.example.com", "paths": ["/admin"], "decision": "allow",
  "include": { "email_domains": ["example.com"] }, "exclude": { "emails": ["contractor@example.com"] },
  "groups_claim": "groups", "session_duration": "24h", "enabled": true }
```

- `domain`: a host of the zone, or `*.sub.example.com` for every name below `sub.example.com`
  (not the name itself). A host that another, more specific zone serves is refused.
- `paths`: up to 32 path prefixes (each starting with `/`, no `?`, `#`, `*`, `\` or spaces) that match whole segments: `/admin` covers `/admin` and
  `/admin/x`, not `/administrator`. Empty (or `/`) covers the whole host. Request paths are
  normalised before matching: percent-decoded, `.`, `..` and empty segments resolved, `;`
  parameters dropped. So `//admin`, `/%61dmin` and `/x/../admin` all count as `/admin`. Since
  some origins ignore case, a path is also compared without regard to case, and where the two
  readings pick different applications the stricter one decides: `/Admin` is behind the sign-in
  of `/admin`, while a `bypass` on `/healthz` lets only `/healthz` as written through.
- The most specific application decides: an exact host beats a wildcard, then the longest
  matching path wins. Two applications equally specific for some request (same host, same path)
  are refused when saved. A zone has at most 50 applications; a rule list at most 200 entries.
- `decision`: `allow` (sign in, then the rules decide), `bypass` (no sign-in: a carve-out inside a
  protected path, such as `/admin/healthz`), `deny` (403 for everyone).
- `include` / `exclude`: each has `everyone` (anybody signed in), `emails` (case-insensitive),
  `email_domains` (`example.com` matches `a@example.com`, not `a@sub.example.com`) and `groups`
  (values of the `groups_claim` claim, exact). A visitor passes when an `include` entry matches
  and no `exclude` entry does. An `allow` application needs a non-empty `include`. An address
  counts only when the provider says it verified it (`email_verified: true`, in the ID token or
  from `/userinfo` for that same address); otherwise it counts as no address, and only
  `everyone` and `groups` can match. The built-in sign-in service says so for addresses it
  verified; some providers (some Microsoft Entra ID setups among them) never send the claim. For
  such a provider the settings' `trust_email` (default false) takes its addresses as verified:
  set it only for one that does check them.
- `session_duration`: `30m`, `8h` and the like; default `24h`, at most `720h` (30 days).
- Rules are applied again on every request, to what the cookie says: a change to an
  application (or disabling or deleting it) counts from the next request.
- Zone owners write their zones' applications; viewers read them; other users see a 404, as for
  every zone collection. Token permissions: Access: Apps and Policies Read / Write (zone scope).

#### What a visitor gets

- No valid session, and a page load (GET or HEAD, `Accept` with `text/html` or
  `Sec-Fetch-Mode: navigate`, no `Upgrade`): 302 to
  `https://<team_host>/cdn-cgi/access/login?request=...`, and after the sign-in back to the path
  and query first asked for. Anything else (API calls, POST, WebSocket upgrades on HTTP/1.1, HTTP/2
  and HTTP/3): `401 {"success": false, "error": "access_required", ...}`, no redirect.
- Signed in, but the rules say no: a 403 page naming the account, with a link to
  `/cdn-cgi/access/logout` (JSON for non-page requests). A `deny` application: 403. No settings
  yet: 503.
- The session cookie `fucf_access`: host-only (no `Domain`), `Secure`, `HttpOnly`,
  `SameSite=Lax`, `Path=/`, an ES256 JWS. It holds for the host and the applications it was issued
  for (signing in to a second application on the same host adds it to the same cookie); another
  application or another host does not accept it.
- Every value passed along a sign-in (the request to the team host, the `state`, the grant back to
  the application's host) is sealed with the Access key. A grant is good for 60 seconds, for its
  host and application only, and once per node; the return path must be a path of the same host.

The edge's own endpoints (before Worker routes, so a Worker on the team host never sees them):

| Path | Host | |
|------|------|---|
| `/cdn-cgi/access/login`, `/callback` | the team host only (404 elsewhere) | start a sign-in; the provider's redirect target |
| `/cdn-cgi/access/consent` | the team host only | on from the page that asks before an account's own site hears who somebody is |
| `/cdn-cgi/access/authorized` | the application's host | turns a grant into the session cookie |
| `/cdn-cgi/access/logout` | any | clears this host's cookie; links to the provider's `end_session_endpoint` if it has one |
| `/cdn-cgi/access/get-identity` | any | `{"sub", "email", "name", "groups", "apps", "iss", "iat", "exp"}` of this host's session, or 401 |
| `/cdn-cgi/access/certs` | any | the public signing keys (JWKS) |

#### What the origin gets

- `Cf-Access-*` request headers a visitor sends are always removed, on every proxied request;
  so are the `fucf_access` cookie and the sign-in's flow cookies from `Cookie`.
- A signed-in request carries `Cf-Access-Authenticated-User-Email` and `Cf-Access-Jwt-Assertion`,
  a token for the application of this path alone. Check it with the keys at
  `/cdn-cgi/access/certs`: `iss` is `https://<team_host>`, `aud` a list with the application's id,
  plus `host`, `email`, `sub`, `exp`.
- On a zone with an owner (an account that is not the administrators') both, and `get-identity`,
  say the address only: no name, no groups, and a `sub` that is the same for one visitor on all of
  that account's sites and another elsewhere. Before such a site hears who somebody is, they are
  asked once for each application (remembered in that browser for 180 days). `groups_claim` is
  `groups` there, whatever the application says.
- Signed-in requests skip the shared cache (neither read nor stored), so what one person sees is
  never served to another; requests without a session stop at Access and never reach the cache.
  `bypass` paths are cached as usual.

Order: Access runs after the firewall rules, rate limits, managed rules and hotlink protection
(on a paused zone too), and before redirect rules, the waiting room, transform rules, snippets,
Workers, the cache and the origin. It does not cover the native reverse proxy rules or Spectrum.
A Worker's `fetch()` reaches what an application guards with its own visitor's session only. Upgrade every node before creating applications: an older node does not
know them and lets everybody through.

### Snippets

```
CRUD   /zones/{id}/snippets               {"name", "expression", "script", "on_error", "priority", "enabled", "description"}
```

A snippet is a small script of the zone that changes requests and their answers on the way through the
edge: lighter than a Worker and far more limited. It may change the request's headers, the request's
path and query, and the response's headers, and nothing else: no subrequests, no bindings, no bodies,
no timers.

```js
export default {
  // before the origin (or the Worker): headers and the URL
  request(request) {
    request.headers.set("x-from-edge", "1");
    request.headers.delete("x-debug");
    const url = new URL(request.url);
    if (url.pathname.startsWith("/old/")) url.pathname = "/new/" + url.pathname.slice(5);
    request.url = url.toString();
  },
  // on the answer: its headers (the request reads only here)
  response(response, request) {
    response.headers.delete("x-powered-by");
    if (response.status === 200) response.headers.set("x-frame-options", "DENY");
  },
};
```

| Field | Meaning |
|---|---|
| `name` | required, 1 to 50 of `a-z 0-9 _`, unique in the zone (another one is a 409) |
| `expression` | the requests it runs on, in the rule language; empty: every request |
| `script` | required, at most 32 KiB; it must parse (`export default { ... }` as for Workers). Either handler may be left out |
| `on_error` | `fail` (default): a failing snippet answers 500; `continue`: the request goes on as if the snippet had not matched |
| `priority` | lower first; every matching enabled snippet runs, each on what the one before it left |
| `enabled` | default `true` |

- What a handler gets: `request.url` (a whole URL; setting it changes the path and query), `request.method`,
  `request.headers` (`get`, `getSetCookie`, `has`, `set`, `append`, `delete`, `forEach`, `entries`, `keys`,
  `values`), `request.cf` (`clientIp`, `country`, `continent`, `asn`); `response.status`, `response.ok`,
  `response.headers`. `URL`, `URLSearchParams` and `console.log` (at most 20 lines of 512 characters, to the
  node's log) are there; `fetch`, `Request`, `Response`, timers, `caches`, `addEventListener` and every body
  method throw, and there is no `env`.
- The URL keeps the request's scheme and host: a new `request.url` is a path (`/a?b=1`) or a whole URL on the
  same `scheme://host` (no port). A URL elsewhere, a fragment, a path starting `//`, anything but
  visible ASCII or more than 8 KiB fails the snippet. Sending a request somewhere else is what origin rules
  and Workers are for.
- `host`, `content-length`, `transfer-encoding`, `connection` and `upgrade` cannot be set or removed (as for
  transform rules); header names must be tokens and values free of control characters (other text, Chinese say, is UTF-8). A snippet may leave at most 200
  headers and 64 KiB of them (unless the request or response already had more). The edge checks everything
  a snippet leaves again, whatever the script did inside its own context.
- Handlers may be `async`, but there is nothing to wait for: a handler whose promise has not settled when it
  returns (an `await` of anything) fails, and so does one whose promise rejects.
- A failing snippet's changes are all dropped, whatever `on_error` says.
- Order in the pipeline: the request half runs after the transform rules (and is matched against the request
  as they left it) and before the route to a Worker, so a new path also picks the Worker route; the response
  half runs on the answer of the Worker, the cache or the origin, after the response header transforms and
  the zone's own headers (HSTS, browser cache TTL). Answers the edge makes itself (firewall blocks, rate
  limits, redirects, waiting rooms, error pages) run no snippet; neither does a paused zone.
- Limits, all well below a Worker's: 32 KiB of source; 25 snippets per zone; the CPU time of one snippet and
  handler run (`snippet_cpu_ms`, 100 ms unless an administrator changes it, see
  [Workers accounts](#workers-accounts-owners-cpu-time-and-quotas)), enforced by the engine (it hands control
  back every few thousand instructions and is stopped once the time is up, and an instruction budget stops
  code that never hands control back, such as callbacks of `Array.prototype.map`); 10 000 loop iterations per
  call (`String.prototype.repeat` counts its own) and a call depth of 64. Should a run still go on past its
  time (inside a single built-in call), the request stops waiting 250 ms after the snippets' time, and the
  run keeps its slot until it ends. A node runs at most 8 snippet runs at once and at most 4 for the zones
  of one owner; with no slot free within 50 ms the run counts as failed (503 when a matching snippet says
  `fail`). A snippet may hold as much memory as a Worker.
- Each request and each response gets a fresh engine context per snippet: nothing a snippet does (globals,
  prototypes) reaches the next request or another snippet.
- Who may write them: a zone's owner, also one who is not an administrator, can create, change and delete
  the zone's snippets (viewers read them). A snippet has none of the account's bindings and sees only the
  requests of the zone it belongs to, unlike a Worker, which carries its account's bindings. Tokens need
  `Snippets Read` or `Snippets Write` for the zone.
- Not Cloudflare's API shape: Cloudflare keeps the code (`/snippets/{name}`, multipart) and the rules
  (`/snippets/snippet_rules`) apart and a snippet calls `fetch()` itself; here one object holds both, the
  edge does the fetch, and the rulesets API has no `http_request_snippets` phase.

```sh
curl -s -X POST $BASE/zones/$ZONE/snippets -H "Authorization: Bearer $TOKEN" -d '{
  "name": "strip_powered_by", "expression": "http.host eq \"www.example.com\"",
  "script": "export default { response(r) { r.headers.delete(\"x-powered-by\"); } };"
}'
```

### Managed Transforms

A fixed set of header changes, each turned on or off by itself, under Cloudflare's path and ids.

```
GET    /zones/{id}/managed_headers      {"managed_request_headers": [{"id", "enabled", "has_conflict", "conflicts_with"}],
                                         "managed_response_headers": [...]}
PATCH  /zones/{id}/managed_headers      {"managed_request_headers": [{"id", "enabled"}], "managed_response_headers": [...]};
                                        answers as GET
DELETE /zones/{id}/managed_headers      turns every one off; answers as GET
```

| Id | Side | Does |
| --- | --- | --- |
| `add_true_client_ip_headers` | request | `True-Client-IP`: the visitor's address. Conflicts with `remove_visitor_ip_headers`. |
| `add_visitor_location_headers` | request | `cf-ipcontinent` and `cf-region-code` (the ISO 3166-2 subdivision, such as `BE`), and the same as `fcf-ipcontinent` / `fcf-region-code`, from the GeoIP databases; a value they do not know is not sent |
| `add_client_certificate_headers` | request | `cf-cert-presented` and `cf-cert-verified` (and `fcf-cert-*`), `true` or `false`: the visitor came with a client certificate the `--mtls-ca` verifier accepted, see [Visitor client certificates](#visitor-client-certificates-mtls) |
| `remove_visitor_ip_headers` | request | takes off `X-Forwarded-For`, `X-Real-IP`, `cf-connecting-ip`, `fcf-connecting-ip`, `cf-connecting-ipv6`, `cf-pseudo-ipv4` and `True-Client-IP`. Conflicts with `add_true_client_ip_headers`. |
| `add_security_headers` | response | `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: same-origin`, `X-XSS-Protection: 1; mode=block`, each only where the answer has no header of that name |
| `remove_x-powered-by_header` | response | takes off every `X-Powered-By` |

- A PATCH names the ones it changes; the others keep their state. An unknown id, an id in the other
  list, an id named twice, a field other than `id` and `enabled` (`has_conflict` and `conflicts_with`
  as GET gave them are ignored), or turning on two that conflict refuses the whole body with `400`.
  `has_conflict` is `true` when one of `conflicts_with` is on: turn that one off first, or in the same
  PATCH.
- Kept as the zone setting `managed_headers`, the list of ids that are on, which
  `/zones/{id}/settings/managed_headers` also writes, with the same checks.
- Where they apply, on the request: where the edge builds the request to the origin, after the
  transform rules and the Worker, and after the edge's own `X-Forwarded-For`, `cf-connecting-ip`
  and `cf-ipcountry`. First, whether the transforms are on or off, `True-Client-IP`, every
  `cf-cert-*` and `fcf-cert-*` header, and the location headers `cf-ipcontinent`,
  `fcf-ipcontinent`, `cf-region-code`, `fcf-region-code`, `cf-region`, `cf-ipcity`,
  `cf-iplatitude`, `cf-iplongitude`, `cf-metro-code`, `cf-postal-code` and `cf-timezone` are taken
  off, whoever set them (the visitor, a transform rule, a Worker): an origin never gets a value
  under these names that the edge did not write, so a transform turned off cannot be stood in for.
  Then the ones that are on write theirs. This also holds for a Worker's own requests to a zone of
  the fleet, which carry the address of the visitor who started it but no location.
- `cf-ipcountry` / `fcf-ipcountry` are sent always, as before; `add_visitor_location_headers` adds
  the rest. City, coordinates, metro and postal codes and time zone are not known here and never
  sent. The client certificate's own fields (subject, issuer, serial, fingerprint) are not kept with
  the TLS session, so `add_client_certificate_headers` sends only the two booleans; the verifier
  never lets in an invalid certificate, so they are always equal.
- On the response: after the settings' own headers (HSTS, `browser_cache_ttl`, preload hints,
  Page Shield), before the response header transform rules, which can still change or take off what
  these add. Only answers from the zone's origin, Worker or cache; the pages the edge writes itself
  (blocks, challenges, errors) get none of it. Both sides apply while the zone is paused too, like
  the other settings' headers.
- With a tiered cache (`cache_tier_node`), the upper-tier node takes the lower one for the visitor,
  as it already does for `cf-connecting-ip`: the origin then sees the lower node's address and
  location.
- Not supported: `add_bot_protection_headers` and `add_waf_credential_check_status_header`.

Token permissions: Transform Rules Read for the GET, Transform Rules Write to change them.

```sh
curl -s -X PATCH $BASE/zones/$ZONE/managed_headers -H "Authorization: Bearer $TOKEN" -d '{
  "managed_request_headers": [{"id": "add_true_client_ip_headers", "enabled": true}],
  "managed_response_headers": [{"id": "add_security_headers", "enabled": true}, {"id": "remove_x-powered-by_header", "enabled": true}]
}'
```

### Workers

```
GET    /workers/scripts
GET    /workers/scripts/{name}            the script (not for viewers)
PUT    /workers/scripts/{name}            the body is the JavaScript source, or a wrangler-style multipart
                                          upload with one module (below); it is syntax-checked
DELETE /workers/scripts/{name}
GET    /workers/scripts/{name}/settings   {"vars", "secret_vars", "kv_bindings", "d1_bindings", "hyperdrive_bindings",
                                          "analytics_engine_bindings", "workflow_bindings", "crons", "cache_options"}
PATCH  /workers/scripts/{name}/settings   any of those; bindings map a name in env to a namespace / database id;
                                          "secret_vars" names which vars hold secrets (all of them, each time)
POST   /workers/scripts/{name}/scheduled  {"cron": "*/5 * * * *"}: run scheduled() now
CRUD   /zones/{id}/workers/routes         {"pattern": "example.com/api/*", "script": "name"} ("script": null turns
                                          Workers off for what matches)
GET    /workers/limits                    the CPU limits and quotas, and what your account uses of them
PATCH  /workers/limits                    administrators: change some of them (below)
PUT    /workers/limits                    the same as PATCH
```

Every script belongs to an account, and so do its vars, bindings, crons, routes and custom domains:
see [Workers accounts: owners, CPU time and quotas](#workers-accounts-owners-cpu-time-and-quotas).

A Worker reads who the visitor is from headers the edge writes, as at Cloudflare: `cf-connecting-ip`,
`x-real-ip`, `cf-ipcountry` (when known), `cf-ray`, `cf-visitor` and `x-forwarded-proto`. Whatever the
visitor sent under these names, and under `fcf-connecting-ip` and `fcf-ipcountry`, is taken off first.
`request.cf` has `clientIp`, `country`, `continent`, `regionCode`, `city`, `latitude`, `longitude`,
`asn`, `asOrganization`, `colo` (the node), `httpProtocol` and `botManagement`, each when it is known.
When a script passes a visitor's headers on to a server that is not of this fleet
(`fetch(url, request)`), these headers stay behind: that server does not learn the visitor's address.

What `wrangler deploy` asks around the upload (below) is answered too, on the same paths with or without
`/accounts/{id}`:

```
GET    /workers/services/{name}             the script as a service: default_environment.script has tag, tags,
                                            last_deployed_from ("api")
GET    /workers/workers/{name}              id (the tag), name, subdomain {"enabled": false, "previews_enabled": false}
GET    /workers/subdomain                   404, code 1002: there is no workers.dev subdomain
GET    /workers/scripts/{name}/subdomain    {"enabled": false, "previews_enabled": false}
POST   /workers/scripts/{name}/subdomain    {"enabled": false, "previews_enabled": false}; true for either is a 400
GET    /workers/scripts/{name}/secrets      [] (variables are plain text, in .../settings)
GET    /workers/scripts/{name}/deployments  {"deployments": []}
GET    /workers/scripts/{name}/schedules    {"schedules": [{"cron": "*/5 * * * *"}]}: the settings' crons
PUT    /workers/scripts/{name}/schedules    [{"cron": "..."}]: replaces the crons; [] removes them
PUT    /workers/scripts/{name}/routes       [{"pattern", "zone_id"?, "zone_name"?}]: replaces the script's routes
POST   /workers/scripts/{name}/versions     400: no versions (below)
POST   /workers/scripts/{name}/deployments  400: no versions (below)
```

Each of these answers Cloudflare's `404` with code `10007` ("This Worker does not exist on your account.")
while there is no script of that name, which is how wrangler tells a first deploy. Reading them follows the
rules of `GET /workers/scripts` (another account's script is not there: `10007` too); the writes are for
the script's own account (and its tokens with Workers Scripts Write), like every other change to a Worker. The service's `tag` is derived from the name, so it is the same
on every node and after every upload; fucf does not record where a script came from and says `"api"`.

`PUT .../routes` resolves each pattern to a zone: the one `zone_id` or `zone_name` names (the host must be in
it), or else the closest zone the host is in. The script's routes in every zone they are in or go to are then
replaced; a route that stays keeps its id. The whole body is checked before anything changes: a pattern
another script (or `"script": null`) holds is a `409`, an unknown zone, a host outside its zone, the same
pattern twice, more than 100 routes, a `script` other than `{name}` and `custom_domain: true` are a `400`.
Each zone's routes change as one step. An API token also needs Workers Routes Write in each zone touched,
as it would on `/zones/{id}/workers/routes`; without it the answer is `403` with code `10000`, on which
wrangler goes on through the zones' own routes paths.

`crons` are five-field UTC expressions.

**A cache in front of a Worker.** `"cache_options": {"enabled": true}` (off by default) has the edge keep what the
script's answers mark as public and give it to the next visitors without running the script (`fcf-cache-status:
HIT`); its logs, counters and Analytics Engine points are not written then.

- Kept: answers to `GET` and `HEAD` whose `Cache-Control` has `public` or `s-maxage` and a lifetime, or that have a
  `CDN-Cache-Control` or `Cloudflare-CDN-Cache-Control` with one (these count before `Cache-Control`, for the
  edge alone; the second is not sent to visitors). Never kept: `private`, `no-store`, `no-cache`, `Set-Cookie`, a
  `Vary` on more than `Accept-Encoding`, answers behind Access or to a request with `Authorization`. An answer
  that says nothing is not kept, whatever its path or a cache rule says. A cache rule with `cache: false` still
  keeps the edge from caching, and a rule's `ignore_query`, `cache_key_headers`, `cache_key_cookies`,
  `stale_while_revalidate` and `stale_if_error` count; its other times and the zone's `browser_cache_ttl` do not:
  the script says how long, for the edge and for browsers.
- An answer that depends on who asks (a cookie, the country, a header) must not be marked `public`, or the
  first visitor's is everybody's.
- A visitor who asks for part of it (`Range`, `HEAD`, `If-None-Match`) is answered from the whole answer: the script
  sees a plain `GET` then. Ten visitors at once run it once.
- A purge by URL, prefix, host, tag (`Cache-Tag`) or of everything takes these copies too. Every change of the
  code, the vars or the bindings starts afresh, unless `"cross_version_cache": true`.
- `stale-while-revalidate` (up to 7 days here) answers with the old copy while the script runs in the background;
  when the script throws, runs over its limits or answers a `5xx`, a copy expired less than a day ago is
  answered (`STALE`).
- Switch it on once every node runs a build that knows it: a script saved through an earlier node loses the setting.

**The Cache API.** A script has `caches.default` and `await caches.open(name)`, each with `match`, `put` and
`delete`. The rules and the errors are Cloudflare's: `put` takes a `GET` only and throws for a `206` and for
`Vary: *`; `Cache-Control` (or `CDN-Cache-Control`, `Cloudflare-CDN-Cache-Control`) and `Expires` say how long an
answer is kept, and one that says nothing is kept by its status (200 and 301 two hours, 302 and 303 twenty minutes,
404 and 410 three minutes, others not at all); `no-store`, `no-cache`, `private`, a lifetime of 0 and `Set-Cookie` keep
it out without an error (`private=Set-Cookie` keeps the answer without its cookies); `match` honours `Range`,
`If-None-Match` and `If-Modified-Since`, leaves out `Cache-Tag` and adds `cf-cache-status: HIT`. An answer is at most
16 MiB; an invocation makes at most 1000 calls, puts at most 64 MiB and matches at most 64 MiB (past that nothing is
kept, or found). A `304` is not kept.

- What is kept stays in the memory of the node the script ran on, within its edge cache's size (the least used goes
  first), until the node restarts. A compressed answer is kept without its compression, and each visitor gets the
  one it takes.
- What a `scheduled` or `email` handler keeps is a cache of its own: a visitor's request does not find it.
- **Whose it is differs from Cloudflare**: each script has caches of its own for each zone it runs for. It neither
  sees nor changes what another script, zone or account kept, nor the zone's own edge cache, which `caches.default`
  shares at Cloudflare. A new version of a script keeps what the last one stored; one deleted and made anew does not.
- Purging the zone, a URL, a prefix, a host or a tag takes these copies on every node; `cache.delete()` is for the
  node it runs on.

**Uploading.** A Worker here is one file: `export default { ... }`, esbuild's closing
`export { name as default };`, or `addEventListener("fetch", ...)`; there is no module loader, so any other
`import` is refused at upload, except of the runtime's own modules (`cloudflare:workers`,
`cloudflare:workflows`, `cloudflare:email`, `cloudflare:sockets`, `node:*`). `export class`, `export function`, `export const`
and named exports in an export list are fine, which is where a workflow's class is found (see Workflows). A `PUT` with `Content-Type: multipart/form-data` is read the way
Cloudflare's API reads `wrangler deploy`'s upload: a `metadata` part (JSON) that names the script in
`main_module` (or `body_part` for a service-worker script), and exactly one other part, of that name, with a
JavaScript type (`application/javascript+module`, `application/javascript`, `text/javascript`). The module is
stored as the script, byte for byte; other metadata fields (`compatibility_date`, `observability`, ...) are
ignored. Refused with `400`, nothing stored: more than one module or any extra part (wasm, text or data
modules, source maps), a non-JavaScript type, a missing or second `metadata` part, a `bindings` list with
anything but workflow bindings (set `vars`, `kv_bindings` and `d1_bindings` with `PATCH .../settings`
instead), and `assets`.
The script is at most 1 MiB (`400` above that), and the whole request body at most 2 MiB (`413`, before
anything is read). The panel's Workers page uploads a file in this form too ("上传文件").

So bundle into one file first. `wrangler deploy` bundles with esbuild by default, so a Worker that is one
module after bundling deploys with it, pointed at the panel (`CLOUDFLARE_API_BASE_URL=$BASE`,
`CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_API_TOKEN`), as long as `wrangler.toml` has:

- `workers_dev = false` and `preview_urls = false`: there is no workers.dev here;
- no `vars` or other bindings (wrangler would send them in the upload's `bindings`): set them with
  `PATCH .../settings`;
- `routes` with patterns in zones of the panel, or `custom_domain = true` (see Worker custom domains below),
  and `triggers.crons` if any.

That covers the first deploy of a name. A later `wrangler deploy` of the same name does not finish: for a
Worker that is already there, wrangler uploads through the versions API (`POST .../versions`, then
`POST .../deployments`), and fucf keeps no versions, so both are refused with a `400` that says so (wrangler
does not retry a `400`). Nor are `wrangler versions`, `wrangler rollback` and `wrangler delete`. `wrangler deploy --dry-run --outdir dist` writes the bundle without calling any
API; upload it yourself to replace a Worker, either form:

```
curl -s -X PUT $BASE/accounts/$ACCOUNT/workers/scripts/my-worker -H "Authorization: Bearer $TOKEN" \
  -F 'metadata={"main_module":"index.js","bindings":[]};type=application/json' \
  -F 'index.js=@dist/index.js;type=application/javascript+module'

curl -s -X PUT $BASE/workers/scripts/my-worker -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/javascript" --data-binary @dist/index.js
```

**Runtime.** The APIs and their errors are those of Cloudflare Workers; `src/workers/cases/` holds scripts whose
answers were compared with Cloudflare's own runtime, value by value, and lists where fucf answers something else.
There: `fetch` with streams both ways, `AbortSignal`, `redirect` and `cf` options; web streams of every kind,
`CompressionStream`, `TextDecoderStream`; `FormData`, `Blob`, `URLPattern`; `WebSocketPair`, a `101` answer,
`fetch` with `Upgrade: websocket` and `new WebSocket(url)`; `HTMLRewriter`; `crypto.subtle` with
`timingSafeEqual` and `DigestStream`; timers; `structuredClone`; `Intl` and time zones; and the `node:` modules
that need no operating system (`buffer`, `crypto`, `events`, `util`, `stream`, `path`, `url`, `querystring`,
`string_decoder`, `assert`, `async_hooks`, `zlib`, `process`, `os`, `timers`, `perf_hooks`, ...), and those that connect
(`net`, `tls`, `http`, `https`); what needs one, such as `fs`, `child_process` or a server that listens, can be
imported and throws when it is called. `connect()` of `cloudflare:sockets` opens a TCP connection, with
`secureTransport` (`on`, `starttls`), `allowHalfOpen` and `startTls()`, and `node:net` and `node:tls` connect
with it, which is what node-postgres, Postgres.js and mysql2 need. It reaches public addresses only: none of
the private ranges, no node of the fleet, not port 25; TLS is checked against the public roots; a connection
ends with the invocation that opened it. Not there: WebAssembly, R2, Queues, Durable Objects, service bindings. `Buffer` and `process` are globals when the script imports a `node:`
module, or uses them without asking whether they are there.

A module runs in strict mode. An invocation may wait 100 seconds for a request, 15 minutes for a cron run and 60
seconds otherwise; a streamed answer may go on for an hour, a WebSocket for a day, and `waitUntil` gets 30
seconds after the answer. It makes at most 500 subrequests. What it has written to bodies and TCP
connections and nobody has read yet is at most 128 MiB, and so is what waits on its WebSockets; a write
beyond that fails. A redirect that `fetch()` follows to another origin takes no `Authorization`,
`Proxy-Authorization` or `Cookie` along.

A script may hold 512 MiB of memory (a third of what the process may have where that is less, but never less than
128 MiB); one that holds more ends with `exceeded the memory limit`, as one that spent its CPU time ends with
`exceeded the CPU time limit`. The engine needs three to four times what V8 needs for the same objects, so this is
about Cloudflare's 128 MB. One `ArrayBuffer` has at most 128 MiB, one string 2^29 - 24 units, one `BigInt` 2^23 bits;
PBKDF2 takes at most 4,000,000 iterations, scrypt 160 MiB. `unhandledrejection` (and Node's
`process.on("unhandledRejection")`) hears of promises nobody handled.

What a node has is shared. It runs 16 to 64 invocations at a time (one for every 16 MiB of its memory limit); one
account's Workers take at most a quarter of them, one script of the administrators' three quarters, and the
built-in auth service has some of its own. A request that finds no place within 5 seconds gets 503 `Worker busy`.
All scripts and the bodies kept for them together hold at most 60 % of what the process may use, one account's half
of that; past it a script that holds more than 16 MiB ends with `exceeded the memory limit`. A request body is read
only as far as there is memory for it (503 otherwise; one of up to 64 KiB always is).

Two scripts share nothing. A Worker of the administrators keeps its JavaScript context for the next request, as
at Cloudflare (module-level state lives on, and nothing is compiled anew; a context that threw or ran over a limit is
dropped, and a node may start a new one at any time); one of another account gets a fresh context for every
request. `warm_isolates` of `/workers/limits` changes that: 0 none, 1 the administrators', 2 every account's. State that
must outlive a request goes in KV or D1. Request and response bodies are bytes: `request.arrayBuffer()` and
`request.bytes()` give them exactly (`text()` and `json()` decode as UTF-8, replacing invalid sequences), and
`new Response(body)` takes a string, an `ArrayBuffer` or any view on one (`Uint8Array`, `DataView`, ...),
copied when the response is made. A byte body gets no `Content-Type` of its own. A body that is passed on as it is
(`new Response(res.body, res)`, `fetch(url, request)`) or written as a stream (an answer, or the `body` of a
`fetch()`) has no limit; one that is read into memory is at most 16 MiB, and one invocation may hand at most 64 MiB of byte bodies to the edge in all.

`TextDecoder` knows every encoding of the WHATWG Encoding Standard, as browsers and Cloudflare do
(`utf-8`, `gbk`, `gb18030`, `big5`, `shift_jis`, `euc-kr`, `iso-8859-*`, `windows-125*`, `utf-16le`...; labels
such as `gb2312` or `latin1` map as the standard says, an unknown label is a `RangeError`), with `fatal` and
`ignoreBOM`. `atob`, `btoa`, `Uint8Array.fromBase64` and `Uint8Array.prototype.toBase64` (with
`alphabet: "base64url"` and `omitPadding`) are there too. These, `TextEncoder` and the byte paths of KV and D1
run natively: megabytes take milliseconds, where a loop over the bytes in JavaScript takes seconds.

### Worker custom domains

A custom domain gives a whole host name of a zone to one Worker and makes the DNS record that brings its
visitors to the edge, as Cloudflare's Workers custom domains do. Paths with or without `/accounts/{id}`:

```
GET    /workers/domains                       list; filters hostname, service, zone_id, zone_name, environment;
                                              page and per_page (at most 100)
PUT    /workers/domains                       {"hostname", "service", "environment"?, "zone_id"?, "zone_name"?,
                                               "override_existing_dns_record"?, "override_existing_origin"?}
GET    /workers/domains/{id}
DELETE /workers/domains/{id}                  removes the custom domain and its record; answers {"id"}
GET    /workers/domains/records               the same list, as wrangler asks it
GET    /workers/domains/records/{id}          the same one
POST   /workers/scripts/{name}/domains/changeset[?replace_state=true]
                                              wrangler's dry run: [{"hostname", "zone_id"?, "zone_name"?}]
PUT    /workers/scripts/{name}/domains/records
                                              {"override_scope", "override_existing_origin",
                                               "override_existing_dns_record", "origins": [...]}
```

A custom domain answers `id`, `hostname`, `service`, `environment` (always `production`), `zone_id`,
`zone_name`, `cert_id`, `enabled` (true), `previews_enabled` (false), `created_on` and `modified_on`, and
beside those `cert_status`, `cert_auto` and, without a certificate, `cert_note` (Certificates, below).

**Binding.** The zone is the one `zone_id` or `zone_name` names (the host name must be in it), or else the
closest zone that holds the host name; no such zone, an unknown or mismatched zone, a wildcard or `_`
label, a certificate-only zone, the panel's own host name (`--panel-host`) and a Worker that is not there
are a `400`.
Binding is one change, all of it or nothing:

- the A, AAAA and CNAME records already at the name are a `409` that names them, unless
  `override_existing_dns_record` is true, which deletes them; other types (TXT, MX, CAA, ...) stay;
- a proxied `AAAA 100::` record is made at the name, with the comment
  `Worker custom domain: remove the custom domain to remove this record`. `100::` is the IPv6 discard prefix
  (RFC 6666), Cloudflare's way of saying "no origin": the name resolves to the edge nodes, and nothing is
  ever fetched from it;
- when no certificate covers the host name in a fully hosted zone, a certificate pack is ordered for it
  (Certificates, below);
- the custom domain is stored with that record's id (and that pack's).

`PUT /workers/domains` is an upsert, as on Cloudflare: binding a host name that is already bound points it
at the given Worker and keeps its id and record. With `"override_existing_origin": false` a host name bound
to another Worker is a `409` instead. A host name bound in another zone is always a `409`. A zone holds at
most 100 custom domains.

**The record is the custom domain's.** `PATCH`, `PUT` and `DELETE` of that record on
`/zones/{id}/dns_records` are a `409` that says to remove the custom domain instead, and so is any new A,
AAAA or CNAME record at a bound name. `DELETE /workers/domains/{id}` deletes the record with the custom
domain; after that the name takes records again. A Worker that has custom domains cannot be deleted (`409`):
remove them first (Cloudflare removes them with the Worker; here nothing goes away by surprise). Deleting the
zone removes its custom domains and their records. Should the record go missing anyway (another node of an
older version, a restored backup), binding the host name again makes it anew.

**At the edge,** a custom domain takes precedence over the zone's Worker routes, as on Cloudflare: every path
of the host name goes to its Worker, and ordinary routes on that host name, also those with
`"script": null`, are not looked at. The edge's own `/cdn-cgi/` paths on that host name stay the edge's.
Routes still apply to every other host name of the zone. Should the Worker not be on a node yet (a sync
in flight), that node answers `500` rather than the empty origin.

**Certificates.** `cert_id` is the certificate pack of the zone that covers the host name (the name itself,
or the wildcard one level up; an active one first), or `null`, and `cert_status` is that pack's `status`
(`pending`, `active`, `failed`), `custom` when only an uploaded certificate covers the name, or `none`.

When neither a pack nor an uploaded certificate of the zone covers the host name, binding orders a pack in
the same change, as `POST /zones/{id}/ssl/certificate_packs` with `{"hosts": ["<hostname>"],
"validation_method": "auto"}` would, with the same checks; the managed pipeline then obtains it like any other
pack, and it shows in the zone's packs. `cert_auto` is true while `cert_id` is that pack. Removing the custom
domain (or wrangler's `PUT .../domains/records` dropping it) removes the pack it ordered, and never a pack it
did not order: one that already covered the name, or one made later. Binding the same host name again (to
re-point it) keeps its pack; if the pack was deleted in the meantime and nothing else covers the name, a new
one is ordered.

Only a fully hosted zone gets a pack this way: there `auto` means DNS-01, answered by the zone's own name
servers here. In a partial zone `auto` means TLS-ALPN, which only succeeds once the owner's DNS points the
name at the edge, which binding cannot do, so nothing is ordered there: `cert_status` is `none` and
`cert_note` says to point the name here and then order a pack. Without a certificate, visitors get the edge's
self-signed certificate for the zone. With the managed certificates switched off (`--acme-directory off`) a pack stays `pending`.
There is no limit on packs per zone beyond the 100 custom domains a zone holds; the CA's own rate limits
apply (Let's Encrypt: 50 certificates per registered domain a week), so bind many names under one wildcard
pack (`*.example.com`) instead.

**wrangler.** `routes = [{ pattern = "shop.example.com", custom_domain = true }]` deploys. wrangler 4
keeps those apart from the other routes and sends `POST .../domains/changeset?replace_state=true` first, a
dry run that changes nothing and answers `{"added", "removed", "updated", "conflicting"}`: an `updated` entry
is `"modified": true` when the host name is another Worker's, and `conflicting` lists the host names with DNS
records in the way. On a terminal it then reads `GET .../domains/records/{id}` for each modified one and asks;
without one it goes on with both overrides. It finishes with `PUT .../domains/records`; with
`"override_scope": true` the script's custom domains become exactly `origins` (the others are removed with
their records), and the answer is the script's custom domains. `enabled: false` and
`previews_enabled: true` are a `400`: there are no previews here, and a custom domain is always on.
`PUT .../routes` with `custom_domain: true` is still a `400` that points here.

**Who.** A user who is not an administrator binds only their own Workers, and only to host names of their
own zones: another user's zone, or the administrators', is `404` (code `1001`), another account's Worker
`404` (code `10007`), and the account's quota of custom domains (in all its zones together) is a `400` with
code `10051`. A user's Worker is never bound to a host name of a zone of another account, not even by an
administrator (`400`): it would not run there (see
[Workers accounts](#workers-accounts-owners-cpu-time-and-quotas)). Users see the custom domains of the zones
they may see, and nothing else. An API token needs Workers Scripts Write, and also Workers Routes Write and
DNS Write in each zone touched (bound, re-pointed or removed), as the routes and records paths would ask;
without them the answer is `403` with code `10000`.

### Workers KV

```
GET    /kv/namespaces
POST   /kv/namespaces                     {"title"}
GET    /kv/namespaces/{id}
PATCH  /kv/namespaces/{id}                {"title"}
DELETE /kv/namespaces/{id}                409 for the built-in auth service's own namespace
GET    /kv/namespaces/{id}/keys           ?prefix=&limit=&cursor=
GET    /kv/namespaces/{id}/values/{key}   the value as it was stored
PUT    /kv/namespaces/{id}/values/{key}   the body is the value; ?expiration= (unix seconds), ?expiration_ttl=, ?metadata= (JSON)
DELETE /kv/namespaces/{id}/values/{key}
GET    /kv/namespaces/{id}/primary        {"node", "term"}: the node that takes the namespace's writes (null: none yet)
PUT    /kv/namespaces/{id}/primary        {"node"}: send its writes to that node from now on
```

A namespace belongs to the account that made it: a user lists and reaches only their own (another's is
`404`, code `1001`), titles are unique within an account, and a user's namespaces count against the
account's quotas of namespaces, keys and bytes (`400`, codes `10053` and `10057`). Viewers list keys but
never read values.

Each namespace has a primary node, named by `primary` in the answers above
(`POST /kv/namespaces` takes `"primary": "<node>"`; by default it is the node
that made it). Every write, from the API or from a Worker on any node, is
sent to the primary and stamped there, so two nodes writing the same key at
the same moment are put in one order instead of each keeping its own value.
The node that sent the write takes the primary's result at once, so a Worker
reads back what it just wrote; the other nodes get it through replication
within seconds. Reads are answered by the node asked, from its copy, as on
Cloudflare. A namespace title is made unique within its
account by the fleet's leader, which also holds the account to its quota of
namespaces; the primary holds it to its quotas of keys and bytes. Only the
namespace's owner (an administrator for the administrators' namespaces)
reads or moves its primary, and only to a full node: an accelerate node is
never a primary.

When the primary can't be reached (or still runs an older build), the write
is made on the node asked, as before: KV stays writable when nodes are down,
and the newest write wins once they are back. Namespaces made by older
builds get the leader as their primary about 30 seconds after it starts on
this version.

### D1

```
GET    /d1/database
POST   /d1/database                       {"name"}
GET    /d1/database/{id}
DELETE /d1/database/{id}                 409 for the built-in auth service's own database
POST   /d1/database/{id}/query            {"sql", "params": [...]}: rows as objects, "columns" in their order
POST   /d1/database/{id}/raw              the same; rows as arrays
GET    /d1/database/{id}/primary          {"node", "term"}: the database's primary (null: none yet)
PUT    /d1/database/{id}/primary          {"node", "force": false}: move it to another node
```

Each database has one primary node (`POST /d1/database` takes `"primary"`,
or Cloudflare's `"primary_location_hint"`, naming a node; by default the
node that made it). Every statement that writes, from any node, runs on the
primary, in one transaction per query, batch or exec. The primary numbers
its writes and sends the rows each one changed; every other node applies
them in that order, so all copies hold the same rows, including what
`random()`, `CURRENT_TIMESTAMP`, triggers and `ON DELETE CASCADE` produced.
A write that changes too much to send, or whose rows SQLite does not report
(a `DELETE` without `WHERE`, an `UPDATE` of the rowid), makes the other nodes
take a copy of the database instead. Databases with `WITHOUT ROWID` or
virtual tables are sent statement by statement.

Reads are answered by the node asked, from its copy, which can be a few
seconds behind the primary. A Worker that needs to read at least what it has
seen uses sessions, as on Cloudflare:

```js
const session = env.DB.withSession("first-primary");   // or "first-unconstrained", or a bookmark
await session.prepare("INSERT INTO hits (path) VALUES (?)").bind(path).run();
const { results } = await session.prepare("SELECT count(*) AS n FROM hits").all();
const bookmark = session.getBookmark();                 // hand it to the next request
```

A query in a session is answered from the local copy when it has reached the
session's bookmark, and by the primary otherwise. Each result's `meta` says
`served_by_primary` and `served_by_node`.

`BEGIN`, `COMMIT`, `ROLLBACK` and `SAVEPOINT` are refused in `prepare()`
(use `batch()`, which is one transaction); `exec()` skips `BEGIN` and
`COMMIT`, and keeps the statements that ran before one that failed.

When the primary can't be reached, writes to the database fail with
`D1_ERROR` until it is back or the primary is moved; reads go on. A move
with `"force": false` asks the old primary to stop taking writes and hand
over, so nothing is lost; it fails when the old primary is down. With
`"force": true` the new node takes over with the copy it has, and writes the
old primary made that had not reached it are lost. Databases made by older
builds get the leader as their primary about 30 seconds after it starts on
this version, and every other node replaces its copy with the leader's.
While older builds run, writes made on them are run again by the primary.

```sh
curl -s -X POST $BASE/d1/database/$DB/query -H "Authorization: Bearer $TOKEN" -d '{"sql": "SELECT * FROM users WHERE id = ?", "params": [1]}'
```

A database belongs to the account that made it, as a KV namespace does (another's is `404`, code `1002`;
names are unique within an account). A user's databases count against the account's quota of databases
(`400`, code `7501`), and each is held to the quota of bytes per database: a write that would make it bigger
fails with `400`, code `7502`, and the database stays as it was.
These quotas are kept where the change is made: the leader makes databases, the primary runs the writes.
As for KV, only the owner (an administrator for the administrators' databases) reads or moves a database's
primary, and only to a full node. Every query, also the writes a node applies from its primary, runs within
the query time limit.

**Sizes.** One bound parameter is at most 4 MiB, the values of one request 64 MiB, one value or row in the file 16 MiB,
and an answer 32 MiB: past that the query fails, and a smaller `LIMIT` helps. A node without a disk keeps copies of
databases of up to 64 MiB, 192 MiB in all; the others it asks their primary for.

### Workers accounts: owners, CPU time and quotas

Every Worker script (with its vars, bindings, crons, routes and custom domains), workflow (with its
instances), KV namespace and D1 database has an owner: the account of the user who made it, or the
administrators' when an administrator or the fleet's own token made it. Everything from before owners
existed is the administrators'. The rules are those of zones
([Who a zone belongs to](#who-a-zone-belongs-to)):

- Administrators see and change every account's objects; what they make is the administrators'.
- An editor sees and changes only their own: lists leave the others out, and every path of another
  account's object answers `404`, as if it were not there. What they make is theirs.
- A viewer reads only their own, and never a secret: vars show as `"***"`, a script's source and KV values
  are `403`, and workflow instances come without their params, step results and output.
- Script and workflow names are unique on the whole fleet (as the edge finds a script by name): a name
  another account holds is a `409` ("is taken") for an upload or a workflow, and a `404` for anything else.
  KV titles and D1 names are unique within an account.
- The built-in auth service's script and storage are the administrators', so nobody else reaches them, and
  no API token reaches its storage at all. No other Worker, whoever's, is bound to that storage (`403`), and a
  binding to it from before this rule reaches nothing. After a migration the storage it was copied from holds
  the same signing key: an API token or agent neither reads that, nor binds a Worker to it, nor changes the
  Worker that is bound to it (the administrators in the panel do).

**Nothing of one account reaches another's.** A user's Worker is bound only to that user's own KV
namespaces (`400`, code `10041`), D1 databases (`400`, code `7404`) and workflows, and a user's workflow runs
only that user's script. The edge checks again on every run, so a binding left over from before an object
changed hands reaches nothing. Routes, custom domains and e-mail rules of a user go only in that user's
zones and only to that user's Workers (another account's Worker answers `404`, code `10007`). A user's
Worker runs only in its own account's zones: a route or custom domain in another account's zone does not
run it, even one an administrator wrote. An administrators' Worker may use anybody's objects and run in
any zone, as administrators set it up.

Two kinds of binding are for the administrators' Workers only (`400` on a user's Worker, whoever binds
it): **Hyperdrive**, whose config logs in to a database with credentials the administrators hold, and
**Analytics Engine**, whose datasets are shared by the whole fleet and read only by administrators (one
account's Worker could read or skew what another's wrote). The configs and the SQL endpoint stay
administrators only, as do `/auth_service` and `/hyperdrive` themselves.

**API tokens.** Workers Scripts, Workers KV Storage, D1 and (per zone) Workers Routes keep working for a
user's own tokens, reaching what that user owns and nothing else.

**CPU time.** Every invocation of a Worker (a request, an e-mail, a cron run, a workflow step) and every
snippet may spend so much CPU, and is ended there and then when it has:

| Limit | Default | For |
| --- | --- | --- |
| `cpu_ms` | 15000 | each invocation of a user's Worker (times `multiplier`, at most 30000) |
| `admin_cpu_ms` | 30000 | each invocation of an administrators' Worker (the built-in auth service's too) |
| `snippet_cpu_ms` | 100 | each snippet, whoever owns its zone |

The engine (Boa) cannot be interrupted from outside, so the limit is enforced from inside it in two ways.
The runtime reads the thread's CPU clock every few thousand instructions of the top-level code and of a
handler's first, synchronous part, and before every promise job (the code after each `await`); time spent
waiting for a subrequest, KV or D1 is not CPU time and does not count. And every invocation gets an
instruction budget of 50 000 instructions per millisecond of its limit, which the engine counts for every
instruction it runs, the callbacks that built-ins such as `Array.prototype.map` call included, so code the
clock never gets to look at (an endless loop inside one promise job) is stopped too. Either way the
engine throws an error that no `try` catches, the invocation fails ("exceeded the CPU time limit", a `500`
for a request), and the thread is free again at once. The runtime's own setup of an invocation (the
prelude that provides `fetch`, `Request`, `Response` and the bindings) is not counted against either
measure. Instructions are a rough measure of time: a plain
loop runs some 300 000 of them in a millisecond of a release build, code that lives in built-ins
(`JSON.parse`, regular expressions) far fewer, so a script of simple instructions can be stopped before
its CPU time is spent, and one that spends its time in built-ins inside one promise job can overrun it.
Time inside a single built-in call is not counted at all; the loop limits (20 000 000 iterations per loop
for a Worker, 10 000 for a snippet), the depth limits and the size limits on bodies bound it. The
environment variable `FUCF_INSTRUCTIONS_PER_MS` (1000 to 10000000) changes the budget per millisecond on
one node, for hardware much faster or slower than usual. The wall-clock limits of an invocation
(see Runtime above) are apart from this.

**Quotas.** A user's account may have at most:

| Quota | Default | Cloudflare Workers Paid | Over it (`400`) |
| --- | --- | --- | --- |
| `scripts` | 250 Worker scripts | 500 | `10037` |
| `script_bytes` | 33554432 bytes per script, in effect at most 1048576 | 64 MiB | `10027` |
| `crons` | 500 cron triggers, all scripts together | 1,000 | `10049` |
| `routes` | 500 Worker routes, all its zones together | 1,000 per zone | `10050` |
| `custom_domains` | 50 custom domains, all its zones together | 100 per zone | `10051` |
| `workflows` | 250 workflows | (500 scripts, Workflows included) | `10052` |
| `kv_namespaces` | 500 KV namespaces | 1,000 | `10053` |
| `kv_keys` | 1000000 keys, all namespaces together | no limit | `10057` |
| `kv_bytes` | 1073741824 bytes of values, all namespaces together | no limit | `10057` |
| `d1_databases` | 500000 D1 databases | 1,000,000 | `7501` |
| `d1_bytes` | 5368709120 bytes per database | 10 GB | `7502` |
| `d1_total_bytes` | 10737418240 bytes, all databases together (every full node keeps a copy) | 1 TB | `7502` |

The defaults are half of Cloudflare's Workers Paid limits as published in November 2026 (where Cloudflare
has none, a finite value), but for `d1_total_bytes`. `multiplier` (default 1, a number above 0 and at most 100) scales `cpu_ms` and
every quota at once: 2 gives Cloudflare's own values, 0.5 a quarter of them. Each value can also be set on
its own; what holds is the value times the multiplier, rounded down, within what the platform can do: a
user's CPU limit of at most 30000 ms and a script of at
most 1 MiB (scripts are part of the configuration every node keeps). `admin_cpu_ms` and `snippet_cpu_ms`
are not scaled.

The message names the quota and says that an administrator can raise it. A change that frees something
(deleting, overwriting a value with a smaller one) is always allowed. The administrators' account has no
quotas beyond the platform's own (a script of 1 MiB, ...).

```
GET   /workers/limits     {"limits": {...every limit above, as set, "multiplier",
                           "effective": {...each limit as it holds}}, "limited": true|false (quotas hold
                           for you), "cpu_ms": your Workers' CPU limit, "usage": {"scripts", "crons",
                           "routes", "custom_domains", "workflows", "kv": {"namespaces", "keys", "bytes"},
                           "d1": {"databases", "bytes"}}, "modified_on"}
PATCH /workers/limits     administrators: {"<limit>": <whole number>, "multiplier": <number>, ...};
                          PUT takes the same body
```

Anybody signed in reads the limits, with their own account's usage (an administrator's is the
administrators' account). A change is checked as a whole: an unknown name, a value that is not a whole
number, a CPU limit outside 1 to 30000 ms and a multiplier that is not above 0 and at most 100 are a
`400`, and nothing changes. The limits are kept in the replicated configuration, so every node applies the
same ones; lowering a quota removes nothing, it only refuses what would go over it. Also under
`/accounts/{account_id}`. MCP: `fucf_workers_limits` reads them, `fucf_workers_limits_update` changes them.

### The built-in auth service (OAuth 2.0 / OIDC)

The OAuth 2.0 / OpenID Connect provider of `workers/auth/worker.js` is built
into the binary and runs on the fleet's own Workers runtime, as the system
script `builtin:auth` (no uploaded script can have that name). Its code
updates with the binary. Its settings are one account-level object,
replicated like the rest of the configuration. Only administrators signed in
to the panel (or the node's own token, or an administrator's Global API Key)
read or change it; no API token reaches it, whatever its permissions.

```
GET  /auth_service
PUT  /auth_service             {"enabled", "host", "vars": {...}, "secrets": {"NAME": "value" | null},
                                "override_existing_origin", "override_existing_dns_record"}
POST /auth_service/migrate     {"from_script", "dry_run": true, "overwrite": false, "move_host": true,
                                "host", "override_existing_dns_record": false}
POST /auth_service/rollback    {"to_script", "override_existing_dns_record": false}
```

`GET` answers `enabled`, `status` (`active`, `disabled`, or `unbound` when it
is on but its custom domain is gone, e.g. with its zone), `host`, `issuer`,
`admin_url` (the provider's own admin page, `https://<host>/admin`), `vars`,
`secrets` (the names only: a secret's value is never answered by any
endpoint), `panel_origin`, `kv_namespace_id`, `d1_database_id`,
`script_name`, `migrated_from` and `domain` (the custom domain, as
`/workers/domains` shows it).

`PUT` changes what it names; every field may be left out. `vars` replaces
all the variables; `secrets` sets each named secret, or clears it with
`null`, leaving the others. Names are a letter or `_` then letters, digits
and `_` (at most 64 of each, values at most 4096 bytes); `AUTH_KV` and
`AUTH_DB` are taken by the storage bindings; `ISSUER` and `PANEL_ORIGIN`
must be http(s) URLs; a name cannot be both a variable and a secret.

Turning it on needs a `host` in one of the fleet's zones (not the panel's
own host name). The host is bound like a Worker custom domain (proxied
`AAAA 100::` record, a certificate when none covers the name, the same
refusals: records in the way need `override_existing_dns_record`, another
Worker's custom domain needs `override_existing_origin`). Every path of the
host then goes to the provider, ahead of routes; `/cdn-cgi/` stays the
edge's. The first time, a KV namespace and a D1 database titled
`fucf-auth (built-in)` are made for it; they are listed by `/kv/namespaces`
and `/d1/database` like any other, but `DELETE` (and renaming the namespace)
answers 409 while the settings exist. The ordinary custom domain endpoints
cannot remove or re-point its host either (409). Turning it off removes the
custom domain and its record; settings, secrets and storage stay. A refused
change makes nothing (the change is tried first, then the storage is made).

The script's `env`: `ISSUER` = `https://<host>`, `PANEL_ORIGIN` = the panel's
address of the node that first saved the settings (when it has a panel
host), then the variables, then the secrets (each may override the ones
before), and the bindings `AUTH_KV` and `AUTH_DB`.

**Migration** from the provider deployed as an ordinary Worker.
`from_script` must have the bindings `AUTH_KV` (KV) and `AUTH_DB` (D1); a
400 names what is missing. With `move_host` (the default) the script must
serve exactly one host name, through a custom domain or a route to one name
(name it with `host` when there are several). The run:

1. copies every live entry of its `AUTH_KV` (value, expiration, metadata;
   expired entries are not copied) into the reserved namespace, after
   deleting what that held;
2. makes the reserved database a copy of its `AUTH_DB` (all tables,
   indexes, triggers, views and rows) in one D1 transaction, which
   replicates to the peers as one write;
3. in one configuration change: copies its `vars` into the settings (those
   whose name holds `SECRET`, `PASSWORD`, `TOKEN`, `PRIVATE` or ends in
   `_KEY` become secrets), and, with `move_host`, turns the service on with
   that host: the old custom domain is re-pointed in place (same record,
   same certificate), or the old routes on the host are removed and a
   custom domain is made (records in the way then need
   `override_existing_dns_record`).

`dry_run` (the default!) answers the plan and changes nothing: `bindings`,
`kv.keys`, `d1.tables` (name and rows) and `d1.rows`, `vars` and `secrets`
(names only), `host` (`hostname`, `served_by`: `custom_domain` or `route`,
`routes_removed`), `target` (what the reserved storage holds now and whether
it would be overwritten) and `blocked_by` (why a run would be refused). A
run is refused with 409, changing nothing, when the reserved storage already
holds data and `overwrite` is not set, or when the configuration change would
fail. The old script, its namespace and its database are never changed.
Logins and token refreshes that happen between the copy and the switch are
lost (they land in the old storage): migrate when it is quiet. The copy is
one pass over the data (the KV index and the D1 transaction are each written
once), so the window is short.

**Rollback** turns the service off and makes its host a custom domain of
`to_script` (default: the script migrated from, which must still exist) in
one configuration change. The reserved storage keeps what it holds, so
turning the service on again later resumes where it was (re-run the
migration with `overwrite` to take newer data from the old Worker). A host
that was served through a route comes back as a custom domain, not as the
route, and DNS records the migration replaced are not restored.

Step by step:

```sh
# 1. what would happen
curl -s -X POST $BASE/auth_service/migrate -H "Authorization: Bearer $TOKEN" -d '{"from_script": "auth"}'
# 2. the run
curl -s -X POST $BASE/auth_service/migrate -H "Authorization: Bearer $TOKEN" -d '{"from_script": "auth", "dry_run": false}'
# 3. check: the issuer, a sign-in, the panel's single sign-on
curl -s https://auth.example.com/.well-known/openid-configuration
# 4. if something is wrong: the host back to the old Worker
curl -s -X POST $BASE/auth_service/rollback -H "Authorization: Bearer $TOKEN" -d '{}'
```

#### Signing an app in (OpenID Connect)

An app signs in with the authorization code flow. Everything is under
`https://<host>`:

```
GET      /.well-known/openid-configuration   discovery
GET      /.well-known/jwks.json              the signing key (ES256, P-256)
GET      /authorize                          response_type=code, client_id, redirect_uri, scope, state,
                                             nonce, code_challenge (S256), prompt (none, login)
POST     /token                              grant_type authorization_code or refresh_token;
                                             client_secret_post, client_secret_basic, or none (PKCE)
GET|POST /userinfo                           Authorization: Bearer <access token>
POST     /revoke                             token=<refresh or access token>
```

The token answer has `access_token`, `id_token`, `refresh_token`,
`token_type` (`Bearer`), `expires_in` (3600) and `scope`. The ID token
(ES256, `kid` in the JWKS) has `iss`, `sub` (the user's id, which never
changes), `aud` (the client id), `exp`, `iat`, `auth_time`, `amr`,
`at_hash`, `nonce` when the request gave one, and the claims its scopes
ask for. `/userinfo` takes an access token only (an ID token answers 401)
and answers `sub` and the same claims:

| scope | claims |
|---|---|
| `openid` | `sub` only |
| `email` | `email` (the primary address), `email_verified` (whether that very address is) |
| `profile` | `name`, `preferred_username`, `picture`, `role` (`admin` or `user`), `providers` (linked sign-in providers) |

A request whose scope has no `openid` (plain OAuth 2) gets every claim, as
before OpenID Connect was followed here. The scope defaults to
`openid profile email`; the app's registered scopes are shown on the admin
page but do not limit what it asks for.

A generic OAuth 2 / OIDC client, such as a status panel's, is set up with:
authorization URL `https://<host>/authorize`, token URL
`https://<host>/token`, user info URL `https://<host>/userinfo`, scope
`openid profile email`, user id field `sub`, and the client id and secret
of a confidential app whose redirect URI is the client's own callback
(Komari's is `https://<its host>/api/oauth_callback`). Clients that read
discovery need only the issuer, `https://<host>`.

#### Who may sign in to each app, and how

Every app registered with the provider (an OAuth client, the panel's own
`dashboard-fucloudflare` among them) has a sign-in policy. Administrators of
the provider set it on its admin pages (`admin_url`, "应用 / Apps", the page
of each app), or with those pages' own API: `POST https://<host>/admin/api`
with the page's session cookie, the same `Origin` and its `x-csrf-token`.
The fleet's administrators also read and change it through the fleet's API
(and so MCP: `fucf_auth_clients_list`, `fucf_auth_client_update`,
`fucf_auth_client_policy_update`),
which asks the provider as fucf itself; no API token reaches these routes:

```
GET   /auth_service/clients                      the apps: client_id, name, redirect_uris, trusted, consent, created_at,
                                                 the fields below (allow_url_auth: whether it is set),
                                                 admins_not_listed
PATCH /auth_service/clients/{client_id}/policy   {"allow_all", "allow_list", "allow_url", "allow_url_auth",
                                                 "login_methods", "mfa_policy", "mfa_methods", "passkey_skips_mfa",
                                                 "consent", "trusted"}
POST  /auth_service/clients                      {"name", "redirect_uris": [...], "scopes": "openid profile email",
                                                 "confidential": true, "consent": "ask"}
PATCH /auth_service/clients/{client_id}          {"redirect_uris": [...]}
POST  /auth_service/clients/{client_id}/secret   a confidential app's new secret
```

The `PATCH` of a policy answers the app as `GET` lists it, with the warning below in
`messages` when it applies; 404 for an unknown app, 400 (with the reason)
for a value the provider refuses, 409 while the provider is off.

`POST /auth_service/clients` registers an app: `name` and `redirect_uris`
(https addresses; plain http only for `localhost`, `127.0.0.1` and `[::1]`;
at most 10) are needed. A `confidential` app (the default: a server-side
app such as a status panel) gets a `client_secret` and signs in without
PKCE; a public one (`"confidential": false`) has no secret and must use
PKCE S256. The answer is the app as `GET` lists it, with `client_id` and
`client_secret`: the secret is answered this once and kept only as a hash.
`POST .../secret` makes a new secret for a confidential app and answers it
this once; the old one stops working at once. The apps whose secret fucf
itself keeps (`dashboard-fucloudflare`, the panel's single sign-on, and
`fucf-access`) answer 403, a public app 409, an unknown one 404. The admin
pages have the same as the "重新生成密钥 / New secret" button on each
confidential app's page.

`PATCH /auth_service/clients/{client_id}` changes the redirect URIs of an app
that is there, as when it moves to another host: `redirect_uris` is the whole
new list, under the rules of a new app (1 to 10, https or http to localhost;
one given twice is kept once), and must hold exactly the addresses the app
itself sends. An address left out is refused from then on, an authorization
still waiting for a sign-in or a yes included; tokens already given stay good.
The app keeps its id, its secret and its policy. The two apps fucf signs in with
itself (`dashboard-fucloudflare`, `fucf-access`) can be given more addresses but
keep those they have: a list without one of them answers 403. The answer is the
app as `GET` lists it; 404 for an unknown one, 400 for an address that will not
do. The admin pages have the same as "回调地址 / Redirect URIs" on each app's
page.

The admin pages, for administrators only, each have an address of their own:

```
/admin, /admin/users          users: q, role=admin|user, way=password|passkey|oauth|oauth:<provider>|qr|none,
                              mfa=on|off, email=verified|unverified|none, seen=yes|no (has a session),
                              since=1|7|30|90|365 (joined in so many days),
                              sort=new|old|name|name-z|email|email-z|seen|seen-z
/admin/users/<user id>        one user: role, addresses, ways to sign in, two-step, sessions
/admin/apps                   apps: q, kind=secret|public, who=all|list, mfa=off|if_present|required,
                              consent=ask|always|skip, sort=old|new|name|name-z; ?add=1 adds one
/admin/apps/<client_id>       one app: redirect URIs, secret, access & sign-in, remembered approvals
/admin/providers              sign-in providers; ?add=linuxdo|github|google| adds one
/admin/providers/<id>         one provider
/admin/qr-codes               everybody's fixed sign-in codes: q, state=live|over, auto=yes|no, user=<user id>,
                              sort=new|old|used|used-z
/admin/registration           whether new accounts can be made
```

The lists take `per` (10, 25, 50 or 100; 25 when not given) and `page`; the
database narrows and sorts them, so a page holds only the rows it shows. A
value they do not know counts as not given. "Last sign-in" is read off the
sessions that are still open (a session lasts 7 days). No page holds a hash, a
secret or a session's id.

Their own API takes:

```
{"action": "client-policy", "id": "<client_id>",
 "allow_all": true, "allow_list": ["alice@example.com", "bob", "<user id>"],
 "allow_url": "https://app.example.com/allowlist", "allow_url_auth": "Bearer …",
 "login_methods": ["password", "passkey", "qr", "oauth", "oauth:github"],
 "mfa_policy": "off" | "if_present" | "required",
 "mfa_methods": ["totp", "passkey", "password", "oauth", "oauth:github"],
 "passkey_skips_mfa": true,
 "consent": "ask" | "always" | "skip"}
{"action": "client-create", "name": "Status panel", "redirect_uris": ["https://status.example.com/cb"],
 "scopes": "openid profile email", "confidential": true, "consent": "ask"}
{"action": "client-update", "id": "<client_id>", "redirect_uris": ["https://status2.example.com/cb"]}
{"action": "client-skips-clear", "id": "<client_id>"}
{"action": "client-secret-reset", "id": "<client_id>"}
{"action": "user-reset-mfa", "id": "<user id>"}
{"action": "email-verify", "id": "<user id>", "email": "a@example.com", "verified": true}
{"action": "email-add",    "id": "<user id>", "email": "a@example.com"}
{"action": "email-remove", "id": "<user id>", "email": "a@example.com"}
{"action": "qr-code-revoke", "id": "<code id>", "sessions": true}   anybody's fixed sign-in code; `sessions` also ends what it opened
```

Every field may be left out (it keeps its value); an unknown method or
policy answers 400 `invalid_request`.

`consent` is how an app's consent screen ("授权 <app>": the app, what it
will read, the host it goes back to, Allow / Deny) is shown:

- `"ask"`, the default for every app that is not trusted: on every
  authorization. The screen has a box "在这个浏览器上记住，以后不再询问";
  ticked, the browser gets a cookie `fucf_cs_<hash of the app>` (`Path=/authorize`,
  `HttpOnly`, `SameSite=Lax`, `Secure` on https, 90 days) holding an id and
  a random secret, and the provider keeps a row (`consent_skips`: the
  user, the app, the scopes, the browser's user agent, the secret's hash).
  That browser then goes straight through for that user and that app, as
  long as the app asks for no scope beyond the remembered ones. Another
  browser, another user, a cleared cookie, or a revoked row: asked again.
  Users see and revoke their rows on `/account` ("记住的授权",
  `POST /account/consent-skip/revoke {"id"}`); administrators see the count
  on each app's page (`/admin/apps/<client_id>`) and clear them all
  (`client-skips-clear`).
- `"always"`: on every authorization, with no box; setting it clears the
  app's rows.
- `"skip"` (the same as `"trusted": true`): never; the panel's own app and
  `fucf-access` are created this way. Setting it clears the app's rows.

`trusted: false` makes a trusted app `"ask"` and clears its earlier
consents. `prompt` follows OpenID Connect: `consent` always shows the
screen, `login` needs a sign-in made after the request (the session open
when it came does not answer it), `none` never shows a page (an app that
would be asked gets `consent_required`, a remembered browser goes through)
and goes with no other value (`invalid_request`).

When a request finds nobody signed in, the sign-in page has a box
"仅授权本网站" ("This site only"), not ticked. Ticked, the sign-in (password,
passkey, external provider or a new account) answers that one request and
does not sign the person in to the service: instead of `fucf_auth_sid` the
browser gets `fucf_auth_once_<hash of the request>` (`HttpOnly`,
`SameSite=Lax`, 10 minutes), good for that request's own steps (the second
step, the consent screen) and nothing else, not listed on `/account`, and
gone, on the server too, once the person allows or denies. The next app asks
to sign in again. A session the browser already has (`prompt=login`) is
neither used nor changed. The consent screen then has no box to remember the
yes. What the app was given is no different: its tokens, and how long it
keeps its own sign-in, are its own affair. In the API this is `"once": true`
next to `return_to` in `/login/password`, `/login/passkey/finish` and
`/register`, and `?once=1` on `/login/oauth/<id>`; with no such request
(any more) they answer 400 `request_expired`. A later sign-in for the same
request takes the place of an earlier one. Where the app does not let the
account in, `POST /logout` with `pending_id` and `csrf_token` ends the
sign-in and returns to the sign-in page for the same request.

Who:

- `allow_all` (the default, the panel included): everybody with an account.
- `allow_list`: user names, user ids or verified email addresses (case
  does not matter), at most 5000 of at most 200 characters each. The same
  goes for `allow_url`'s entries. An address matches only when it is one
  of the user's verified addresses: the provider sends no mail yet, so the
  address given at sign-up is not verified and matches nothing.
- A user may have several addresses (sign-up, each linked external
  provider, an administrator). One is verified when the external provider
  reports `email_verified: true` for it (re-checked on every sign-in
  through it; unlinking drops what came only from that provider, except
  the primary address), when an administrator trusts that provider's
  addresses (`provider-trust-email` with `trust`, the "Trust its email"
  button on `/admin`; off by default, and only for a provider that does
  check them: GitHub, for one, does not send `email_verified`), or when an
  administrator marks it (`email-verify`;
  `email-add` adds one already verified; `email-remove` removes one, and a
  removed primary address is replaced by the user's oldest verified one,
  else their oldest, else none). Users see theirs on `/account`, may remove
  one (not the last, not the primary) and make a verified one primary; they
  cannot add one. The primary address is the `email` claim, and
  `email_verified` says whether it is verified (the panel's single sign-on
  and Access take no address the provider calls unverified). A provider
  sign-in with a verified address joins the one account that has that
  address verified, not one that only gave it at sign-up.
- `allow_url`: an HTTPS address the app serves its own list at, fetched by
  the provider with `allow_url_auth` as the `Authorization` header when set.
  It may answer a JSON array, `{"users": [...]}` (or `emails`, `allow`,
  `allowlist`), or one entry per line; at most 1 MB, no redirects. The
  answer is kept for 60 seconds (a policy change drops it). When it cannot
  be read, it lets nobody in, and only `allow_list` counts.
- `allow_url_auth` is never answered again (the page shows only whether it
  is set): send `""` to keep it, `"-"` to clear it.
- Administrators of the provider are never kept out by the lists. When
  `allow_all` is off and no administrator is on `allow_list`, the answer
  carries `"warning": "admins_not_listed"` and the admin page says so under
  the app (they still get in).
- With `allow_all` off, a user on neither list gets a 403 page at
  `/authorize` (`error=access_denied` with `prompt=none`), and their refresh
  tokens for that app answer `invalid_grant` (`access_revoked`). A policy
  that lets nobody in (`allow_all` off, empty list, no URL) answers 400
  `empty_allow_list`.

How (`login_methods`, empty = all): `password`, `passkey`, `qr` (a QR code,
below), `oauth` (every external provider) or `oauth:<provider id>`. A session opened another way is
sent to the sign-in page, which then offers only what the app takes
(`error=login_required` with `prompt=none`).

The second step (`mfa_policy`):

- `off` (the default): only users who asked for it on every sign-in.
- `if_present`: users who have one the app takes (an authenticator app, a
  passkey, or a linked external provider) are asked for it.
- `required`: everybody; a user who has none sets up an authenticator app
  on the spot. With `prompt=none` the app gets `error=interaction_required`.

`mfa_methods` (empty = all) limits what counts as the second step:
`totp` (authenticator app codes, RFC 6238, SHA-1, 30 seconds, 6 digits; each
time step is taken once; the user's single-use backup codes count as
`totp`), `passkey`, `password` (only after a passkey or an external
provider), `oauth` or `oauth:<id>` (an external provider the user has
already linked). A first step is never its own second step. With
`passkey_skips_mfa` (the default), a passkey sign-in counts as both. Five
wrong codes lock the second step for 15 minutes; `user-reset-mfa` turns a
user's authenticator app off (and clears their backup codes). The id token's
`amr` names the first step (`pwd`, `hwk`, `qr:device` or the provider's id), then `mfa`
once a second step was taken (and `otp` when it was a code).

The pages a user meets (all with the session cookie, `POST`s with the
page's CSRF token as `x-csrf-token` and the same `Origin`):

```
GET  /mfa?pending=<id>              the second step
POST /mfa/verify                    {"pending_id", "method": "totp" | "backup" | "password", "code" | "password"}
POST /mfa/passkey/begin             {"pending_id"}
POST /mfa/passkey/finish            {"pending_id", …the assertion, as for /login/passkey/finish}
GET  /login/oauth/<id>?mfa=<pending id>         an external provider as the second step
POST /account/totp/setup            {"pending_id"?} -> {"secret", "uri"} (otpauth://, for a QR code; valid 10 minutes)
POST /account/totp/confirm          {"code", "pending_id"?} -> {"backup_codes": [10], "redirect"?}
POST /account/totp/disable          {"code"} (a current code or a backup code)
POST /account/backup/regenerate     {"code"} -> {"backup_codes"}
POST /account/mfa/always            {"on": true | false} (needs an authenticator app or a passkey)
```

#### Sign-in by QR code

Two ways. In both, a person who is signed in on another device agrees there
(unless they set a fixed code to need no yes), and what the asking browser gets is an ordinary session of its own (or a
"this site only" sign-in, when that box is ticked), which `/account` lists
with how it was opened.

- **On the sign-in page**: "用手机扫码登录" shows a code for three minutes.
  A phone that is signed in opens it with its camera (one that is not signs in
  first and comes back), sees the browser, address, country and app that ask,
  and types the two-digit number the waiting page now shows.
- **A fixed code** ("授权二维码" on `/account`): a user makes a code to save
  or print, with a name, an end (1, 7, 30, 90 days, a year, or none) and a
  number of sign-ins (1, 5, 20, or any). A new device opens it, asks, and
  shows a number for five minutes. The owner's open `/account` and `/admin`
  pages show the request at the top within seconds; they open it and type
  the number. Every sign-in with a fixed code needs that yes, unless its
  owner turned "免确认" (`auto`) on for that code: the device then signs in
  with one press of its own. Off for a new code, and for every code made
  before there was the option.

A new device opens a fixed code with its camera, or reads it on the sign-in
page: "扫描已有的授权二维码" uses the device's camera or a picture of the code,
and the sign-in goes on with what that page was opened for, an app's request
and "this site only" included. The page takes only this site's own fixed
codes, and never opens an address it reads. The reading happens in the page
(`/qr/scan.js`): no picture is sent anywhere.

What holds:

- Opening an address approves nothing: claiming, agreeing and refusing are
  `POST`s from this site with the session's token. Three wrong numbers end a
  request. A request is collected once, only by the browser that made it (it
  holds a secret in `fucf_auth_qr`, `HttpOnly`, 10 minutes).
- A code with `auto` on works like a password: whoever holds a picture of it
  can sign in, and the page where it is turned on says so. Opening its address
  still signs nobody in: that takes a `POST` of the page (a press on the page
  the code opens, which names the account first; a scan on the sign-in page),
  after the human check. To an app both are `qr`: one that lists `qr` takes
  a code with `auto` on too. Its end, its number of uses and the limits below
  hold, and turning it off, renewing or revoking stops at once what is not
  collected yet. An older version of the provider asks the owner for it.
- `/account` lists the latest sign-ins with each code (20 are kept): when,
  from where, for which app, and whether anybody was asked.
- The number stops a yes to a picture of a code that somebody sent. It does
  not stop somebody who has the victim on the line, or on a page that passes
  on the code and the number as they come: the page says who asks and from
  where, and warns when that is another country.
- It is no second step. `mfa_policy` and a user's "ask on every sign-in" ask
  for one after it as after a password. It does not answer `prompt=login`, for
  which no code is offered. An app that lists `login_methods` takes it only
  with `qr` among them. Lists, consent and "this site only" are as for any
  sign-in.
- A fixed code's address is `/qr/k#<id>.<secret>`: browsers do not send what
  follows `#`, so no log has it, and only a hash of the secret is kept. The
  picture is shown once; renewing makes another. Renewing or revoking ends
  what waits, approved or not. At most 10 codes a user.
- Devices already signed in stay so, unless renewing or revoking is asked to
  end them too (`renew-all`, `revoke-all`). Then every session opened with the picture that
  stops working is over at once, on every node: also a "this site only" one,
  and one being collected at that moment. So are the authorization codes,
  refresh tokens and access tokens (at `/userinfo`) that apps got through one.
  Other sessions stay. Not ended: what an app keeps signed in by itself once
  it let somebody in (the dashboard, Access, the mail); what such a session
  added to the account (passkeys, linked accounts, codes) and the devices it
  agreed to; and sessions from before a session noted its code (they have only
  its name; `/account` says how many and lists them). After going back to a
  version without this, sessions ended here stay gone, but refresh tokens of
  apps work again, and one that such a version renews is no longer known to be
  of the code, also later: revoke with this after a roll-out, not during it.
- At most 20 requests from one address (an IPv6 /64) in 10 minutes and 3000
  under way; on one fixed code 3 waiting and 20 an hour, and an address the
  owner refused waits 10 minutes.
- When the approving session signs out or is revoked before the sign-in is
  collected, the yes is void.
- The tables `qr_logins`, `qr_codes`, `qr_uses` (the latest sign-ins) and
  `qr_ended` (what was ended, for a month) are in the provider's database. Each
  step is one conditional write on its primary; waiting reads the local copy
  every two seconds while the page is looked at. Opening the sign-in page
  writes nothing. Requests are deleted an hour after they end.

```
POST /login/qr/begin      {"return_to", "once"?} -> {"id", "address", "expires_in"}   qr_busy, qr_not_fresh, login_method_not_allowed
POST /login/qr/scan       {"code": "<id>.<secret>", "return_to", "once"?} -> as /qr/k/ask   its errors and those of /login/qr/begin
POST /login/qr/poll       {"id"} -> {"status": "waiting" | "scanned" | "approved" | "refused" | "expired" | "done", "number"?, "expires_in"?}
POST /login/qr/finish     {"id"} -> {"redirect"} and the session's cookie   409 qr_gone
GET  /qr/<id>             the page that asks for the yes
POST /qr/claim            {"id"}   the account that scanned a sign-in page's code
POST /qr/approve          {"id", "number"}   401 qr_wrong_number, qr_too_many_tries; 409 qr_gone
POST /qr/refuse           {"id"}
GET  /qr/k                the page a fixed code opens
POST /qr/k/look           {"code": "<id>.<secret>"} -> {"account" (masked), "auto"}   reads only; 404 qr_code_gone
POST /qr/k/ask            {"code": "<id>.<secret>", "direct"?} -> {"id", "auto", "number" (not with auto), "account", "expires_in"}   409 qr_signs_in {"account"} (auto, and "direct": true not said); qr_code_gone, qr_busy, qr_refused_lately, qr_no_longer_auto
GET  /qr/scan.js          the reader the sign-in page loads
GET  /account/qr/waiting  the signed-in user's waiting requests
POST /account/qr/create   {"name", "days": 0 | 1 | 7 | 30 | 90 | 365, "uses": 0 | 1 | 5 | 20, "auto"?: true} -> {"id", "address", "auto"}
POST /account/qr/auto     {"id", "on": true | false}
POST /account/qr/renew    {"id"} -> {"id", "address", "auto"}
POST /account/qr/revoke   {"id"}
POST /account/qr/renew-all, /account/qr/revoke-all   the same, and end what the old picture opened -> {…, "ended": <listed sessions ended, null: not counted>}
```

### Hyperdrive (PostgreSQL)

A Hyperdrive config names one PostgreSQL database; every node keeps its own
small pool of connections to it, and a Worker bound to the config sends its
queries through that pool. Configs belong to the account: only
administrators read or change them (an API token needs Hyperdrive Read or
Hyperdrive Write).

```
GET    /accounts/{account_id}/hyperdrive/configs
POST   /accounts/{account_id}/hyperdrive/configs              {"name", "origin": {...}, "caching": {...}, "mtls": {"sslmode"}, "origin_connection_limit"}
GET    /accounts/{account_id}/hyperdrive/configs/{id}         also "pool": {"size", "in_use", "idle"} on this node
PUT    /accounts/{account_id}/hyperdrive/configs/{id}         the whole config ("name" and "origin" required)
PATCH  /accounts/{account_id}/hyperdrive/configs/{id}         the fields given; "origin" is replaced as a whole
DELETE /accounts/{account_id}/hyperdrive/configs/{id}         409 while a Worker is bound to it
```

```sh
curl -s -X POST $BASE/accounts/$ACCOUNT/hyperdrive/configs -H "Authorization: Bearer $TOKEN" -d '{
  "name": "shop-db",
  "origin": {"scheme": "postgres", "host": "db.example.com", "port": 5432, "database": "shop", "user": "app", "password": "example-password"},
  "mtls": {"sslmode": "verify-full"}
}'
```

- `origin.password` is written, never read: no answer, log line, `Debug`
  output or panel page shows it, and it is kept when a change leaves the
  host, port and scheme as they were (a change of any of them needs it
  again, so a password is never sent somewhere new without being retyped).
  It does travel to the other nodes, since each one logs in itself.
- `mtls.sslmode`: `require` (the default; TLS, certificate not checked, as
  `sslmode=require` in libpq), `verify-full` (TLS, certificate checked
  against the public roots and the host name) or `disable` (no TLS, only to
  a private address). `verify-ca`, client certificates and a custom CA are
  not supported. A cleartext password is only ever sent inside TLS; MD5 and
  SCRAM-SHA-256 work either way, and a SCRAM server must prove it knows the
  password before the login counts.
- The origin host must be a public address or a name that resolves to one.
  Loopback, private and other reserved addresses are refused unless the node
  runs with `--hyperdrive-private-origins` (`FUCF_HYPERDRIVE_PRIVATE_ORIGINS=1`);
  cloud metadata and link-local addresses are refused even then. A name is
  checked again every time it is resolved, on every node, so a DNS change
  cannot point the pool at a private address.
- `origin_connection_limit`: connections per node, 1 to 20 (default 5).
  Cloudflare's limit is for the whole network; here it is per node.
- `caching` is accepted and stored but no query is cached: telling a
  read-only statement from one with side effects needs a SQL parser, and a
  wrong guess would serve stale data. MySQL, origins behind Cloudflare
  Access (`access_client_id`) and more than 25 configs are refused.

#### Binding a Worker

```
PATCH /workers/scripts/{name}/settings   {"hyperdrive_bindings": {"HYPERDRIVE": "<config id>"}}
```

On Cloudflare, `env.HYPERDRIVE` gives a connection string that a driver
(node-postgres, Postgres.js) opens with `connect()` over a TCP socket. The
pool here takes no driver's connection, so the binding keeps Cloudflare's fields and adds a
`query` method that runs one statement on the node's pool:

```js
export default {
  async fetch(request, env) {
    const { rows } = await env.HYPERDRIVE.query("SELECT id, name FROM users WHERE id = $1", [7]);
    // also: query({ text, values, rowMode: "array" })
    return Response.json(rows);
  },
};
```

- Binding a config, and changing the code or bindings of a Worker that has
  one, takes an administrator (its code runs SQL as the database user); an
  API token needs Hyperdrive Write besides Workers Scripts Write. Only an
  administrators' Worker can have a Hyperdrive binding at all (`400` on a
  user's, see [Workers accounts](#workers-accounts-owners-cpu-time-and-quotas)).
- `connectionString`, `host`, `port`, `user`, `password` and `database` are
  there for code that reads them, but the host (`<id>.hyperdrive.local`) and
  the password are placeholders; the real password never enters the Worker.
  `connect()` throws.
- The answer is `{command, rowCount, fields: [{name, dataTypeID}], rows}`, as
  node-postgres gives it. Values arrive as PostgreSQL text and are turned
  into JS values for bool, int2, int4, oid, float4, float8, json, jsonb and
  bytea; int8, numeric, dates and the rest stay strings. Parameters are sent
  as text: booleans as `true`/`false`, dates in ISO form, bytes as `\x` hex,
  arrays as array literals, objects as JSON.
- A database error rejects with an `Error` that carries `code` (SQLSTATE),
  `severity`, `detail`, `hint` and `position` when the server sent them.
- Each query is one statement in its own implicit transaction, on whichever
  pooled connection is free: `BEGIN` in one query and `COMMIT` in the next
  do not work (a connection left inside a transaction is closed, not reused),
  and neither does `COPY`. A session setting (`SET`) may stay on the pooled
  connection, so use `SET LOCAL` or put it in the statement.
- Limits: 10 000 rows and 8 MiB per answer, 1 MiB of SQL and parameters,
  15 s per query (then the query is cancelled on the server), 5 s to get a
  connection. Each query counts as a subrequest (500 per invocation).
  Connections idle for 60 s are closed, are checked before reuse after 10 s
  of rest, and are replaced after 30 minutes.

### Workflows

Durable multi-step tasks, in the shape of Cloudflare Workflows. A Worker script
exports a class extending `WorkflowEntrypoint`; a workflow names the script and
the class; each instance is one run of `run(event, step)`, whose step results
are kept in the replicated configuration.

```js
import { WorkflowEntrypoint } from "cloudflare:workers";
import { NonRetryableError } from "cloudflare:workflows";

export class Orders extends WorkflowEntrypoint {
  async run(event, step) {
    const order = await step.do("charge", { retries: { limit: 3, delay: "10 seconds", backoff: "exponential" }, timeout: "1 minute" }, async () => {
      const res = await fetch("https://api.example.com/charge", { method: "POST", body: JSON.stringify(event.payload) });
      if (res.status === 402) throw new NonRetryableError("card declined");
      return res.json();
    });
    await step.sleep("cool-off", "1 hour");
    await step.do("notify", async () => this.env.KV.put("order:" + order.id, "charged"));
    return { id: order.id };
  }
}

export default {
  async fetch(request, env) {
    const instance = await env.ORDERS.create({ params: { cart: 42 } });
    return Response.json({ id: instance.id, status: await instance.status() });
  },
};
```

```
GET    /workflows                                       every workflow, with its instances counted by status
PUT    /workflows/{name}                                {"script_name", "class_name"}: create or change
GET    /workflows/{name}
DELETE /workflows/{name}                                the workflow and all its instances
GET    /workflows/{name}/instances                      newest first; ?status=queued|running|waiting|paused|complete|errored|terminated
POST   /workflows/{name}/instances                      {"instance_id"?, "params"?}: {"id", "status": "queued", ...}
GET    /workflows/{name}/instances/{id}                 status, params, output, error and every step
PATCH  /workflows/{name}/instances/{id}/status          {"status": "pause" | "resume" | "terminate" | "restart"}
PATCH  /workers/scripts/{name}/settings                 {"workflow_bindings": {"ORDERS": "orders"}}: env.ORDERS
```

The same paths answer under `/accounts/{account_id}/workflows`. Reading takes
what reading Workers scripts takes (a viewer sees an instance without its
params, step results, output and error messages). A workflow belongs to an
account as a script does: a user sees and changes only their own (another
account's answers `404`, and its name, which is unique on the fleet, `409` to
a `PUT`), runs only a script of their own, and has at most `workflows` of
them (see [Workers accounts](#workers-accounts-owners-cpu-time-and-quotas)).
Tokens need Workers Scripts Read or Write. `wrangler deploy` with a `[[workflows]]` entry works: the
upload's `{"type": "workflow", "name", "workflow_name"}` bindings are kept
(any other binding in the metadata is still refused), and the workflow is put
right after. A binding to another script's workflow (`script_name` in the
binding) is refused.

In a Worker, a binding gives `create({id?, params?})`, `createBatch([...])`
and `get(id)`; an instance has `id`, `status()` (`{status, output?, error?}`),
`pause()`, `resume()`, `terminate()` and `restart()`. A script reaches only
the workflows its own settings bind.

How it runs, and what that asks of a script:

- **Replay.** Every execution calls `run` from the top in a fresh context.
  `step.do` hands back the stored result of a step already done (or throws its
  final error), a sleep that is over resolves at once, and the first step not
  done is the one thing that execution does; its outcome is stored, and the
  next execution starts at once or at the wake time. So the code outside
  `step.do` runs again on every replay: it must take the same steps, under the
  same names, in the same order, and do nothing else. `Date.now()`,
  `Math.random()`, `fetch` and writes belong inside a step. A callback runs at
  least once (a node that stops between the callback and the stored result
  runs it again), so make callbacks idempotent. A second step of the same name
  gets the first one's result.
- **Retries.** A step's config defaults to 5 retries, 10 seconds,
  exponential backoff and a 10-minute timeout; `backoff` is `constant`,
  `linear` or `exponential`, and the wait is capped at 7 days. Durations are
  milliseconds or strings such as `"30 seconds"`, `"2 days"`. A
  `NonRetryableError`, a result that is not JSON, and a result over the size
  limit fail the step at once. A step's error, once its retries are spent, is
  thrown into `run`, which may catch it. The timeout is checked when the
  callback settles (the runtime cannot stop a callback midway); an execution
  is still held to a Worker's time limits.
- **Statuses.** `queued`, `running`, `waiting` (a sleep, or the delay before a
  retry), `paused`, `complete`, `errored`, `terminated`. Pause holds an
  instance where it is (an execution already running finishes and is kept);
  resume goes on from there; terminate ends it for good; restart forgets every
  step and runs it again from the top, callbacks included. An execution that
  fails as a whole (it timed out, `run` waited on something that is not a
  step, the script is gone) is retried after 10, then 20 seconds, and the third
  failure in a row errors the instance.
- **Which node runs it.** Every peer runs the scheduler, but only the node
  cron also picks (the lowest name among the online peers) starts executions,
  at most 4 instances at a time. An instance carries a lease (the node and an
  expiry, 2 minutes, renewed with every result): no node starts an instance
  another node holds an unexpired lease on, and a result whose lease was lost
  meanwhile (the instance was terminated, restarted, or taken over) is
  dropped. Accelerate nodes run none, and their Workers cannot create
  instances (their configuration is read-only).

Limits, because instances live in the configuration every node holds: 50
workflows an account; 100 instances per workflow and 200 for all of an
account's (finished ones are dropped oldest first to make room, and 7 days after they end anyway); 100
instances per `createBatch`; 256 steps per instance; 32 KiB of JSON for the
params, each step's result and the output; 128 KiB for an instance's stored
state; 50 retries; sleeps of up to 365 days; 16 workflow bindings per script.
Instance ids are 1 to 100 letters, digits, `_` and `-`, not starting with `-`;
workflow names are 1 to 64 of `a-z`, `0-9`, `-`, `_`. Not here: events
(`step.waitForEvent`, `instance.sendEvent`), versions, and a per-attempt
history (a step keeps its attempt count and last error).

```sh
curl -s -X PUT  $BASE/workflows/orders -H "Authorization: Bearer $TOKEN" -d '{"script_name": "shop", "class_name": "Orders"}'
curl -s -X POST $BASE/workflows/orders/instances -H "Authorization: Bearer $TOKEN" -d '{"instance_id": "order-1001", "params": {"cart": 42}}'
curl -s -X PATCH $BASE/workflows/orders/instances/order-1001/status -H "Authorization: Bearer $TOKEN" -d '{"status": "pause"}'
```

### Workers Analytics Engine

Workers write data points with `writeDataPoint`, and administrators read
them back with SQL. Points are kept per node: each node writes what its own
Workers wrote into `<data dir>/analytics-engine.sqlite`, one table per
dataset, and nothing is replicated. A query is answered by the node that
receives it, from its own points, and the answer names that node; adding
up several nodes is the caller's job, as with the request log. (Merging
answers from every node would be right for a sum but not for an average or
a quantile, and merged numbers could not be told from local ones.)

Datasets are the fleet's, not an account's, and only administrators read
them, so only an administrators' Worker can have an Analytics Engine binding
(`400` on a user's Worker, see
[Workers accounts](#workers-accounts-owners-cpu-time-and-quotas)).

```
PATCH /workers/scripts/{name}/settings                {"analytics_engine_bindings": {"CLICKS": "clicks"}}
POST  /accounts/{account_id}/analytics_engine/sql     the SQL as the body; this node's points, or ?node=<name>: that
                                                       node's (asked now), or ?fleet=1: every node's, each for itself:
                                                       {"fleet", "node", "nodes", "answers": [{"node", "meta", "data",
                                                       "rows"} or {"node", "error", "status"}]}, always JSON; nothing
                                                       is added up across nodes
GET   /accounts/{account_id}/analytics_engine/status  this node: datasets, retention, size, counters; ?fleet=1 adds
                                                       "by_node" (every node's) and "nodes"
```

```js
export default {
  async fetch(request, env) {
    env.CLICKS.writeDataPoint({
      blobs: [new URL(request.url).pathname, request.headers.get("cf-ipcountry")],
      doubles: [1, 0.25],
      indexes: ["customer-7"],
    });
    return new Response("ok");
  },
};
```

```sh
curl -s -X POST $BASE/accounts/$ACCOUNT/analytics_engine/sql -H "Authorization: Bearer $TOKEN" \
  --data-binary "SELECT blob1 AS path, SUM(_sample_interval) AS hits FROM clicks WHERE timestamp > datetime('now', '-1 day') GROUP BY path ORDER BY hits DESC LIMIT 10"
```

#### Writing

- A binding names a dataset: lower-case letters, digits and `_`, starting
  with a letter, at most 64 characters (`sqlite_` names are refused). The
  dataset's table is made with its first point. A Worker may have 20
  bindings, and a binding name must not be the name of a var or of another
  binding. Bindings in the upload metadata are still refused, as for the
  other kinds; bind through the settings.
- `writeDataPoint` returns `undefined` and never waits on the disk: the
  point is queued in memory and written within about a second, in one
  transaction with the others.
- A mistake in the code throws a `TypeError`, as at Cloudflare: a point
  that is not an object, `blobs`, `doubles` or `indexes` that is not an
  array, more than 20 blobs or doubles, more than one index, a blob or
  index that is not a string, `ArrayBuffer`, typed array or `null`, or a
  double that is not a number.
- What depends on what visitors send is cut, not refused, and counted as
  `truncated`: the index is cut to 96 bytes and the blobs share 16 KiB (the
  blob that crosses it is cut and the ones after it are empty). A `null`
  blob is `''`; a NaN or an infinity is `NULL`.
- Points are dropped without an error, and counted, past 250 in one
  invocation, while the queue holds 50 000 points or 16 MiB, on a node where
  the engine is off, and when a batch cannot be written. Points still
  queued when the process stops (at most about a second of them) are lost.

#### Columns

`timestamp` (UTC, text in the form `YYYY-MM-DD HH:MM:SS`, so it compares as
a date and SQLite's date functions read it), `dataset`, `index1`,
`blob1`..`blob20` (text; bytes that are not UTF-8 stay bytes),
`double1`..`double20` and `_sample_interval`. Nothing is sampled here, so
`_sample_interval` is always 1 and `SUM(_sample_interval)` counts points,
as at Cloudflare. A blob or double the point left out is `''` or `0`.

#### Querying

- The SQL is SQLite's, not ClickHouse's: one `SELECT` (or `WITH ... SELECT`,
  recursive included), or `SHOW TABLES` for the datasets. It may end in
  `FORMAT JSON` (the default) or `FORMAT JSONEachRow` (one object per line,
  `application/x-ndjson`). A second statement, writes, `ATTACH`, `PRAGMA`,
  `sqlite_master`, table-valued functions and `load_extension` are refused
  with 400. The connection is opened read-only, and an authorizer allows
  nothing but selecting, reading the dataset tables and calling ordinary
  functions.
- A successful answer is ClickHouse's JSON without the API envelope:
  `{"meta": [{"name", "type"}], "data": [{...}], "rows", "rows_before_limit_at_least", "node"}`.
  Types are `DateTime` for `timestamp`, `UInt32` for `_sample_interval`,
  and otherwise `Int64`, `Float64` or `String` from the first value that is
  not `NULL`. Numbers are JSON numbers (ClickHouse quotes 64-bit integers).
  Errors keep the envelope.
- Limits: 5 s per query (then 400), 10 000 rows and 16 MiB per answer (more
  rows are left out and the answer says `"truncated": true`), 64 KiB of SQL,
  1 MiB per value, 2 queries at a time per node (then 429).
- `?node=` with another node's name is refused (400) rather than answered
  with this node's points. An accelerate node (`--role accelerate`) keeps
  no points: its Workers' points are dropped and counted, and a query
  answers 503.
- Only administrators may query; an API token needs Account Analytics Read
  and must belong to an administrator. Nothing but Workers writes.

#### Keeping

Points older than the retention are deleted every ten minutes
(`--analytics-engine-retention-days`, `FUCF_ANALYTICS_ENGINE_RETENTION_DAYS`,
default 90). When the file's live data grows past
`--analytics-engine-max-mb` (`FUCF_ANALYTICS_ENGINE_MAX_MB`, default 1024),
the oldest points, whatever their dataset, are deleted until it is under
nine tenths of the cap. Both counts are in the status.

### E-mail routing

```
GET    /email/status                      this node's SMTP listener, host names, relay and recent activity;
                                           ?fleet=1 (or ?node=NAME): every node's (that node's), asked now:
                                           {"by_node": [{"node", "listening", "hosts", "relay", "outbound"}],
                                           "activity": [{"at", "node", "from", "to", "result", "detail"}] (the newest
                                           first), "more", "nodes"}; ?limit= (50; 1 to 200) entries, ?domain= mail from
                                           or to that domain alone (see "Views gathered on read")
POST   /email/test                        {"to"}: send a short test message the way the fleet sends its own mail;
                                           administrators only, from test@ the zone; {"sent": true, "from", "ms"}, {"sent": false, "reason"} when the
                                           exchanger refused it, 400 when nothing can send it (no DKIM key, no sending side)
GET    /zones/{id}/email                  whether routing is on, the rules, the zone's MX and SPF, its DKIM key, and
                                           "needed_records"
PATCH  /zones/{id}/email                  {"dkim_selector", "dkim_private_key"}: set, change or remove the DKIM key;
                                           answers what GET does
CRUD   /zones/{id}/email/rules            {"address", "action": "forward|drop|worker", "destinations": [...], "worker",
                                           "enabled", "description"}
GET    /email/routing/addresses           the addresses your zones may forward to (also under /accounts/{account_id})
POST   /email/routing/addresses           {"email"}: add one and mail it its link; administrators may add "verified": true
GET    /email/routing/addresses/{id}
PATCH  /email/routing/addresses/{id}      {"verified": true|false}: administrators only
DELETE /email/routing/addresses/{id}
GET    /email/verify?id=&token=           the page the link opens (no sign-in): a Verify button
POST   /email/verify?id=&token=           what the button sends: the address is verified
```

`address` is a local part (`postmaster`), a full address in the zone, or `*` for every address no
other rule is for. A forwarding rule has 1 to 10 destinations outside the zones routed here.

#### Destination addresses

Mail is forwarded, by a rule or by an Email Worker's `message.forward()`, only to an address the
zone's owner has verified, as with Cloudflare's destination addresses. An address belongs to an
account: the administrators' (every zone without an owner may use it) or one user's (that user's
zones). Mail for an address that is not verified is refused with `550 5.7.1 ... the destination
address is not verified` and the activity log says which; of several destinations, the verified
ones still get it.

Adding an address (`POST /email/routing/addresses`, or a rule that names one the owner does not
have yet: the rule's answer then lists it in `destinations_pending`) mails it a link to
`https://<panel host>/client/v4/email/verify?id=...&token=...`. Opening the link shows a button
(so a mail program that looks at links by itself verifies nothing); pressing it verifies the
address. The link works for 24 hours, on whichever node serves the panel (only the secret's
SHA-256 is kept, and replicated). Asking again for a pending address sends a new link, at most
every 5 minutes; an account has at most 200 addresses, and one node mails at most 10 links an
hour per account. API tokens need Email Routing Addresses Read or Write. The answer's `verification` says whether the mail went (`{"sent": true,
"from": ...}`) or why not (`{"sent": false, "reason": ...}`).

The link is mailed from `verify@<zone>`, signed with that zone's DKIM key: one of the
administrators' zones with a key, the one the panel's host name is in if it has one. It goes out
from the node that answered the request, as forwarded mail does (straight to the destination's
mail exchanger on port 25, or through `--mail-relay`), so that node needs `--smtp-listen`, the
panel host (`--panel-host`), outgoing port 25 or a relay, and the sending zone's SPF has to allow
it. Where none of that is there, administrators mark addresses verified themselves
(`PATCH {"verified": true}`, or `"verified": true` when adding).

When a node first runs this version, the destinations of the forwarding rules it has are taken as
verified, once, each for its rule's zone's owner, so that what was forwarded before still is. A
rule a node of an older version adds while the fleet is upgraded is not taken over; addresses an
Email Worker forwards to never are (add them).

A node still limits what it passes on: a zone of a user who is not an administrator sends out at
most 500 copies an hour (each destination of each message counts; over that, senders hear `451`
and try again later). A bounce to a rewritten (SRS) sender goes back to one original sender, is at most 1 MiB,
and one original sender gets at most 10 bounces an hour from a node.

```json
{ "address": "hello", "action": "forward", "destinations": ["someone@example.net"] }
```

#### Sending nodes

Many hosts do not let mail out on port 25. A full node whose host does can be marked to send the
fleet's mail: `PATCH /nodes/{id} {"mail_send": true}` (or the 发件 head when editing a node in the
panel). While no node is marked, every node sends its own mail as before (straight to the
destination's exchanger, or through `--mail-relay`).

- Once one is, a node that has no `--mail-relay` hands what it would send (forwarded mail, bounces,
  verification links) to a sending node over the fleet's TLS (`POST /replication/mail`, the fleet
  token), and the sending node delivers it to the destination's exchanger. A node with a relay keeps
  using its relay; a sending node sends its own. Of several, a node takes the ones that answered
  recently first, then by name, and tries at most 2; one that failed is passed over for 2 minutes.
- The message is not kept anywhere: the node that took it in answers its sender only once a sending
  node has delivered it (`250`), or `451` (try again later) when none could, and the destination's
  own refusal as is. Older nodes that do not have this route count as unreachable.
- A sending node takes only messages from the fleet's nodes (the fleet token), of at most 50
  recipients of one domain, from an address in one of the fleet's zones or the null sender.
  It sends at most `mail_send_per_hour` recipients an hour (2000 if not set); over that, `451`.
- `mail_hostname` is the name it greets with (`HELO`/`EHLO`). Set the PTR (reverse DNS) of its
  address to that name at the host, and the name's A/AAAA records to its address, or many
  providers refuse its mail. Without it, the first `--mail-hosts` name, else the panel host.
- `port25_out` says by hand that a node's network lets port 25 out (a sending node always has it).
  Only such a node can be set to look every 6 hours whether it really does (`port25_probe`, off
  unless set; greets a big provider's exchanger and leaves): then `status.mail_out.port25` in
  `GET /fleet` is `open`, `blocked` or `unknown` (null while the check is off), and
  `GET /email/status` lists the sending nodes with theirs. `port25_probe` without `port25_out`: 400.
- A zone's mail now goes out from the sending nodes' addresses, so its SPF record has to allow
  them: `GET /zones/{id}/email` suggests one (`needed_records` when the zone has none,
  `spf_suggested` and `spf_missing_senders` when the one it has lacks them; change that record,
  do not add a second), and a DMARC record (`p=none`) once there are sending nodes.
- A node marked to send has to be a `peer` (an accelerate node has no fleet token).

#### Sending from Workers

A Worker sends mail with a `send_email` binding, as on Cloudflare:

```
PATCH /workers/scripts/{name}/settings   {"send_email_bindings": {"MAILER": {"destination_address": null,
                                          "allowed_destination_addresses": [], "allowed_sender_addresses": []}}}
```

```js
import { EmailMessage } from "cloudflare:email";

export default {
  async fetch(request, env) {
    const raw = "From: Shop <hello@example.com>\r\nTo: you@example.net\r\nSubject: Hi\r\n" +
                "Content-Type: text/plain; charset=utf-8\r\n\r\nHello\r\n";
    const { messageId } = await env.MAILER.send(new EmailMessage("hello@example.com", "you@example.net", raw));
    return new Response(messageId);
  },
};
```

- `destination_address` limits the binding to that one recipient; `allowed_destination_addresses`
  and `allowed_sender_addresses`, when not empty, to those. At most 10 bindings a Worker; a name
  may not be one of its other bindings'.
- The sender has to be an address of a zone of the Worker's account (any zone for an
  administrators' Worker) that has a DKIM key; the message is signed with it.
- The raw message (a string, an `ArrayBuffer`, a typed array or a `Response`) needs exactly one
  `From` naming the sender. `Date`, `Message-ID` and `MIME-Version` are added when missing. At most
  25 MiB, 1 to 50 recipients.
- A user's Worker sends only to verified destination addresses of its account (as forwarding
  does), at most 200 recipients an hour per node; an administrators' Worker to any address, at most
  1000 an hour per node.
- `send()` resolves when the destination's exchanger (or a sending node, see above) took the
  message, with `{messageId}`; it throws with the reason otherwise (a 20 second limit). It counts
  as a subrequest.

In an `email` handler, `message.reply(new EmailMessage(message.to, message.from, raw))` answers
the sender: only from the address the mail came to, only to its sender (not to a bounce), at most
10 replies an hour per sender per node.

#### DKIM

Mail that a zone forwards (by a rule or by an Email Worker) is signed with the zone's DKIM key
just before it goes out, when the zone has one: a `DKIM-Signature` with `d=` the zone, `a=rsa-sha256`,
`c=relaxed/relaxed`, `t=` the time of signing, and `h=` the fields of From, To, Cc, Subject, Date,
Message-ID, Reply-To, In-Reply-To, References, MIME-Version, Content-Type and
Content-Transfer-Encoding that the message has (each instance), plus From once more, so that a
second From cannot be added without breaking the signature. Nothing else in the message changes.
A message without exactly one From is passed on unsigned (with a warning in the log), as is all
mail of a zone without a key; bounces handed back to an original sender are not signed. ARC is not
done yet.

`PATCH /zones/{id}/email` reads only these two fields (others, such as the rest of what GET
answers, are ignored, so that answer can be sent back as it is):

| Field | Value |
|---|---|
| `dkim_selector` | a DNS name of letters, digits and hyphens in dot-separated labels, at most 63 characters (stored lowercase); `null` or `""` removes the key |
| `dkim_private_key` | an unencrypted RSA private key of 2048 to 4096 bits as PKCS#8 PEM (`openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048`); left out, `null` or `""` keeps the stored key. Encrypted keys, PKCS#1 (`RSA PRIVATE KEY`) and other algorithms are refused |

The private key is never answered. GET (and PATCH) answer these fields alongside the routing ones:

| Field | Meaning |
|---|---|
| `dkim_selector` | the selector, or `null` |
| `has_dkim_private_key` | whether a key is set |
| `dkim_record` | the TXT record to publish, `{"type": "TXT", "name": "<selector>._domainkey.<zone>", "content": "v=DKIM1; k=rsa; p=<SubjectPublicKeyInfo, base64>"}`, or `null` |
| `dkim_key_bits` | the key's size |
| `dkim_published` | whether the zone's DNS has a TXT record at that name with that `p=` (quoted strings are joined) |
| `dkim_error` | why a stored key cannot be read, or `null` |

While `dkim_published` is false the record is also in `needed_records`.

```sh
jq -n --arg key "$(cat dkim.pem)" '{dkim_selector: "fucf", dkim_private_key: $key}' |
  curl -s -X PATCH $BASE/zones/$ZONE/email -H "Authorization: Bearer $TOKEN" -d @-
```

Tokens need Email Routing Rules Read to see these fields and Email Routing Rules Write to change them.

### Spectrum

```
CRUD   /zones/{id}/spectrum/apps          {"protocol": "tcp/2222", "dns": {"name": "ssh"},
                                           "origin_direct": ["tcp://192.0.2.1:22"], "proxy_protocol": "off|v1"}
```

One app per protocol and port across the fleet; `proxy_protocol` is for TCP only. On each node an
app carries at most 10000 TCP connections or 1024 UDP sessions at a time, and one address (an IPv6
`/64`) at most a quarter of them; addresses that stand for many (loopback, private
ones, as of a load balancer) are not bounded so.

### Analytics

```
GET    /analytics                         every zone: ?since=24h (90m, 24h, 7d, or minutes like -1440; at most 30d)
GET    /zones/{id}/analytics              one zone: ?since= as above, ?step= minutes
```

### Web Analytics

Web Analytics counts the page views of a zone with a small script of the edge's own. No third
party is involved, no cookie or browser storage is used, and nothing per visitor is kept: only
the counts of each day.

```
GET    /zones/{id}/web_analytics                  {"value": "off"|"on", "script", "endpoint", "retention_days"}
PATCH  /zones/{id}/web_analytics  PUT            {"value": "on"} or {"value": "off"}; answers as GET
GET    /zones/{id}/web_analytics/summary          ?since=&until=&limit=  the views of a range of days
POST   https://{zone host}/cdn-cgi/rum            where browsers send beacons (not an API path)
GET    https://{any host}/cdn-cgi/scripts/web-analytics.js   the script
```

The setting is also `/zones/{id}/settings/web_analytics` (`"off"` by default). Any other field
or value is refused (`400`).

The script. With the setting on, every HTML page (`Content-Type: text/html`) that the zone answers
with `200` to a `GET` gets `<script defer src="/cdn-cgi/scripts/web-analytics.js"></script>`.
This covers pages from the origin, the cache and Workers, uncompressed or compressed, as for
[e-mail obfuscation](#scrape-shield). It goes in before the last `</body>` of the markup, not one in
a comment or a script. With no `</body>`, it goes at the end, or before a comment, script or opaque
element that never ends. With Scrape Shield on, it comes right after the e-mail decoder. The page
is read once for both. Left alone:

- pages the edge makes itself (error, challenge and waiting room pages);
- other statuses and methods;
- a paused zone;
- a page that already loads the script;
- a page over 2 MiB decoded.

The cache keeps the origin's page and the tag is put in on the way out, so turning the setting off
takes effect at once.

The script loads nothing else. It sends nothing when the browser has Do Not Track or Global Privacy
Control on. Once the page has loaded, or when the visitor leaves before that, it sends one beacon
with `navigator.sendBeacon` to `/cdn-cgi/rum` on the same host:
`{"h": location.hostname, "p": location.pathname, "r": referrer host or "", "t": load time in ms or null}`.
The load time is `loadEventEnd` of Navigation Timing. The page's query and fragment are never sent.

The beacon endpoint. Anybody can post to it, so it takes little:

- Only `POST` is taken (`405` otherwise).
- When the host's zone does not have Web Analytics on, or is paused, the endpoint answers `204`
  and reads nothing. The answer does not tell which zones have it.
- A request with `DNT: 1` or `Sec-GPC: 1` is answered `204` and not counted.
- A browser's `Origin` must be the same host, and its `Sec-Fetch-Site` must be `same-origin` (`403`).
- Each address may post at most 120 times a minute, counting an IPv6 /64 as one address (`429`).
  The limiter is Page Shield's. Many visitors behind one address can be undercounted.
- The body is at most 2048 bytes (`413`) of `text/plain` or `application/json` (`415`). It must be
  JSON with only the fields above (`400`).
- `h` must be the host the beacon was posted to (`403`). `p` must start with `/`, be at most 512
  bytes of URL path characters, and not be under `/cdn-cgi/`. `r` must be a host name or nothing.
  `t` must be at most 3,600,000 (`400`). A query or fragment in `p` is dropped.
- A good beacon is answered `204` with an empty body.

What is kept. A beacon is added at once to the zone's counts for that day. Days are UTC dates, by
the clock of the node that took the beacon. The counts are:

- the views;
- the path;
- the referrer host;
- the country, as the edge's GeoIP tells it (`XX` when unknown);
- a device class from the `User-Agent`: `desktop`, `mobile`, `tablet` or `other`;
- the load time in buckets of at most 100, 250, 500, 1000, 2500, 5000, 10000 and 30000 ms, and more.

The beacon itself, the visitor's address and the `User-Agent` are never stored. A zone keeps 90
days. A day keeps at most 200 paths and 100 referrer hosts of its own, and every one after those is
counted as `other`. A node keeps at most 1,000,000 such entries over all zones.

Where the counts live: as for [Page Shield](#page-shield)'s scripts. Each node counts in memory and
sends what it added with its next report to its peers. Each addition is counted once however it
travels, and every node adds them up. Each node saves the counts to `web-analytics.json` in its
data directory every two minutes and at shutdown. Counts can lag a few minutes behind. A node that
cannot reach a peer keeps what it has for its next report, but a restart in between loses it. A
deleted zone's counts go at the next save.

The summary takes these query parameters:

- `since` and `until`: UTC dates like `2026-01-31`, both included. By default the 7 days to today,
  and at most 90 days at once.
- `limit`: the length of each top list, 1 to 100, default 10.

Other parameters are refused (`400`). It answers:

```
{"since", "until", "views",
 "load_ms": {"samples", "avg_ms", "p50_ms", "p75_ms", "p95_ms", "buckets": [{"le_ms", "count"}]},
 "days": [{"date", "views", "load_ms": {"samples", "avg_ms", "p50_ms", "p75_ms", "p95_ms"}}],
 "paths": {"top": [{"value", "views"}], "other"},
 "referrers": {"top": [{"value", "views"}], "other", "none"},
 "countries": {"top": [{"value", "views"}], "other"},
 "devices": {"top": [{"value", "views"}], "other"}}
```

`days` has one entry for every day of the range, with `0` views for a day without any. A
percentile is the upper bound of the bucket it falls in, so it reads "at most". The last bucket's
bound is 3,600,000. With no load time the load fields are `null`. `referrers.none` counts the views
that came with no referrer.

Token permissions: Web Analytics Read for the GETs, Web Analytics Write to change the setting
(Analytics Read is not enough). Panel users see the counts of their own zones, as with any other
zone path.

```sh
curl -s -X PATCH $BASE/zones/$ZONE/web_analytics -H "Authorization: Bearer $TOKEN" -d '{"value": "on"}'
curl -s "$BASE/zones/$ZONE/web_analytics/summary?since=2026-01-01&until=2026-01-31&limit=20" -H "Authorization: Bearer $TOKEN"
```

### Request log

```
GET    /zones/{id}/logs/requests          the newest requests of the zone on the node that answers (fleet=1: on every node)
CRUD   /zones/{id}/logpush/jobs           {"name", "destination", "enabled", "status_min", "batch_seconds"}
```

A job's `destination` is shown with everything after the host masked (`https://logs.example.com/***`),
since the token is there; sent back as it was shown, it keeps the stored one.

Every node keeps its own newest 5000 requests in memory (all zones together, lost on restart) and
answers only from those: behind the panel host that is the panel's node. Entries hold the visitor's
address. Parameters of `GET …/logs/requests`, all optional; an unknown, empty or malformed one is a 400:

| Parameter | Meaning |
|---|---|
| `since` | the `cursor` of an earlier answer: entries after it, oldest first. Without it: the newest entries |
| `limit` | 1 to 1000 (default 100) |
| `status` | an exact code (`404`) or a class (`5xx`) |
| `host` | exact host name |
| `path` | path prefix, starting with `/` |
| `ip` | the visitor's address (exact) |
| `fleet` | `1`: every node's requests, merged (see below) |
| `node` | one node's requests, by its name (the answering node asks it as with `fleet=1`) |

```json
{ "entries": [{ "seq": 41, "time": "2026-01-01T00:00:00.000Z", "ray": "0123456789abcdef", "node": "ams",
    "zone_id": "…", "host": "www.example.com", "method": "GET", "path": "/api/items", "status": 200,
    "cache": "MISS", "bytes": 512, "duration_ms": 12, "client_ip": "192.0.2.10", "country": "NL",
    "asn": 64496, "user_agent": "curl/8.5.0", "protocol": "HTTP/2", "action": "", "cache_reason": null }],
  "cursor": 41, "gap": false, "node": "ams" }
```

- Poll with `since` set to the last `cursor`. The cursor moves past entries the filters skipped, so a
  filtered poll does not look at them again. A cursor older than the oldest entry kept starts from the
  oldest one and sets `gap` (entries were dropped unread); a cursor beyond the newest entry (from before
  the node restarted) gets nothing and the newest entry's number back.
- `path` has no query string and is cut to 512 bytes, `user_agent` to 256 bytes (at a character
  boundary). `bytes` is the size the response declared, `null` for a body streamed without a length;
  `duration_ms` runs until the response head was ready. `asn` is `null` when unknown. `action` is
  `block`, `challenge` or `rate_limit` when the security rules stopped the request. `origin_via` is `direct` when
  the answer came from the origin's address, `tunnel` or `tunnel_fallback` when it came through a
  [tunnel](#tunnels), `null` otherwise (from the cache, through another node of the fleet, or an error).
- `cache_reason` says why the cache did not keep or give the answer, `null` when it did or had no part in it; the
  codes are listed under [Cache](#cache). Visitors are not told.
- With `fleet=1` (or `node`) the answering node reads its own log and asks every other enabled node
  for its page at once (`GET /replication/reqlog`, see "Between nodes"), at each node's address under
  the panel's name, giving each 5 seconds; the pages are merged by time, oldest first. Nothing is
  sent between nodes unless somebody asks. `cursor` is then a string with each node's cursor
  (`au:41,sgp:7`), to send back as `since`; a node that did not answer keeps its cursor and is asked
  again next time. The first look keeps the newest `limit` entries of all nodes; later polls return
  everything the nodes had after their cursors (up to `limit` each). `nodes` says which nodes
  answered (`{"name", "ok", "count"}`) and why the others did not (`"error"`: `timeout`,
  `unreachable`, `refused`, `old_build`, `mismatch`, `no_address`, `offline`, `not_here`), without
  addresses or messages; those stay in the answering node's log. The traffic counts as sync.
- Tokens need `Logs Read` (reading the log and the jobs) or `Logs Write` (changing jobs) for the zone;
  `Analytics Read` is not enough. In the panel only admins may create, change or delete jobs.

A log job makes every node post its own entries of the zone to `destination` every `batch_seconds`
(10 to 3600, default 60), as NDJSON (`application/x-ndjson`, one entry per line, fields as above), only
requests with at least `status_min` (0, the default, for all; otherwise 100 to 599). A job starts with
the requests that come after it reaches the node. `destination` must be `https://`, without a user name
or password, and not a private, loopback or link-local address (names that resolve to one are refused
when connecting). A batch that fails (no answer within 10 seconds, or not a 2xx) is dropped and logged
once as a warning; it is not sent again.

```json
{ "name": "errors to the collector", "destination": "https://logs.example.com/ingest?token=test-token", "status_min": 500, "batch_seconds": 30 }
```

### Waiting rooms

```
CRUD   /zones/{id}/waiting_rooms          {"name", "host", "path_prefix", "total_active_users", "new_users_per_minute", "session_minutes", "enabled", "description"}
```

A waiting room puts a queue in front of one host and path prefix of the zone. It is checked after the
security rules and redirects, and before transform rules, Workers, the cache and the origin.

| Field | Meaning |
|---|---|
| `name` | required, at most 64 characters |
| `host` | one host name of the zone, no wildcard; not one that a more specific zone serves |
| `path_prefix` | default `/`. Covers the path and everything below it on segment boundaries: `/shop` covers `/shop` and `/shop/cart`, not `/shopping`. Starts with `/`, at most 256 of `a-z A-Z 0-9 / - . _ ~ ! $ & ' ( ) * + = : @ %`; a trailing `/` is dropped. Compared with the path as sent, case-sensitive |
| `total_active_users` | admitted sessions active at once, 1 to 100000 (per node) |
| `new_users_per_minute` | new visitors let in over any 60 seconds, 1 to `total_active_users` (per node) |
| `session_minutes` | 1 to 30, default 5: how long a session lasts after the visitor's last page load |
| `enabled` | default `true` |
| `description` | optional, one line of at most 256 characters |

- At most one enabled room per host and path prefix (another one is a 409), at most 20 rooms per zone.
  Where rooms of one host overlap, the longest prefix wins.
- Only page loads wait: `GET` or `HEAD` requests that a browser makes to show a page (`Sec-Fetch-Mode:
  navigate`, or without that header an `Accept` that names `text/html` or is missing; never with
  `X-Requested-With`). Assets, API calls and form posts pass, and so does everything under `/cdn-cgi/`
  and every request a firewall `skip` rule let through.
- A visitor who is let in gets the cookie `fucf_waiting_room` (`HttpOnly`, `SameSite=Lax`, `Secure` over
  HTTPS, `Path` the room's prefix, `Max-Age` the session), signed with the fleet's key and bound to the
  room, a random visitor id and an expiry, and passes directly until it expires; a page load in the second
  half of a session renews it. A cookie that does not verify, belongs to another room, has expired or runs
  longer than the room's sessions do now counts as no cookie.
- A visitor who has to wait gets the queue page: status 200 (as Cloudflare answers), `Cache-Control:
  no-store`, `Retry-After: 20`, `fcf-waiting-room: queued`, reloading itself every 20 seconds and showing
  roughly how many are ahead. It carries the cookie `fucf_waiting_ticket` with the visitor's arrival time;
  each reload shows the ticket again and gets it back with the same arrival. Earlier tickets are let in
  first; a ticket not shown again for 120 seconds is void (the visitor left the line), and so is one
  already used to get in.
- Counting is per node: each node keeps its own sessions, admissions and line in memory and applies the
  limits to what it sees (visitors admitted by another node count once they load a page here). With
  several nodes serving a zone, the origin may see up to that many times the limits. A restart forgets
  the sessions (cookies stay valid) and the line (tickets keep their arrival time).
- Tokens need `Waiting Rooms Read` or `Waiting Rooms Write` for the zone.

```json
{ "name": "launch", "host": "www.example.com", "path_prefix": "/shop", "total_active_users": 500, "new_users_per_minute": 100, "session_minutes": 10 }
```

### API Shield

```
GET    /zones/{id}/api_gateway/operations                    the zone's API operations (paginated, per_page up to 5000)
POST   /zones/{id}/api_gateway/operations                    add: one operation, or a list of 1 to 2000 (all or none)
DELETE /zones/{id}/api_gateway/operations                    delete several: [{"operation_id": "..."}] or ["..."] (all or none)
GET|PUT|PATCH|DELETE /zones/{id}/api_gateway/operations/{operation_id}
GET|PUT|PATCH /zones/{id}/api_gateway/settings/schema_validation   {"validation_default_mitigation_action", "fallthrough_mitigation_action"}
POST   /zones/{id}/api_gateway/openapi?host=                 import an OpenAPI 3 document (JSON, at most 2 MiB)
```

API Shield keeps an inventory of a zone's API: operations of one method, one host and one path template
each, optionally with a JSON schema for the request body. Every request to a host that has operations is
matched against them before the security rules run, and what that finds is there for the rules and for
the zone's two API Shield actions.

| Field | Meaning |
|---|---|
| `method` | `GET` `HEAD` `POST` `PUT` `PATCH` `DELETE` `OPTIONS` `TRACE` `CONNECT` (case does not matter) |
| `host` | one host name of the zone, no wildcard; not one that a more specific zone serves |
| `endpoint` | the path template: starts with `/`, at most 512 bytes and 32 segments, written decoded (no `%`, `?`, `#`, spaces, `.` or `..` segments). A parameter is a whole segment `{name}` (name: 1 to 64 of `A-Z a-z 0-9 _ . -`); `/files/{name}.json` is refused. Empty segments and a trailing `/` are dropped when stored |
| `request_body_schema` | optional: the JSON schema of the request body, see below. Without one the body is not checked |
| `request_body_required` | default `false`; with a schema, an empty body breaks it |

Answers carry `id` (also as `operation_id`), `zone_id`, `created_on`, `modified_on` (also as
`last_updated`) and the fields above, the schema as fucf stores it.

- Matching is per host and method. A `{name}` segment matches exactly one non-empty segment; any other
  segment only itself (case-sensitive). Where several templates match, the one with a literal segment at
  the first place they differ wins: `/users/me` before `/users/{id}`, `/users/{id}/posts` before
  `/{a}/{b}/posts`. The request path is compared percent-decoded, with empty and `.` segments dropped and
  `..` taking away the segment before it, so `/api//users/`, `/%61pi/users` and `/api/x/../users` are all
  `/api/users`. Two operations that match the same requests (`/u/{id}` and `/u/{name}`) cannot both exist:
  the second is a 409, and `POST .../operations` answers it with the one already there instead.
- At most 2000 operations per zone. A schema is at most 64 KiB and nested at most 32 deep, the schemas of
  a zone at most 2 MiB together; an `enum` holds at most 256 values.
- **Fallthrough**: a request to a host that has operations, matching none of them by method and path, is a
  fallthrough. Hosts without operations are not covered, and neither are `/cdn-cgi/` and
  `/.well-known/acme-challenge/` (they are never acted on).
- **Schema validation** runs for the operations with a schema. The request breaks the schema when its body
  - is empty while `request_body_required` is set (an empty body passes otherwise);
  - is not JSON: its `Content-Type` is not `application/json` or `*/*+json` (`application/problem+json`),
    or it does not parse (serde_json, nested at most 128 deep);
  - has a `Content-Encoding` other than `identity` (it is not decoded to be checked);
  - was not read whole: the security checks buffer at most 1 MiB of a body. A larger (or streamed) body
    cannot be checked and counts as breaking the schema, so that padding a body cannot carry it past the
    check. This is stricter than skipping the check; an API that takes larger JSON bodies should leave
    that operation without a schema;
  - or does not keep to the schema.
  The body still goes to the origin unchanged; nothing is consumed.
- The schema language is this subset of JSON Schema: `type` (a name or a list of `object array string
  number integer boolean null`; `nullable: true` as in OpenAPI 3.0), `properties`, `required`,
  `additionalProperties` (`true`, `false` or a schema), `items` (one schema), `enum`, `const`,
  `minLength`, `maxLength` (in characters), `minItems`, `maxItems`, `minimum`, `maximum`,
  `exclusiveMinimum`, `exclusiveMaximum` (numbers, or OpenAPI 3.0's `true` next to `minimum` /
  `maximum`). As in JSON Schema each keyword applies only to values of its kind, `1.0` is an integer and
  equals `1`, and integers are compared exactly. Annotations are dropped when stored: `title`,
  `description`, `default`, `example(s)`, `deprecated`, `readOnly`, `writeOnly`, `xml`, `externalDocs`,
  `$comment`, `$schema`, `$id`, `$anchor`, `format` (not checked), `contentMediaType`, `discriminator`
  and every `x-` key. A schema given through this API that uses anything else (`pattern`, `oneOf`,
  `$ref`, ...) is a 400; an imported one has those parts left out, see below.
- Security events of API Shield have the source `api_shield` and the rule id `schema_validation` or
  `fallthrough`. The description names the operation and where the body broke the schema
  (`$.items[2].name: expected string`), never a value from the body.

The two actions (zone settings `api_shield_schema_action` and `api_shield_fallthrough_action`, also under
[Zone settings](#zone-settings)) are `none` (the default: the findings only feed the rule fields), `log`
or `block` (403). Through `.../settings/schema_validation`, `validation_default_mitigation_action` is
Cloudflare's name for the first; `fallthrough_mitigation_action` is fucf's own name for the second. A PUT
or PATCH may name either or both; an unknown field or value is a 400 and changes nothing. The actions run
right after the [custom firewall rules](#rules), so a rule can act first and a `skip` rule skips them
too, and before the security level, rate limits and managed rules. In rules,
`cf.api_gateway.request_violates_schema` and `cf.api_gateway.fallthrough_detected` are booleans of the
two findings (both `false` where the host has no operations):

```
cf.api_gateway.fallthrough_detected and http.request.uri.path contains "/admin"
```

**OpenAPI.** `POST .../openapi` takes an OpenAPI 3 document as the raw request body. It must be JSON: fucf
has no YAML parser, so convert a YAML document first (a YAML body is a 400 saying so). Of the document
fucf reads:

- `servers`: each `http(s)` url on a host of the zone gives a host and a base path (`https://api.example.com/v1`
  puts `/v1` in front of every path); variables stand for their `default`; relative urls (`/v1`) are on
  `?host=` or the zone's apex. With `?host=`, only the servers on that host are used. A document without
  servers is on `?host=` or the apex. Servers outside the zone are left out (a 400 when none is left);
  servers of single paths or operations are not read.
- `paths` and their methods (`get put post delete options head patch trace`); a path with a partial
  template (`/files/{name}.json`) or a path item `$ref` is left out.
- each operation's `requestBody` (also as a `$ref`): `required`, and the schema of `application/json`, or
  else of the first `*/*+json` media type. Local `$ref`s (`#/components/...`) are followed; schemas nested
  deeper than 32 are cut there (the cut part accepts anything). An operation with a JSON media type but no
  schema accepts any JSON body. Bodies of the operation's other media types break the schema; an operation
  without a JSON media type gets no schema.
- Left out, and named in `upload_details.warnings`: parameters (API Shield checks bodies only), schema
  keywords outside the subset (each only makes the check looser: `pattern`, `oneOf`, `allOf`, ...;
  `patternProperties` also drops `additionalProperties` of its schema), schemas over 64 KiB in the subset
  or the import's budget of 200 000 schema nodes (references followed) for the whole document (the
  operation is added without a schema), everything above. At most 200 warnings are listed, then a count.

An upload adds the operations that are not there and updates (replaces) those that are, by method, host
and template; it never deletes one. All of them land or none does (over 2000 in the zone, a host another
zone serves, ...: a 400).

```json
{ "operations": [ { "id": "…", "operation_id": "…", "method": "POST", "host": "api.example.com", "endpoint": "/v1/users", "request_body_schema": { "type": "object", "required": ["name"] }, "request_body_required": true, "…": "…" } ],
  "created": 1, "updated": 0,
  "upload_details": { "warnings": [ { "message": "POST /users: $.properties.email: \"pattern\" is not supported (…)" } ] } }
```

```sh
curl -s -X POST "$BASE/zones/$ZONE/api_gateway/openapi" -H "Authorization: Bearer $TOKEN" --data-binary @openapi.json
curl -s -X PATCH "$BASE/zones/$ZONE/api_gateway/settings/schema_validation" -H "Authorization: Bearer $TOKEN" \
  -d '{"validation_default_mitigation_action": "block", "fallthrough_mitigation_action": "log"}'
```

Differences from Cloudflare: operations are added as plain JSON (no multipart upload, no saved "user
schemas" to switch on and off: the inventory is the schema), there are no per-operation actions and no
discovery of endpoints from traffic, and parameters, `format` and `pattern` are not checked. Tokens need
`API Gateway Read` or `API Gateway Write` for the zone; the two settings can also be changed as zone
settings (`Zone Settings Write`).

### The fleet

```
GET    /system                            this node: role, build, configuration version, name servers, the peers' sync state,
                                           the deployment's name ("brand") and "node_addresses" ({"192.0.2.80": "us5"}: a
                                           visitor from one of these is a browser on that node, or goes out through it)
GET    /system/settings                   the fleet's own settings (admins): "brand", "sign_in_check" ("on|off", see "The check
                                           before a sign-in"), "name_servers" (each with "host", "node",
                                           "family" and how it resolves now), "name_servers_from": "settings|launch",
                                           "launch_name_servers", the zones whose name servers differ, and this node's
                                           launch parameters; ?fleet=1 adds "launch" (every node's: "node", "role",
                                           "started_at", "cname_base", "panel_host", "edge_ips", "name_servers",
                                           "listeners", "release_key", "mail_listening", "geoip", "cn_provinces", "geoip_zx",
                                           "reputation_lists", "leaked_password_entries", "analytics_engine"), asked
                                           now, and "fleet_nodes" (who answered; see "Views gathered on read")
PATCH  /system/settings  PUT              {"brand": "...", "sign_in_check": "on|off", "name_servers": ["ns1.example.com", {"host", "node", "family":
                                           "both|ipv4|ipv6"}] | null, "apply_to_zones": true}: the fields given are changed
                                           (admins; 409 on an accelerate node); null name servers go back to each node's --ns
POST   /system/settings/apply_name_servers  give every zone the name servers in effect (admins)
GET    /fleet                             every node in detail (what it runs, its traffic, its sync and release state).
                                           "status"."http3_front" (null without `--h3-front-listen`): "port",
                                           "certificate_expires_on", "names_visitors" (true; false: it passes visitors on
                                           without their addresses, so they are sent back to TCP; null: not known yet),
                                           "names_visitors_since"
POST   /fleet/{node}/actions              {"action": "restart|purge_cache"}: this node at once, a peer when it next gets in touch
POST   /fleet/{node}/detect/apply         {"fields": ["colo", "ipv4", "ipv6", "continents", "dc"]}: overwrite those fields of
                                           the node's record with what it last detected (admins)
GET    /fleet/airports?code=NRT           one airport of the embedded table
GET    /fleet/airports?lat=..&lon=..      the airport a place is named after, and the five nearest
POST   /fleet/locate                      {"ip": "..."}: GeoIP place of a public address and the airport it is named after
GET    /fleet/security                    {"strict_relays", "revoked_accelerate", "edge_generation", "modified_on"}: see "Between nodes"
PUT    /fleet/security  PATCH             {"strict_relays": true|false, "revoked_accelerate": ["node name", ...]}: the fields
                                           given are changed (admins; 409 on an accelerate node)
GET    /nodes
POST   /nodes                             {"name", "ipv4", "ipv6", "continents", "enabled", "traffic_dns_gb", "traffic_throttle_gb",
                                           "traffic_limit_gb", "traffic_period": "month|day", "traffic_reset_day", "rate_limit_mbps",
                                           "dns_offload_mode": "drop|linear", "dns_silent_on_limit", "dc", "colo",
                                           "role": "peer|accelerate", "accel_hosts", "auto_registered", "awaiting_probe",
                                           "mail_send", "mail_hostname", "mail_send_per_hour", "port25_out", "port25_probe",
                                           "traffic_unlimited", "bandwidth_mbps"} (see "Sending nodes"). "traffic_unlimited":
                                           no thresholds, allowance or Lightsail plan apply (the thresholds are cleared on
                                           save). "bandwidth_mbps": once any node DNS can choose from has one, each answer
                                           gives one node, drawn with odds by it (1000 for a node without one)
GET    /nodes/{id}  PUT  PATCH  DELETE
GET    /steering
POST   /steering                          {"name", "priority", "countries", "regions", "continents", "asns", "as_orgs",
                                           "action": "route|fastest|block", "nodes", "enabled"}
PUT    /steering/{id}  PATCH  DELETE
GET    /steering/test?ip=&ua=
GET    /steering/measured                 the handshake round trips the nodes measured, per network and node
GET    /proxy/rules                       the nodes' local reverse proxy
POST   /proxy/rules                       {"name", "nodes", "listen_port", "hosts", "path_prefix", "exact_path", "rewrite_path",
                                           "strip_prefix", "redirect_url", "redirect_status", "upstreams": [{"url", "weight",
                                           "tls_insecure"}], "respond": {"status", "body", "content_type"}, "file_root",
                                           "index_files", "auto_https", "https_redirect", "preserve_host",
                                           "set_request_headers", "strip_request_headers", "set_response_headers",
                                           "strip_response_headers", "is_fallback", "priority",
                                           "match": {"methods", "paths", "path_regex", "headers", "header_regex", "query",
                                           "remote_ip", "not": [match, ...]}, "try_files",
                                           "basic_auth": {"users": {"name": "bcrypt hash"}, "realm"},
                                           "forward_auth": {"url", "uri", "copy_headers", "tls_insecure"}, "access_log"}
GET    /proxy/rules/{id}  PUT  PATCH  DELETE
POST   /proxy/rules/caddy_import          {"caddyfile", "nodes", "priority", "apply"}: a Caddyfile as rules; answers
                                           {"rules", "warnings", "problems", "saved"}; with "apply": true saves them all
                                           (none when one is refused). Administrators. At most 1 MiB, blocks 32
                                           deep, 8 MiB once imports are written out, 5000 rules
GET    /releases                          the binary each node runs, and the roll-out
PUT    /releases/{sha256}?signature=      the body is the signed binary: start rolling it out. A node that has
                                          passed the trial of a release signed with a time (signature=2.<secs>.<sig>)
                                          refuses one signed earlier, and the old kind without a time
DELETE /releases/{sha256}                 take it back (nodes return to what they ran); ?forget=true only drops it
GET    /releases/{sha256}/binary          for peers
GET    /fleet/updates                     rolling updates from GitHub releases: {"settings", "this_node", "is_coordinator",
                                           "release_key", "state", "tags", "history"} (see below)
PUT    /fleet/updates  PATCH              {"enabled", "coordinator", "channel": "stable|prerelease|pinned", "pin", "paused",
                                           "check_minutes", "soak_seconds", "order": ["node", ...], "repo": "owner/name"}:
                                           the fields given (admins; turned on without a coordinator, this node is it)
POST   /fleet/updates/check               look at GitHub now (on the coordinator; 409 elsewhere)
POST   /fleet/updates/retry               {"sha256"}: roll out again a release whose roll-out failed
GET    /backup                            see "Backups"
```

Proxy rules, what Caddy's directives became. `match` adds conditions to `hosts`, `listen_port` and
the path: every field given must hold (`methods` any of; `paths` globs, any of; `path_regex` whose
groups are `{re.N}`; `headers` name to values with `*` wildcards, a name written `!name` must be
absent; `header_regex` name to pattern; `query` name to values, `*` for any; `remote_ip` addresses
or networks; `not` a list of further `match`es none of which may hold). A rule with conditions comes
before one without at the same priority and path. Values of `set_request_headers`,
`set_response_headers`, `rewrite_path`, `redirect_url`, `respond.body` and `forward_auth.uri` take
placeholders: `{host}`, `{hostport}`, `{scheme}`, `{method}`, `{uri}`, `{path}`, `{query}`, `{dir}`,
`{file}`, `{orig_uri}`, `{remote_host}`, `{header.Name}`, `{query.name}`, `{cookie.name}`, `{re.N}`,
`{upstream_hostport}`, `{http.auth.user.id}`, `{uuid}`, `{time.now.unix}` and Caddy's long names
(`{http.request.uri.path}` and so on); an unknown one is left as written. `try_files` (with
`file_root`) serves the first candidate that exists (`{path}`, `{path}/`, `/index.html`; `=404`
answers that status). `basic_auth.users` holds bcrypt hashes (`fucf hash-password`; Caddy's, also
in their base64 form; a plain password is hashed when saved). `forward_auth` asks `url` with a GET
for `uri` (default the original URI) and the visitor's headers plus `X-Forwarded-Method/Uri/Host/
Proto/For` (what the visitor sent of `X-Forwarded-*`, `X-Original-*`, `X-Rewrite-URL`, `Forwarded`,
`X-Real-IP` and the method overrides is taken off first): a 2xx lets the request on with the `copy_headers` (`Remote-User`, or `From>To`) taken
from its answer, anything else is what the visitor gets. `access_log` names the file under the
node's `--proxy-log-dir` that gets a JSON line per request (nothing without that flag).

Rolling updates from GitHub releases. One node, the coordinator, looks at the repository's releases
every `check_minutes` (15) and takes the newest of the channel (`stable` leaves out pre-releases,
`pinned` stays on the tag `pin`) that has the assets `fucf-linux-x86_64`, `fucf-linux-x86_64.sha256`
and `fucf-linux-x86_64.sig`. The `.sig` is the digest signed with the fleet's release key (`fucf
release-sign`, or `scripts/sign-release.sh`; the workflow `release-sign.yml` signs every release
with the secret `FUCF_RELEASE_SIGNING_KEY` of the environment `release-signing`). The nodes trust the
signature, not GitHub: a release without a valid one waits (`state.status` `waiting_signature`, or
`error` with the reason). The binary is downloaded from GitHub only (https, its own hosts), checked
against the digest, and rolled out as an upload to `PUT /releases` would be: the full nodes one at a
time (`order` first, then by name), the coordinator itself, then the accelerate nodes; each one has
to come back up, in sync, through its trial and `soak_seconds` (60) more before the next one goes.
When one does not, every node that took it goes back, the roll-out stops, and the release is skipped
(`state.skipped`) until retried. `paused` lets the node being updated finish and stops there; nothing
new starts while paused (going back after a failure goes on). While this is on, the nodes follow the
coordinator's roll-outs only (`PUT /releases` elsewhere is answered 409), and a full node passes the
coordinator's plan and binary on to the nodes that poll it rather than the coordinator. `history` is
the roll-outs this node ran, with what each node ran before and after; `tags` names the digests of
the newest releases. Turn it on only once every node runs a build that has it.
When the coordinator has not been heard of for `--failover-after-mins` (10), the fleet's leader (the
lowest-named full node online, while it sees most of the full nodes) writes itself into `coordinator`
and carries on, keeping the releases the old one skipped; a node cut off from the rest never does.

A node with traffic limits:

```sh
curl -s -X POST $BASE/nodes -H "Authorization: Bearer $TOKEN" -d '{
  "name": "nrt1", "ipv4": "203.0.113.10", "continents": ["AS"],
  "traffic_dns_gb": 1000, "traffic_throttle_gb": 1250, "traffic_limit_gb": 1400, "rate_limit_mbps": 10
}'
```

#### Where a node is: detection and auto-registration

Every node finds out about itself, at start and then every hour: its public IPv4 and IPv6 address
and the airport its location is named after (`colo`). `GET /fleet` shows it per node as
`detected` (also inside `status.detected`, what the node reports), `null` while a node has not
reported it (an older build):

```json
"detected": {
  "ipv4": "203.0.113.7", "ipv4_source": "metadata:aws",
  "ipv6": "2001:db8::7",  "ipv6_source": "peer:peer.example.com",
  "colo": "KUL", "colo_source": "metadata", "confidence": "high",
  "city": "Kuala Lumpur", "country": "MY", "continent": "AS",
  "cloud": "aws", "region": "ap-southeast-5",
  "dc_suggestion": 2, "detected_at": "2026-12-02T10:00:00Z"
}
```

Addresses, first found wins per family: `flag` (`--edge-ip`, as given), `interface` (a global
unicast address of a local interface), `metadata:<cloud>` (the cloud's instance metadata service:
AWS EC2 and Lightsail with IMDSv2, GCP, Azure, Oracle, DigitalOcean, Vultr, Hetzner; plain HTTP to
169.254.169.254, 500 ms per request, no redirects followed), `peer:<host>` (what a peer sees the
node's request come from, `GET /replication/whoami`, asked over IPv4 and IPv6 apart). Private,
loopback, link-local, ULA, CGNAT (100.64/10), documentation, benchmarking, 6to4, Teredo and other
reserved addresses never count as public.

`colo`, first found wins: `metadata` (the cloud region through a table, e.g. `ap-southeast-5` →
`KUL`; confidence `high`), `geoip` (the airport nearest to the GeoIP City coordinates of the public
address: a country's main airport within 150 km, else the nearest large airport within 150 km,
else the nearest medium one within 100 km, else the nearest large airport anywhere; confidence
`medium`, `low` when that last step was needed), `country` (the country's main airport; `low`).
The table holds the airports with an IATA code and scheduled service that OurAirports (public
domain) calls large or medium (`scripts/gen_airports.py` makes it). `dc_suggestion` is the trailing
digits of the node's name, else the lowest `dc` no other node with that colo uses.

`POST /fleet/{node}/detect/apply` copies chosen fields from the node's latest detection into its
record (`colo`, `ipv4`, `ipv6`, `continents` = `[continent]`, `dc` = `dc_suggestion`). Errors: 400
for an empty or unknown field list, 404 for a node that has no record, 409 when the node has not
reported a detection or detected nothing usable for a field (no value, a non-public address, a
colo that is no airport of the table), or when the address is another node's; 409 on an
accelerate node, which writes no configuration. The answer is `{"node": <the record>, "applied":
{...}}`.

```sh
curl -s -X POST $BASE/fleet/us2/detect/apply -H "Authorization: Bearer $TOKEN" -d '{"fields": ["colo"]}'
curl -s "$BASE/fleet/airports?lat=1.29&lon=103.85" -H "Authorization: Bearer $TOKEN"
# {"airport": {"iata": "SIN", ...}, "km": 18, "close": true, "nearby": [{"airport": {...}, "km": 18}, ...]}
curl -s -X POST $BASE/fleet/locate -H "Authorization: Bearer $TOKEN" -d '{"ip": "203.0.113.7"}'
# {"ip", "geoip": true|false, "latitude", "longitude", "accuracy_km", "city", "country", "continent",
#  "continents": ["AS"], "colo", "colo_source", "confidence", "airport", "dc_suggestion", "used_by"}
```

`/fleet/locate` refuses (400) an address that is not public; without a GeoIP database (or one
that does not know the address) it answers with `geoip: false` or `colo: null` rather than an
error. `used_by` names a node that already has the address.

With `--auto-register` (`FUCF_AUTO_REGISTER`, default `true`; `false` turns it off) and `--peers`,
a node that no record matches (by `--node-name`, `--edge-ip` or a detected address) adds one once it
has heard from a peer, but never as the first node of a fleet: `name` = `--node-name`, else
`<colo><dc>` (`iad2`), `ipv4`/`ipv6` as detected, `colo`, `dc`, `continents` = the continent of
its country, `role` = `accelerate` on an accelerate node, `auto_registered: true`, `awaiting_probe:
true`. A record with `awaiting_probe` is not handed out in DNS answers (nor in zone transfers, nor
as a decoy target) until the health probes of the answering node have seen it up; the first peer
whose probes see it up twice clears the mark. An accelerate node writes through a peer
(`POST /nodes`, `PATCH /nodes/{id}` with its accelerate credential or the fleet token; with a
credential it may add only its own record, as an accelerate node, and fill only its own empty
`colo`, `ipv4` and `ipv6`). A node that has a record only fills empty
fields: `colo` when it is `null`, the name does not already spell an airport code (`nrt2`) and the
confidence is `high` or `medium`; `ipv4`/`ipv6` when empty, only on a record it added itself.
Nothing set by an administrator is overwritten.

#### Steering by measured round trips

A steering rule's `action` is `route` (the first node of `nodes` that can take the visitor; `nodes`
is required), `block` (the DNS refuses these visitors; `nodes` is dropped) or `fastest`: the node
that the visitor's network reaches soonest, as the nodes measured it. For `fastest`, `nodes` are the
candidates (empty: every node).

With the GeoIP database, each node takes the round trip of every visitor's TLS 1.3 handshake over
TCP and every QUIC handshake, and keeps a running mean per network: the country with the province or
state and the AS number (`CN-JS/4134`), the country and the AS number (`CN/4134`), the country with
the province or state (`CN-JS`), and the country (`CN`). TLS 1.2 takes two round trips and is left
out, and so are the fleet's own nodes and connections through the HTTP/3 front (that round trip is
not the visitor's). What is new goes to the other nodes with the reports. A rule
compares the candidates on the most precise of these networks that at least two of them have 5 or
more handshakes of within the last day, and answers the fastest, for each address family. While
nothing tells them apart, a candidate is picked at random; and 5 answers in a hundred go to a random
candidate anyway, so every node keeps being measured.

```
GET /steering/measured
```

```json
{ "CN": { "hkg1": { "ms": 41.3, "samples": 87, "age": 12 }, "nrt1": { "ms": 63.0, "samples": 40, "age": 95 } },
  "CN/4134": { "hkg1": { "ms": 44.8, "samples": 31, "age": 12 } } }
```

Network, then node: `ms` is the running mean (a new handshake weighs a fifth), `samples` the
handshakes in it, `age` the seconds since the last one. Measurements older than a day are left out, so
a fleet that measured nothing yet answers `{}`; each node keeps at most 4000 networks.

`GET /steering/test` tells which databases the answering node placed the address with, in
`databases`: `country` (GeoLite2), `cn_provinces` (ip2region) and `zx` (the ZX database of China's
IPv6 provinces, which a node uses only once its operator agreed to the licence, see
`--geoip-zx-accept-license` in the README).
`GET /steering/test` answers `measured` too: the network a `fastest` rule would go by for that
address and the nodes fastest first (`{"network", "nodes": [{"name", "ms"}]}`), or `null`. Both need
Fleet Read.

### Alerts

The node that runs the panel (the one without `--panel-origin`) looks at the fleet every 30 seconds
and tells the alert channels what changed: once when an alert starts, every 6 hours while it lasts,
and once when it is over. What fires is kept in memory only: after a restart, whatever still fires
is told again.

| Event | Fires when | Over when |
| --- | --- | --- |
| `node_offline` | an enabled node (not the panel's own) missed 3 checks in a row; never within 2 minutes of the start, and the checks count from then on | it reports again |
| `sync_lagging` | a node has been online for 5 minutes without running this node's configuration version | it runs it, or goes offline |
| `certificate_failing` | a certificate pack failed to issue (no certificate at all), or the one in use ends within 14 days | it is renewed or deleted |
| `traffic_limit` | a node is past a threshold of its traffic allowance (`dns_limited`, `throttled`, `limited`); a new tier is told again | it is back under |
| `under_attack` | the automatic firewall switched a zone to under attack mode (not when it was set by hand) | the zone is switched back |
| `origin_errors` | 3 origin error events of one zone within 5 minutes (each failing host is logged at most once a minute per status and node) | 5 minutes pass without one |
| `new_script` | a zone with Page Shield and its `alerts` on has scripts its pages loaded for the first time within the last hour. The message names up to 5 and counts the rest. A new script in a later hour is told again, so a flood is told at most once an hour per zone | an hour passes without a new script |
| `vuln_patch_kev` | a [vulnerability patch](#vulnerability-patches) of a CVE in the KEV catalogue hit a request of the zone (logged or blocked) within the last hour. The message names up to 5 CVEs and counts the rest; told at most once an hour per zone | an hour passes without such a hit |

```
GET    /alerts/channels
POST   /alerts/channels                   {"name", "kind": "webhook|telegram|email", "enabled", "events": [...],
                                           "url" (webhook), "bot_token", "chat_id" (telegram), "email" (email)}
GET    /alerts/channels/{id}
PUT    /alerts/channels/{id}  PATCH       the fields given change (PUT and PATCH alike)
DELETE /alerts/channels/{id}
POST   /alerts/channels/{id}/test         one test message, on or off; 502 with the reason if it did not arrive
GET    /alerts/active                     {"evaluating", "checked_at", "alerts": [{"key", "event", "subject", "level",
                                           "message", "since", "last_sent"}]}; "evaluating" is false on nodes that do not check
```

- `events` names at least one of the events above; an empty list is refused (a channel told of
  nothing is a mistake), and so are unknown names.
- A webhook `url` must be `https://`, name a public host (no `localhost`, no private, loopback or
  reserved address, no `user:password@`) and is never sent to a private address whatever its name
  resolves to. Redirects are not followed; anything but a 2xx answer counts as not delivered.
- `bot_token` is the token BotFather gives (`<bot id>:<secret>`); `chat_id` is a numeric chat id
  (negative for groups and channels) or `@channelname`. Messages go to the Bot API's `sendMessage`
  as plain text.
- An `email` channel mails the alert text to one address, from `alerts@` an administrators' zone
  with a DKIM key, under the name "<deployment name> 告警" (as verification links are, so through the sending nodes when there are any).
  The address has to be a verified destination address of the administrators
  ([destination addresses](#destination-addresses)); one channel mails at most 30 messages an hour
  per node.
- At most 20 channels. Writes need an administrator (editors and viewers read); tokens need
  Notifications Read / Write, which Fleet permissions do not include.
- Secrets never come back: `url` shows as `https://host/***` and `bot_token` as `***`. Sending the
  masked value back (or an empty one) keeps the stored secret, so a channel can be read, changed and
  put back whole. Channels are part of the configuration (and of backups), secrets included (accelerate nodes
  started with a credential are not sent the secrets).

A webhook gets:

```json
{
  "source": "fucf", "node": "eu-1", "sent_at": "2026-11-28T12:00:30.000000Z", "test": false,
  "alerts": [{ "event": "node_offline", "subject": "us-1", "state": "firing", "repeat": false, "level": "",
               "message": "节点 us-1 连续 3 次检查不在线 · node us-1 missed 3 checks in a row",
               "since": "2026-11-28T12:00:30.000000Z", "at": "2026-11-28T12:00:30.000000Z" }],
  "text": "fucf 告警 · alerts from eu-1\n\n触发 · FIRING node_offline us-1\n…"
}
```

`state` is `firing` or `resolved`; `repeat` marks the 6-hourly reminder. A test message has
`"test": true` and no alerts. Everything found in one check goes out as one message per channel.

```sh
curl -s -X POST $BASE/alerts/channels -H "Authorization: Bearer $TOKEN" -d '{
  "name": "ops", "kind": "webhook", "url": "https://hooks.example.com/fucf",
  "events": ["node_offline", "certificate_failing", "under_attack"]
}'
```

### Human-check widgets (Turnstile-like)

A widget puts the edge's challenge (the same detection and proof of work as a zone's challenge)
into a site's own forms, and lets the site's backend check what came back, in the manner of
Cloudflare Turnstile. Widgets belong to the account, like Turnstile sites; the id is the public
sitekey.

```
GET    /challenges/widgets                         (also /accounts/{account_id}/challenges/widgets[...])
POST   /challenges/widgets                         {"name", "domains": ["shop.example.com", ...], "mode": "managed"}
                                                   the answer holds "secret": the only time it is shown
GET    /challenges/widgets/{sitekey}
PUT    /challenges/widgets/{sitekey}  PATCH        the fields given change (PUT and PATCH alike); the secret stays
DELETE /challenges/widgets/{sitekey}
POST   /challenges/widgets/{sitekey}/rotate_secret {} or {"invalidate_immediately": true}; the answer holds the
                                                   new "secret", and the old one stops working at once
```

A widget reads back as `{"id", "sitekey", "name", "domains", "mode", "created_on", "modified_on"}`:
never the secret or anything derived from it. Only the secret's SHA-256 is stored (and synced
between nodes, and kept in backups); a lost secret can only be replaced by rotating it.

- `domains`: 1 to 10 exact host names, lowercase (they are lowercased), at least two labels, no
  wildcards, ports, paths or addresses. Each one a page may use the widget on; the puzzle is only
  handed out on a host that is one of them and that a zone here proxies.
- `name`: 1 to 254 characters, no control characters.
- `mode`: only `managed` (a click is asked for when the browser looks doubtful; the puzzle is
  never easier than a zone at `medium`, and as hard as the zone's when that is `high` or
  `under_attack`).
- Cloudflare's other fields are accepted at their defaults only (`bot_fight_mode`, `offlabel`,
  `ephemeral_id`: false; `clearance_level`: `no_clearance`; `region`: `world`); `secret`,
  `secret_sha256` and any other field are refused. `rotate_secret` with
  `"invalidate_immediately": false` is refused, since there is no grace period for the old secret.
- At most 50 widgets. Writes need an administrator (editors and viewers read); API tokens need
  Turnstile Sites Read / Write, which Fleet permissions do not include.

The page:

```html
<form method="post" action="/sign-up">
  <script src="/cdn-cgi/challenge-platform/widget.js" async defer></script>
  <div data-sitekey="0123456789abcdef0123456789abcdef"></div>
  <button>Sign up</button>
</form>
```

The script is loaded from the page's own host (every proxied host has it). It fetches its puzzle
from `/cdn-cgi/challenge-platform/widget/ticket`, loads the puzzle's own script (made for that
ticket, and made again on every fetch) from `/cdn-cgi/challenge-platform/widget/s/…`, which
answers under `/cdn-cgi/challenge-platform/widget/v/…`, all on the page's own host: no CORS is offered,
and requests a browser marks as cross-site are refused. A browser that passes gets a token, which
the script writes into a hidden `fcf-challenge-response` field inside the element, and the element
fires `fcf-challenge-success` (`event.detail.token`). A token is refreshed a little before its five
minutes are up (`fcf-challenge-expired`); a failure fires `fcf-challenge-error` and shows a retry
link. `window.fcfChallenge` has `render(el)` for elements added later, `reset(el)` for a new token
(after a form was sent, since each token is accepted once) and `getResponse(el)`.

The backend:

```sh
curl -s https://shop.example.com/cdn-cgi/challenge-platform/siteverify \
  -d secret=fcfws_test-secret -d response="$TOKEN_FROM_THE_FORM" -d remoteip=198.51.100.7
# {"success":true,"error-codes":[],"challenge_ts":"2026-11-28T12:00:30.000Z","hostname":"shop.example.com"}
```

- `POST` only, as `application/x-www-form-urlencoded` or `application/json` (string fields; a
  field given twice in a form is refused), at most 16 KiB. It answers on any host a zone here
  proxies and on the panel's host, over HTTPS only (plain HTTP from the node itself aside).
- A token is good for five minutes, for the widget it was made for, on one of that widget's
  domains, and once: a second check of the same token on the same node fails with
  `timeout-or-duplicate`. The edge cannot tell the nodes apart in time, so a backend that checks a
  token against two different nodes could have it accepted twice: check each token once.
- `remoteip` is optional. When it is given it must be the address the browser had when it got the
  token (IPv4 and IPv6 forms of one address are the same); otherwise the token is refused, which is
  stricter than Turnstile.
- Error codes: `missing-input-secret`, `invalid-input-secret` (no widget has that secret),
  `missing-input-response`, `invalid-input-response` (not a token of this widget, or of another
  host or address), `timeout-or-duplicate`, `bad-request` (not a POST, too large, not a form or JSON,
  an unreadable `remoteip`, or a host that does not answer siteverify), `internal-error` (this node
  remembers too many tokens to take a new one; try again). Nothing about a token, or about whether
  a sitekey exists, is said before the secret is right.
- `challenge_ts` and `hostname` are only in a successful answer. `idempotency_key` is not
  supported (it is ignored).
- A token is no clearance for the zone's own challenge, and the zone's clearance cookie is no
  token: each is signed under a prefix of its own.

### Tunnels

A tunnel (like a Cloudflare Tunnel) lets a machine with no public address publish services on its
network: `fucf tunnel run --token …` there connects out to the edge, and visitors' requests for
records that route to the tunnel come back down that connection. The edge keeps the routing rules
(remote-managed, as with cloudflared) and sends them to the client when it connects and whenever
they change.

```
GET    /cfd_tunnel                            (also /accounts/{account_id}/cfd_tunnel[...])
POST   /cfd_tunnel                            {"name", "connect_host", "ingress": [...]}; the answer holds
                                              "token": the only time it is shown
GET    /cfd_tunnel/{id}
PUT|PATCH /cfd_tunnel/{id}                   the fields given change (PUT and PATCH alike); the secret stays
DELETE /cfd_tunnel/{id}                       409 while a DNS record routes to it; ends its connections
GET    /cfd_tunnel/{id}/configurations        {"tunnel_id", "config": {"ingress": [...]}, "source": "cloudflare", "version"}
PUT    /cfd_tunnel/{id}/configurations        {"config": {"ingress": [...]}}; connected clients get it at once
GET    /cfd_tunnel/{id}/token                 400: the token is not kept (see below)
POST   /cfd_tunnel/{id}/token                 a new secret: the answer ("result") is the new token; the old
                                              one stops working and connections made with it end
GET    /cfd_tunnel/{id}/connections           [{"id": tunnel id, "conns": [...]}], with this node's request
                                              and fallback counts in "result_info"
```

A tunnel reads back as `{"id", "name", "owner", "connect_host", "auto_update", "config_src": "cloudflare",
"remote_config": true, "created_at", "modified_on", "tun_type": "cfd_tunnel", "status",
"connections", "conns_active_at", "attempts"}`. `auto_update` (default `true`, settable with
POST/PATCH) says whether its client takes the fleet's releases; it is sent with the configuration. `status` is `healthy` when some node holds a connection of it
and `inactive` otherwise. A connection is `{"id", "colo_name" (the node), "opened_at",
"client_version", "origin_ip" (the client's address), "is_pending_reconnect": false}`, as the nodes
last told each other (within about 15 seconds). Clients that tell more add `client_exe` (the SHA-256
of the binary) and `client_status`: `{"exe", "version", "connections": [{"node", "secs"}], "nodes":
[{"node", "up", "rtt_ms", "load", "exe", "connected"}] (best first), "update": {"state": off |
waiting | current | refused | soaking | updating | trial, "release", "why", "left_secs", "error"}}`,
asked every 30 seconds and after each new configuration.

`attempts` says why a tunnel is offline: one item per node that saw its client in the last 24 hours,
newest first, `{"last", "last_failure"}`, each `{"node", "at", "client_ip", "client_version", "ok",
"kind", "detail"}` (`detail` in Chinese, with what to do). `kind` is `connected`, `disconnected`,
`wrong_secret` (a rotated or mangled token), `barred` (20 failures from the address in 10 minutes),
`not_tls` (a front ended TLS and passed plain HTTP on), `not_upgrade` (a proxy changed the
upgrade request), `too_many` (4 connections at that node already), `no_http2` or `config_refused`
(an old client). A client that reaches no node, or whose token names no tunnel, leaves none: its
own log says why (`stage=dns|tcp|tls|http|refused|challenged|tunnel`).

- The token is base64url (no padding) of `{"t": "<tunnel id>", "s": "<secret>", "e": "<connect host>"}`.
  Only the secret's SHA-256 is stored (and synced, and kept in backups); a lost token can only be
  replaced by rotating it. `tunnel_secret`, `secret`, `token` and `secret_sha256` in a body are refused.
- `name`: 1 to 100 characters, no control characters, unique among the tunnels of one owner.
- `connect_host`: the host name the client connects to and presents as its TLS server name: one
  the fleet serves with a real certificate, and that is not blocked where the client runs. It
  defaults to the panel's host name. Changing it does not change a token already given out: rotate
  the token for one that names the new host.
- `ingress`: at most 64 rules, tried in order; the first that takes the request's host and path
  says where it goes. `hostname` is exact or `*.example.com` (any name below it, not the name
  itself); only the last rule may leave it out (a catch-all). `path` is a prefix matched on whole
  segments (`/api` takes `/api` and `/api/x`, not `/apix`). `service` is `http://host[:port]`,
  `https://host[:port]` (no path) or `http_status:<code>` (the client answers it itself).
  `originRequest` (or `origin_request`) takes `noTLSVerify` / `no_tls_verify`,
  `originServerName` / `origin_server_name` (the TLS server name for an `https` service, and the
  name its certificate is checked against) and `httpHostHeader` / `http_host_header` (the `Host`
  the service gets; the visitor's otherwise). A request no rule takes goes to the client's `--url`
  service if it has one, and is answered 404 otherwise. The client sends requests nowhere else.
- Ownership: a tunnel belongs to the user who made it, or to the administrators when one of them
  did (`owner` null). Other users are answered 404 for it on every path, and their lists do not
  hold it. The hostnames of a user's tunnel must be in that user's zones. Viewers read only.
- At most 1000 tunnels. API tokens need Cloudflare Tunnel Read or Cloudflare Tunnel Write for the
  account.

#### Routing a record to a tunnel

A proxied `A`, `AAAA` or `CNAME` record takes three more `origin` fields:

| Field | Meaning |
|---|---|
| `tunnel` | the tunnel's id |
| `tunnel_mode` | `only`: every request goes through the tunnel and the record's content is only a placeholder (an AAAA `100::` does). `fallback` (the default): the record's own origin first, the tunnel when that cannot be reached |
| `tunnel_fallback_status` | `fallback` only: origin statuses that count as a failure too (from 500, 502 to 504, 520 to 527 and 530; at most 8) |

```json
{ "type": "A", "name": "www", "content": "203.0.113.5", "proxied": true,
  "origin": { "tunnel": "<tunnel id>", "tunnel_mode": "fallback", "tunnel_fallback_status": [502, 503, 504] } }
```

- The tunnel must exist and belong to the zone's owner (the administrators' tunnels for the
  administrators' zones, a user's for that user's zones). This is checked for every write of
  records, imports and batches included; `tunnel_mode` without `tunnel`, an unknown mode and a
  record that is not proxied are refused (400).
- In `fallback`, the origin has failed when its name did not resolve, the connection was refused,
  the connection or the TLS handshake timed out, TLS failed, or the connection was reset before a
  response head came. Any status the origin answers goes to the visitor, unless
  `tunnel_fallback_status` lists it. After a failure that node sends the record's requests (per
  zone and host name) to the tunnel for 30 seconds, then tries the origin again. A request body up
  to 1 MiB is read first, so that it can be sent again through the tunnel; a larger one cannot, and
  the visitor gets the origin's error (521, 522, ...). A WebSocket upgrade goes through the tunnel
  in `only` mode, and in `fallback` mode as a request does: when its origin cannot be reached, and
  while the 30 seconds run.
- With no node holding a connection of the tunnel, the visitor gets the edge's error page with
  status 530 ("the tunnel has no connection").
- The request log's entries have `"origin_via"`: `"direct"` (the origin's address), `"tunnel"`,
  `"tunnel_fallback"` (the origin had failed), or `null`. The panel's live log shows it in the 回源 column.

#### The connection

The client opens TLS 1.3 to port 443 of a node (SNI the token's connect host, ALPN `http/1.1`, the
certificate checked as usual) and sends what looks like a WebSocket upgrade:
`GET /cdn-cgi/tunnel/connect` with `Connection: Upgrade`, `Upgrade: websocket`,
`Sec-WebSocket-Version: 13`, `Sec-WebSocket-Key` and `Authorization: Bearer <token>`. The edge
answers `101` with the matching `Sec-WebSocket-Accept`, `fucf-tunnel-edges` (the addresses of the
fleet's other healthy, enabled nodes, comma separated), `fucf-tunnel-nodes` (the same as
`name=address` pairs) and `fucf-tunnel-node` (its own name); the connection then carries HTTP/2, the edge
being the client. The client may send `fucf-tunnel-exe` (the SHA-256 of its binary) and
`fucf-tunnel-features: status`; to such a client the edge sends `GET` requests with
`fucf-tunnel-control: status`, answered with the JSON above. The configuration (`fucf-tunnel-control:
config`) is `{"ingress": [...], "auto_update": bool}`.

With its token, a client also asks each node, on connections of their own:
`GET /cdn-cgi/tunnel/probe` → `{"node", "exe", "trusted" (not a release on trial there), "load" (per
CPU, last minute), "tunnels", "tag", "signature"}` (the signature from the node's own copy of the
release, or found once by digest among the repository's newest GitHub releases), and
`GET /cdn-cgi/tunnel/release/<sha256>` → the node's own binary when that is its digest (with
`fucf-release-signature`; at most two at once, else 503 with `Retry-After`). Anything else, or a bad
token, is answered as an unknown path. The client checks digest and signature with its own
`FUCF_RELEASE_KEY` before it runs anything. Visitors' WebSockets go over it as RFC 8441 extended CONNECT. Without a valid
token, or from an address that failed 20 times within 10 minutes, the answer is that of any unknown
`/cdn-cgi/` path (404), so probes learn nothing. A tunnel takes at most 4 connections on a node
(more are answered 429).

A node with no connection of a tunnel sends the visitor's request over HTTPS to a node that has one,
with a `fucf-tunnel-relay2` header signed with a key derived from the fleet's edge secret, over TLS
pinned to the fleet's relay identity; nodes tell each other which tunnels they hold every 5 seconds
with a signed `POST /cdn-cgi/tunnel/presence`. Neither is stored. Headers starting `fucf-tunnel-`
that visitors send are removed. See "Between nodes" for the relays of nodes not upgraded yet.


### Views gathered on read

Some things a node keeps for itself and tells no other node: the DNS queries it counted, what its
own health checks say of the origins, its leaked password table, its Analytics Engine points, the
mail that went through it, what it was started with, its request log and what follows from it (the
cache analysis). None of it is synced:
keeping every node's copy of it on every node would cost traffic all day for pages somebody opens
now and then. The routes that show them answer with the answering node's own unless asked for
more:

- `fleet=1`: every enabled node's. `node=NAME`: that node's alone.
- The answering node reads its own and asks the others at once (`GET /replication/view`, the
  request log `GET /replication/reqlog`), each at its own address under the panel's name, with the
  fleet's token (an accelerate node: the credential of its name; it answers such a request itself
  though the panel's name is not on its allowlist, and though it was started without that name:
  the request carries the fleet's seal and comes from a node's address). A node has 5 seconds to answer
  (a query of Analytics Engine: 10; a prefetch, which goes the same way: about half a minute), and its answer may weigh 256 KiB (the rows of a query:
  1 MiB; a page of the request log: 4 MiB); more is not read.
- `nodes` names every node asked: `{"name", "ok": true}` or `{"name", "ok": false, "error"}` with
  `timeout`, `unreachable`, `refused`, `old_build` (a build without this), `mismatch` (another
  node answered at its address), `no_address`, `offline` (not heard of for ten minutes: not
  asked), `not_here` (the answering node cannot speak for the fleet: an accelerate node, or no
  panel name) or `too_large`. What the others gave is in the answer all the same.
- What was gathered answers the same question again for 5 seconds (not a query, and not the
  request log, which has cursors): a page reloaded or looked at by several people asks the fleet
  once. The panel asks only when a page that shows such a view is opened, and on its quiet
  refreshes shows the last answer again for a minute.
- A node asks the fleet at most 40 times in 10 seconds, whoever looks; past that a look is
  answered `429` (the request log's polls aside).
- At rest this costs nothing. One look is one request to each other node: a few hundred bytes of
  headers each way and an answer that is mostly under 2 KiB. The bodies are counted in the nodes'
  traffic as `fleet_view_bytes` (beside `fleet_sync_bytes` and `fleet_release_bytes`; left out
  while zero).

### Between nodes

These are for the fleet itself (the API token, an accelerate credential or a peer's credentials), not
for tools. (Requests of visitors that one node hands another, for `NODE` records, for tunnels whose connection
another node holds and for origins an accelerate node reaches through a full node, go over HTTP/2 where both nodes
offer it, by the ALPN name `fucf-relay/2`.)

```
GET    /replication/state                 what a node reports, and what it should run (the fleet token)
GET    /replication/whoami                {"ip": "..."}: the address this request came from (the fleet token or an
                                           accelerate credential, 403 for anything else; null when the API was reached
                                           without the edge)
POST   /replication/report                a node's traffic, security events and status (the fleet token)
GET    /replication/sync                  ?since=&epoch=&since_accounts=&epoch_accounts=: what changed since then
POST   /replication/sync                  changes pushed by a peer
GET    /replication/reqlog                ?zone=&since=&limit=&status=&host=&path=&ip=: this node's own page of a
                                           zone's request log (the fleet token, or on an accelerate node its own
                                           credential)
GET    /replication/view                  ?kind=dns_analytics|origin_health|cache_analysis|leaked_passwords|analytics_engine|mail|launch
                                           (&zone= for the first three, &limit=&domain= for mail): what this node alone
                                           holds of it, {"node", "kind", "view"} (the fleet token, or on an accelerate
                                           node its own credential); POST with ?kind=analytics_engine_sql and the SQL
                                           as the body: its own points, or {"error", "status"} as the view (the fleet
                                           token); POST with ?kind=cache_prefetch&zone= and {"files", "purges"}: the node
                                           fetches the URLs into its cache (either credential). See "Views gathered on read"
POST   /replication/mail                  ?from=&to=...: a message (the body) for a sending node to send out, answered
                                           {"node", "sent", "permanent", "message"} (the fleet token; 409 when this node
                                           is not a sending node or will not take it; see "Sending nodes")
POST   /replication/storage               a KV or D1 write sent to its primary, a copy of a database, a primary moving
                                           (the fleet token or an accelerate credential, 403 for anything else)
```

#### Accelerate credentials

The fleet token (`--api-token`, `<data-dir>/api_token`) can do everything, so it belongs on the
peers only. An accelerate node is started with a credential made for its name instead:

```sh
fucf accelerate-key --node tyo1            # on a peer: reads --api-token or <data-dir>/api_token
fucf --role accelerate --api-token fucf_acc1.tyo1.<...> --peers peer.example.com ...
```

- The credential is `fucf_acc1.<node>.<edge secret>.<mac>`: the fleet's edge secret (an HMAC of the
  token, which the token cannot be worked back from) and a MAC over the name made with the token.
  Only the token makes one; the peers check it with the token. Names are lowercase letters, digits
  and `-`, at most 63.
- A node started with one is an accelerate node under that name: `--role` must be `accelerate`, and a
  different `--node-name` is refused at start. The peers take its role and name from the credential,
  not from the `role=` or `node=` it sends (another `node=` is `403`, code 9109).
- It reaches only `GET`/`POST /replication/sync` (the configuration and the `kv` and `d1` domains,
  never the accounts or the other domains; it pushes only its own reports), `GET /replication/whoami`,
  `GET /releases/{sha256}/binary`, `POST /nodes` (only its own record, `role` `accelerate`,
  `auto_registered` and `awaiting_probe` true, while there is none) and `PATCH /nodes/{id}` (only its
  own empty `colo`, `ipv4`, `ipv6`), and `POST /replication/storage` for its Workers' KV puts and
  deletes and D1 queries (only to namespaces and databases bound to a Worker that accelerate nodes run,
  never the storage it is not sent) and for copies of D1 databases. Everything else is `403`; an
  accelerate node started with the token is held to the same storage requests.
- It is not sent the configuration's secrets it does not need to serve and cache; what still needs
  one goes to a full node (see "What accelerate nodes are not sent" below). Certificate keys it does
  get: it terminates TLS.
- `PUT /fleet/security {"revoked_accelerate": ["tyo1"]}` revokes a name: its credential is answered
  `401` from then on, and nothing it sends counts as another node's. It has seen the edge secret, so
  that is renewed too (`edge_generation` counts up): full nodes make the next one from the token, the
  accelerate nodes that stay find it in the configuration, each in an envelope only its own credential
  opens; no restart, no new credential. Both are taken for some minutes, so relays go on; clearances
  end, and visitors are checked again. Upgrade nodes of older builds before revoking.
- An accelerate node still started with the token works as before (it says it is accelerate).

#### What accelerate nodes are not sent

A peer takes the secrets out of what it sends an accelerate node started with its credential (an
accelerate node still started with the token, or one not upgraded yet, gets everything, as before).
Each object stays, with its secret field empty:

| Field | On a credential node | Why it can do without |
|---|---|---|
| DNSSEC private keys | withheld | an accelerate node answers DNS on its loopback only, unsigned |
| DKIM private keys | withheld | such a node runs no SMTP listener: `--smtp-listen` is ignored there, with a warning |
| Origin CA private keys | withheld | only the API, on a peer, signs with them |
| Alert channel URLs and bot tokens | withheld | alerts go out from the panel's node only |
| Hyperdrive passwords | withheld | Workers bound to Hyperdrive run on a full node (below) |
| Workflow instances' params, outputs, step results and errors | withheld | workflows run on peers; Workers bound to one run on a full node |
| The built-in auth service's secrets, and its KV namespace and D1 database (users, sessions, clients) | withheld | its Worker runs on a full node |
| Signed URL keys | withheld; requests handed over | a request on a path that needs a signature, or that carries `verify=`, goes to a full node |
| Transform rules' `set_request_headers` values | withheld, except names in the zone's `non_secret_request_headers`; origin fetches go through a full node | they are often the origin's credentials: the accelerate node serves the zone itself and asks a full node in place of the origin (the tier fetch, below) |
| Worker variables marked secret (`secret_vars` in the script's settings; until the owner marks any, those whose name says secret: `*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*PRIVATE*`, `*CREDENTIAL*`, `*AUTH*`, `*KEY`, ...) | withheld; requests handed over | the Worker runs on a full node; its other variables are sent. Once `secret_vars` is given the names no longer decide, except that a var added later is marked when its name says secret |
| Access: the OIDC `client_secret` and the signing keys' private halves | withheld; sign-ins handed over | sessions are checked with the public keys, here; a page load that needs a sign-in, and `/cdn-cgi/access/login`, `/callback` and `/authorized`, go to a full node |

Sent, because serving needs them: certificate, certificate pack and custom hostname private keys
(TLS), the digests of tunnel and widget secrets, ACME key authorizations (public by design), the
scripts of Workers and snippets (a secret written into a script cannot be told from code), local
proxy rules with the headers they set (a rule is aimed at the nodes it names, accelerate nodes
included), log job destinations, tokens in their URLs included (each node posts its own batches). The accounts
(users, password hashes, API tokens, the panel's single sign-on secret) were never sent to
accelerate nodes. Backups an accelerate node makes hold what it was sent.

Header values that are no secret (a tenant name, a feature flag) can be sent all the same: list
their names in the zone setting `non_secret_request_headers` (at most 64 HTTP header names,
compared in any case; default empty, so every value is withheld). A zone whose transform rules set
only listed headers needs no full node at all.

```sh
curl -s -X PATCH $BASE/zones/$ZONE/settings/non_secret_request_headers -H "Authorization: Bearer $TOKEN" -d '{"value": ["x-tenant"]}'
```

When the list changes, the zone's transform rules are sent to accelerate nodes again, with the
values the new list allows.

The tier fetch, for a zone whose transform rules set request headers whose values the accelerate
node lacks: the node serves the request itself (WAF, rate limits, Access, the rules, its cache) and,
on a cache miss or for an answer that is not cached, asks a full node (the one a hand-over would go
to) in place of the origin, over TLS pinned to the relay identity, with `fucf-edge-tier2: <unix
time> <visitor address> <1|0 over TLS> <zone id> <ids of the transform rules that set such headers,
by commas, or -> <signature>` (signed as `fucf-edge-relay2` is, over the method, host, path and query
as well). The full node takes it only from a node's address, within 60 seconds, signed, removes it,
gives those headers the values the rules leave (only where the accelerate node set them, empty) and
asks the origin, with no cache and never through the zone's `cache_tier_node`; nothing of the
visitor's pipeline runs again there (no WAF, rate limits, request log or statistics: they ran on
the accelerate node). The accelerate node caches the answer as an origin's. This is for `GET` and
`HEAD` requests without a body that no Worker, snippet or Access application of the zone sees; the
others still go to a full node whole. A full node not upgraded yet answers a tier fetch `508`: the
accelerate node then hands the request over whole, and does so straight away for that node's
requests for 10 minutes (the WAF and rate limits of such a request count on both nodes). With no
full node reached, a cached copy is still served, else `502`. A full node never fetches through
another node for a tier fetch, and an accelerate node does not take one, so there is no loop.

How a request is handed over whole: before any of the zone's rules run on it, the accelerate node sends
the visitor's request, as it came, to the first full node by name that is enabled and up,
over TLS pinned to the relay identity, with `fucf-edge-relay2: <unix time> <visitor address> <1|0
over TLS> <signature>` (an HMAC with a key derived from the edge secret, over the method, host, path
and query as well). The full node takes it only from a node's address, within 60 seconds, signed, and
then serves the request as the visitor's: the zone's rules (WAF and rate limits included, against
the visitor's address), its cache, its Worker, its origin. Anyone else's
`fucf-edge-relay2` is removed and ignored. The response goes back as it is; WebSocket upgrades
(HTTP/1.1) are passed through. With no full node up, the visitor gets a `502`. What is handed over is
not cached on the accelerate node, a zone's mTLS client certificate does not reach the full node,
and the request is logged on both nodes. A Worker that needs a secret, reached only after a rule
rewrote the request, answers `502` on the accelerate node.

The configuration version a credential node reports (its copy less the secrets) differs from the
peers' own. A peer works out what that version should be (`withheld_version`) and counts a node
that reports it as in sync, so `/system`, the node list and the alerts show no drift and the node
is not re-synced from scratch.

Roll-out: upgrade every peer and full node first, then the accelerate nodes, and only then restart
them with their credentials (the order under "The edge secret and relays between nodes"). Until a
node is restarted with its credential it gets everything, as before. A credential node hands over
only to full nodes; one not upgraded yet would serve the request with its own secrets but take it
as coming from the accelerate node's address (its WAF and logs would see that address).

#### The edge secret and relays between nodes

Secrets the whole edge needs come from the edge secret, not the token: the keys of tunnel relays,
presence and NODE hand-overs, the relay identity, the seal of panel hops and of syncs sent straight
to a node, WAF clearances (challenges, widget tokens, waiting room admissions) and SRS addresses.

- Relays (tunnel relays, `POST /cdn-cgi/tunnel/presence`, NODE and `origin_node` hand-overs) go over
  TLS pinned to the relay identity: an Ed25519 key derived from the edge secret, which a node shows
  to a client that offers ALPN `fucf-relay/1`. A party in the way can neither read nor change them,
  body included. The headers (`fucf-tunnel-relay2`, `fucf-tunnel-presence2`, `fucf-node-relay2`,
  `fucf-edge-relay2`, `fucf-edge-pass`,
  `fucf-edge-reopen`) are signed with a key derived from the edge secret.
  `fucf-edge-pass` asks the node that made a human check's pass whether it is good for an address
  (docs/challenge.md); full and accelerate nodes ask and answer it alike.
  A node that receives a `NODE` hand-over connects only to an origin its own configuration gives:
  the address of a `NODE` record that names it, with that record's port (the scheme's default when
  it has none) or a port one of the zone's origin rules sets. Anything else is a 403, so the edge
  secret (which accelerate nodes hold) does not let a node be sent to arbitrary addresses.
- What an accelerate node sends on counts only for what it may serve: a host on its `accel_hosts` (or
  of a proxy rule that names it), the tunnel that host's record names, and, where Access guards the
  address, only with the token of somebody who signed in on that host; anything else is a 403. The
  visitor's address in a hand-over may not be a private one. An accelerate node may hold tunnel
  connections, but is asked only when no full node holds one of the same tunnel.
- While `strict_relays` is off (needed only with builds from before December 2026), an upgraded full node also sends the token-signed headers of nodes
  not upgraded yet (`fucf-tunnel-relay`, `fucf-tunnel-presence`, `fucf-node-relay`) and takes them;
  to a node that never showed the relay identity it falls back to unverified TLS for 60 seconds; one
  that did once is not spoken to without it again.
- While it is on (the default; `PUT /fleet/security`, synced to every node) relays go only pinned and
  signed with the edge secret; the token-signed headers are ignored. Nodes not upgraded can then
  neither relay to nor take relays from the others.
- Clearances made with the token before the upgrade are still taken by full nodes. New ones are made
  with the edge secret, which nodes not upgraded yet do not take: during the roll-out a visitor may
  see a challenge again when moved to such a node. SRS addresses are made by full nodes alone and
  signed with the token; those signed with the edge secret are taken until 2027-02-15.

Roll-out order: 1) upgrade every peer; 2) upgrade every accelerate node (still with the token);
3) on a peer, `fucf accelerate-key --node <name>` for each accelerate node and restart it with that
credential in place of the token (`--api-token`). Turn `strict_relays` off before, and on again when
every node runs the new build.
