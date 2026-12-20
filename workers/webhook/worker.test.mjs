// Tests of the webhook Worker: who may call, what a call may send and to
// whom, the limits, and the management API behind Access. Run with
// `node --test workers/webhook/worker.test.mjs` (it tests worker.js, the
// built file that is uploaded).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import worker, { accessIdentity, buildMessage, readPayload, redact, safeEqual } from "./worker.js";
import { build, buildId } from "./build.mjs";

import { makeD1, session, JWKS, HOST, ORIGIN, APP, other, b64u } from "./test-helpers.mjs";

function makeEnv(extra = {}) {
  const sent = [];
  const env = {
    HOOK_DB: makeD1(),
    SEND_EMAIL: {
      async send(m) {
        if (env.sendFails) throw new Error(env.sendFails);
        sent.push(m);
        return { messageId: "x" };
      },
    },
    FROM: "alerts@example.test",
    ACCESS_JWKS: JWKS,
    sent,
    ...extra,
  };
  return env;
}

/** A signed-in administrator's view of the Worker. */
async function admin(env, claims) {
  const token = await session(claims);
  const call = async (path, body, headers = {}) => {
    const init = { method: body === undefined ? "GET" : "POST", headers: { "cf-access-jwt-assertion": token, ...headers } };
    if (body !== undefined) {
      init.body = typeof body === "string" ? body : JSON.stringify(body);
      init.headers = { origin: ORIGIN, "content-type": "application/json", "x-csrf-token": call.csrf || "", ...init.headers };
    }
    const r = await worker.fetch(new Request(ORIGIN + path, init), env);
    const text = await r.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {}
    return { status: r.status, data, text, headers: r.headers };
  };
  const state = await call("/admin/api/state");
  assert.equal(state.status, 200, state.text);
  call.csrf = state.data.csrf;
  return call;
}

/** A Worker with recipients set and one key; answers {env, call, key, send}. */
async function ready(opts = {}) {
  const env = makeEnv(opts.env);
  const call = await admin(env);
  const set = await call("/admin/api/settings", { recipients: opts.recipients || ["me@example.test"], sender_name: "提醒", ...(opts.settings || {}) });
  assert.equal(set.status, 200, set.text);
  const made = await call("/admin/api/keys", { name: "备份脚本", per_hour: 30, ...(opts.key || {}) });
  assert.equal(made.status, 200, made.text);
  const key = made.data.created.key;
  const send = async (body, headers = {}, k = key) => {
    const h = { ...headers };
    if (k !== null && !("authorization" in h) && !("x-webhook-key" in h)) h.authorization = "Bearer " + k;
    if (typeof body !== "string" && !(body instanceof Uint8Array)) {
      body = JSON.stringify(body);
      h["content-type"] = h["content-type"] || "application/json";
    }
    const r = await worker.fetch(new Request(ORIGIN + "/send" + (opts.query || ""), { method: "POST", headers: h, body }), env);
    return { status: r.status, data: await r.json(), headers: r.headers };
  };
  return { env, call, key, id: made.data.created.id, send };
}

function parts(raw) {
  const i = raw.indexOf("\r\n\r\n");
  const head = raw.slice(0, i);
  const headers = head.split(/\r\n(?![ \t])/);
  const boundary = /boundary="([^"]+)"/.exec(head)[1];
  const sections = raw.slice(i + 4).split("--" + boundary);
  const part = (type) => {
    const s = sections.find((x) => x.includes("Content-Type: " + type + ";"));
    const j = s.indexOf("\r\n\r\n");
    return Buffer.from(s.slice(j + 4).replace(/\r\n/g, ""), "base64").toString("utf8");
  };
  return { head, headers, boundary, sections, text: part("text/plain"), html: part("text/html") };
}

const logRows = (env) => env.HOOK_DB.db.prepare("SELECT * FROM log ORDER BY id").all();

// ------------------------------------------------------------ the call API ----

test("a call with its key sends one mail to the configured recipients", async () => {
  const { env, send } = await ready({ recipients: ["me@example.test", "ops@example.test"], settings: { subject_prefix: "[提醒]" } });
  const r = await send({ title: "备份完成", body: "今天的备份已经做完\n共 3 个文件" });
  assert.equal(r.status, 200);
  assert.equal(r.data.ok, true);
  assert.equal(r.data.recipients, 2);
  assert.equal(r.data.remaining, 29);
  assert.equal(r.data.build, buildId(), "a call's answer names the build that took it");
  assert.equal(env.sent.length, 1);
  const m = env.sent[0];
  assert.equal(m.from, "alerts@example.test");
  assert.deepEqual(m.to, ["me@example.test", "ops@example.test"]);
  const p = parts(m.raw);
  assert.ok(p.headers.some((h) => /^From: =\?UTF-8\?B\?.+\?= <alerts@example\.test>$/.test(h)), p.head);
  assert.ok(p.headers.includes("To: me@example.test,\r\n ops@example.test"), p.head);
  assert.ok(p.headers.includes(`Content-Type: multipart/alternative;\r\n boundary="${p.boundary}"`), p.head);
  assert.ok(p.headers.includes("Auto-Submitted: auto-generated"));
  assert.equal(p.sections.at(-1), "--\r\n", "the parts are closed");
  const subject = p.headers.find((h) => h.startsWith("Subject: ")).slice(9);
  assert.equal(Buffer.from(subject.replace(/=\?UTF-8\?B\?|\?=|\r\n /g, ""), "base64").toString(), "[提醒] 备份完成");
  assert.ok(p.text.startsWith("今天的备份已经做完\r\n共 3 个文件\r\n\r\n-- \r\n这封提醒由 hook.example.test 在 "), p.text);
  assert.ok(p.text.endsWith(" 发出，调用它的是 webhook 密钥「备份脚本」。\r\n收件人和密钥在 https://hook.example.test/admin 管理。\r\n"), p.text);
  assert.ok(p.html.includes("<p style=\"margin:0 0 12px\">今天的备份已经做完<br>共 3 个文件</p>"), p.html);
  assert.ok(p.html.includes("webhook 密钥「备份脚本」"), "the HTML part carries the same footer");
  assert.ok(/^[\x00-\x7f]*$/.test(m.raw), "the message is ASCII on the wire");
  const log = logRows(env);
  assert.equal(log.length, 1);
  assert.equal(log[0].result, "sent");
  assert.equal(log[0].subject, "备份完成");
  assert.equal(log[0].key_name, "备份脚本");
});

test("the key may also come in X-Webhook-Key; other methods and paths get nothing", async () => {
  const { env, send, key } = await ready();
  assert.equal((await send({ title: "a" }, { "x-webhook-key": key }, null)).status, 200);
  assert.equal(env.sent.length, 1);
  const get = await worker.fetch(new Request(ORIGIN + "/send", { headers: { authorization: "Bearer " + key } }), env);
  assert.equal(get.status, 405);
  assert.equal(get.headers.get("allow"), "POST");
  for (const path of ["/", "/send/", "/Send", "/keys", "/administrator", "/favicon.ico"]) {
    assert.equal((await worker.fetch(new Request(ORIGIN + path, { method: "POST", headers: { authorization: "Bearer " + key }, body: "{}" }), env)).status, 404, path);
  }
  assert.equal(env.sent.length, 1);
});

test("no key, a wrong key, a changed key and a disabled key are all the same 401, and write nothing", async () => {
  const { env, send, key, id, call } = await ready();
  const before = env.HOOK_DB.writes.length;
  const bad = [
    [null, {}],
    ["", {}],
    ["whk_" + id + "_" + "A".repeat(43), {}],
    [key.slice(0, -1) + (key.endsWith("A") ? "B" : "A"), {}],
    [key + "x", {}],
    [key.toUpperCase(), {}],
    ["whk_aaaaaaaaaa_" + key.split("_")[2], {}],
    ["' OR 1=1 --", {}],
    ["x".repeat(5000), {}],
    [null, { authorization: "Basic " + key }],
    [null, { authorization: key }],
    [null, { cookie: "key=" + key }],
  ];
  const answers = new Set();
  for (const [k, headers] of bad) {
    const r = await send({ title: "x", body: "y" }, headers, k);
    assert.equal(r.status, 401, JSON.stringify([k, headers]));
    assert.equal(r.headers.get("www-authenticate"), 'Bearer realm="webhook"');
    answers.add(JSON.stringify(r.data));
  }
  assert.equal(answers.size, 1, "one answer for every kind of wrong key");
  // the key in the query string is not a way in either
  const q = await worker.fetch(new Request(ORIGIN + "/send?key=" + key, { method: "POST", body: "{}" }), env);
  assert.equal(q.status, 401);
  assert.equal((await call("/admin/api/keys/" + id, { enabled: false })).status, 200);
  const mark = env.HOOK_DB.writes.length;
  const off = await send({ title: "x" });
  assert.equal(off.status, 401);
  assert.deepEqual([...answers], [JSON.stringify(off.data)]);
  assert.equal(env.HOOK_DB.writes.length, mark, "a refused call writes nothing");
  assert.equal(mark - before, 1, "only the disabling itself wrote");
  assert.equal(env.sent.length, 0);
  assert.equal(logRows(env).length, 0);
  assert.equal((await call("/admin/api/keys/" + id, { enabled: true })).status, 200);
  assert.equal((await send({ title: "x" })).status, 200);
});

test("before anything is set up a call is a 401, not an error", async () => {
  const env = makeEnv();
  const r = await worker.fetch(new Request(ORIGIN + "/send", { method: "POST", headers: { authorization: "Bearer whk_aaaaaaaaaa_" + "A".repeat(43) }, body: "{}" }), env);
  assert.equal(r.status, 401);
  const none = await worker.fetch(new Request(ORIGIN + "/send", { method: "POST", headers: { authorization: "Bearer whk_aaaaaaaaaa_" + "A".repeat(43) }, body: "{}" }), { FROM: "a@example.test" });
  assert.equal(none.status, 401);
});

test("storage keeps a key's hash, and the key is answered only when it is made", async () => {
  const { env, call, key, id } = await ready();
  assert.match(key, /^whk_[a-z0-9]{10}_[A-Za-z0-9_-]{43}$/);
  const secret = key.split("_").slice(2).join("_");
  const dump = JSON.stringify(env.HOOK_DB.db.prepare("SELECT * FROM keys").all()) + JSON.stringify(env.HOOK_DB.db.prepare("SELECT * FROM settings").all());
  assert.ok(!dump.includes(secret), "the key is not in the database");
  const row = env.HOOK_DB.db.prepare("SELECT hash FROM keys WHERE id = ?").get(id);
  const want = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(key))).toString("hex");
  assert.equal(row.hash, want);
  const state = await call("/admin/api/state");
  assert.ok(!state.text.includes(secret) && !state.text.includes(row.hash), "the state answers neither the key nor its hash");
  assert.equal(state.data.keys[0].shown, "whk_" + id + "_…");
});

test("what a caller writes cannot add a header, a recipient or a second message", async () => {
  const { env, send } = await ready();
  const r = await send({
    title: "hi\r\nBcc: evil@attacker.test\r\n\r\ninjected body",
    body: "line\r\n.\r\nMAIL FROM:<x@attacker.test>\r\n\r\nSubject: second\r\n<script>alert(1)</script>",
  });
  assert.equal(r.status, 200);
  const m = env.sent[0];
  assert.deepEqual(m.to, ["me@example.test"]);
  const p = parts(m.raw);
  assert.deepEqual(p.headers.map((h) => h.split(":")[0]).sort(), ["Auto-Submitted", "Content-Type", "Date", "From", "MIME-Version", "Message-ID", "Subject", "To"].sort());
  assert.equal(p.headers.find((h) => h.startsWith("Subject: ")), "Subject: hi Bcc: evil@attacker.test injected body");
  assert.ok(!/attacker\.test/.test(m.raw.slice(m.raw.indexOf("\r\n\r\n"))), "the text travels only as base64");
  assert.ok(p.text.includes("<script>alert(1)</script>") && p.text.includes("MAIL FROM:<x@attacker.test>"), "and arrives as the text it was");
  assert.ok(!p.html.includes("<script>") && p.html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"), "and as escaped text in the HTML part");
  assert.ok(!m.raw.includes("--" + p.boundary + "\r\nBcc"), "no part a caller made");
  for (const line of m.raw.split("\r\n")) assert.ok(line.length <= 78, "no line over 78: " + line.length);
  assert.ok(!/[^\r]\n|\r[^\n]/.test(m.raw), "only CRLF line ends");
});

test("a caller names a recipient only where its key allows, and only among that key's recipients", async () => {
  const { env, call, send } = await ready({ recipients: ["me@example.test", "ops@example.test", "boss@example.test"] });
  // this key may not choose
  const no = await send({ title: "x", to: "me@example.test" });
  assert.equal(no.status, 400);
  assert.equal(no.data.error, "recipient_not_allowed");
  const made = await call("/admin/api/keys", { name: "可选", recipients: ["me@example.test", "ops@example.test"], caller_may_choose: true });
  const k = made.data.created.key;
  assert.equal((await send({ title: "x", to: ["OPS@example.test"] }, {}, k)).status, 200);
  assert.deepEqual(env.sent.at(-1).to, ["ops@example.test"]);
  assert.equal((await send({ title: "x" }, {}, k)).status, 200);
  assert.deepEqual(env.sent.at(-1).to, ["me@example.test", "ops@example.test"], "without `to`, the key's own recipients");
  for (const to of ["boss@example.test", "stranger@attacker.test", ["me@example.test", "stranger@attacker.test"], "me@example.test, boss@example.test", []]) {
    const r = await send({ title: "x", to }, {}, k);
    assert.equal(r.status, 400, JSON.stringify(to));
    assert.equal(r.data.error, "recipient_not_allowed");
  }
  assert.equal(env.sent.length, 2);
  // a recipient taken off the list is no longer a key's recipient
  await call("/admin/api/settings", { recipients: ["boss@example.test"] });
  assert.equal((await send({ title: "x" }, {}, k)).status, 503);
  assert.equal(env.sent.length, 2);
});

test("a key's hour holds so many calls and no more, also when they come at once", async () => {
  const realNow = Date.now;
  let t = Math.floor(realNow() / 3600000) * 3600000 + 60000;
  Date.now = () => t;
  try {
    const { env, call, send, id } = await ready({ key: { per_hour: 3 } });
    const all = await Promise.all([1, 2, 3, 4, 5, 6].map((i) => send({ title: "n" + i })));
    assert.deepEqual(all.map((r) => r.status).sort(), [200, 200, 200, 429, 429, 429]);
    assert.equal(env.sent.length, 3);
    const over = await send({ title: "again" });
    assert.equal(over.status, 429);
    assert.equal(over.data.error, "rate_limited");
    assert.equal(over.data.scope, "key");
    assert.equal(over.headers.get("retry-after"), String(3540));
    const mark = env.HOOK_DB.writes.length;
    for (let i = 0; i < 5; i++) assert.equal((await send({ title: "again" })).status, 429);
    assert.equal(env.HOOK_DB.writes.length, mark, "a key over its limit costs no more writes");
    assert.equal(logRows(env).filter((r) => r.result === "limited").length, 1, "one line an hour says the limit was reached");
    assert.equal((await call("/admin/api/state")).data.keys.find((k) => k.id === id).used_this_hour, 3);
    t += 3600000;
    assert.equal((await send({ title: "next hour" })).status, 200);
    assert.equal((await call("/admin/api/state")).data.keys.find((k) => k.id === id).used_this_hour, 1);
    // a raised limit counts at once
    await call("/admin/api/keys/" + id, { per_hour: 1 });
    assert.equal((await send({ title: "x" })).status, 429);
    await call("/admin/api/keys/" + id, { per_hour: 2 });
    assert.equal((await send({ title: "x" })).status, 200);
  } finally {
    Date.now = realNow;
  }
});

test("all keys together stay under the hour's total", async () => {
  const { env, call, send } = await ready({ settings: { total_per_hour: 2 } });
  const second = (await call("/admin/api/keys", { name: "另一个" })).data.created.key;
  assert.equal((await send({ title: "1" })).status, 200);
  assert.equal((await send({ title: "2" }, {}, second)).status, 200);
  const r = await send({ title: "3" });
  assert.equal(r.status, 429);
  assert.equal(r.data.scope, "all");
  assert.equal(env.sent.length, 2);
});

test("bodies: JSON, a form, bare text; too large, not JSON and empty are refused", async () => {
  const { env, send } = await ready({ query: "?title=" + encodeURIComponent("来自查询") });
  assert.equal((await send("磁盘快满了\n第二行", { "content-type": "text/plain" })).status, 200);
  assert.equal(parts(env.sent.at(-1).raw).text.split("\r\n")[0], "磁盘快满了");
  assert.equal((await send("磁盘快满了", {})).status, 200, "curl -d without a type");
  assert.equal((await send("title=T&message=M+1", { "content-type": "application/x-www-form-urlencoded" })).status, 200);
  assert.equal(parts(env.sent.at(-1).raw).text.split("\r\n")[0], "M 1");
  assert.equal((await send({ subject: "s", content: { disk: 91, host: "a" } })).status, 200);
  assert.ok(parts(env.sent.at(-1).raw).text.startsWith('{\r\n  "disk": 91'));
  assert.equal((await send("{not json", { "content-type": "application/json" })).data.error, "bad_json");
  assert.equal((await send("[1,2]", { "content-type": "application/json" })).data.error, "bad_json");
  const big = await send({ title: "x", body: "a".repeat(70 * 1024) });
  assert.equal(big.status, 413);
  const lied = await send(new Uint8Array(70 * 1024).fill(97), { "content-type": "text/plain", "content-length": "10" });
  assert.equal(lied.status, 413, "the body is measured, not believed");
  assert.equal(env.sent.length, 4);

  assert.deepEqual(readPayload("application/json", "{}", new URL(ORIGIN + "/send")), { error: "empty" });
  assert.deepEqual(readPayload("text/plain", "  \n ", new URL(ORIGIN + "/send")), { error: "empty" });
  const p = readPayload("application/json", JSON.stringify({ body: "第一行很长".repeat(30) + "\n二" }), new URL(ORIGIN + "/send"));
  assert.equal(p.title.length, 60, "without a title, the start of the text");
  const long = readPayload("application/json", JSON.stringify({ title: "题".repeat(500), body: "😀".repeat(40000) }), new URL(ORIGIN + "/send"));
  assert.equal(long.title.length, 200);
  assert.ok(long.text.length <= 32 * 1024 && !/[\ud800-\udbff]$/.test(long.text), "cut at a whole character");
});

test("a failed send is a 502 without the reason, and the log's reason names no address", async () => {
  const { env, send, call } = await ready();
  env.sendFails = "550 5.1.1 <me@example.test>: mailbox unavailable at 203.0.113.9 (mx.example.test)";
  const r = await send({ title: "x" });
  assert.equal(r.status, 502);
  assert.deepEqual(r.data, { ok: false, error: "send_failed" });
  const log = logRows(env);
  assert.equal(log[0].result, "failed");
  assert.ok(!log[0].detail.includes("me@example.test") && !log[0].detail.includes("203.0.113.9"), log[0].detail);
  assert.ok(log[0].detail.includes("mailbox unavailable"));
  const t = await call("/admin/api/test", {});
  assert.equal(t.status, 502);
  assert.ok(!t.text.includes("me@example.test>") && !t.text.includes("203.0.113.9"));
  assert.equal(redact("to a.b@c.example and 2001:db8:1:2::9 via 10.0.0.1"), "to a.***@c.example and [ip] via [ip]");
});

test("without a sender, a binding or recipients a call with a good key is a 503", async () => {
  const noFrom = await ready({ env: { FROM: "not an address" } });
  assert.equal((await noFrom.send({ title: "x" })).status, 503);
  const noBinding = await ready({ env: { SEND_EMAIL: undefined } });
  assert.equal((await noBinding.send({ title: "x" })).data.error, "not_configured");
  const env = makeEnv();
  const call = await admin(env);
  const key = (await call("/admin/api/keys", { name: "k" })).data.created.key;
  const r = await worker.fetch(new Request(ORIGIN + "/send", { method: "POST", headers: { authorization: "Bearer " + key }, body: "hi" }), env);
  assert.equal(r.status, 503);
  assert.equal(env.sent.length, 0);
});

test("buildMessage folds long subjects and keeps names out of the header syntax", () => {
  const raw = buildMessage({ from: "a@example.test", fromName: 'Evil" <x@y.test>\r\nBcc: z@y.test', to: ["b@example.test"], subject: "很长的标题".repeat(40), text: "t", messageId: "id@example.test", date: new Date(0) });
  const p = parts(raw);
  assert.equal(p.headers[0], 'From: "Evil x@y.test Bcc: z@y.test" <a@example.test>');
  assert.ok(p.headers.includes("Date: Thu, 01 Jan 1970 00:00:00 +0000"));
  for (const line of raw.split("\r\n")) assert.ok(line.length <= 78);
  assert.ok(safeEqual("abc", "abc") && !safeEqual("abc", "abd") && !safeEqual("abc", "ab") && !safeEqual("", "a"));
});

// ------------------------------------------------------------ the management page ----

test("the management page opens only with the token Access gives the Worker", async () => {
  const env = makeEnv();
  const get = (path, headers = {}) => worker.fetch(new Request(ORIGIN + path, { headers }), env);
  for (const path of ["/admin", "/admin/app.js", "/admin/api/state", "/admin/anything"]) {
    const r = await get(path);
    assert.equal(r.status, 401, path);
    assert.ok(!(await r.text()).includes("whk_"));
  }
  // what a visitor could try to bring along
  assert.equal((await get("/admin", { "cf-access-authenticated-user-email": "me@example.test", cookie: "fucf_access=" + (await session()) })).status, 401);
  const cases = {
    "a stranger's signature": await session({}, { key: other }),
    "a key id that is not the fleet's": await session({}, { kid: "k2" }),
    "no signature algorithm": (await session()).split(".").slice(0, 2).join(".") + ".",
    "alg none": await session({}, { alg: "none" }),
    "another host's session": await session({ host: "other.example.test" }),
    "an ended session": await session({ exp: Math.floor(Date.now() / 1000) - 1 }),
    "a session from the future": await session({ iat: Math.floor(Date.now() / 1000) + 600 }),
    "not a session token": await session({ typ: "grant" }),
    "nobody": await session({ sub: "" }),
    garbage: "a.b.c",
  };
  for (const [what, token] of Object.entries(cases)) {
    const r = await get("/admin/api/state", { "cf-access-jwt-assertion": token });
    assert.ok(r.status === 401 || r.status === 403, what + ": " + r.status);
    assert.equal((await r.json()).ok, false, what);
  }
  // a payload changed after signing
  const good = await session();
  const [h, , s] = good.split(".");
  const forged = h + "." + b64u(JSON.stringify({ sub: "root", host: HOST, typ: "app", iat: 0, exp: 9e9, email: "root@example.test" })) + "." + s;
  assert.equal((await get("/admin/api/state", { "cf-access-jwt-assertion": forged })).status, 401);

  const page = await get("/admin", { "cf-access-jwt-assertion": good });
  assert.equal(page.status, 200);
  assert.match(page.headers.get("content-security-policy"), /default-src 'none'; script-src 'self'/);
  assert.equal(page.headers.get("cache-control"), "no-store");
  const html = await page.text();
  assert.ok(html.includes("邮件提醒 Webhook") && !/<script(?![^>]*\ssrc=)/.test(html) && !/\son[a-z]+=/.test(html), "no inline script");
  const js = await get("/admin/app.js", { "cf-access-jwt-assertion": good });
  assert.equal(js.headers.get("content-type"), "text/javascript; charset=utf-8");
  const file = (f) => readFileSync(new URL("./src/" + f, import.meta.url), "utf8");
  assert.equal(await js.text(), file("admin.js"), "the page's files are served as they are written");
  assert.equal(await (await get("/admin/app.css")).text(), file("admin.css"));
  assert.equal(html, file("admin.html"));
  const state = await get("/admin/api/state", { "cf-access-jwt-assertion": good });
  assert.deepEqual((await state.json()).me, { email: "me@example.test", name: "Me", sub: "u-1" });
});

test("without the fleet's public keys the page stays shut; ACCESS_AUD and ADMIN_EMAILS narrow it further", async () => {
  const token = await session();
  const at = (env, t = token) => worker.fetch(new Request(ORIGIN + "/admin/api/state", { headers: { "cf-access-jwt-assertion": t } }), env);
  for (const jwks of [undefined, "", "{}", "not json", '{"keys":[]}']) {
    const r = await at(makeEnv({ ACCESS_JWKS: jwks }));
    assert.equal(r.status, 403, String(jwks));
    assert.equal((await r.json()).error, "access_keys_missing");
  }
  assert.equal((await at(makeEnv({ ACCESS_AUD: APP }))).status, 200);
  assert.equal((await (await at(makeEnv({ ACCESS_AUD: "another-app" }))).json()).error, "access_other_application");
  const now = Math.floor(Date.now() / 1000);
  const ended = await session({ aud: [APP, "b"], apps: { [APP]: now - 5, b: now + 3600 } });
  assert.equal((await at(makeEnv({ ACCESS_AUD: APP }), ended)).status, 403, "this application's session has ended, another's has not");
  assert.equal((await at(makeEnv({ ADMIN_EMAILS: "boss@example.test, ME@example.test" }))).status, 200);
  assert.equal((await (await at(makeEnv({ ADMIN_EMAILS: "boss@example.test" }))).json()).error, "not_an_administrator");
  assert.equal((await at(makeEnv({ ADMIN_EMAILS: "boss@example.test" }), await session({ email: undefined }))).status, 403, "no verified address is nobody on the list");
  const me = await accessIdentity(new Request(ORIGIN + "/admin", { headers: { "cf-access-jwt-assertion": token } }), makeEnv(), new URL(ORIGIN + "/admin"), Date.now());
  assert.equal(me.sub, "u-1");
  assert.match(me.csrf, /^[0-9a-f]{40}$/);
});

test("a change needs this page's origin, this session's token and a JSON body", async () => {
  const env = makeEnv();
  const call = await admin(env);
  const settings = { recipients: ["me@example.test"] };
  const tries = [
    ["no origin", { origin: undefined }],
    ["another site", { origin: "https://evil.example.test" }],
    ["the same host over http", { origin: "http://" + HOST }],
    ["no token", { "x-csrf-token": "" }],
    ["a wrong token", { "x-csrf-token": "0".repeat(40) }],
    ["another session's token", { "x-csrf-token": (await admin(makeEnv(), { iat: Math.floor(Date.now() / 1000) - 7 })).csrf }],
  ];
  for (const [what, headers] of tries) {
    const init = { method: "POST", headers: { "cf-access-jwt-assertion": await session(), origin: ORIGIN, "content-type": "application/json", "x-csrf-token": call.csrf, ...headers }, body: JSON.stringify(settings) };
    for (const k of Object.keys(init.headers)) if (init.headers[k] === undefined) delete init.headers[k];
    const r = await worker.fetch(new Request(ORIGIN + "/admin/api/settings", init), env);
    assert.equal(r.status, 403, what);
    assert.equal((await r.json()).error, "csrf", what);
  }
  const form = await call("/admin/api/settings", "recipients=evil@attacker.test", { "content-type": "application/x-www-form-urlencoded" });
  assert.equal(form.status, 415);
  const plain = await call("/admin/api/settings", JSON.stringify(settings), { "content-type": "text/plain" });
  assert.equal(plain.status, 415);
  assert.deepEqual((await call("/admin/api/state")).data.settings.recipients, [], "nothing changed");
  for (const method of ["PUT", "DELETE", "PATCH"]) {
    const r = await worker.fetch(new Request(ORIGIN + "/admin/api/keys", { method, headers: { "cf-access-jwt-assertion": await session(), origin: ORIGIN, "x-csrf-token": call.csrf } }), env);
    assert.equal(r.status, 405, method);
  }
  assert.equal((await call("/admin/api/settings", settings)).status, 200);
});

test("settings: addresses are checked, names cannot carry header syntax", async () => {
  const env = makeEnv();
  const call = await admin(env);
  for (const bad of ["no-at", "a@b@c.test", "a b@c.test", "<a@b.test>", "a@b.test\r\nBcc: x@y.test", "a@-b.test", "a,b@c.test"]) {
    const r = await call("/admin/api/settings", { recipients: [bad] });
    assert.equal(r.status, 400, bad);
    assert.equal(r.data.error, "bad_address");
  }
  assert.equal((await call("/admin/api/settings", { recipients: Array.from({ length: 11 }, (_, i) => `a${i}@example.test`) })).data.error, "too_many_recipients");
  assert.equal((await call("/admin/api/settings", { recipients: ["a@example.test"], total_per_hour: 0 })).data.error, "bad_total_per_hour");
  const ok = await call("/admin/api/settings", { recipients: "A@Example.test\n b@example.test, a@example.test", sender_name: 'My "Hook" <x@y.test>\r\nBcc: z', subject_prefix: "[x]\r\nBcc: y", total_per_hour: "250" });
  assert.equal(ok.status, 200);
  assert.deepEqual(ok.data.settings, { recipients: ["a@example.test", "b@example.test"], sender_name: "My Hook x@y.test Bcc: z", subject_prefix: "[x] Bcc: y", total_per_hour: 250 });
});

test("keys: made, changed, disabled and deleted from the page; a test mail goes to everyone", async () => {
  const { env, call, id, send } = await ready({ recipients: ["me@example.test", "ops@example.test"] });
  assert.equal((await call("/admin/api/keys", { name: "" })).data.error, "name_required");
  assert.equal((await call("/admin/api/keys", { name: "k", per_hour: 0 })).data.error, "bad_per_hour");
  assert.equal((await call("/admin/api/keys", { name: "k", per_hour: 1001 })).data.error, "bad_per_hour");
  assert.equal((await call("/admin/api/keys", { name: "k", recipients: ["stranger@attacker.test"] })).data.error, "bad_recipients");
  assert.equal((await call("/admin/api/keys", { name: "k", recipients: [] })).data.error, "bad_recipients");
  assert.equal((await call("/admin/api/keys/zzzzzzzzzz", { enabled: false })).status, 404);
  assert.equal((await call("/admin/api/keys/" + id, {})).data.error, "nothing_to_change");
  // a key's hash, id and counters are not fields of the page
  await call("/admin/api/keys/" + id, { name: "新名字", hash: "0".repeat(64), id: "aaaaaaaaaa", uses: 99, win_count: 0, recipients: ["ops@example.test"] });
  const row = env.HOOK_DB.db.prepare("SELECT * FROM keys").get();
  assert.equal(row.id, id);
  assert.notEqual(row.hash, "0".repeat(64));
  assert.equal(row.uses, 0);
  assert.equal(row.name, "新名字");
  assert.equal((await send({ title: "x" })).status, 200);
  assert.deepEqual(env.sent.at(-1).to, ["ops@example.test"]);
  const state = (await call("/admin/api/state")).data;
  assert.equal(state.keys[0].uses, 1);
  assert.ok(state.keys[0].last_used_at > 0);
  assert.equal(state.keys[0].created_by, "me@example.test");
  assert.equal(state.sent_this_hour, 1);

  const t = await call("/admin/api/test", {});
  assert.equal(t.status, 200);
  assert.deepEqual(env.sent.at(-1).to, ["me@example.test", "ops@example.test"]);
  assert.equal(t.data.log[0].result, "test");

  assert.equal((await call("/admin/api/keys/" + id + "/delete", {})).status, 200);
  assert.equal((await send({ title: "x" })).status, 401);
  assert.equal((await call("/admin/api/state")).data.keys.length, 0);
});

test("the log keeps the last 300 calls", async () => {
  const { env, send } = await ready({ key: { per_hour: 1000 }, settings: { total_per_hour: 5000 } });
  for (let i = 0; i < 320; i++) assert.equal((await send({ title: "n" + i })).status, 200);
  const rows = logRows(env);
  assert.equal(rows.length, 300);
  assert.equal(rows.at(-1).subject, "n319");
});

test("a deployed copy says which build it is, from its own text", async () => {
  const src = readFileSync(new URL("./worker.js", import.meta.url), "utf8");
  const from = src.indexOf("const __webhook = ") + "const __webhook = ".length;
  const to = src.lastIndexOf(";\n\nconst __made = __webhook();");
  assert.ok(from > 20 && to > from);
  const want = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(src.slice(from, to)))).toString("hex");
  assert.equal(buildId(), want, "the id is the SHA-256 of the function the file holds");
  const { call } = await ready();
  assert.equal((await call("/admin/api/state")).data.build, want);
  assert.match(want, /^[0-9a-f]{64}$/);
});

test("worker.js is the build of src", () => {
  assert.equal(readFileSync(new URL("./worker.js", import.meta.url), "utf8"), build(), "run node workers/webhook/build.mjs");
  const src = readFileSync(new URL("./worker.js", import.meta.url), "utf8");
  assert.ok(!/^import /m.test(src), "one file, no imports");
});
