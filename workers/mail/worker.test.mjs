// Tests of the mail Worker: the MIME parser, delivery, sign-in, who may see
// what, the HTML sanitizer and the send stub. Run with
// `node --test workers/mail/worker.test.mjs`.
import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { parseMessage, decodeCharset, decodeWords, parseAddressList, LIMITS } from "./src/mime.js";
import worker, { receive, sanitizeHtml, normalizeAddress, purgeTrash } from "./src/worker.js";
import { build } from "./build.mjs";
import { readFileSync } from "node:fs";

// ------------------------------------------------------------ fakes ----

function makeKv() {
  const store = new Map();
  return {
    store,
    async get(key, opts) {
      if (!store.has(key)) return null;
      const v = store.get(key);
      const type = typeof opts === "string" ? opts : (opts && opts.type) || "text";
      if (type === "arrayBuffer") return typeof v === "string" ? new TextEncoder().encode(v).buffer : v.slice().buffer;
      return typeof v === "string" ? v : new TextDecoder().decode(v);
    },
    async put(key, val) {
      store.set(key, typeof val === "string" ? val : new Uint8Array(val));
    },
    async delete(key) {
      store.delete(key);
    },
  };
}

function makeD1() {
  const db = new DatabaseSync(":memory:");
  const conv = (v) => (v instanceof Uint8Array ? v : v instanceof ArrayBuffer ? new Uint8Array(v) : typeof v === "boolean" ? (v ? 1 : 0) : v);
  const out = (r) => {
    const o = Object.assign({}, r);
    for (const k in o) if (o[k] instanceof Uint8Array) o[k] = o[k].slice().buffer;
    return o;
  };
  class Stmt {
    constructor(sql, params = []) {
      this.sql = sql;
      this.params = params;
    }
    bind(...vals) {
      for (const v of vals) if (v === undefined) throw new TypeError("D1_TYPE_ERROR: undefined not supported");
      return new Stmt(this.sql, vals.map(conv));
    }
    async first(col) {
      const row = db.prepare(this.sql).get(...this.params);
      if (!row) return null;
      return col ? row[col] : out(row);
    }
    async all() {
      return { results: db.prepare(this.sql).all(...this.params).map(out), success: true };
    }
    async run() {
      if (/^\s*select/i.test(this.sql)) return this.all();
      const info = db.prepare(this.sql).run(...this.params);
      return { success: true, meta: { changes: info.changes } };
    }
  }
  return {
    db,
    prepare: (sql) => new Stmt(sql),
    async exec(sql) {
      db.exec(sql);
    },
    async batch(stmts) {
      db.exec("BEGIN");
      try {
        const r = [];
        for (const s of stmts) r.push(await s.run());
        db.exec("COMMIT");
        return r;
      } catch (e) {
        db.exec("ROLLBACK");
        throw e;
      }
    },
  };
}

function makeEnv(extra = {}) {
  return {
    MAIL_DB: makeD1(),
    MAIL_KV: makeKv(),
    ISSUER: "https://auth.example.test",
    CLIENT_ID: "mail",
    SESSION_SECRET: "a-test-secret-that-is-long-enough",
    ...extra,
  };
}

const ORIGIN = "https://mail.example.test";
const enc = (s) => new TextEncoder().encode(s);
const latin1 = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0));

// A fake OAuth site: whoever signs in is `who` (set per test).
let who = null;
let tokenFailures = 0;
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(typeof input === "string" ? input : input.url);
  if (url.href === "https://auth.example.test/token") {
    const form = new URLSearchParams(init.body);
    if (tokenFailures > 0) {
      tokenFailures--;
      return Response.json({ error: "invalid_grant", error_description: "invalid or expired code" }, { status: 400 });
    }
    assert.equal(form.get("grant_type"), "authorization_code");
    assert.ok(form.get("code_verifier"), "PKCE verifier sent");
    assert.equal(form.get("redirect_uri"), ORIGIN + "/auth/callback");
    return Response.json({ access_token: "at-" + form.get("code"), token_type: "Bearer" });
  }
  if (url.href === "https://auth.example.test/userinfo") return Response.json(who);
  throw new Error("unexpected fetch " + url.href);
};

function req(path, { method = "GET", cookie, body, headers = {} } = {}) {
  const h = new Headers(headers);
  if (cookie) h.set("cookie", cookie);
  if (body !== undefined) {
    h.set("content-type", "application/json");
    if (!h.has("origin") && !headers.noOrigin) h.set("origin", ORIGIN);
  }
  h.delete("noOrigin");
  return new Request(ORIGIN + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
}

function cookiesOf(res) {
  const out = {};
  for (const c of res.headers.getSetCookie()) {
    const [kv] = c.split(";");
    const i = kv.indexOf("=");
    out[kv.slice(0, i)] = kv.slice(i + 1);
  }
  return out;
}

/** Sign `user` in through the whole OAuth dance; returns the session cookie. */
async function signIn(env, user) {
  who = user;
  const start = await worker.fetch(req("/login?return_to=/"), env);
  assert.equal(start.status, 302);
  const loc = new URL(start.headers.get("location"));
  assert.equal(loc.origin + loc.pathname, "https://auth.example.test/authorize");
  assert.equal(loc.searchParams.get("code_challenge_method"), "S256");
  assert.equal(loc.searchParams.get("redirect_uri"), ORIGIN + "/auth/callback");
  const oauth = cookiesOf(start).mail_oauth;
  const cb = await worker.fetch(req(`/auth/callback?code=c1&state=${loc.searchParams.get("state")}`, { cookie: "mail_oauth=" + oauth }), env);
  assert.equal(cb.status, 302, await cb.clone().text());
  return "mail_session=" + cookiesOf(cb).mail_session;
}

async function api(env, cookie, method, path, body, headers) {
  const res = await worker.fetch(req(path, { method, cookie, body, headers }), env);
  const ct = res.headers.get("content-type") || "";
  return { status: res.status, body: ct.includes("json") ? await res.json() : await res.text(), res };
}

async function deliver(env, to, rawText, from = "sender@else.test") {
  const raw = typeof rawText === "string" ? enc(rawText) : rawText;
  let rejected = null;
  const message = {
    from, to, headers: new Headers(), rawSize: raw.length,
    raw: new Response(raw).body,
    setReject(r) { rejected = r; },
    forward() { throw new Error("no"); },
  };
  await worker.email(message, env);
  return rejected;
}

const ADMIN = { sub: "u-admin", email: "boss@example.test", name: "Boss", role: "admin" };
const ALICE = { sub: "u-alice", email: "alice@example.test", name: "Alice", role: "user" };
const MALLORY = { sub: "u-mallory", email: "alice@example.test", name: "Not Alice", role: "user" };

async function setup(envExtra) {
  const env = makeEnv(envExtra);
  const admin = await signIn(env, ADMIN);
  const alice = await signIn(env, ALICE);
  const mallory = await signIn(env, MALLORY);
  const box = await api(env, admin, "POST", "/api/admin/mailboxes", { name: "Alice", addresses: ["alice@example.test", "*@example.test"], members: ["u-alice"] });
  assert.equal(box.status, 200, JSON.stringify(box.body));
  return { env, admin, alice, mallory, box: box.body.id };
}

function mail({ subject = "Hello", from = "Sender <sender@else.test>", to = "alice@example.test", body = "hi there", headers = "" } = {}) {
  return `From: ${from}\r\nTo: ${to}\r\nSubject: ${subject}\r\nDate: Tue, 1 Dec 2026 10:00:00 +0000\r\nMessage-ID: <${Math.random()}@else.test>\r\n${headers}\r\n${body}\r\n`;
}

// ------------------------------------------------------------- MIME ----

test("headers: encoded words in many charsets, RFC 2231 file names, address lists", () => {
  assert.equal(decodeWords("=?UTF-8?B?5Lit5paH?= =?UTF-8?Q?_=E6=B5=8B=E8=AF=95?="), "中文 测试");
  assert.equal(decodeWords("=?gb2312?B?1tDOxA==?="), "中文");
  assert.equal(decodeWords("=?ISO-8859-1?Q?caf=E9?= ok"), "café ok");
  const list = parseAddressList('"Doe, John" <john@x.test>, =?UTF-8?B?5byg5LiJ?= <zs@x.test>, plain@x.test, group: a@x.test, b@x.test;');
  assert.deepEqual(list.map((a) => a.address), ["john@x.test", "zs@x.test", "plain@x.test", "a@x.test", "b@x.test"]);
  assert.equal(list[0].name, "Doe, John");
  assert.equal(list[1].name, "张三");
  assert.equal(decodeCharset("\xd6\xd0\xce\xc4", "gbk").text, "中文");
});

test("a multipart message: text, html, GBK quoted-printable, base64 and RFC 2231 attachment", () => {
  const raw =
    "From: =?UTF-8?B?5byg5LiJ?= <zs@else.test>\r\nTo: alice@example.test\r\nSubject: =?GBK?B?1tDOxNb3zOI=?=\r\n" +
    "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\npreamble\r\n" +
    "--outer\r\nContent-Type: multipart/alternative; boundary=inner\r\n\r\n" +
    "--inner\r\nContent-Type: text/plain; charset=gbk\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=D6=D0=CE=C4=D5=FD=CE=C4\r\n" +
    "--inner\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" + Buffer.from("<p>中文正文</p>").toString("base64") + "\r\n--inner--\r\n" +
    "--outer\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename*=UTF-8''%E6%8A%A5%E5%91%8A.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
    Buffer.from("%PDF-1.4 fake").toString("base64").replace(/(.{8})/g, "$1\r\n") + "\r\n--outer--\r\n";
  const m = parseMessage(latin1(raw));
  assert.equal(m.subject, "中文主题");
  assert.equal(m.from[0].name, "张三");
  assert.equal(m.text, "中文正文");
  assert.match(m.html, /<p>中文正文<\/p>/);
  assert.equal(m.attachments.length, 1);
  assert.equal(m.attachments[0].filename, "报告.pdf");
  assert.equal(new TextDecoder().decode(m.attachments[0].bytes), "%PDF-1.4 fake");
});

test("limits: deep nesting, many parts and a huge To header stop instead of blowing up", () => {
  let nested = "Subject: deep\r\nContent-Type: multipart/mixed; boundary=b0\r\n\r\n";
  for (let i = 0; i < 40; i++) nested += `--b${i}\r\nContent-Type: multipart/mixed; boundary=b${i + 1}\r\n\r\n`;
  nested += "--b40\r\nContent-Type: text/plain\r\n\r\nbottom\r\n";
  const deep = parseMessage(latin1(nested));
  assert.ok(deep.warnings.has("too_deep"));

  let many = "Subject: many\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n";
  for (let i = 0; i < 1000; i++) many += `--x\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=a${i}\r\n\r\nz\r\n`;
  many += "--x--\r\n";
  const t = Date.now();
  const m = parseMessage(latin1(many));
  assert.ok(m.attachments.length <= LIMITS.attachments);
  assert.ok(m.warnings.has("too_many_parts") || m.warnings.has("too_many_attachments"));
  assert.ok(Date.now() - t < 2000);

  const to = Array.from({ length: 5000 }, (_, i) => `u${i}@x.test`).join(", ");
  const big = parseMessage(latin1(`To: ${to}\r\nSubject: s\r\n\r\nhi\r\n`));
  assert.ok(big.to.length <= LIMITS.addresses);
  assert.ok(big.warnings.has("addresses_truncated") || big.warnings.has("header_truncated"));
});

test("garbage never throws", () => {
  for (const s of ["", "\r\n\r\n", "no headers at all", "Content-Type: multipart/mixed\r\n\r\n--\r\n", "Content-Type: multipart/mixed; boundary=\"\"\r\n\r\nx", "Content-Transfer-Encoding: base64\r\n\r\n!!!!", "Subject: =?x-unknown?B?////?=\r\n\r\n"]) {
    const m = parseMessage(latin1(s));
    assert.equal(typeof m.text, "string");
  }
  const rnd = new Uint8Array(50000);
  for (let i = 0; i < rnd.length; i++) rnd[i] = (i * 7919 + (i >> 3)) & 255;
  parseMessage(rnd);
});

// --------------------------------------------------------- delivery ----

test("delivery: exact address, +tag, catch-all, unknown address and dedupe", async () => {
  const { env, admin, alice, box } = await setup();
  assert.equal(await deliver(env, "alice@example.test", mail({ subject: "one" })), null);
  assert.equal(await deliver(env, "alice+news@example.test", mail({ subject: "two" })), null);
  assert.equal(await deliver(env, "whatever@example.test", mail({ subject: "three" })), null);
  assert.match(await deliver(env, "bob@other.test", mail({ subject: "four" })), /^550/);
  const same = mail({ subject: "dup" });
  await deliver(env, "alice@example.test", same);
  await deliver(env, "alice@example.test", same);
  const list = await api(env, alice, "GET", `/api/messages?mailbox=${box}`);
  assert.equal(list.status, 200);
  assert.deepEqual(list.body.messages.map((m) => m.subject).sort(), ["dup", "one", "three", "two"]);
  const me = await api(env, alice, "GET", "/api/me");
  assert.equal(me.body.mailboxes[0].folders.inbox.unread, 4);
  assert.equal(me.body.max_message_bytes, 20 * 1024 * 1024);
  // the admin's own view is the same
  assert.equal((await api(env, admin, "GET", `/api/messages?mailbox=${box}`)).body.messages.length, 4);
});

test("delivery: MAIL_DOMAINS and the size limit", async () => {
  const { env } = await setup({ MAIL_DOMAINS: "example.test", MAX_MESSAGE_MB: "0.01" });
  assert.match(await deliver(env, "alice@example.test", mail({ body: "x".repeat(20000) })), /^552/);
  const env2 = makeEnv({ MAIL_DOMAINS: "other.test" });
  const admin = await signIn(env2, ADMIN);
  await api(env2, admin, "POST", "/api/admin/mailboxes", { name: "All", addresses: ["*"] });
  assert.match(await deliver(env2, "x@example.test", mail()), /^550 5\.7\.1/);
});

test("delivery: large mail goes to KV, attachments download, raw download", async () => {
  const { env, alice, box } = await setup();
  const big = "长".repeat(300000);
  const att = new Uint8Array(300000).map((_, i) => i & 255);
  const raw = `From: a@else.test\r\nTo: alice@example.test\r\nSubject: big\r\nContent-Type: multipart/mixed; boundary=z\r\n\r\n` +
    `--z\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n${Buffer.from(big).toString("base64").replace(/(.{76})/g, "$1\r\n")}\r\n` +
    `--z\r\nContent-Type: image/png\r\nContent-Disposition: attachment; filename="a.png"\r\nContent-Transfer-Encoding: base64\r\n\r\n${Buffer.from(att).toString("base64").replace(/(.{76})/g, "$1\r\n")}\r\n` +
    `--z\r\nContent-Type: text/html\r\nContent-Disposition: attachment; filename="evil.html"\r\n\r\n<script>alert(1)</script>\r\n--z--\r\n`;
  await deliver(env, "alice@example.test", raw);
  const [m] = (await api(env, alice, "GET", `/api/messages?mailbox=${box}`)).body.messages;
  const full = (await api(env, alice, "GET", `/api/messages/${m.id}`)).body;
  assert.equal(full.text, big);
  assert.ok(env.MAIL_KV.store.has(`body/${m.id}/text`));
  assert.equal(full.attachments.length, 2);
  const png = await worker.fetch(req(`/api/messages/${m.id}/attachments/0?inline=1`, { cookie: alice }), env);
  assert.equal(png.headers.get("content-type"), "image/png");
  assert.deepEqual(new Uint8Array(await png.arrayBuffer()), att);
  const html = await worker.fetch(req(`/api/messages/${m.id}/attachments/1?inline=1`, { cookie: alice }), env);
  assert.equal(html.headers.get("content-type"), "application/octet-stream", "an HTML attachment is never shown as a page");
  assert.match(html.headers.get("content-disposition"), /^attachment/);
  assert.match(html.headers.get("content-security-policy"), /sandbox/);
  const rawRes = await worker.fetch(req(`/api/messages/${m.id}/raw`, { cookie: alice }), env);
  assert.equal(rawRes.status, 200);
  assert.equal((await rawRes.arrayBuffer()).byteLength, raw.length);
  // deleting takes the KV entries with it
  await api(env, alice, "DELETE", `/api/messages/${m.id}`, undefined, { "x-requested-with": "fucf-mail" });
  assert.equal([...env.MAIL_KV.store.keys()].length, 0);
});

test("delivery without KV keeps small attachments in D1", async () => {
  const { env, alice, box } = await setup({});
  env.MAIL_KV = undefined;
  const raw = `To: alice@example.test\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=z\r\n\r\n--z\r\nContent-Type: text/plain\r\n\r\nhi\r\n--z\r\nContent-Type: image/gif\r\nContent-Disposition: attachment; filename=x.gif\r\nContent-Transfer-Encoding: base64\r\n\r\nR0lGODlhAQABAAAAACw=\r\n--z--\r\n`;
  await deliver(env, "alice@example.test", raw);
  const [m] = (await api(env, alice, "GET", `/api/messages?mailbox=${box}`)).body.messages;
  const res = await worker.fetch(req(`/api/messages/${m.id}/attachments/0`, { cookie: alice }), env);
  assert.equal(res.status, 200);
  assert.equal(Buffer.from(await res.arrayBuffer()).toString("base64"), "R0lGODlhAQABAAAAACw=");
});

// ------------------------------------------------------ permissions ----

test("people see only their own mailboxes; the same e-mail address is not the same person", async () => {
  const { env, alice, mallory, box } = await setup();
  await deliver(env, "alice@example.test", mail({ subject: "secret" }));
  const [m] = (await api(env, alice, "GET", `/api/messages?mailbox=${box}`)).body.messages;
  assert.equal((await api(env, mallory, "GET", `/api/messages?mailbox=${box}`)).status, 404);
  assert.equal((await api(env, mallory, "GET", `/api/messages/${m.id}`)).status, 404);
  assert.equal((await api(env, mallory, "GET", `/api/messages/${m.id}/raw`)).status, 404);
  assert.equal((await api(env, mallory, "PATCH", `/api/messages/${m.id}`, { seen: true })).status, 404);
  assert.equal((await api(env, mallory, "POST", "/api/messages/bulk", { ids: [m.id], action: "delete" })).status, 404);
  assert.deepEqual((await api(env, mallory, "GET", "/api/me")).body.mailboxes, []);
  assert.equal((await api(env, mallory, "GET", "/api/admin")).status, 403);
  assert.equal((await api(env, alice, "GET", "/api/admin")).status, 403);
  // and Alice's view link does not work for Mallory's session either: it is bound to Alice
  const full = (await api(env, alice, "GET", `/api/messages/${m.id}`)).body;
  assert.equal(full.html_url, undefined, "a text-only mail has no HTML view");
});

test("no session, a forged session, a disabled user and a signed-out user", async () => {
  const { env, admin, alice } = await setup();
  assert.equal((await api(env, null, "GET", "/api/me")).status, 401);
  assert.equal((await api(env, "mail_session=eyJzIjoidS1hZG1pbiIsImUiOjAsIngiOjk5OTk5OTk5OTl9.AAAA", "GET", "/api/me")).status, 401);
  const page = await worker.fetch(req("/"), env);
  assert.match(await page.text(), /登录/);
  assert.equal((await api(env, alice, "GET", "/api/me")).status, 200);
  await api(env, admin, "PATCH", "/api/admin/users/u-alice", { sign_out: true });
  assert.equal((await api(env, alice, "GET", "/api/me")).status, 401, "sign out everywhere ends old sessions");
  const again = await signIn(env, ALICE);
  assert.equal((await api(env, again, "GET", "/api/me")).status, 200);
  await api(env, admin, "PATCH", "/api/admin/users/u-alice", { disabled: true });
  assert.equal((await api(env, again, "GET", "/api/me")).status, 401);
  who = ALICE;
  const start = await worker.fetch(req("/login"), env);
  const st = new URL(start.headers.get("location")).searchParams.get("state");
  const cb = await worker.fetch(req(`/auth/callback?code=x&state=${st}`, { cookie: "mail_oauth=" + cookiesOf(start).mail_oauth }), env);
  assert.equal(cb.status, 403);
  assert.equal((await api(env, admin, "PATCH", "/api/admin/users/u-admin", { disabled: true })).status, 400);
});

test("sign-in: a wrong state is refused, and a code the OAuth site has not seen yet is retried", async () => {
  const env = makeEnv();
  who = ALICE;
  const start = await worker.fetch(req("/login"), env);
  const oauth = cookiesOf(start).mail_oauth;
  assert.equal((await worker.fetch(req(`/auth/callback?code=x&state=wrong`, { cookie: "mail_oauth=" + oauth }), env)).status, 400);
  const st = new URL(start.headers.get("location")).searchParams.get("state");
  tokenFailures = 1;
  const wait = await worker.fetch(req(`/auth/callback?code=x&state=${st}`, { cookie: "mail_oauth=" + oauth }), env);
  assert.equal(wait.status, 200);
  assert.match(await wait.text(), /retry=1/);
  const ok = await worker.fetch(req(`/auth/callback?code=x&state=${st}&retry=1`, { cookie: "mail_oauth=" + oauth }), env);
  assert.equal(ok.status, 302);
  // return_to never leaves the site
  const evil = await worker.fetch(req("/login?return_to=//evil.test/x"), env);
  const evilCb = await worker.fetch(req(`/auth/callback?code=y&state=${new URL(evil.headers.get("location")).searchParams.get("state")}`, { cookie: "mail_oauth=" + cookiesOf(evil).mail_oauth }), env);
  assert.equal(evilCb.headers.get("location"), "/");
});

test("cross-site requests cannot change anything", async () => {
  const { env, alice, box } = await setup();
  await deliver(env, "alice@example.test", mail());
  const [m] = (await api(env, alice, "GET", `/api/messages?mailbox=${box}`)).body.messages;
  const evil = await api(env, alice, "PATCH", `/api/messages/${m.id}`, { folder: "trash" }, { origin: "https://evil.test" });
  assert.equal(evil.status, 403);
  const noHeaders = await worker.fetch(new Request(ORIGIN + `/api/messages/${m.id}`, { method: "DELETE", headers: { cookie: alice } }), env);
  assert.equal(noHeaders.status, 403);
  const logout = await worker.fetch(new Request(ORIGIN + "/logout", { method: "POST", headers: { cookie: alice, origin: "https://evil.test" } }), env);
  assert.equal(logout.status, 403);
  // "Origin: null" (a no-referrer page, a sandboxed frame) is decided by Sec-Fetch-Site
  const post = (path, method, headers) => worker.fetch(new Request(ORIGIN + path, { method, headers: { cookie: alice, origin: "null", ...headers } }), env);
  assert.equal((await post("/logout", "POST", { "sec-fetch-site": "cross-site" })).status, 403);
  assert.equal((await post("/logout", "POST", {})).status, 403);
  assert.equal((await post(`/api/messages/${m.id}`, "DELETE", { "sec-fetch-site": "same-site" })).status, 403);
  assert.equal((await post(`/api/messages/${m.id}`, "PATCH", { "sec-fetch-site": "cross-site", "x-requested-with": "fucf-mail" })).status, 403);
  const ok = await worker.fetch(new Request(ORIGIN + `/api/messages/${m.id}`, { method: "PATCH", body: JSON.stringify({ seen: true }),
    headers: { cookie: alice, origin: "null", "sec-fetch-site": "same-origin", "content-type": "application/json", "x-requested-with": "fucf-mail" } }), env);
  assert.equal(ok.status, 200, "the page's own fetch with Origin: null");
  const out = await post("/logout", "POST", { "sec-fetch-site": "same-origin", "content-type": "application/x-www-form-urlencoded" });
  assert.equal(out.status, 303, "the 退出 button's form post with Origin: null");
  assert.match(out.headers.get("set-cookie"), /mail_session=;/);
  // and the page asks for its origin to be sent to itself
  const page = await worker.fetch(req("/", { cookie: alice }), env);
  assert.equal(page.headers.get("referrer-policy"), "same-origin");
});

test("folders, flags, bulk, search, paging and the trash purge", async () => {
  const { env, alice, box } = await setup();
  for (let i = 0; i < 7; i++) await deliver(env, "alice@example.test", mail({ subject: "note " + i, body: i === 3 ? "the 发票 is attached" : "body " + i }));
  const all = (await api(env, alice, "GET", `/api/messages?mailbox=${box}&limit=3`)).body;
  assert.equal(all.messages.length, 3);
  const page2 = (await api(env, alice, "GET", `/api/messages?mailbox=${box}&limit=3&cursor=${all.cursor}`)).body;
  assert.equal(page2.messages.length, 3);
  assert.equal(new Set([...all.messages, ...page2.messages].map((m) => m.id)).size, 6);
  const found = (await api(env, alice, "GET", `/api/messages?mailbox=${box}&q=${encodeURIComponent("发票")}`)).body.messages;
  assert.deepEqual(found.map((m) => m.subject), ["note 3"]);
  assert.deepEqual((await api(env, alice, "GET", `/api/messages?mailbox=${box}&q=${encodeURIComponent("100%_")}`)).body.messages, []);
  const ids = all.messages.map((m) => m.id);
  assert.equal((await api(env, alice, "POST", "/api/messages/bulk", { ids, action: "trash" })).status, 200);
  assert.equal((await api(env, alice, "GET", `/api/messages?mailbox=${box}&folder=trash`)).body.messages.length, 3);
  await api(env, alice, "PATCH", `/api/messages/${page2.messages[0].id}`, { flagged: true, seen: true });
  const flagged = (await api(env, alice, "GET", `/api/messages?mailbox=${box}&folder=flagged`)).body.messages;
  assert.equal(flagged.length, 1);
  assert.equal(flagged[0].seen, true);
  assert.equal((await api(env, alice, "PATCH", `/api/messages/${ids[0]}`, { folder: "sent" })).status, 400);
  // the cron empties trash older than TRASH_DAYS
  env.MAIL_DB.db.prepare("UPDATE messages SET trashed_at = 1 WHERE folder = 'trash'").run();
  assert.equal(await purgeTrash(env), 3);
  assert.equal((await api(env, alice, "GET", `/api/messages?mailbox=${box}&folder=trash`)).body.messages.length, 0);
  await api(env, alice, "POST", "/api/messages/bulk", { ids: [page2.messages[1].id], action: "spam" });
  const emptied = await api(env, alice, "POST", "/api/messages/empty", { mailbox: box, folder: "spam" });
  assert.deepEqual(emptied.body, { ok: true, deleted: 1, remaining: 0 });
});

// ------------------------------------------------------------- HTML ----

test("the HTML view: sanitized, sandboxed, no remote images until asked, cid images, bound to the reader", async () => {
  const { env, alice, mallory, box } = await setup();
  const html = `<html><head><meta http-equiv="refresh" content="0;url=https://evil.test"><base href="https://evil.test/"></head><body>` +
    `<p onclick="steal()" style="color:red">Hi</p><script>alert(1)</script><img src="https://track.test/p.gif"><img src="cid:logo@x">` +
    `<a href="javascript:alert(1)">x</a><a href="jav&#x09;ascript:alert(1)">y</a><iframe src="https://evil.test"></iframe><form action="https://evil.test"><input name=p></form>` +
    `<svg><script>alert(2)</script></svg><img src=x onerror=alert(3)></body></html>`;
  const raw = `To: alice@example.test\r\nSubject: html\r\nContent-Type: multipart/related; boundary=r\r\n\r\n--r\r\nContent-Type: text/html; charset=utf-8\r\n\r\n${html}\r\n` +
    `--r\r\nContent-Type: image/gif\r\nContent-ID: <logo@x>\r\nContent-Transfer-Encoding: base64\r\n\r\nR0lGODlhAQABAAAAACw=\r\n--r--\r\n`;
  await deliver(env, "alice@example.test", raw);
  const [m] = (await api(env, alice, "GET", `/api/messages?mailbox=${box}`)).body.messages;
  const full = (await api(env, alice, "GET", `/api/messages/${m.id}`)).body;
  assert.ok(full.html_url);
  const view = await worker.fetch(req(full.html_url), env);
  const csp = view.headers.get("content-security-policy");
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /sandbox allow-same-origin allow-popups/);
  assert.doesNotMatch(csp, /allow-scripts/);
  assert.doesNotMatch(csp, /img-src[^;]* https: http:/);
  const body = await view.text();
  for (const bad of [/<script/i, /onclick/i, /onerror/i, /javascript:/i, /<iframe/i, /<form/i, /http-equiv/i, /<base href/i, / src="https:\/\/track/]) assert.doesNotMatch(body, bad);
  assert.match(body, /data-blocked-src="https:\/\/track\.test\/p\.gif"/);
  const cid = /src="(\/inline\/[^"]+)"/.exec(body);
  assert.ok(cid, "cid: image points at our inline URL");
  const img = await worker.fetch(req(cid[1].replace(/&amp;/g, "&")), env);
  assert.equal(img.status, 200);
  assert.equal(img.headers.get("content-type"), "image/gif");
  // with images
  const withImages = await worker.fetch(req(full.html_url_images), env);
  assert.match(withImages.headers.get("content-security-policy"), /img-src[^;]* https: http:/);
  assert.match(await withImages.text(), / src="https:\/\/track\.test\/p\.gif"/);
  // a broken or other user's token
  assert.equal((await worker.fetch(req(`/view/${m.id}?t=nope`), env)).status, 403);
  const other = (await api(env, mallory, "GET", "/api/me")).body;
  assert.equal(other.mailboxes.length, 0);
  // the app page carries a strict CSP with a nonce
  const app = await worker.fetch(req("/", { cookie: alice }), env);
  assert.match(app.headers.get("content-security-policy"), /script-src 'nonce-[^']+'/);
  assert.equal(app.headers.get("x-frame-options"), "DENY");
});

test("taking an element out never joins its two sides into a new one", () => {
  for (const src of [
    `<me<meta>ta http-equiv="refresh" content="0;url=https://example.test/">a`,
    `<scr<script>x</script>ipt>a</scr<script>x</script>ipt>`,
    `<<base>base href="https://example.test/">a`,
    `<if<if<iframe></iframe>rame></iframe>rame src="https://example.test/">a`,
    `a<meta http-equiv="refresh" content="0;url=https://example.test/"`,
    `<me<?x?>ta http-equiv="refresh">a`,
  ]) assert.doesNotMatch(sanitizeHtml(src, { images: true }), /<\/?(meta|script|base|iframe)/i, src);
  let deep = "<meta>";
  for (let i = 0; i < 40; i++) deep = "<me" + deep + "ta>";
  assert.doesNotMatch(sanitizeHtml(deep, { images: true }), /<meta/i);
  const plain = `<table><tr><td style="color:red">1 &lt; 2</td></tr></table><p>ok</p>`;
  assert.equal(sanitizeHtml(plain, { images: true }), plain);
});

test("sanitizeHtml on its own", () => {
  const out = sanitizeHtml(`<a HREF = " javascript:x">a</a><img SRC='//evil.test/x'><div style="x" ONMOUSEOVER="y" onfocus=z>t</div><img src="data:image/svg+xml,<svg onload=alert(1)>"><a href="&#106;ava&#x73;cript&colon;x">e</a><img/onerror=alert(1) src=y><p title='a>b' onclick=x>`, { images: false });
  assert.doesNotMatch(out, /javascript/i);
  assert.doesNotMatch(out, /on(mouseover|focus|error|click)/i);
  assert.doesNotMatch(out, /&#106;/);
  assert.doesNotMatch(out, /data:image\/svg/i);
  assert.match(out, /data-blocked-src="\/\/evil\.test\/x"/);
});

// ---------------------------------------------------- drafts / send ----

test("without a send_email binding, send answers 501 and drafts are kept", async () => {
  const { env, alice, box } = await setup();
  const bad = await api(env, alice, "POST", "/api/send", { mailbox: box, from: "someone@else.test", to: "x@y.test", subject: "s", text: "t" });
  assert.equal(bad.status, 400);
  assert.equal(bad.body.error, "bad_from");
  const send = await api(env, alice, "POST", "/api/send", { mailbox: box, from: "alice@example.test", to: "x@y.test", subject: "s", text: "t" });
  assert.equal(send.status, 501);
  assert.equal(send.body.error, "send_not_configured");
  const viaCatchAll = await api(env, alice, "POST", "/api/send", { mailbox: box, from: "anything@example.test", to: "x@y.test", text: "t" });
  assert.equal(viaCatchAll.status, 501, "a catch-all address may send as any name of its domain");
  const d = await api(env, alice, "POST", "/api/drafts", { mailbox: box, from: "alice@example.test", to: "x@y.test", subject: "draft 1", text: "hello" });
  assert.equal(d.status, 200);
  await api(env, alice, "PUT", `/api/drafts/${d.body.id}`, { mailbox: box, from: "alice@example.test", to: "x@y.test, z@y.test", subject: "draft 2", text: "hello again" });
  const drafts = (await api(env, alice, "GET", `/api/messages?mailbox=${box}&folder=drafts`)).body.messages;
  assert.deepEqual(drafts.map((m) => m.subject), ["draft 2"]);
  const full = (await api(env, alice, "GET", `/api/messages/${d.body.id}`)).body;
  assert.equal(full.text, "hello again");
  assert.equal(full.to.length, 2);
  assert.equal((await api(env, alice, "PATCH", `/api/messages/${d.body.id}`, { folder: "inbox" })).status, 400);
});

test("send: through the SEND_EMAIL binding, a copy in Sent, the draft gone", async () => {
  const sent = [];
  let fail = null;
  const SEND_EMAIL = { async send(m) { if (fail) throw new Error(fail); sent.push(m); } };
  const { env, alice, box } = await setup({ SEND_EMAIL });
  const d = await api(env, alice, "POST", "/api/drafts", { mailbox: box, from: "alice@example.test", to: "x@y.test", subject: "draft", text: "hi" });
  const r = await api(env, alice, "POST", "/api/send", {
    id: d.body.id, mailbox: box, from: "alice@example.test", to: "x@y.test", cc: "c@y.test", bcc: "b@y.test",
    subject: "你好 hello", text: "第一行\n第二行", in_reply_to: "orig@else.test",
  });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(sent.length, 1);
  const m = sent[0];
  assert.equal(m.from, "alice@example.test");
  assert.deepEqual(m.to, ["x@y.test", "c@y.test", "b@y.test"]);
  assert.match(m.raw, /^From: "Alice" <alice@example\.test>\r\n/);
  assert.match(m.raw, /\r\nCc: c@y\.test\r\n/);
  assert.doesNotMatch(m.raw, /Bcc|b@y\.test/, "Bcc stays off the message");
  assert.match(m.raw, /\r\nSubject: =\?UTF-8\?B\?[A-Za-z0-9+\/=]+\?=\r\n/);
  assert.match(m.raw, /\r\nIn-Reply-To: <orig@else\.test>\r\n/);
  assert.match(m.raw, new RegExp(`\\r\\nMessage-ID: <${r.body.message_id.replace(/[.]/g, "\\.")}>\\r\\n`));
  const parsed = parseMessage(enc(m.raw));
  assert.equal(parsed.subject, "你好 hello");
  assert.equal(parsed.text.replace(/\r\n/g, "\n").trim(), "第一行\n第二行");
  const sentBox = (await api(env, alice, "GET", `/api/messages?mailbox=${box}&folder=sent`)).body.messages;
  assert.deepEqual(sentBox.map((x) => x.subject), ["你好 hello"]);
  const drafts = (await api(env, alice, "GET", `/api/messages?mailbox=${box}&folder=drafts`)).body.messages;
  assert.equal(drafts.length, 0, "the draft that was sent is gone");
  fail = "x@y.test is not a verified destination address of this account";
  const no = await api(env, alice, "POST", "/api/send", { mailbox: box, from: "alice@example.test", to: "x@y.test", text: "t" });
  assert.equal(no.status, 502);
  assert.equal(no.body.error, "send_failed");
  assert.match(no.body.detail, /not a verified destination/);
});

// ------------------------------------------------------------- admin ----

test("admin: addresses are unique, normalized, and a mailbox with mail cannot be deleted", async () => {
  const { env, admin, box } = await setup();
  const clash = await api(env, admin, "POST", "/api/admin/mailboxes", { name: "Other", addresses: ["ALICE@Example.TEST"] });
  assert.equal(clash.status, 409);
  assert.equal((await api(env, admin, "POST", "/api/admin/mailboxes", { name: "X", addresses: ["not an address"] })).status, 400);
  assert.equal((await api(env, admin, "POST", "/api/admin/mailboxes", { name: "X", members: ["u-nobody"] })).status, 400);
  await deliver(env, "alice@example.test", mail());
  assert.equal((await api(env, admin, "DELETE", `/api/admin/mailboxes/${box}`, undefined, { "x-requested-with": "fucf-mail" })).status, 409);
  assert.equal(normalizeAddress(" Bob@Example.COM. "), "bob@example.com");
  assert.equal(normalizeAddress("*@example.com"), "*@example.com");
  assert.equal(normalizeAddress("a..b@example.com"), null);
  assert.equal(normalizeAddress("a@-x.com"), null);
});

test("own mailboxes: prefix and domain, quota, who reads them, and where mail goes", async () => {
  const { env, admin, alice, mallory, box } = await setup();
  const make = (who, prefix, domain = "example.test") => api(env, who, "POST", "/api/mailboxes", { prefix, domain });
  let me = (await api(env, alice, "GET", "/api/me")).body;
  assert.deepEqual(me.create, { quota: 3, used: 0, role: "普通用户", domains: ["example.test"] });
  const a = await make(alice, "Hello");
  assert.equal(a.status, 200, JSON.stringify(a.body));
  assert.equal(a.body.address, "hello@example.test");
  // its mail goes there now, not to the catch-all, and only Alice reads it
  await deliver(env, "hello@example.test", mail({ to: "hello@example.test", subject: "to hello" }));
  await deliver(env, "hello+news@example.test", mail({ to: "hello+news@example.test", subject: "tagged" }));
  assert.equal((await api(env, alice, "GET", `/api/messages?mailbox=${a.body.id}`)).body.messages.length, 2);
  assert.equal((await api(env, alice, "GET", `/api/messages?mailbox=${box}`)).body.messages.length, 0);
  assert.equal((await api(env, mallory, "GET", `/api/messages?mailbox=${a.body.id}`)).status, 404);
  me = (await api(env, alice, "GET", "/api/me")).body;
  const mine = me.mailboxes.find((b) => b.id === a.body.id);
  assert.equal(mine.mine, true);
  assert.equal(mine.owner, undefined, "people do not see owners' subs");
  assert.equal(me.create.used, 1);
  // what is refused
  for (const bad of ["", "-x", "x-", "a..b", "a+b", "a b", "*", "x".repeat(65), "ä"]) assert.equal((await make(alice, bad)).body.error, "bad_prefix", bad);
  assert.equal((await make(alice, "ok", "else.test")).body.error, "domain_not_allowed");
  assert.equal((await make(alice, "postmaster")).body.error, "address_reserved");
  assert.equal((await make(alice, "alice")).status, 409, "an address an administrator gave out");
  assert.equal((await make(mallory, "hello")).body.error, "address_in_use");
  // an address that took mail before (through the catch-all) is nobody's to take
  await deliver(env, "shop@example.test", mail({ to: "shop@example.test" }));
  await deliver(env, "Bank+Login@example.test", mail({ to: "Bank+Login@example.test" }));
  assert.equal((await make(mallory, "shop")).body.error, "address_used_before");
  assert.equal((await make(mallory, "bank")).body.error, "address_used_before");
  assert.equal((await make(mallory, "ba_k")).status, 200, "the LIKE pattern is escaped");
  // the quota
  assert.equal((await make(alice, "two")).status, 200);
  assert.equal((await make(alice, "three")).status, 200);
  const over = await make(alice, "four");
  assert.equal(over.status, 403);
  assert.equal(over.body.error, "quota_reached");
  // administrators: no limit, any prefix, and they see whose mailbox it is
  for (const p of ["postmaster", "shop", "x1", "x2", "x3", "x4"]) assert.equal((await make(admin, p)).status, 200, p);
  const adm = (await api(env, admin, "GET", "/api/me")).body;
  assert.equal(adm.create.quota, -1);
  assert.equal(adm.mailboxes.find((b) => b.id === a.body.id).owner, "u-alice");
  assert.equal(adm.mailboxes.find((b) => b.name === "shop@example.test").mine, true);
  // MAIL_DOMAINS, when set, is the list
  const env2 = makeEnv({ MAIL_DOMAINS: "example.test, Second.test" });
  const bob = await signIn(env2, ALICE);
  assert.deepEqual((await api(env2, bob, "GET", "/api/me")).body.create.domains, ["example.test", "second.test"]);
  assert.equal((await api(env2, bob, "POST", "/api/mailboxes", { prefix: "me", domain: "second.test" })).status, 200);
});

test("own mailboxes: roles, one person's quota, the domains and reserved prefixes", async () => {
  const { env, admin, alice, mallory } = await setup({ MAIL_DOMAINS: "example.test,other.test" });
  const make = (who, prefix, domain = "example.test") => api(env, who, "POST", "/api/mailboxes", { prefix, domain });
  const vip = await api(env, admin, "POST", "/api/admin/roles", { name: "VIP", quota: 1 });
  assert.equal(vip.status, 200);
  assert.equal((await api(env, admin, "POST", "/api/admin/roles", { name: "x", quota: 1001 })).body.error, "bad_quota");
  assert.equal((await api(env, admin, "POST", "/api/admin/roles", { name: "", quota: 1 })).body.error, "name_required");
  assert.equal((await api(env, admin, "PATCH", "/api/admin/users/u-mallory", { role: "nope" })).body.error, "no_such_role");
  assert.equal((await api(env, admin, "PATCH", "/api/admin/users/u-mallory", { role: vip.body.id })).status, 200);
  assert.equal((await make(mallory, "m1")).status, 200);
  assert.equal((await make(mallory, "m2")).body.error, "quota_reached");
  // one person's own quota wins over the role's, and -1 is no limit
  assert.equal((await api(env, admin, "PATCH", "/api/admin/users/u-mallory", { quota: "-1" })).status, 200);
  for (let i = 2; i < 6; i++) assert.equal((await make(mallory, "m" + i)).status, 200);
  assert.equal((await api(env, admin, "PATCH", "/api/admin/users/u-mallory", { quota: 2.5 })).body.error, "bad_quota");
  // back to the role, then the role goes: the default role again
  await api(env, admin, "PATCH", "/api/admin/users/u-mallory", { quota: null });
  assert.equal((await api(env, mallory, "GET", "/api/me")).body.create.quota, 1);
  assert.equal((await api(env, admin, "DELETE", `/api/admin/roles/${vip.body.id}`, undefined, { "x-requested-with": "fucf-mail" })).status, 200);
  const view = (await api(env, admin, "GET", "/api/admin")).body;
  const mu = view.users.find((u) => u.sub === "u-mallory");
  assert.deepEqual([mu.role, mu.quota, mu.owned], ["user", null, 5]);
  assert.deepEqual(view.roles.map((r) => [r.id, r.quota]), [["user", 3]]);
  assert.equal((await api(env, admin, "DELETE", "/api/admin/roles/user", undefined, { "x-requested-with": "fucf-mail" })).body.error, "cannot_delete_default_role");
  // the default role's quota, changed
  await api(env, admin, "PATCH", "/api/admin/roles/user", { quota: 0 });
  assert.equal((await make(alice, "a1")).body.error, "quota_reached");
  await api(env, admin, "PATCH", "/api/admin/roles/user", { quota: 3 });
  // which domains people may pick
  assert.deepEqual(view.settings.available_domains, ["example.test", "other.test"]);
  assert.equal(view.settings.user_domains_all, true);
  assert.equal((await api(env, admin, "PUT", "/api/admin/settings", { user_domains: ["evil.test"] })).body.error, "domain_not_taken");
  assert.equal((await api(env, admin, "PUT", "/api/admin/settings", { user_domains: ["other.test"], reserved: ["boss", "Ceo"] })).status, 200);
  assert.deepEqual((await api(env, alice, "GET", "/api/me")).body.create.domains, ["other.test"]);
  assert.equal((await make(alice, "a1")).body.error, "domain_not_allowed");
  assert.equal((await make(alice, "a1", "other.test")).status, 200);
  assert.equal((await make(alice, "ceo", "other.test")).body.error, "address_reserved");
  assert.equal((await make(alice, "postmaster", "other.test")).status, 200, "the reserved list was replaced");
  assert.equal((await make(admin, "boss", "example.test")).status, 200, "administrators may use any domain and prefix");
  assert.equal((await api(env, admin, "PUT", "/api/admin/settings", { reserved: ["bad prefix"] })).body.error, "bad_prefix");
  assert.equal((await api(env, admin, "PUT", "/api/admin/settings", { user_domains: null })).status, 200);
  assert.deepEqual((await api(env, alice, "GET", "/api/me")).body.create.domains, ["example.test", "other.test"]);
  // only administrators change any of it
  assert.equal((await api(env, alice, "PUT", "/api/admin/settings", { user_domains: null })).status, 403);
  assert.equal((await api(env, alice, "POST", "/api/admin/roles", { name: "me", quota: -1 })).status, 403);
  assert.equal((await api(env, alice, "PATCH", "/api/admin/users/u-alice", { quota: -1 })).status, 403);
});

test("settings: the default quota, and closing sign-ups to people who have not been here before", async () => {
  const { env, admin, alice } = await setup();
  let st = (await api(env, admin, "GET", "/api/admin")).body.settings;
  assert.deepEqual([st.allow_signup, st.default_quota], [true, 3]);
  assert.equal((await api(env, admin, "PUT", "/api/admin/settings", { default_quota: "x" })).body.error, "bad_quota");
  assert.equal((await api(env, admin, "PUT", "/api/admin/settings", { default_quota: 5, allow_signup: false })).status, 200);
  st = (await api(env, admin, "GET", "/api/admin")).body.settings;
  assert.deepEqual([st.allow_signup, st.default_quota], [false, 5]);
  assert.equal((await api(env, alice, "GET", "/api/me")).body.create.quota, 5);
  // someone new is turned away; people who were here, and administrators, still get in
  who = { sub: "u-new", email: "new@example.test", name: "New", role: "user" };
  const start = await worker.fetch(req("/login"), env);
  const state = new URL(start.headers.get("location")).searchParams.get("state");
  const cb = await worker.fetch(req(`/auth/callback?code=c1&state=${state}`, { cookie: "mail_oauth=" + cookiesOf(start).mail_oauth }), env);
  assert.equal(cb.status, 403);
  assert.match(await cb.text(), /不开放注册/);
  assert.equal(env.MAIL_DB.db.prepare("SELECT COUNT(*) AS n FROM users WHERE sub = 'u-new'").get().n, 0);
  await signIn(env, ALICE);
  await signIn(env, { sub: "u-boss2", email: "b2@example.test", name: "Boss 2", role: "admin" });
  assert.equal((await api(env, admin, "PUT", "/api/admin/settings", { allow_signup: true })).status, 200);
  await signIn(env, { sub: "u-new", email: "new@example.test", name: "New", role: "user" });
  assert.equal((await api(env, alice, "PUT", "/api/admin/settings", { allow_signup: true })).status, 403);
});

test("own mailboxes: deleting one takes its mail, and its address stays with its owner", async () => {
  const { env, admin, alice, mallory, box } = await setup();
  const a = (await api(env, alice, "POST", "/api/mailboxes", { prefix: "temp", domain: "example.test" })).body;
  for (let i = 0; i < 3; i++) await deliver(env, "temp@example.test", mail({ to: "temp@example.test", subject: "n" + i, headers: "X-N: " + i + "\r\n" }));
  const hdr = { "x-requested-with": "fucf-mail" };
  assert.equal((await api(env, mallory, "DELETE", `/api/mailboxes/${a.id}`, undefined, hdr)).status, 404);
  assert.equal((await api(env, admin, "DELETE", `/api/mailboxes/${a.id}`, undefined, hdr)).status, 404, "this route is for one's own");
  assert.equal((await api(env, alice, "DELETE", `/api/mailboxes/${box}`, undefined, hdr)).status, 404, "a mailbox an administrator made is not hers to delete");
  const kvBefore = env.MAIL_KV.store.size;
  assert.ok(kvBefore > 0);
  const del = await api(env, alice, "DELETE", `/api/mailboxes/${a.id}`, undefined, hdr);
  assert.deepEqual(del.body, { ok: true, deleted: 3, remaining: 0 });
  assert.equal(env.MAIL_DB.db.prepare("SELECT COUNT(*) AS n FROM messages WHERE mailbox_id = ?").get(a.id).n, 0);
  assert.equal(env.MAIL_DB.db.prepare("SELECT COUNT(*) AS n FROM owners").get().n, 0);
  assert.ok(env.MAIL_KV.store.size < kvBefore, "the raw messages went too");
  assert.equal((await api(env, alice, "GET", "/api/me")).body.create.used, 0);
  // nobody else gets temp@ now; she can have it back
  assert.equal((await api(env, mallory, "POST", "/api/mailboxes", { prefix: "temp", domain: "example.test" })).body.error, "address_in_use");
  assert.equal((await api(env, alice, "POST", "/api/mailboxes", { prefix: "temp", domain: "example.test" })).status, 200);
  // an administrator deleting an empty mailbox keeps its exact addresses from people too
  const b = (await api(env, admin, "POST", "/api/admin/mailboxes", { name: "Ops", addresses: ["ops@example.test"] })).body;
  assert.equal((await api(env, admin, "DELETE", `/api/admin/mailboxes/${b.id}`, undefined, hdr)).status, 200);
  assert.equal((await api(env, alice, "POST", "/api/mailboxes", { prefix: "ops", domain: "example.test" })).body.error, "address_in_use");
  assert.equal((await api(env, admin, "POST", "/api/mailboxes", { prefix: "ops", domain: "example.test" })).status, 200);
});

test("a version 3 database keeps its mailboxes and mail when the Worker is updated", async () => {
  const { env, alice, box } = await setup();
  await deliver(env, "alice@example.test", mail({ subject: "from before" }));
  // what a database made by the previous version looks like: no tables for own mailboxes
  env.MAIL_DB.db.exec("DROP TABLE owners; DROP TABLE roles; DROP TABLE user_limits; DROP TABLE retired; UPDATE settings SET value = '3' WHERE key = 'schema'");
  const me = (await api(env, alice, "GET", "/api/me")).body;
  assert.deepEqual(me.mailboxes.map((b) => [b.id, b.addresses]), [[box, ["*@example.test", "alice@example.test"]]]);
  assert.equal(me.mailboxes[0].mine, false);
  assert.equal(me.create.quota, 3);
  assert.equal((await api(env, alice, "GET", `/api/messages?mailbox=${box}`)).body.messages[0].subject, "from before");
  assert.equal(env.MAIL_DB.db.prepare("SELECT value FROM settings WHERE key = 'schema'").get().value, "4");
  // and running the new schema twice changes nothing
  env.MAIL_DB.db.exec("UPDATE settings SET value = '3' WHERE key = 'schema'");
  assert.equal((await api(env, alice, "GET", "/api/me")).status, 200);
  assert.equal(env.MAIL_DB.db.prepare("SELECT COUNT(*) AS n FROM roles").get().n, 1);
});

test("worker.js is built from src", () => {
  assert.equal(readFileSync(new URL("./worker.js", import.meta.url), "utf8"), build(), "run node workers/mail/build.mjs");
});

test("the built worker.js runs as one file", async () => {
  const built = await import("./worker.js?built");
  const env = makeEnv();
  const res = await built.default.fetch(req("/healthz"), env);
  assert.deepEqual(await res.json(), { ok: true });
  assert.ok(typeof built.receive === "function");
  void receive;
});

// ------------------------------------------------------- the page ----

// Just enough of a DOM to run the inbox script against the Worker itself.
function fakeDom() {
  class El {
    constructor(tag) {
      this.tagName = tag.toUpperCase();
      this.children = [];
      this.attrs = {};
      this.listeners = {};
      this.style = {};
      this.dataset = {};
      this.parent = null;
      this._text = "";
      this.className = "";
      const self = this;
      this.classList = {
        add: (c) => { if (!self.classList.contains(c)) self.className = (self.className + " " + c).trim(); },
        remove: (c) => { self.className = self.className.split(/\s+/).filter((x) => x && x !== c).join(" "); },
        contains: (c) => self.className.split(/\s+/).includes(c),
        toggle: (c, on) => { (on === undefined ? !self.classList.contains(c) : on) ? self.classList.add(c) : self.classList.remove(c); },
      };
    }
    setAttribute(k, v) { this.attrs[k] = String(v); if (k === "id") this.id = String(v); if (k.startsWith("data-")) this.dataset[k.slice(5)] = String(v); }
    getAttribute(k) { return this.attrs[k] ?? null; }
    addEventListener(t, f) { (this.listeners[t] ||= []).push(f); }
    dispatch(t, extra = {}) { for (const f of this.listeners[t] || []) f({ target: this, preventDefault() {}, stopPropagation() {}, key: extra.key, ...extra }); }
    click() { this.dispatch("click"); }
    _adopt(c) { if (typeof c === "string") { const t = new El("#text"); t._text = c; c = t; } if (c.parent) c.remove(); c.parent = this; return c; }
    append(...cs) { for (const c of cs) this.children.push(this._adopt(c)); }
    replaceChildren(...cs) { for (const c of this.children) c.parent = null; this.children = []; this.append(...cs); }
    replaceWith(n) { const p = this.parent; if (!p) return; const i = p.children.indexOf(this); n = p._adopt(n); p.children.splice(p.children.indexOf(this), 1, n); this.parent = null; void i; }
    remove() { if (this.parent) { this.parent.children = this.parent.children.filter((c) => c !== this); this.parent = null; } }
    set textContent(v) { this.children = []; this._text = String(v); }
    get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
    *walk() { for (const c of this.children) { yield c; yield* c.walk(); } }
    _match(sel) {
      if (sel.startsWith(".")) return this.classList.contains(sel.slice(1));
      if (sel.startsWith("#")) return this.id === sel.slice(1);
      return this.tagName === sel.toUpperCase();
    }
    querySelector(sel) { for (const e of this.walk()) if (e._match(sel)) return e; return null; }
    querySelectorAll(sel) { return [...this.walk()].filter((e) => e._match(sel)); }
    focus() {}
  }
  const body = new El("body");
  const document = {
    body,
    hidden: false,
    createElement: (t) => new El(t),
    createTextNode: (t) => { const e = new El("#text"); e._text = String(t); return e; },
    getElementById: (id) => body.querySelector("#" + id),
    querySelector: (s) => body.querySelector(s),
    querySelectorAll: (s) => body.querySelectorAll(s),
    addEventListener() {},
  };
  return { El, body, document };
}

/** Run the inbox script as `cookie`, against the Worker itself. */
async function runPage(env, cookie) {
  const page = await (await worker.fetch(req("/", { cookie }), env)).text();
  const user = JSON.parse(/data-user="([^"]*)"/.exec(page)[1].replace(/&quot;/g, '"').replace(/&amp;/g, "&"));
  const js = await (await worker.fetch(req("/app.js", { cookie }), env)).text();
  const { body, document } = fakeDom();
  const app = document.createElement("div");
  app.setAttribute("id", "app");
  app.dataset.user = JSON.stringify(user);
  body.append(app);
  const listeners = {};
  const window = { addEventListener: (t, f) => { listeners[t] = f; } };
  const location = { _hash: "", pathname: "/", href: "/", get hash() { return this._hash; }, set hash(v) { this._hash = v.startsWith("#") ? v : "#" + v; queueMicrotask(() => listeners.hashchange && listeners.hashchange()); } };
  const errors = [];
  const pageFetch = async (path, init = {}) => {
    const h = new Headers(init.headers || {});
    h.set("cookie", cookie);
    const res = await worker.fetch(new Request(ORIGIN + path, { method: init.method || "GET", headers: h, body: init.body }), env);
    if (res.status >= 500 && res.status !== 501) errors.push(path + " " + res.status);
    return res;
  };
  const settle = async () => { for (let i = 0; i < 3; i++) await new Promise((r) => setTimeout(r, 20)); };
  const run = new Function("document", "window", "location", "fetch", "setInterval", "setTimeout", "confirm", "Node", js);
  run(document, window, location, pageFetch, () => 0, (f, ms) => (ms > 100 ? 0 : setTimeout(f, ms)), () => true, {});
  await settle();
  const find = (pred, root = body) => [...root.walk()].find(pred);
  const button = (text, root = body) => find((e) => e.tagName === "BUTTON" && e.textContent === text, root);
  return { body, document, location, settle, errors, find, button };
}

test("the inbox page renders the mailbox, a message, compose and the admin page", async () => {
  const { env, admin, box } = await setup();
  await deliver(env, "alice@example.test", mail({ subject: "page test", body: "see https://example.org/x for more" }));
  const { body, document, location, settle, errors, button } = await runPage(env, admin);
  assert.deepEqual(errors, []);
  const rows = [...body.walk()].filter((e) => e.classList.contains("item"));
  assert.equal(rows.length, 1, "one message in the list");
  assert.match(rows[0].textContent, /page test/);
  rows[0].click();
  await settle();
  assert.equal(location.hash, `#/${box}/inbox/${rows[0].dataset.id}`);
  const reader = document.getElementById("reader");
  assert.match(reader.textContent, /page test/);
  assert.match(reader.textContent, /see https:\/\/example\.org\/x for more/);
  const link = [...reader.walk()].find((e) => e.tagName === "A" && e.attrs.href === "https://example.org/x");
  assert.ok(link, "links in plain text are clickable");
  assert.equal(link.attrs.rel, "noopener noreferrer nofollow");
  // the mailbox is listed with its name and addresses
  const side = body.querySelector(".side");
  assert.match(side.textContent, /Alice/);
  assert.match(side.textContent, /\*@example\.test/);
  // reply opens the compose sheet, with the sender filled in
  button("回复", reader).click();
  const sheet = body.querySelector(".sheet");
  assert.ok(sheet, "compose opened");
  const inputs = [...sheet.walk()].filter((e) => e.tagName === "INPUT");
  assert.equal(inputs[1].value, "sender@else.test");
  button("发送", sheet).click();
  await settle();
  assert.match(body.querySelector(".toast").textContent, /还没接上发信/);
  assert.equal(body.querySelector(".modal"), null, "the sheet closed after saving the draft");
  const drafts = (await api(env, admin, "GET", `/api/messages?mailbox=${box}&folder=drafts`)).body.messages;
  assert.equal(drafts.length, 1);
  assert.match(drafts[0].subject, /^Re: page test/);
  // the admin pages
  location.hash = "#/admin";
  await settle();
  assert.match(document.getElementById("admin").textContent, /新建邮箱/);
  location.hash = "#/admin/users";
  await settle();
  const users = document.getElementById("admin");
  assert.match(users.textContent, /角色和额度/);
  assert.match(users.textContent, /登录过的人/);
  assert.match(users.textContent, /Alice/);
  // a new role from the page
  const roleInputs = [...users.walk()].filter((e) => e.tagName === "INPUT" && e.classList.contains("nm"));
  roleInputs[roleInputs.length - 1].value = "VIP";
  button("加角色", users).click();
  await settle();
  assert.ok((await api(env, admin, "GET", "/api/admin")).body.roles.some((r) => r.name === "VIP" && r.quota === 10));
  location.hash = "#/admin/settings";
  await settle();
  assert.match(document.getElementById("admin").textContent, /能选的域名/);
  assert.match(document.getElementById("admin").textContent, /允许新用户注册/);
  const settingsRoot = document.getElementById("admin");
  const [signupBox] = [...settingsRoot.walk()].filter((e) => e.tagName === "INPUT" && e.attrs.type === "checkbox");
  const quotaBox = [...settingsRoot.walk()].find((e) => e.tagName === "INPUT" && e.attrs.type === "number");
  signupBox.checked = false;
  quotaBox.value = "7";
  button("保存", settingsRoot).click();
  await settle();
  const saved = (await api(env, admin, "GET", "/api/admin")).body.settings;
  assert.deepEqual([saved.allow_signup, saved.default_quota, saved.user_domains_all], [false, 7, true]);
  const reserved = [...document.getElementById("admin").walk()].find((e) => e.tagName === "TEXTAREA");
  assert.match(reserved.value, /postmaster/);
  assert.deepEqual(errors, []);
});

test("the page: someone makes, opens and deletes a mailbox of their own", async () => {
  const { env, mallory } = await setup();
  const { body, document, location, settle, errors, button, find } = await runPage(env, mallory);
  assert.match(body.textContent, /你还没有邮箱，自己建一个吧/);
  button("建一个邮箱地址").click();
  const sheet = body.querySelector(".sheet");
  assert.match(sheet.textContent, /还能建 3 个（一共 3 个）/);
  const prefix = find((e) => e.tagName === "INPUT", sheet);
  const domain = find((e) => e.tagName === "SELECT", sheet);
  assert.equal(domain.children[0].value, "example.test");
  prefix.value = "Mallory.Box";
  domain.value = "example.test";
  button("建好", sheet).click();
  await settle();
  assert.equal(body.querySelector(".modal"), null);
  const me = (await api(env, mallory, "GET", "/api/me")).body;
  assert.deepEqual(me.mailboxes.map((b) => b.addresses), [["mallory.box@example.test"]]);
  assert.equal(location.hash, `#/${me.mailboxes[0].id}/inbox`);
  const side = body.querySelector(".side");
  assert.match(side.textContent, /mallory\.box@example\.test/);
  assert.ok(find((e) => e.tagName === "BUTTON" && e.textContent === "+", side), "the + button is there");
  await deliver(env, "mallory.box@example.test", mail({ to: "mallory.box@example.test", subject: "for mallory" }));
  location.hash = location.hash + "";
  button("删除 mallory.box@example.test").click();
  await settle();
  assert.deepEqual((await api(env, mallory, "GET", "/api/me")).body.mailboxes, []);
  assert.deepEqual(errors, []);
  void document;
});
