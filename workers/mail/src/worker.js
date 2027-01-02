// fucf mail: a domain mailbox as one Worker.
//
// Mail for the zone's addresses comes in through fucf's Email Routing (a
// rule with the action "worker" pointing at this script, usually the
// catch-all "*"); the `email` handler parses it and stores it in D1 (the
// metadata and small bodies) and KV (large bodies, attachments and the raw
// message). The `fetch` handler is the inbox: a web page and a JSON API
// behind an OpenID Connect sign-in at the fleet's OAuth site
// (workers/auth, built in or deployed as a Worker; any OIDC provider with
// the code flow and PKCE works).
//
// Who sees what: an administrator (role "admin" at the OAuth site, or a
// `sub` listed in ADMIN_SUBS) makes mailboxes, gives each one or more
// addresses (a "*@domain" address is that domain's catch-all) and picks the
// people who may read it. People are known by their OAuth `sub`, never by
// an e-mail address they could have typed in themselves.
//
// Everyone can also make mailboxes of their own: an address with a prefix
// they choose at a domain the administrators open for it, as many as their
// quota allows. A quota comes from a role (the default role "user" allows 3)
// or is set for one person; administrators have no limit.
//
// Sending goes through the Worker's `send_email` binding (SEND_EMAIL); a
// copy of what was sent is kept in the mailbox's Sent folder.
//
// Bindings and variables (see README.md):
//   MAIL_DB        D1 database (required)
//   MAIL_KV        KV namespace (attachments, large bodies, raw messages)
//   ISSUER         the OAuth site, e.g. https://auth.example.com
//   CLIENT_ID      the client registered there; CLIENT_SECRET if it is confidential
//   SESSION_SECRET signs sign-in cookies (a long random string)
//   ADMIN_SUBS     optional, comma-separated `sub`s that are administrators here
//   MAIL_DOMAINS   optional, comma-separated domains whose mail is taken (others refused)
//   MAX_MESSAGE_MB optional, largest message taken (default 20)
//   TRASH_DAYS     optional, days before the trash is emptied by the cron (default 30)

import { LIMITS, parseMessage, htmlToText, snippetOf, bytesToBinary } from "./mime.js";
import { appPage, loginPage, APP_CSS, APP_JS } from "./ui.js";

const SCHEMA_VERSION = "4";
const SESSION_COOKIE = "mail_session";
const OAUTH_COOKIE = "mail_oauth";
const SESSION_TTL = 7 * 86400;
const OAUTH_TTL = 600;
const VIEW_TTL = 3600;
const D1_BODY_MAX = 256 * 1024; // bodies up to this many characters stay in D1
const D1_ATTACHMENT_MAX = 256 * 1024; // without KV, attachments up to this size go to D1
const PAGE_SIZE = 50;
const BULK_MAX = 200;
// the original message is kept for download only up to what a Worker response can carry
const RAW_MAX = 16 * 1024 * 1024;
const FOLDERS = ["inbox", "archive", "trash", "drafts", "sent", "spam"];
// mailboxes people make themselves
const DEFAULT_QUOTA = 3; // of the default role "user"
const MAX_QUOTA = 1000; // -1 is "no limit"
const DEFAULT_RESERVED = ["admin", "administrator", "root", "postmaster", "hostmaster", "webmaster", "abuse", "security",
  "noreply", "no-reply", "mailer-daemon", "support", "info", "billing", "sales", "contact", "hr", "legal", "privacy"];

// =================================================================== util ====

const enc = new TextEncoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: Object.assign({ "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff" }, headers),
  });
}

function err(status, code, extra) {
  return json(Object.assign({ error: code }, extra || {}), status);
}

function html(body, status = 200, headers = {}) {
  return new Response(body, {
    status,
    headers: Object.assign({
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
    }, headers),
  });
}

function now() {
  return Date.now();
}

function b64url(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return btoa(bytesToBinary(u8)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(s) {
  const b = atob(String(s).replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  const out = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out;
}

function utf8(s) {
  return enc.encode(s);
}

function fromUtf8(u8) {
  return new TextDecoder().decode(u8);
}

function randomToken(n = 24) {
  return b64url(crypto.getRandomValues(new Uint8Array(n)));
}

async function sha256Hex(data) {
  const d = await crypto.subtle.digest("SHA-256", typeof data === "string" ? utf8(data) : data);
  return Array.from(new Uint8Array(d), (b) => (b < 16 ? "0" : "") + b.toString(16)).join("");
}

function timingSafeEqual(a, b) {
  a = String(a);
  b = String(b);
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

function list(v) {
  return String(v || "").split(",").map((s) => s.trim()).filter(Boolean);
}

function parseCookies(request) {
  const out = {};
  const h = request.headers.get("cookie") || "";
  for (const part of h.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function cookie(name, value, maxAge, path = "/") {
  return `${name}=${value}; Path=${path}; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
}

function clampInt(v, lo, hi, dflt) {
  const n = parseInt(v, 10);
  return Number.isFinite(n) ? Math.max(lo, Math.min(hi, n)) : dflt;
}

// ============================================================ signing ====

async function hmacKey(env) {
  let secret = env.SESSION_SECRET;
  if (!secret || String(secret).length < 16) {
    // no secret set: one made here and kept in D1 (set SESSION_SECRET to not depend on it)
    secret = await setting(env, "session_secret");
    if (!secret) {
      secret = randomToken(32);
      await env.MAIL_DB.prepare("INSERT OR IGNORE INTO settings (key, value) VALUES ('session_secret', ?)").bind(secret).run();
      secret = (await setting(env, "session_secret")) || secret;
    }
  }
  return crypto.subtle.importKey("raw", utf8("fucf-mail\n" + secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

async function sign(env, payload) {
  const body = b64url(utf8(JSON.stringify(payload)));
  const sig = await crypto.subtle.sign("HMAC", await hmacKey(env), utf8(body));
  return body + "." + b64url(sig);
}

async function unsign(env, token) {
  if (!token || typeof token !== "string" || token.length > 4096) return null;
  const dot = token.indexOf(".");
  if (dot <= 0) return null;
  const body = token.slice(0, dot);
  let ok = false;
  try {
    ok = await crypto.subtle.verify("HMAC", await hmacKey(env), b64urlDecode(token.slice(dot + 1)), utf8(body));
  } catch (_) {
    return null;
  }
  if (!ok) return null;
  try {
    const p = JSON.parse(fromUtf8(b64urlDecode(body)));
    if (!p || typeof p !== "object" || !(p.x > now() / 1000)) return null;
    return p;
  } catch (_) {
    return null;
  }
}

// ============================================================= schema ====

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)`,
  `CREATE TABLE IF NOT EXISTS mailboxes (id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS addresses (address TEXT PRIMARY KEY, mailbox_id TEXT NOT NULL, created_at INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS addresses_mailbox ON addresses (mailbox_id)`,
  `CREATE TABLE IF NOT EXISTS members (mailbox_id TEXT NOT NULL, sub TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (mailbox_id, sub))`,
  `CREATE INDEX IF NOT EXISTS members_sub ON members (sub)`,
  `CREATE TABLE IF NOT EXISTS users (sub TEXT PRIMARY KEY, email TEXT, name TEXT, admin INTEGER NOT NULL DEFAULT 0,
     epoch INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, first_login INTEGER, last_login INTEGER)`,
  `CREATE TABLE IF NOT EXISTS messages (
     id TEXT PRIMARY KEY, mailbox_id TEXT NOT NULL, folder TEXT NOT NULL DEFAULT 'inbox',
     received_at INTEGER NOT NULL, envelope_from TEXT, envelope_to TEXT,
     from_addr TEXT, from_name TEXT, to_json TEXT, cc_json TEXT, reply_to_json TEXT,
     subject TEXT, sent_at INTEGER, message_id TEXT, in_reply_to TEXT, refs TEXT,
     snippet TEXT, size INTEGER NOT NULL DEFAULT 0, has_html INTEGER NOT NULL DEFAULT 0,
     attachment_count INTEGER NOT NULL DEFAULT 0, seen INTEGER NOT NULL DEFAULT 0,
     flagged INTEGER NOT NULL DEFAULT 0, search TEXT, warnings TEXT, storage TEXT,
     trashed_at INTEGER, updated_at INTEGER)`,
  `CREATE INDEX IF NOT EXISTS messages_list ON messages (mailbox_id, folder, received_at)`,
  `CREATE INDEX IF NOT EXISTS messages_trash ON messages (folder, trashed_at)`,
  `CREATE TABLE IF NOT EXISTS bodies (message_id TEXT NOT NULL, kind TEXT NOT NULL, content TEXT, PRIMARY KEY (message_id, kind))`,
  `CREATE TABLE IF NOT EXISTS attachments (message_id TEXT NOT NULL, idx INTEGER NOT NULL, filename TEXT, content_type TEXT,
     size INTEGER NOT NULL DEFAULT 0, content_id TEXT, inline INTEGER NOT NULL DEFAULT 0, kv_key TEXT, data BLOB,
     PRIMARY KEY (message_id, idx))`,
  // version 4: mailboxes people make themselves, roles and quotas. Only new tables, so a database
  // of version 3 keeps every mailbox and message as it is (ALTER TABLE would not be idempotent when
  // two nodes upgrade the same replicated database at once).
  `CREATE TABLE IF NOT EXISTS owners (mailbox_id TEXT PRIMARY KEY, sub TEXT NOT NULL, created_at INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS owners_sub ON owners (sub)`,
  `CREATE TABLE IF NOT EXISTS roles (id TEXT PRIMARY KEY, name TEXT NOT NULL, quota INTEGER NOT NULL, created_at INTEGER NOT NULL)`,
  `INSERT OR IGNORE INTO roles (id, name, quota, created_at) VALUES ('user', '普通用户', ${DEFAULT_QUOTA}, 0)`,
  `CREATE TABLE IF NOT EXISTS user_limits (sub TEXT PRIMARY KEY, role TEXT, quota INTEGER, updated_at INTEGER)`,
  `CREATE TABLE IF NOT EXISTS retired (address TEXT PRIMARY KEY, sub TEXT, retired_at INTEGER)`,
];

async function setting(env, key) {
  const row = await env.MAIL_DB.prepare("SELECT value FROM settings WHERE key = ?").bind(key).first();
  return row ? row.value : null;
}

async function ensureSchema(env) {
  if (!env.MAIL_DB) throw new Error("MAIL_DB (a D1 database) is not bound");
  try {
    if ((await setting(env, "schema")) === SCHEMA_VERSION) return;
  } catch (_) { /* no settings table yet */ }
  await env.MAIL_DB.exec(SCHEMA.map((s) => s.replace(/\s+/g, " ")).join(";\n"));
  await env.MAIL_DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('schema', ?)").bind(SCHEMA_VERSION).run();
}

// ========================================================= addresses ====

const LOCAL_RE = /^[a-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}$/;
const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;

/** A mailbox address as stored: "local@domain", "*@domain" (catch-all of a domain) or "*" (everything). */
export function normalizeAddress(a) {
  const s = String(a || "").trim().toLowerCase().replace(/\.$/, "");
  if (s === "*") return s;
  const at = s.lastIndexOf("@");
  if (at <= 0) return null;
  const local = s.slice(0, at), domain = s.slice(at + 1);
  if (!DOMAIN_RE.test(domain)) return null;
  if (local === "*") return "*@" + domain;
  if (!LOCAL_RE.test(local) || local.startsWith(".") || local.endsWith(".") || local.includes("..")) return null;
  return local + "@" + domain;
}

/** The stored addresses that could take mail for `recipient`, best first. */
function candidates(recipient) {
  const r = String(recipient || "").trim().toLowerCase().replace(/^<|>$/g, "");
  const at = r.lastIndexOf("@");
  if (at <= 0) return [];
  const local = r.slice(0, at), domain = r.slice(at + 1).replace(/\.$/, "");
  const out = [local + "@" + domain];
  const plus = local.indexOf("+");
  if (plus > 0) out.push(local.slice(0, plus) + "@" + domain);
  out.push("*@" + domain, "*");
  return out;
}

async function routeRecipient(env, recipient) {
  const c = candidates(recipient);
  if (!c.length) return null;
  const rows = (await env.MAIL_DB.prepare(`SELECT address, mailbox_id FROM addresses WHERE address IN (${c.map(() => "?").join(",")})`).bind(...c).all()).results || [];
  for (const cand of c) {
    const row = rows.find((r) => r.address === cand);
    if (row) return row;
  }
  return null;
}

function domainAllowed(env, recipient) {
  const domains = list(env.MAIL_DOMAINS).map((d) => d.toLowerCase());
  if (!domains.length) return true;
  const d = String(recipient).toLowerCase().split("@").pop().replace(/\.$/, "");
  return domains.includes(d);
}

// ============================================================ receive ====

function maxMessageBytes(env) {
  const mb = parseFloat(env.MAX_MESSAGE_MB);
  return Math.floor((Number.isFinite(mb) && mb > 0 ? Math.min(mb, 25) : 20) * 1024 * 1024);
}

/**
 * Store one incoming message for one recipient. Returns
 * { stored: id } | { duplicate: id } | { reject: "smtp reply" }.
 * Throws when storage fails, so that the sender is told to try again later.
 */
export async function receive(env, envelope, raw) {
  await ensureSchema(env);
  const recipient = String(envelope.to || "");
  if (!domainAllowed(env, recipient)) return { reject: "550 5.7.1 mail for that domain is not taken here" };
  const route = await routeRecipient(env, recipient);
  if (!route) return { reject: "550 5.1.1 no such mailbox here" };
  if (raw.length > maxMessageBytes(env)) return { reject: "552 5.3.4 message too big for this mailbox" };

  // the same bytes for the same mailbox are the same message (a retry, or two of its addresses)
  const digest = await sha256Hex(raw);
  const id = (await sha256Hex(route.mailbox_id + "\n" + digest)).slice(0, 32);
  if (await env.MAIL_DB.prepare("SELECT 1 AS x FROM messages WHERE id = ?").bind(id).first()) return { duplicate: id };

  let parsed;
  try {
    parsed = parseMessage(raw);
  } catch (e) {
    // keep it anyway (the raw message is still there to download) rather than have the sender retry forever
    console.error("mail parse", String((e && e.stack) || e));
    parsed = { subject: "", from: [], to: [], cc: [], replyTo: [], date: null, messageId: null, inReplyTo: null, references: [],
      text: "", html: "", attachments: [], warnings: new Set(["parse_failed"]) };
  }
  const text = parsed.text || (parsed.html ? htmlToText(parsed.html) : "");
  const from = parsed.from[0] || { name: "", address: String(envelope.from || "") };
  const storage = { text: null, html: null, raw: null };
  const statements = [];
  const kvPuts = [];
  const kv = env.MAIL_KV;

  for (const [kind, content] of [["text", text], ["html", parsed.html]]) {
    if (!content) continue;
    if (content.length <= D1_BODY_MAX || !kv) {
      let c = content;
      if (c.length > 900 * 1024) {
        c = c.slice(0, 900 * 1024); // D1 values stay under 1 MiB
        parsed.warnings.add(kind + "_truncated");
      }
      storage[kind] = "d1";
      statements.push(env.MAIL_DB.prepare("INSERT OR REPLACE INTO bodies (message_id, kind, content) VALUES (?, ?, ?)").bind(id, kind, c));
    } else {
      storage[kind] = "kv";
      kvPuts.push(["body/" + id + "/" + kind, content]);
    }
  }
  if (kv && raw.length <= RAW_MAX) {
    storage.raw = "kv";
    kvPuts.push(["raw/" + id, raw]);
  } else if (kv) parsed.warnings.add("raw_too_big");
  parsed.attachments.forEach((a, idx) => {
    let kvKey = null, data = null;
    if (kv) {
      kvKey = "att/" + id + "/" + idx;
      kvPuts.push([kvKey, a.bytes]);
    } else if (a.size <= D1_ATTACHMENT_MAX) data = a.bytes;
    else parsed.warnings.add("attachment_not_stored");
    statements.push(env.MAIL_DB.prepare(
      "INSERT OR REPLACE INTO attachments (message_id, idx, filename, content_type, size, content_id, inline, kv_key, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
    ).bind(id, idx, a.filename, a.contentType, a.size, a.contentId, a.inline ? 1 : 0, kvKey, data));
  });

  const addrs = (l) => JSON.stringify(l.slice(0, 50));
  const search = [parsed.subject, from.name, from.address, ...parsed.to.slice(0, 20).map((a) => a.name + " " + a.address),
    ...parsed.attachments.map((a) => a.filename), text.slice(0, 16 * 1024)].join("\n").toLowerCase();
  const receivedAt = now();
  statements.push(env.MAIL_DB.prepare(
    `INSERT OR IGNORE INTO messages (id, mailbox_id, folder, received_at, envelope_from, envelope_to, from_addr, from_name,
       to_json, cc_json, reply_to_json, subject, sent_at, message_id, in_reply_to, refs, snippet, size, has_html,
       attachment_count, seen, flagged, search, warnings, storage, updated_at)
     VALUES (?, ?, 'inbox', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?)`
  ).bind(
    id, route.mailbox_id, receivedAt, String(envelope.from || "").slice(0, 320), recipient.slice(0, 320),
    from.address.slice(0, 320), from.name.slice(0, 200), addrs(parsed.to), addrs(parsed.cc), addrs(parsed.replyTo),
    parsed.subject, parsed.date, parsed.messageId, parsed.inReplyTo, JSON.stringify(parsed.references),
    snippetOf(text), raw.length, parsed.html ? 1 : 0, parsed.attachments.length, search,
    JSON.stringify(Array.from(parsed.warnings).slice(0, 20)), JSON.stringify(storage), receivedAt
  ));

  // blobs first: the message shows up only once everything it points to is there
  for (const [key, value] of kvPuts) await kv.put(key, value);
  await env.MAIL_DB.batch(statements);
  return { stored: id };
}

async function handleEmail(message, env) {
  const raw = new Uint8Array(await new Response(message.raw).arrayBuffer());
  const out = await receive(env, { from: message.from, to: message.to }, raw);
  if (out.reject) message.setReject(out.reject);
  return out;
}

// ============================================================ sign-in ====

function issuer(env) {
  return String(env.ISSUER || "").replace(/\/+$/, "");
}

function oauthEndpoints(env) {
  const iss = issuer(env);
  return {
    authorize: env.AUTHORIZE_URL || iss + "/authorize",
    token: env.TOKEN_URL || iss + "/token",
    userinfo: env.USERINFO_URL || iss + "/userinfo",
  };
}

function safeReturnTo(v) {
  const s = String(v || "/");
  return s.startsWith("/") && !s.startsWith("//") && !s.startsWith("/\\") && !/[\r\n]/.test(s) && s.length < 500 ? s : "/";
}

async function startLogin(request, env, url) {
  if (!issuer(env) || !env.CLIENT_ID) return html(loginPage({ error: "not_configured" }), 503);
  const state = randomToken(18), verifier = randomToken(32), nonce = randomToken(16);
  const challenge = b64url(await crypto.subtle.digest("SHA-256", utf8(verifier)));
  const returnTo = safeReturnTo(url.searchParams.get("return_to"));
  const cookieVal = await sign(env, { st: state, v: verifier, n: nonce, r: returnTo, x: Math.floor(now() / 1000) + OAUTH_TTL });
  const a = new URL(oauthEndpoints(env).authorize);
  a.searchParams.set("response_type", "code");
  a.searchParams.set("client_id", env.CLIENT_ID);
  a.searchParams.set("redirect_uri", url.origin + "/auth/callback");
  a.searchParams.set("scope", "openid profile email");
  a.searchParams.set("state", state);
  a.searchParams.set("nonce", nonce);
  a.searchParams.set("code_challenge", challenge);
  a.searchParams.set("code_challenge_method", "S256");
  return new Response(null, { status: 302, headers: { location: a.toString(), "set-cookie": cookie(OAUTH_COOKIE, cookieVal, OAUTH_TTL, "/auth/"), "cache-control": "no-store" } });
}

async function finishLogin(request, env, url) {
  const sp = url.searchParams;
  const pending = await unsign(env, parseCookies(request)[OAUTH_COOKIE]);
  if (sp.get("error")) return html(loginPage({ error: "provider_error" }), 400);
  if (!pending || !sp.get("state") || !timingSafeEqual(pending.st, sp.get("state"))) return html(loginPage({ error: "state" }), 400);
  const code = sp.get("code") || "";
  if (!code || code.length > 2000) return html(loginPage({ error: "state" }), 400);
  const ep = oauthEndpoints(env);
  const form = new URLSearchParams();
  form.set("grant_type", "authorization_code");
  form.set("code", code);
  form.set("redirect_uri", url.origin + "/auth/callback");
  form.set("client_id", env.CLIENT_ID);
  form.set("code_verifier", pending.v);
  if (env.CLIENT_SECRET) form.set("client_secret", env.CLIENT_SECRET);
  let tok;
  try {
    const r = await fetch(ep.token, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" }, body: form.toString() });
    tok = await r.json().catch(() => ({}));
    if (!r.ok || !tok.access_token) {
      // the OAuth site may be a Worker of this fleet whose code has not reached this node yet: try again shortly
      const retry = clampInt(sp.get("retry"), 0, 9, 0);
      if (tok.error === "invalid_grant" && /invalid or expired code/i.test(tok.error_description || "") && retry < 5) {
        const again = new URL(url);
        again.searchParams.set("retry", String(retry + 1));
        return html(`<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="1;url=${escapeAttr(again.pathname + again.search)}"><title>…</title><p style="font:15px system-ui;padding:24px">正在登录…`);
      }
      return html(loginPage({ error: "token" }), 502);
    }
  } catch (_) {
    return html(loginPage({ error: "unreachable" }), 502);
  }
  let info;
  try {
    const r = await fetch(ep.userinfo, { headers: { authorization: "Bearer " + tok.access_token, accept: "application/json" } });
    info = await r.json();
    if (!r.ok || !info || !info.sub) throw new Error("userinfo");
  } catch (_) {
    return html(loginPage({ error: "userinfo" }), 502);
  }
  await ensureSchema(env);
  const sub = String(info.sub).slice(0, 200);
  const admin = info.role === "admin" || list(env.ADMIN_SUBS).includes(sub);
  // with sign-ups closed, only people who have signed in here before (and administrators) get in
  if (!admin && (await setting(env, "allow_signup")) === "0" && !(await env.MAIL_DB.prepare("SELECT 1 AS x FROM users WHERE sub = ?").bind(sub).first())) {
    return html(loginPage({ error: "signup_closed" }), 403);
  }
  const t = now();
  await env.MAIL_DB.prepare(
    `INSERT INTO users (sub, email, name, admin, epoch, disabled, first_login, last_login) VALUES (?, ?, ?, ?, 0, 0, ?, ?)
     ON CONFLICT(sub) DO UPDATE SET email = excluded.email, name = excluded.name, admin = excluded.admin, last_login = excluded.last_login`
  ).bind(sub, String(info.email || "").slice(0, 320), String(info.name || info.preferred_username || "").slice(0, 200), admin ? 1 : 0, t, t).run();
  const user = await env.MAIL_DB.prepare("SELECT epoch, disabled FROM users WHERE sub = ?").bind(sub).first();
  if (user && user.disabled) return html(loginPage({ error: "disabled" }), 403);
  const session = await sign(env, { s: sub, e: (user && user.epoch) || 0, x: Math.floor(t / 1000) + SESSION_TTL });
  const headers = new Headers({ location: safeReturnTo(pending.r), "cache-control": "no-store" });
  headers.append("set-cookie", cookie(SESSION_COOKIE, session, SESSION_TTL));
  headers.append("set-cookie", cookie(OAUTH_COOKIE, "", 0, "/auth/"));
  return new Response(null, { status: 302, headers });
}

/** The signed-in user for this request, or null. */
async function currentUser(request, env) {
  const s = await unsign(env, parseCookies(request)[SESSION_COOKIE]);
  if (!s || !s.s) return null;
  const u = await env.MAIL_DB.prepare("SELECT sub, email, name, admin, epoch, disabled FROM users WHERE sub = ?").bind(s.s).first();
  if (!u || u.disabled || (u.epoch || 0) !== (s.e || 0)) return null;
  return { sub: u.sub, email: u.email || "", name: u.name || "", admin: !!u.admin };
}

/** State-changing requests must come from our own page. */
function sameOrigin(request, url) {
  const origin = request.headers.get("origin");
  // "null" says nothing either way (a page whose referrer policy is no-referrer sends it even to its
  // own site): then Sec-Fetch-Site decides, or the header only our page's script sets
  if (origin && origin !== "null") return origin === url.origin;
  const site = request.headers.get("sec-fetch-site");
  if (site) return site === "same-origin";
  return request.headers.get("x-requested-with") === "fucf-mail";
}

// ======================================================== permissions ====

async function myMailboxes(env, user) {
  const sql = user.admin
    ? "SELECT m.id, m.name, o.sub AS owner FROM mailboxes m LEFT JOIN owners o ON o.mailbox_id = m.id ORDER BY m.name"
    : "SELECT m.id, m.name, o.sub AS owner FROM mailboxes m JOIN members x ON x.mailbox_id = m.id LEFT JOIN owners o ON o.mailbox_id = m.id WHERE x.sub = ? ORDER BY m.name";
  const st = env.MAIL_DB.prepare(sql);
  return ((await (user.admin ? st : st.bind(user.sub)).all()).results) || [];
}

async function canRead(env, user, mailboxId) {
  if (!mailboxId) return false;
  if (user.admin) return !!(await env.MAIL_DB.prepare("SELECT 1 AS x FROM mailboxes WHERE id = ?").bind(mailboxId).first());
  return !!(await env.MAIL_DB.prepare("SELECT 1 AS x FROM members WHERE mailbox_id = ? AND sub = ?").bind(mailboxId, user.sub).first());
}

// ------------------------------------------------- own mailboxes ----

/** Domains mail is taken for: MAIL_DOMAINS, or else the domains the mailboxes' addresses have. */
async function availableDomains(env) {
  const set = list(env.MAIL_DOMAINS).map((d) => d.toLowerCase().replace(/\.$/, ""));
  if (set.length) return set;
  const rows = (await env.MAIL_DB.prepare("SELECT DISTINCT substr(address, instr(address, '@') + 1) AS d FROM addresses WHERE address != '*'").all()).results || [];
  return rows.map((r) => r.d).filter((d) => DOMAIN_RE.test(d)).sort();
}

function jsonSetting(raw, dflt) {
  if (raw == null) return dflt;
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? v.map(String) : dflt;
  } catch (_) {
    return dflt;
  }
}

/** The domains people may pick for a mailbox of their own (all of them unless an administrator narrowed it). */
async function userDomains(env, available) {
  const avail = available || (await availableDomains(env));
  const chosen = jsonSetting(await setting(env, "user_domains"), null);
  return chosen ? avail.filter((d) => chosen.includes(d)) : avail;
}

async function reservedPrefixes(env) {
  return jsonSetting(await setting(env, "reserved"), DEFAULT_RESERVED);
}

/** How many mailboxes of their own `user` may have, and has. quota -1 is no limit. */
async function quotaOf(env, user) {
  const used = ((await env.MAIL_DB.prepare("SELECT COUNT(*) AS n FROM owners WHERE sub = ?").bind(user.sub).first()) || {}).n || 0;
  if (user.admin) return { quota: -1, used, role: "admin", role_name: "管理员", own_quota: null };
  const lim = await env.MAIL_DB.prepare("SELECT role, quota FROM user_limits WHERE sub = ?").bind(user.sub).first();
  let role = lim && lim.role ? await env.MAIL_DB.prepare("SELECT id, name, quota FROM roles WHERE id = ?").bind(lim.role).first() : null;
  if (!role) role = (await env.MAIL_DB.prepare("SELECT id, name, quota FROM roles WHERE id = 'user'").first()) || { id: "user", name: "普通用户", quota: DEFAULT_QUOTA };
  const own = lim && lim.quota != null ? lim.quota : null;
  return { quota: own != null ? own : role.quota, used, role: role.id, role_name: role.name, own_quota: own };
}

const PREFIX_RE = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/;

function likeEscape(s) {
  return s.replace(/[\\%_]/g, (c) => "\\" + c);
}

/** POST /api/mailboxes {prefix, domain}: a mailbox of one's own, with that one address. */
async function apiCreateOwn(env, user, request) {
  const b = await readJson(request).catch(() => null);
  if (!b || typeof b !== "object") return err(400, "bad_json");
  const prefix = String(b.prefix || "").trim().toLowerCase();
  const domain = String(b.domain || "").trim().toLowerCase().replace(/\.$/, "");
  if (!PREFIX_RE.test(prefix) || prefix.includes("..")) return err(400, "bad_prefix");
  const avail = await availableDomains(env);
  const domains = user.admin ? avail : await userDomains(env, avail);
  if (!domains.includes(domain)) return err(400, "domain_not_allowed");
  const q = await quotaOf(env, user);
  if (q.quota >= 0 && q.used >= q.quota) return err(403, "quota_reached", { quota: q.quota });
  const address = prefix + "@" + domain;
  if (!normalizeAddress(address)) return err(400, "bad_prefix");
  if (await env.MAIL_DB.prepare("SELECT 1 AS x FROM addresses WHERE address = ?").bind(address).first()) return err(409, "address_in_use");
  if (!user.admin) {
    if ((await reservedPrefixes(env)).includes(prefix)) return err(409, "address_reserved");
    // an address someone else gave up stays theirs, so nobody else gets mail meant for them
    const gone = await env.MAIL_DB.prepare("SELECT sub FROM retired WHERE address = ?").bind(address).first();
    if (gone && gone.sub !== user.sub) return err(409, "address_in_use");
    // mail to it has come in before (to a catch-all, say): it may be someone's sign-in address somewhere
    const seen = await env.MAIL_DB.prepare("SELECT 1 AS x FROM messages WHERE lower(envelope_to) = ? OR lower(envelope_to) LIKE ? ESCAPE '\\' LIMIT 1")
      .bind(address, likeEscape(prefix) + "+%@" + likeEscape(domain)).first();
    if (seen) return err(409, "address_used_before");
  }
  // the same address makes the same id, so two nodes making it at once end up with one mailbox
  const id = "mb" + (await sha256Hex("own\n" + address)).slice(0, 16);
  if (await env.MAIL_DB.prepare("SELECT 1 AS x FROM mailboxes WHERE id = ?").bind(id).first()) return err(409, "address_in_use");
  const t = now();
  await env.MAIL_DB.batch([
    env.MAIL_DB.prepare("INSERT INTO mailboxes (id, name, created_at) VALUES (?, ?, ?)").bind(id, address, t),
    env.MAIL_DB.prepare("INSERT INTO addresses (address, mailbox_id, created_at) VALUES (?, ?, ?)").bind(address, id, t),
    env.MAIL_DB.prepare("INSERT OR REPLACE INTO members (mailbox_id, sub, created_at) VALUES (?, ?, ?)").bind(id, user.sub, t),
    env.MAIL_DB.prepare("INSERT OR REPLACE INTO owners (mailbox_id, sub, created_at) VALUES (?, ?, ?)").bind(id, user.sub, t),
    env.MAIL_DB.prepare("DELETE FROM retired WHERE address = ?").bind(address),
  ]);
  return json({ ok: true, id, address });
}

/**
 * DELETE /api/mailboxes/:id: one's own mailbox with its mail. Deletes up to BULK_MAX messages a call
 * and says how many are left; the mailbox itself goes with the call that finds it empty.
 */
async function apiDeleteOwn(env, user, id) {
  const own = await env.MAIL_DB.prepare("SELECT sub FROM owners WHERE mailbox_id = ?").bind(id).first();
  if (!own || own.sub !== user.sub) return err(404, "no_such_mailbox");
  const rows = (await env.MAIL_DB.prepare("SELECT id FROM messages WHERE mailbox_id = ? LIMIT ?").bind(id, BULK_MAX).all()).results || [];
  await deleteMessages(env, rows.map((r) => r.id));
  const left = ((await env.MAIL_DB.prepare("SELECT COUNT(*) AS n FROM messages WHERE mailbox_id = ?").bind(id).first()) || {}).n || 0;
  if (left > 0) return json({ ok: true, deleted: rows.length, remaining: left });
  const addrs = ((await env.MAIL_DB.prepare("SELECT address FROM addresses WHERE mailbox_id = ?").bind(id).all()).results || []).map((r) => r.address);
  const t = now();
  await env.MAIL_DB.batch([
    ...dropMailbox(env, id),
    ...addrs.map((a) => env.MAIL_DB.prepare("INSERT OR REPLACE INTO retired (address, sub, retired_at) VALUES (?, ?, ?)").bind(a, user.sub, t)),
  ]);
  return json({ ok: true, deleted: rows.length, remaining: 0 });
}

function dropMailbox(env, id) {
  return [
    env.MAIL_DB.prepare("DELETE FROM addresses WHERE mailbox_id = ?").bind(id),
    env.MAIL_DB.prepare("DELETE FROM members WHERE mailbox_id = ?").bind(id),
    env.MAIL_DB.prepare("DELETE FROM owners WHERE mailbox_id = ?").bind(id),
    env.MAIL_DB.prepare("DELETE FROM mailboxes WHERE id = ?").bind(id),
  ];
}

async function messageFor(env, user, id) {
  if (!/^[a-z0-9_-]{8,64}$/i.test(id)) return null;
  const m = await env.MAIL_DB.prepare("SELECT * FROM messages WHERE id = ?").bind(id).first();
  if (!m || !(await canRead(env, user, m.mailbox_id))) return null;
  return m;
}

// ================================================================ API ====

function addrList(s) {
  try {
    const v = JSON.parse(s || "[]");
    return Array.isArray(v) ? v : [];
  } catch (_) {
    return [];
  }
}

function summary(m) {
  return {
    id: m.id, mailbox: m.mailbox_id, folder: m.folder, received_at: m.received_at, sent_at: m.sent_at,
    from: { name: m.from_name || "", address: m.from_addr || "" }, to: addrList(m.to_json).slice(0, 3),
    subject: m.subject || "", snippet: m.snippet || "", seen: !!m.seen, flagged: !!m.flagged,
    attachments: m.attachment_count || 0, has_html: !!m.has_html, size: m.size || 0,
  };
}

async function body(env, m, kind) {
  const storage = JSON.parse(m.storage || "{}");
  if (storage[kind] === "kv" && env.MAIL_KV) return (await env.MAIL_KV.get("body/" + m.id + "/" + kind)) || "";
  const row = await env.MAIL_DB.prepare("SELECT content FROM bodies WHERE message_id = ? AND kind = ?").bind(m.id, kind).first();
  return row ? row.content || "" : "";
}

async function apiMe(env, user) {
  const boxes = await myMailboxes(env, user);
  const join = user.admin ? "" : " JOIN members x ON x.mailbox_id = t.mailbox_id AND x.sub = ?";
  const bindMe = (st) => (user.admin ? st : st.bind(user.sub));
  const addrs = (await bindMe(env.MAIL_DB.prepare(`SELECT t.address, t.mailbox_id FROM addresses t${join} ORDER BY t.address`)).all()).results || [];
  const counts = (await bindMe(env.MAIL_DB.prepare(
    `SELECT t.mailbox_id, t.folder, COUNT(*) AS n, SUM(CASE WHEN t.seen = 0 THEN 1 ELSE 0 END) AS unread FROM messages t${join} GROUP BY t.mailbox_id, t.folder`
  )).all()).results || [];
  const out = boxes.map((b) => {
    const folders = {};
    for (const c of counts) if (c.mailbox_id === b.id) folders[c.folder] = { total: c.n || 0, unread: c.unread || 0 };
    const box = { id: b.id, name: b.name, addresses: addrs.filter((a) => a.mailbox_id === b.id).map((a) => a.address), folders, mine: !!b.owner && b.owner === user.sub };
    if (user.admin) box.owner = b.owner || null;
    return box;
  });
  const q = await quotaOf(env, user);
  const avail = await availableDomains(env);
  const create = { quota: q.quota, used: q.used, role: q.role_name, domains: user.admin ? avail : await userDomains(env, avail) };
  return json({ user, mailboxes: out, create, send_enabled: false, max_message_bytes: maxMessageBytes(env) });
}

async function apiList(env, user, url) {
  const sp = url.searchParams;
  const box = sp.get("mailbox") || "";
  if (!(await canRead(env, user, box))) return err(404, "no_such_mailbox");
  const folder = sp.get("folder") || "inbox";
  const where = ["mailbox_id = ?"];
  const args = [box];
  if (folder === "all") where.push("folder NOT IN ('trash', 'spam', 'drafts')");
  else if (folder === "flagged") where.push("flagged = 1 AND folder != 'trash'");
  else if (FOLDERS.includes(folder)) {
    where.push("folder = ?");
    args.push(folder);
  } else return err(400, "bad_folder");
  if (sp.get("unread") === "1") where.push("seen = 0");
  const q = (sp.get("q") || "").trim().toLowerCase().slice(0, 200);
  if (q) {
    for (const word of q.split(/\s+/).slice(0, 8)) {
      where.push("search LIKE ? ESCAPE '\\'");
      args.push("%" + word.replace(/[\\%_]/g, (c) => "\\" + c) + "%");
    }
  }
  const cursor = /^(\d{1,16})_([a-z0-9]{8,64})$/i.exec(sp.get("cursor") || "");
  if (cursor) {
    where.push("(received_at < ? OR (received_at = ? AND id < ?))");
    args.push(+cursor[1], +cursor[1], cursor[2]);
  }
  const limit = clampInt(sp.get("limit"), 1, 100, PAGE_SIZE);
  const rows = (await env.MAIL_DB.prepare(
    `SELECT id, mailbox_id, folder, received_at, sent_at, from_name, from_addr, to_json, subject, snippet, seen, flagged,
       attachment_count, has_html, size FROM messages WHERE ${where.join(" AND ")} ORDER BY received_at DESC, id DESC LIMIT ?`
  ).bind(...args, limit + 1).all()).results || [];
  const more = rows.length > limit;
  const page = rows.slice(0, limit);
  const last = page[page.length - 1];
  return json({ messages: page.map(summary), cursor: more && last ? last.received_at + "_" + last.id : null });
}

async function viewToken(env, kind, id, user, images) {
  return sign(env, { k: kind, m: id, s: user ? user.sub : "", i: images ? 1 : 0, x: Math.floor(now() / 1000) + VIEW_TTL });
}

async function apiMessage(env, user, id, url) {
  const m = await messageFor(env, user, id);
  if (!m) return err(404, "no_such_message");
  const atts = ((await env.MAIL_DB.prepare("SELECT idx, filename, content_type, size, content_id, inline FROM attachments WHERE message_id = ? ORDER BY idx").bind(id).all()).results || []);
  const out = summary(m);
  Object.assign(out, {
    envelope_from: m.envelope_from, envelope_to: m.envelope_to,
    to: addrList(m.to_json), cc: addrList(m.cc_json), reply_to: addrList(m.reply_to_json),
    message_id: m.message_id, in_reply_to: m.in_reply_to,
    text: await body(env, m, "text"),
    attachments: atts.map((a) => ({ index: a.idx, filename: a.filename, content_type: a.content_type, size: a.size, inline: !!a.inline, content_id: a.content_id })),
    raw_available: JSON.parse(m.storage || "{}").raw === "kv",
    warnings: addrList(m.warnings),
  });
  if (m.has_html) {
    const t = await viewToken(env, "view", id, user, false);
    const ti = await viewToken(env, "view", id, user, true);
    out.html_url = "/view/" + id + "?t=" + t;
    out.html_url_images = "/view/" + id + "?t=" + ti;
  }
  return json(out);
}

async function deleteMessages(env, ids) {
  if (!ids.length) return;
  const ph = ids.map(() => "?").join(",");
  const atts = (await env.MAIL_DB.prepare(`SELECT kv_key FROM attachments WHERE message_id IN (${ph}) AND kv_key IS NOT NULL`).bind(...ids).all()).results || [];
  const rows = (await env.MAIL_DB.prepare(`SELECT id, storage FROM messages WHERE id IN (${ph})`).bind(...ids).all()).results || [];
  await env.MAIL_DB.batch([
    env.MAIL_DB.prepare(`DELETE FROM messages WHERE id IN (${ph})`).bind(...ids),
    env.MAIL_DB.prepare(`DELETE FROM bodies WHERE message_id IN (${ph})`).bind(...ids),
    env.MAIL_DB.prepare(`DELETE FROM attachments WHERE message_id IN (${ph})`).bind(...ids),
  ]);
  if (env.MAIL_KV) {
    for (const a of atts) await env.MAIL_KV.delete(a.kv_key);
    for (const r of rows) {
      const s = JSON.parse(r.storage || "{}");
      if (s.raw === "kv") await env.MAIL_KV.delete("raw/" + r.id);
      if (s.text === "kv") await env.MAIL_KV.delete("body/" + r.id + "/text");
      if (s.html === "kv") await env.MAIL_KV.delete("body/" + r.id + "/html");
    }
  }
}

async function readJson(request, max = 256 * 1024) {
  const len = parseInt(request.headers.get("content-length") || "0", 10);
  if (len > max) throw new Error("too_big");
  const t = await request.text();
  if (t.length > max) throw new Error("too_big");
  return JSON.parse(t || "{}");
}

async function apiPatch(env, user, id, request) {
  const m = await messageFor(env, user, id);
  if (!m) return err(404, "no_such_message");
  const b = await readJson(request).catch(() => null);
  if (!b || typeof b !== "object") return err(400, "bad_json");
  const sets = [], args = [];
  if ("seen" in b) { sets.push("seen = ?"); args.push(b.seen ? 1 : 0); }
  if ("flagged" in b) { sets.push("flagged = ?"); args.push(b.flagged ? 1 : 0); }
  if ("folder" in b) {
    if (!FOLDERS.includes(b.folder) || b.folder === "drafts" || b.folder === "sent" || m.folder === "drafts") return err(400, "bad_folder");
    sets.push("folder = ?", "trashed_at = ?");
    args.push(b.folder, b.folder === "trash" ? now() : null);
  }
  if (!sets.length) return err(400, "nothing_to_change");
  sets.push("updated_at = ?");
  args.push(now());
  await env.MAIL_DB.prepare(`UPDATE messages SET ${sets.join(", ")} WHERE id = ?`).bind(...args, id).run();
  return json({ ok: true });
}

async function apiBulk(env, user, request) {
  const b = await readJson(request).catch(() => null);
  if (!b || !Array.isArray(b.ids) || !b.ids.length || b.ids.length > BULK_MAX) return err(400, "bad_ids");
  const ids = [];
  for (const id of b.ids) {
    const m = await messageFor(env, user, String(id));
    if (m) ids.push(m.id);
  }
  if (!ids.length) return err(404, "no_such_message");
  const ph = ids.map(() => "?").join(",");
  const t = now();
  const upd = (set, ...args) => env.MAIL_DB.prepare(`UPDATE messages SET ${set}, updated_at = ? WHERE id IN (${ph})`).bind(...args, t, ...ids).run();
  switch (b.action) {
    case "read": await upd("seen = 1"); break;
    case "unread": await upd("seen = 0"); break;
    case "flag": await upd("flagged = 1"); break;
    case "unflag": await upd("flagged = 0"); break;
    case "trash": await upd("folder = 'trash', trashed_at = ?", t); break;
    case "spam": await upd("folder = 'spam', trashed_at = NULL"); break;
    case "archive": await upd("folder = 'archive', trashed_at = NULL"); break;
    case "restore": await upd("folder = 'inbox', trashed_at = NULL"); break;
    case "delete": await deleteMessages(env, ids); break;
    default: return err(400, "bad_action");
  }
  return json({ ok: true, count: ids.length });
}

async function apiEmptyFolder(env, user, request) {
  const b = await readJson(request).catch(() => null);
  if (!b || !(await canRead(env, user, b.mailbox))) return err(404, "no_such_mailbox");
  if (b.folder !== "trash" && b.folder !== "spam") return err(400, "bad_folder");
  const rows = (await env.MAIL_DB.prepare("SELECT id FROM messages WHERE mailbox_id = ? AND folder = ? LIMIT ?").bind(b.mailbox, b.folder, BULK_MAX).all()).results || [];
  await deleteMessages(env, rows.map((r) => r.id));
  const left = await env.MAIL_DB.prepare("SELECT COUNT(*) AS n FROM messages WHERE mailbox_id = ? AND folder = ?").bind(b.mailbox, b.folder).first();
  return json({ ok: true, deleted: rows.length, remaining: (left && left.n) || 0 });
}

// file types a browser could run as a page; always downloaded as plain bytes
const SAFE_INLINE = ["image/png", "image/jpeg", "image/gif", "image/webp", "image/avif", "image/bmp", "application/pdf", "text/plain", "audio/mpeg", "audio/ogg", "video/mp4", "video/webm"];

function contentDisposition(kind, filename) {
  const ascii = filename.replace(/[^\x20-\x7e]/g, "_").replace(/["\\]/g, "_");
  return `${kind}; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(filename)}`;
}

async function attachmentResponse(env, m, idx, inline) {
  const a = await env.MAIL_DB.prepare("SELECT * FROM attachments WHERE message_id = ? AND idx = ?").bind(m.id, idx).first();
  if (!a) return err(404, "no_such_attachment");
  let bytes = null;
  if (a.kv_key && env.MAIL_KV) bytes = await env.MAIL_KV.get(a.kv_key, { type: "arrayBuffer" });
  else if (a.data) bytes = a.data;
  if (!bytes) return err(404, "attachment_not_stored");
  const ct = String(a.content_type || "application/octet-stream").toLowerCase();
  const showInline = inline && SAFE_INLINE.includes(ct);
  return new Response(bytes, {
    headers: {
      "content-type": showInline ? (ct === "text/plain" ? "text/plain; charset=utf-8" : ct) : "application/octet-stream",
      "content-disposition": contentDisposition(showInline ? "inline" : "attachment", a.filename || "attachment"),
      "x-content-type-options": "nosniff",
      "content-security-policy": "default-src 'none'; sandbox",
      "cache-control": "private, max-age=3600",
    },
  });
}

async function apiRaw(env, m) {
  if (!env.MAIL_KV || JSON.parse(m.storage || "{}").raw !== "kv") return err(404, "raw_not_stored");
  const bytes = await env.MAIL_KV.get("raw/" + m.id, { type: "arrayBuffer" });
  if (!bytes) return err(404, "raw_not_stored");
  const name = (m.subject || "message").replace(/[^\p{L}\p{N} ._-]+/gu, "_").slice(0, 80).trim() || "message";
  return new Response(bytes, {
    headers: { "content-type": "message/rfc822", "content-disposition": contentDisposition("attachment", name + ".eml"), "x-content-type-options": "nosniff", "cache-control": "private, no-store" },
  });
}

// ----------------------------------------------------------- sending ----

const ADDR_RE = /^[^\s@<>",;]{1,64}@[a-z0-9.-]{1,253}$/i;

// Sending goes through a `send_email` binding of this Worker, SEND_EMAIL by
// default (fucf: `PATCH /workers/scripts/<name>/settings` with
// {"send_email_bindings": {"SEND_EMAIL": {}}}). The From address has to be
// in a fucf zone with a DKIM key, which signs the mail; fucf hands it to
// the fleet's sending node. Without the binding, POST /api/send answers 501
// send_not_configured and the compose window keeps the mail as a draft.

/** An RFC 2047 encoded word when the text is not plain ASCII. */
function encodeWord(s) {
  if (/^[\x20-\x7e]*$/.test(s)) return s;
  const bytes = utf8(s);
  const words = [];
  for (let i = 0; i < bytes.length; ) {
    // whole UTF-8 characters, at most 39 bytes a word (a line stays under 78)
    let end = Math.min(i + 39, bytes.length);
    while (end < bytes.length && (bytes[end] & 0xc0) === 0x80) end--;
    words.push("=?UTF-8?B?" + btoa(bytesToBinary(bytes.subarray(i, end))) + "?=");
    i = end;
  }
  return words.join("\r\n ");
}

function mailboxHeader(name, address) {
  const n = String(name || "").replace(/[\r\n"\\]+/g, " ").trim();
  if (!n) return address;
  return (/^[\x20-\x7e]*$/.test(n) ? `"${n}"` : encodeWord(n)) + ` <${address}>`;
}

function base64Lines(bytes) {
  const b = btoa(bytesToBinary(bytes));
  const lines = [];
  for (let i = 0; i < b.length; i += 76) lines.push(b.slice(i, i + 76));
  return lines.join("\r\n");
}

/** The message as sent: headers, then the text as UTF-8 in base64. */
function buildMessage(d, fromName, messageId, date) {
  const head = [
    "From: " + mailboxHeader(fromName, d.from),
    d.to.length ? "To: " + d.to.join(", ") : null,
    d.cc.length ? "Cc: " + d.cc.join(", ") : null,
    "Subject: " + encodeWord(d.subject),
    "Date: " + date.toUTCString().replace("GMT", "+0000"),
    `Message-ID: <${messageId}>`,
    d.in_reply_to ? `In-Reply-To: <${d.in_reply_to}>` : null,
    d.in_reply_to ? `References: <${d.in_reply_to}>` : null,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
    "Content-Transfer-Encoding: base64",
  ].filter(Boolean);
  const text = d.text.replace(/\r?\n/g, "\r\n");
  return head.join("\r\n") + "\r\n\r\n" + base64Lines(utf8(text)) + "\r\n";
}

/** Send a checked draft (checkDraft): a copy goes to the mailbox's Sent folder. */
async function sendMessage(env, user, d, draftId) {
  const binding = env[env.SEND_BINDING || "SEND_EMAIL"];
  if (!binding || typeof binding.send !== "function") return { ok: false, status: 501, error: "send_not_configured" };
  const domain = d.from.slice(d.from.lastIndexOf("@") + 1);
  const messageId = randomToken(15).replace(/[^a-z0-9]/gi, "x") + "@" + domain;
  // the id of the mail answered, as stored (without the angle brackets)
  const replied = String(d.in_reply_to || "").trim().replace(/^<|>$/g, "");
  d.in_reply_to = /^[^<>\s]{1,500}$/.test(replied) ? replied : null;
  const raw = buildMessage(d, user.name || "", messageId, new Date());
  const rcpts = [...new Set(d.to.concat(d.cc, d.bcc).map((a) => a.toLowerCase()))];
  // fucf's binding takes the message object as it is; on Cloudflare it has to be an EmailMessage
  const Message = typeof EmailMessage === "function" ? EmailMessage : null;
  try {
    await binding.send(Message ? new Message(d.from, rcpts, raw) : { from: d.from, to: rcpts, raw });
  } catch (e) {
    return { ok: false, status: 502, error: "send_failed", detail: String((e && e.message) || e).slice(0, 300) };
  }
  const t = now();
  const id = "s" + randomToken(15).replace(/[^a-z0-9]/gi, "x");
  const toJson = JSON.stringify(d.to.map((a) => ({ name: "", address: a })));
  const ccJson = JSON.stringify(d.cc.map((a) => ({ name: "", address: a })));
  const storage = JSON.stringify({ text: "d1", html: null, raw: null, sent: { bcc: d.bcc, message_id: messageId } });
  const stmts = [
    env.MAIL_DB.prepare(
      `INSERT OR REPLACE INTO messages (id, mailbox_id, folder, received_at, sent_at, message_id, from_addr, from_name, to_json, cc_json, subject, in_reply_to,
         snippet, size, has_html, attachment_count, seen, flagged, search, warnings, storage, updated_at)
       VALUES (?, ?, 'sent', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 1, 0, ?, '[]', ?, ?)`
    ).bind(id, d.mailbox, t, t, messageId, d.from, user.name || "", toJson, ccJson, d.subject, d.in_reply_to, snippetOf(d.text), raw.length,
      (d.subject + "\n" + rcpts.join(" ") + "\n" + d.text.slice(0, 16384)).toLowerCase(), storage, t),
    env.MAIL_DB.prepare("INSERT OR REPLACE INTO bodies (message_id, kind, content) VALUES (?, 'text', ?)").bind(id, d.text),
  ];
  if (draftId) {
    stmts.push(env.MAIL_DB.prepare("DELETE FROM bodies WHERE message_id = ? AND message_id IN (SELECT id FROM messages WHERE id = ? AND mailbox_id = ? AND folder = 'drafts')").bind(draftId, draftId, d.mailbox));
    stmts.push(env.MAIL_DB.prepare("DELETE FROM messages WHERE id = ? AND mailbox_id = ? AND folder = 'drafts'").bind(draftId, d.mailbox));
  }
  // the mail went out: a failure to keep the copy is not a failure to send
  await env.MAIL_DB.batch(stmts).catch((e) => console.log("sent copy not stored: " + e));
  return { ok: true, id, message_id: messageId };
}

function draftFrom(b) {
  const arr = (v) => (Array.isArray(v) ? v : String(v || "").split(/[,;\s]+/)).map((s) => String(s).trim()).filter(Boolean);
  return {
    mailbox: String(b.mailbox || ""),
    from: String(b.from || "").trim().toLowerCase(),
    to: arr(b.to), cc: arr(b.cc), bcc: arr(b.bcc),
    subject: String(b.subject || "").replace(/[\r\n]+/g, " ").slice(0, 998),
    text: String(b.text || "").slice(0, 256 * 1024),
    in_reply_to: b.in_reply_to ? String(b.in_reply_to).slice(0, 500) : null,
  };
}

async function checkDraft(env, user, d, strict) {
  if (!(await canRead(env, user, d.mailbox))) return "no_such_mailbox";
  if (strict) {
    if (!d.to.length && !d.cc.length && !d.bcc.length) return "no_recipients";
    if (d.to.length + d.cc.length + d.bcc.length > 50) return "too_many_recipients";
    for (const a of d.to.concat(d.cc, d.bcc)) if (!ADDR_RE.test(a)) return "bad_recipient";
    const own = ((await env.MAIL_DB.prepare("SELECT address FROM addresses WHERE mailbox_id = ?").bind(d.mailbox).all()).results || []).map((r) => r.address);
    const at = d.from.lastIndexOf("@");
    const ok = own.includes(d.from) || own.includes("*@" + d.from.slice(at + 1)) || own.includes("*");
    if (!ADDR_RE.test(d.from) || !ok) return "bad_from";
  }
  return null;
}

async function apiSend(env, user, request) {
  const b = await readJson(request, 2 * 1024 * 1024).catch(() => null);
  if (!b) return err(400, "bad_json");
  const d = draftFrom(b);
  const problem = await checkDraft(env, user, d, true);
  if (problem) return err(400, problem);
  const out = await sendMessage(env, user, d, b.id ? String(b.id) : null);
  if (!out.ok) return err(out.status, out.error, out.detail ? { detail: out.detail } : null);
  return json({ ok: true, id: out.id, message_id: out.message_id });
}

async function apiSaveDraft(env, user, request, id) {
  const b = await readJson(request, 2 * 1024 * 1024).catch(() => null);
  if (!b) return err(400, "bad_json");
  const d = draftFrom(b);
  const problem = await checkDraft(env, user, d, false);
  if (problem) return err(400, problem);
  if (id) {
    const m = await messageFor(env, user, id);
    if (!m || m.folder !== "drafts") return err(404, "no_such_draft");
  } else id = "d" + randomToken(15).replace(/[^a-z0-9]/gi, "x");
  const t = now();
  const toJson = JSON.stringify(d.to.map((a) => ({ name: "", address: a })));
  const ccJson = JSON.stringify(d.cc.map((a) => ({ name: "", address: a })));
  const storage = JSON.stringify({ text: "d1", html: null, raw: null, draft: { bcc: d.bcc, in_reply_to: d.in_reply_to } });
  await env.MAIL_DB.batch([
    env.MAIL_DB.prepare(
      `INSERT OR REPLACE INTO messages (id, mailbox_id, folder, received_at, from_addr, from_name, to_json, cc_json, subject, in_reply_to,
         snippet, size, has_html, attachment_count, seen, flagged, search, warnings, storage, updated_at)
       VALUES (?, ?, 'drafts', ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 1, 0, ?, '[]', ?, ?)`
    ).bind(id, d.mailbox, t, d.from, user.name || "", toJson, ccJson, d.subject, d.in_reply_to, snippetOf(d.text), d.text.length,
      (d.subject + "\n" + d.to.join(" ") + "\n" + d.text.slice(0, 16384)).toLowerCase(), storage, t),
    env.MAIL_DB.prepare("INSERT OR REPLACE INTO bodies (message_id, kind, content) VALUES (?, 'text', ?)").bind(id, d.text),
  ]);
  return json({ ok: true, id });
}

// ------------------------------------------------------------- admin ----

async function apiAdmin(env) {
  const boxes = (await env.MAIL_DB.prepare("SELECT m.id, m.name, m.created_at, o.sub AS owner FROM mailboxes m LEFT JOIN owners o ON o.mailbox_id = m.id ORDER BY m.name").all()).results || [];
  const addrs = (await env.MAIL_DB.prepare("SELECT address, mailbox_id FROM addresses ORDER BY address").all()).results || [];
  const mem = (await env.MAIL_DB.prepare("SELECT mailbox_id, sub FROM members").all()).results || [];
  const users = (await env.MAIL_DB.prepare(
    `SELECT u.sub, u.email, u.name, u.admin, u.disabled, u.first_login, u.last_login, l.role, l.quota,
       (SELECT COUNT(*) FROM owners o WHERE o.sub = u.sub) AS owned
     FROM users u LEFT JOIN user_limits l ON l.sub = u.sub ORDER BY u.last_login DESC LIMIT 500`
  ).all()).results || [];
  const roles = (await env.MAIL_DB.prepare("SELECT id, name, quota, created_at FROM roles ORDER BY created_at, name").all()).results || [];
  const avail = await availableDomains(env);
  const chosen = jsonSetting(await setting(env, "user_domains"), null);
  return json({
    mailboxes: boxes.map((b) => ({ id: b.id, name: b.name, created_at: b.created_at, owner: b.owner || null, addresses: addrs.filter((a) => a.mailbox_id === b.id).map((a) => a.address), members: mem.filter((x) => x.mailbox_id === b.id).map((x) => x.sub) })),
    users: users.map((u) => ({ sub: u.sub, email: u.email, name: u.name, admin: !!u.admin, disabled: !!u.disabled, first_login: u.first_login, last_login: u.last_login,
      role: roles.some((r) => r.id === u.role) ? u.role : "user", quota: u.quota == null ? null : u.quota, owned: u.owned || 0 })),
    roles: roles.map((r) => ({ id: r.id, name: r.name, quota: r.quota, users: users.filter((u) => !u.admin && (roles.some((x) => x.id === u.role) ? u.role : "user") === r.id).length })),
    domains: list(env.MAIL_DOMAINS),
    settings: { allow_signup: (await setting(env, "allow_signup")) !== "0", default_quota: (roles.find((r) => r.id === "user") || { quota: DEFAULT_QUOTA }).quota, available_domains: avail, user_domains: chosen ? avail.filter((d) => chosen.includes(d)) : avail, user_domains_all: !chosen, reserved: await reservedPrefixes(env) },
  });
}

function quotaValue(v) {
  if (v === null || v === "") return null;
  const n = typeof v === "number" ? v : Number(String(v).trim());
  if (!Number.isInteger(n) || n < -1 || n > MAX_QUOTA) return undefined;
  return n;
}

async function saveSettings(env, b) {
  const stmts = [];
  if (b.user_domains !== undefined) {
    if (b.user_domains === null) stmts.push(env.MAIL_DB.prepare("DELETE FROM settings WHERE key = 'user_domains'"));
    else {
      if (!Array.isArray(b.user_domains) || b.user_domains.length > 100) return err(400, "bad_domains");
      const avail = await availableDomains(env);
      const ds = [];
      for (const d of b.user_domains) {
        const n = String(d).trim().toLowerCase().replace(/\.$/, "");
        if (!avail.includes(n)) return err(400, "domain_not_taken", { address: n });
        if (!ds.includes(n)) ds.push(n);
      }
      stmts.push(env.MAIL_DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('user_domains', ?)").bind(JSON.stringify(ds)));
    }
  }
  if (b.reserved !== undefined) {
    if (!Array.isArray(b.reserved) || b.reserved.length > 500) return err(400, "bad_reserved");
    const rs = [];
    for (const r of b.reserved) {
      const n = String(r).trim().toLowerCase();
      if (!n) continue;
      if (!/^[a-z0-9._-]{1,64}$/.test(n)) return err(400, "bad_prefix", { address: n.slice(0, 64) });
      if (!rs.includes(n)) rs.push(n);
    }
    stmts.push(env.MAIL_DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('reserved', ?)").bind(JSON.stringify(rs)));
  }
  if (b.allow_signup !== undefined) {
    stmts.push(env.MAIL_DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('allow_signup', ?)").bind(b.allow_signup ? "1" : "0"));
  }
  if (b.default_quota !== undefined) {
    const q = quotaValue(b.default_quota);
    if (q === undefined || q === null) return err(400, "bad_quota");
    stmts.push(env.MAIL_DB.prepare("UPDATE roles SET quota = ? WHERE id = 'user'").bind(q));
  }
  if (!stmts.length) return err(400, "nothing_to_change");
  await env.MAIL_DB.batch(stmts);
  return json({ ok: true });
}

async function saveRole(env, id, b, creating) {
  const name = b.name === undefined ? undefined : String(b.name || "").trim().slice(0, 50);
  if ((creating || name !== undefined) && !name) return err(400, "name_required");
  const quota = b.quota === undefined ? undefined : quotaValue(b.quota);
  if (b.quota !== undefined && (quota === undefined || quota === null)) return err(400, "bad_quota");
  if (creating && quota === undefined) return err(400, "bad_quota");
  if (creating) {
    await env.MAIL_DB.prepare("INSERT INTO roles (id, name, quota, created_at) VALUES (?, ?, ?, ?)").bind(id, name, quota, now()).run();
    return json({ ok: true, id });
  }
  const sets = [], args = [];
  if (name !== undefined) { sets.push("name = ?"); args.push(name); }
  if (quota !== undefined) { sets.push("quota = ?"); args.push(quota); }
  if (!sets.length) return err(400, "nothing_to_change");
  await env.MAIL_DB.prepare(`UPDATE roles SET ${sets.join(", ")} WHERE id = ?`).bind(...args, id).run();
  return json({ ok: true, id });
}

async function saveMailbox(env, id, b, creating) {
  const name = String(b.name || "").trim().slice(0, 100);
  if (creating && !name) return err(400, "name_required");
  const stmts = [];
  const t = now();
  if (creating) stmts.push(env.MAIL_DB.prepare("INSERT INTO mailboxes (id, name, created_at) VALUES (?, ?, ?)").bind(id, name, t));
  else if (name) stmts.push(env.MAIL_DB.prepare("UPDATE mailboxes SET name = ? WHERE id = ?").bind(name, id));
  if (b.addresses !== undefined) {
    if (!Array.isArray(b.addresses) || b.addresses.length > 100) return err(400, "bad_addresses");
    const addrs = [];
    for (const a of b.addresses) {
      const n = normalizeAddress(a);
      if (!n) return err(400, "bad_address", { address: String(a).slice(0, 100) });
      const domains = list(env.MAIL_DOMAINS).map((d) => d.toLowerCase());
      if (domains.length && n !== "*" && !domains.includes(n.split("@")[1])) return err(400, "domain_not_taken", { address: n });
      if (!addrs.includes(n)) addrs.push(n);
    }
    if (addrs.length) {
      const ph = addrs.map(() => "?").join(",");
      const taken = (await env.MAIL_DB.prepare(`SELECT address FROM addresses WHERE address IN (${ph}) AND mailbox_id != ?`).bind(...addrs, id).all()).results || [];
      if (taken.length) return err(409, "address_in_use", { address: taken[0].address });
    }
    stmts.push(env.MAIL_DB.prepare("DELETE FROM addresses WHERE mailbox_id = ?").bind(id));
    for (const a of addrs) stmts.push(env.MAIL_DB.prepare("INSERT INTO addresses (address, mailbox_id, created_at) VALUES (?, ?, ?)").bind(a, id, t));
  }
  if (b.members !== undefined) {
    if (!Array.isArray(b.members) || b.members.length > 200) return err(400, "bad_members");
    stmts.push(env.MAIL_DB.prepare("DELETE FROM members WHERE mailbox_id = ?").bind(id));
    for (const sub of new Set(b.members.map((s) => String(s).slice(0, 200)))) {
      if (!(await env.MAIL_DB.prepare("SELECT 1 AS x FROM users WHERE sub = ?").bind(sub).first())) return err(400, "unknown_user", { sub });
      stmts.push(env.MAIL_DB.prepare("INSERT INTO members (mailbox_id, sub, created_at) VALUES (?, ?, ?)").bind(id, sub, t));
    }
  }
  if (stmts.length) await env.MAIL_DB.batch(stmts);
  return json({ ok: true, id });
}

async function routeAdmin(env, user, request, url, parts) {
  if (!user.admin) return err(403, "admin_only");
  const method = request.method;
  if (parts.length === 0 && method === "GET") return apiAdmin(env);
  if (parts[0] === "mailboxes") {
    if (parts.length === 1 && method === "POST") {
      const b = await readJson(request).catch(() => null);
      if (!b) return err(400, "bad_json");
      return saveMailbox(env, "mb" + randomToken(9).replace(/[^a-z0-9]/gi, "x").toLowerCase(), b, true);
    }
    const id = parts[1] || "";
    if (!(await env.MAIL_DB.prepare("SELECT 1 AS x FROM mailboxes WHERE id = ?").bind(id).first())) return err(404, "no_such_mailbox");
    if (parts.length === 2 && method === "PATCH") {
      const b = await readJson(request).catch(() => null);
      if (!b) return err(400, "bad_json");
      return saveMailbox(env, id, b, false);
    }
    if (parts.length === 2 && method === "DELETE") {
      const n = await env.MAIL_DB.prepare("SELECT COUNT(*) AS n FROM messages WHERE mailbox_id = ?").bind(id).first();
      if (n && n.n > 0) return err(409, "mailbox_not_empty", { messages: n.n });
      // its exact addresses are kept from other people, as with a mailbox someone deletes themselves
      const own = await env.MAIL_DB.prepare("SELECT sub FROM owners WHERE mailbox_id = ?").bind(id).first();
      const addrs = ((await env.MAIL_DB.prepare("SELECT address FROM addresses WHERE mailbox_id = ? AND address NOT LIKE '*%'").bind(id).all()).results || []).map((r) => r.address);
      const t = now();
      await env.MAIL_DB.batch([
        ...dropMailbox(env, id),
        ...addrs.map((a) => env.MAIL_DB.prepare("INSERT OR REPLACE INTO retired (address, sub, retired_at) VALUES (?, ?, ?)").bind(a, own ? own.sub : null, t)),
      ]);
      return json({ ok: true });
    }
  }
  if (parts[0] === "users" && parts.length === 2 && method === "PATCH") {
    const b = await readJson(request).catch(() => null);
    if (!b) return err(400, "bad_json");
    const sub = decodeURIComponent(parts[1]);
    if (sub === user.sub && b.disabled) return err(400, "cannot_disable_yourself");
    const u = await env.MAIL_DB.prepare("SELECT sub FROM users WHERE sub = ?").bind(sub).first();
    if (!u) return err(404, "no_such_user");
    if ("role" in b || "quota" in b) {
      const cur = (await env.MAIL_DB.prepare("SELECT role, quota FROM user_limits WHERE sub = ?").bind(sub).first()) || { role: null, quota: null };
      let role = cur.role, quota = cur.quota;
      if ("role" in b) {
        role = b.role == null || b.role === "user" ? null : String(b.role);
        if (role && !(await env.MAIL_DB.prepare("SELECT 1 AS x FROM roles WHERE id = ?").bind(role).first())) return err(400, "no_such_role");
      }
      if ("quota" in b) {
        quota = quotaValue(b.quota);
        if (quota === undefined) return err(400, "bad_quota");
      }
      await env.MAIL_DB.prepare(
        "INSERT INTO user_limits (sub, role, quota, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(sub) DO UPDATE SET role = excluded.role, quota = excluded.quota, updated_at = excluded.updated_at"
      ).bind(sub, role, quota, now()).run();
    }
    if ("disabled" in b) await env.MAIL_DB.prepare("UPDATE users SET disabled = ?, epoch = epoch + 1 WHERE sub = ?").bind(b.disabled ? 1 : 0, sub).run();
    if (b.sign_out) await env.MAIL_DB.prepare("UPDATE users SET epoch = epoch + 1 WHERE sub = ?").bind(sub).run();
    return json({ ok: true });
  }
  if (parts[0] === "settings" && parts.length === 1 && method === "PUT") {
    const b = await readJson(request).catch(() => null);
    if (!b || typeof b !== "object") return err(400, "bad_json");
    return saveSettings(env, b);
  }
  if (parts[0] === "roles") {
    const b = method === "POST" || method === "PATCH" ? await readJson(request).catch(() => null) : {};
    if (!b || typeof b !== "object") return err(400, "bad_json");
    if (parts.length === 1 && method === "POST") return saveRole(env, "r" + randomToken(9).replace(/[^a-z0-9]/gi, "x").toLowerCase(), b, true);
    const id = parts[1] || "";
    if (!(await env.MAIL_DB.prepare("SELECT 1 AS x FROM roles WHERE id = ?").bind(id).first())) return err(404, "no_such_role");
    if (parts.length === 2 && method === "PATCH") return saveRole(env, id, b, false);
    if (parts.length === 2 && method === "DELETE") {
      if (id === "user") return err(400, "cannot_delete_default_role");
      await env.MAIL_DB.batch([
        env.MAIL_DB.prepare("UPDATE user_limits SET role = NULL WHERE role = ?").bind(id),
        env.MAIL_DB.prepare("DELETE FROM roles WHERE id = ?").bind(id),
      ]);
      return json({ ok: true });
    }
  }
  return err(404, "not_found");
}

// ------------------------------------------------------- HTML viewing ----

function escapeAttr(s) {
  return String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

/**
 * Make a mail's HTML fit to be shown in a sandboxed frame. The frame's CSP
 * (no scripts, images only from where we say) is what keeps it harmless;
 * this takes out what would still get in the way: active elements, event
 * attributes, `javascript:` links, tags that change the document's base or
 * policy, and (unless asked) remote images.
 */
export function sanitizeHtml(src, opts) {
  // Taking a piece out can join what stood on its two sides into a new tag:
  // go on until there is nothing left to take out.
  let h = String(src);
  for (let i = 0; i < 10; i++) {
    const next = withoutActive(h);
    if (next === h) return safeUrls(h, opts);
    h = next;
  }
  return "<pre>" + escapeAttr(h) + "</pre>";
}

/** One pass over the elements and attributes that do something. */
function withoutActive(h) {
  // whole elements, with their content
  h = h.replace(/<(script|noscript|template|iframe|frame|frameset|object|applet|title|xml)\b[\s\S]*?<\/\1\s*>/gi, "");
  // what is left of them, and elements that are dangerous or meaningless here
  h = h.replace(/<\/?(script|noscript|template|iframe|frame|frameset|object|embed|applet|base|meta|link|form|input|button|textarea|select|option|isindex|portal|xml|title|html|head|body|!doctype)\b[^>]*>/gi, "");
  h = h.replace(/<\?[\s\S]*?\?>/g, "");
  // event handlers ("onclick=", also after a "/" as in <img/onerror=...>), in every tag
  h = h.replace(/<[a-z][a-z0-9-]*(?:[^>"']|"[^"]*"|'[^']*')*>/gi, (tag) =>
    tag.replace(/([\s\/"'])on[a-z0-9_-]*\s*=\s*("[^"]*"|'[^']*'|[^\s>]*)/gi, "$1"));
  return h;
}

/** Dangerous URLs in attributes, `cid:` ones and, unless asked for, remote images. */
function safeUrls(h, opts) {
  h = h.replace(/\s(href|src|action|formaction|xlink:href|background|poster|srcset)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, (all, attr, val) => {
    const v = val.replace(/^["']|["']$/g, "");
    // what the browser would read: entities decoded, blanks and control characters gone
    const compact = v
      .replace(/&#x([0-9a-f]{1,6});?/gi, (_, x) => String.fromCodePoint(Math.min(parseInt(x, 16), 0x10ffff)))
      .replace(/&#(\d{1,7});?/g, (_, d) => String.fromCodePoint(Math.min(parseInt(d, 10), 0x10ffff)))
      .replace(/&(colon|tab|newline);/gi, (_, n) => ({ colon: ":", tab: "", newline: "" })[n.toLowerCase()])
      .replace(/[\s\x00-\x1f]+/g, "").toLowerCase();
    if (/^(javascript|vbscript|livescript|mocha|file|about|data):/.test(compact) && !/^data:image\/(png|gif|jpe?g|webp)[;,]/.test(compact)) return " " + attr + '="#"';
    const a = attr.toLowerCase();
    if (a !== "href" && /^cid:/i.test(v) && opts.cid) {
      const u = opts.cid(v.slice(4));
      return " " + attr + '="' + escapeAttr(u || "") + '"';
    }
    if (a !== "href" && !opts.images && /^(https?:)?\/\//i.test(v)) return " data-blocked-" + a + '="' + escapeAttr(v) + '"';
    return all;
  });
  return h;
}

async function viewHtml(env, request, url, id) {
  const tok = await unsign(env, url.searchParams.get("t"));
  if (!tok || tok.k !== "view" || tok.m !== id) return html("<!doctype html><title>expired</title>", 403);
  const user = tok.s ? await env.MAIL_DB.prepare("SELECT sub, admin, disabled FROM users WHERE sub = ?").bind(tok.s).first() : null;
  if (!user || user.disabled) return html("<!doctype html><title>expired</title>", 403);
  const m = await messageFor(env, { sub: user.sub, admin: !!user.admin }, id);
  if (!m) return html("<!doctype html><title>not found</title>", 404);
  const atts = (await env.MAIL_DB.prepare("SELECT idx, content_id FROM attachments WHERE message_id = ? AND content_id IS NOT NULL").bind(id).all()).results || [];
  const inlineTok = await viewToken(env, "inline", id, null, false);
  const cids = {};
  for (const a of atts) cids[String(a.content_id).toLowerCase()] = "/inline/" + id + "/" + a.idx + "?t=" + inlineTok;
  const images = !!tok.i;
  const safe = sanitizeHtml(await body(env, m, "html"), {
    images,
    cid: (c) => cids[decodeURIComponent(c).toLowerCase()] || cids[c.toLowerCase()] || "",
  });
  const doc = `<!doctype html><html><head><meta charset="utf-8"><meta name="referrer" content="no-referrer"><base target="_blank">` +
    `<meta name="viewport" content="width=device-width,initial-scale=1"><style>html,body{margin:0;padding:0}body{padding:12px;font:15px/1.5 -apple-system,system-ui,"PingFang SC","Microsoft YaHei",sans-serif;color:#111;background:#fff;overflow-wrap:anywhere}img{max-width:100%;height:auto}table{max-width:100%}pre{white-space:pre-wrap}</style></head><body>${safe}</body></html>`;
  const csp = [
    "default-src 'none'",
    `img-src data: ${url.origin}/inline/` + (images ? " https: http:" : ""),
    "style-src 'unsafe-inline'",
    "font-src data:" + (images ? " https:" : ""),
    "frame-ancestors 'self'",
    "base-uri 'none'",
    "form-action 'none'",
    "sandbox allow-same-origin allow-popups allow-popups-to-escape-sandbox",
  ].join("; ");
  return html(doc, 200, { "content-security-policy": csp, "x-frame-options": "SAMEORIGIN", "cache-control": "private, no-store" });
}

async function viewInline(env, url, id, idx) {
  const tok = await unsign(env, url.searchParams.get("t"));
  if (!tok || tok.k !== "inline" || tok.m !== id) return new Response("expired", { status: 403 });
  const m = await env.MAIL_DB.prepare("SELECT id FROM messages WHERE id = ?").bind(id).first();
  if (!m) return new Response("not found", { status: 404 });
  return attachmentResponse(env, m, idx, true);
}

// ============================================================== fetch ====

function securityHeaders(nonce, origin) {
  return {
    "content-security-policy": [
      "default-src 'self'",
      // plus the edge's own script, which fucf puts into pages to keep bot-check tickets fresh
      `script-src 'nonce-${nonce}' ${origin}/cdn-cgi/challenge-platform/fcf.js`,
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:",
      "frame-src 'self'",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "base-uri 'none'",
      "form-action 'self'",
      "object-src 'none'",
    ].join("; "),
    "x-frame-options": "DENY",
    // the app's own requests carry its origin; other sites get nothing, as with no-referrer
    "referrer-policy": "same-origin",
  };
}

export async function handleFetch(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;
  if (path === "/healthz") return json({ ok: true });
  if (path === "/app.css") return new Response(APP_CSS, { headers: { "content-type": "text/css; charset=utf-8", "cache-control": "public, max-age=300" } });
  if (!env.MAIL_DB) return html(loginPage({ error: "not_configured" }), 503);
  await ensureSchema(env);

  if (path === "/login" && method === "GET") return startLogin(request, env, url);
  if (path === "/auth/callback" && method === "GET") return finishLogin(request, env, url);
  if (path === "/logout" && method === "POST") {
    if (!sameOrigin(request, url)) return err(403, "cross_origin");
    const headers = new Headers({ location: "/", "cache-control": "no-store" });
    headers.append("set-cookie", cookie(SESSION_COOKIE, "", 0));
    return new Response(null, { status: 303, headers });
  }
  let m;
  if ((m = /^\/view\/([A-Za-z0-9_-]{8,64})$/.exec(path)) && method === "GET") return viewHtml(env, request, url, m[1]);
  if ((m = /^\/inline\/([A-Za-z0-9_-]{8,64})\/(\d{1,4})$/.exec(path)) && method === "GET") return viewInline(env, url, m[1], +m[2]);

  const user = await currentUser(request, env);
  if (path === "/" || path === "/index.html" || path.startsWith("/m/") || path === "/admin") {
    if (method !== "GET") return err(405, "method_not_allowed");
    if (!user) return html(loginPage({ returnTo: path }), 200, { "x-frame-options": "DENY" });
    const nonce = randomToken(12);
    return html(appPage({ nonce, user }), 200, securityHeaders(nonce, url.origin));
  }
  if (path === "/app.js") return new Response(APP_JS, { headers: { "content-type": "text/javascript; charset=utf-8", "cache-control": "no-cache" } });

  if (!path.startsWith("/api/")) return html("<!doctype html><title>404</title><p>Not found</p>", 404);
  if (!user) return err(401, "sign_in_required");
  if (method !== "GET" && method !== "HEAD" && !sameOrigin(request, url)) return err(403, "cross_origin");
  const parts = path.slice(5).split("/").filter(Boolean);

  try {
    if (parts[0] === "me" && method === "GET") return apiMe(env, user);
    if (parts[0] === "messages") {
      if (parts.length === 1 && method === "GET") return apiList(env, user, url);
      if (parts[1] === "bulk" && method === "POST") return apiBulk(env, user, request);
      if (parts[1] === "empty" && method === "POST") return apiEmptyFolder(env, user, request);
      const id = parts[1] || "";
      if (parts.length === 2 && method === "GET") return apiMessage(env, user, id, url);
      if (parts.length === 2 && method === "PATCH") return apiPatch(env, user, id, request);
      if (parts.length === 2 && method === "DELETE") {
        const msg = await messageFor(env, user, id);
        if (!msg) return err(404, "no_such_message");
        await deleteMessages(env, [id]);
        return json({ ok: true });
      }
      if (parts.length === 3 && parts[2] === "raw" && method === "GET") {
        const msg = await messageFor(env, user, id);
        return msg ? apiRaw(env, msg) : err(404, "no_such_message");
      }
      if (parts.length === 4 && parts[2] === "attachments" && /^\d{1,4}$/.test(parts[3]) && method === "GET") {
        const msg = await messageFor(env, user, id);
        return msg ? attachmentResponse(env, msg, +parts[3], url.searchParams.get("inline") === "1") : err(404, "no_such_message");
      }
    }
    if (parts[0] === "mailboxes" && parts.length === 1 && method === "POST") return apiCreateOwn(env, user, request);
    if (parts[0] === "mailboxes" && parts.length === 2 && method === "DELETE") return apiDeleteOwn(env, user, parts[1]);
    if (parts[0] === "send" && parts.length === 1 && method === "POST") return apiSend(env, user, request);
    if (parts[0] === "drafts" && method === "POST" && parts.length === 1) return apiSaveDraft(env, user, request, null);
    if (parts[0] === "drafts" && method === "PUT" && parts.length === 2) return apiSaveDraft(env, user, request, parts[1]);
    if (parts[0] === "admin") return routeAdmin(env, user, request, url, parts.slice(1));
  } catch (e) {
    console.error("mail api", String((e && e.stack) || e));
    return err(500, "internal_error");
  }
  return err(404, "not_found");
}

// ========================================================== scheduled ====

export async function purgeTrash(env) {
  await ensureSchema(env);
  const days = clampInt(env.TRASH_DAYS, 1, 3650, 30);
  const before = now() - days * 86400 * 1000;
  const rows = (await env.MAIL_DB.prepare("SELECT id FROM messages WHERE folder IN ('trash', 'spam') AND trashed_at IS NOT NULL AND trashed_at < ? LIMIT ?").bind(before, BULK_MAX).all()).results || [];
  await deleteMessages(env, rows.map((r) => r.id));
  return rows.length;
}

export default {
  async fetch(request, env) {
    try {
      return await handleFetch(request, env);
    } catch (e) {
      console.error("mail", String((e && e.stack) || e));
      return err(500, "internal_error");
    }
  },
  async email(message, env) {
    await handleEmail(message, env);
  },
  async scheduled(controller, env) {
    await purgeTrash(env);
  },
};
