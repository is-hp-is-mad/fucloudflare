// fucf webhook: a call with a key becomes a notification mail.
//
// Two things live here and nothing else:
//
//   POST /send   the call API. The caller proves itself with a key
//                (`Authorization: Bearer whk_...`, or the header
//                `X-Webhook-Key`); the mail goes to the recipients set in
//                the management page, never to an address the caller names
//                (a key may be allowed to pick among its configured
//                recipients, nothing more).
//   /admin       the management page and its JSON API, meant to sit behind
//                a fucf Access application for the path /admin. The Worker
//                does not take the path's word for it: every /admin request
//                has to carry the session token Access hands the Worker
//                (`Cf-Access-Jwt-Assertion`, which the edge strips from what
//                a visitor sends), and its signature, host, time and, when
//                set, application and address are checked here again.
//
// Keys are random (256 bits), shown once and stored as their SHA-256; each
// has its own hourly limit, counted on the D1 primary in one statement, so a
// leaked key cannot spend the sending node's allowance. A call without a
// valid key changes nothing in storage.
//
// Bindings and variables (see README.md):
//   HOOK_DB       D1 database (required)
//   SEND_EMAIL    send_email binding (another name: the variable SEND_BINDING)
//   FROM          the sender's address, in a zone of the fleet with a DKIM key
//   ACCESS_JWKS   the fleet's Access public keys, the JSON of
//                 https://<any proxied host>/cdn-cgi/access/certs (required
//                 for /admin: a Worker's fetch does not reach that address)
//   ACCESS_AUD    optional, the id of the Access application of /admin
//   ADMIN_EMAILS  optional, comma-separated: only these signed-in addresses
//
// build.mjs puts ADMIN_HTML, ADMIN_CSS and ADMIN_JS (src/admin.html,
// src/admin.css, src/admin.js) in front of this file and wraps the whole in
// one function, `__webhook`, whose text is this Worker as it was uploaded.

const MAX_REQUEST = 64 * 1024; // bytes of a call's body
const MAX_TITLE = 200; // characters of a subject
const MAX_TEXT = 32 * 1024; // characters of a mail's text
const MAX_RECIPIENTS = 10;
const MAX_KEYS = 100;
const LOG_KEEP = 300;
const LOG_SHOWN = 60;
const HOUR = 3600 * 1000;
const DEFAULT_PER_HOUR = 30;
const MAX_PER_HOUR = 1000;
const DEFAULT_TOTAL_PER_HOUR = 100;
const MAX_TOTAL_PER_HOUR = 5000;
const SCHEMA = "1";
const KEY_RE = /^whk_([a-z0-9]{10})_([A-Za-z0-9_-]{43})$/;
const ADDR_RE = /^[^\s@<>",;:\\()\[\]]{1,64}@[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i;
// what a wrong key's hash is compared with, so that a key that is not there costs the same as one that is
const NO_HASH = "0".repeat(64);

const enc = new TextEncoder();
const dec = new TextDecoder();

// =================================================================== util ====

const PLAIN = { "cache-control": "no-store", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer" };

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: Object.assign({ "content-type": "application/json; charset=utf-8" }, PLAIN, headers) });
}

function fail(status, error, extra, headers) {
  return json(Object.assign({ ok: false, error }, extra || {}), status, headers || {});
}

function toBase64(bytes) {
  if (typeof bytes.toBase64 === "function") return bytes.toBase64();
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x2000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x2000));
  return btoa(s);
}

function b64url(bytes) {
  return toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromB64url(s) {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) return null;
  let bin;
  try {
    bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  } catch (e) {
    return null;
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256Hex(s) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)));
  let out = "";
  for (let i = 0; i < d.length; i++) out += d[i].toString(16).padStart(2, "0");
  return out;
}

/**
 * The SHA-256 of this Worker's own text as the runtime holds it. It is the
 * id `node workers/webhook/build.mjs --id` prints only when the uploaded
 * file is that build to the character: a script typed or pasted into an
 * upload is checked against the repository this way.
 */
async function buildId() {
  return typeof __webhook === "function" ? sha256Hex(Function.prototype.toString.call(__webhook)) : "";
}

function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

/** Compares all of both strings, however early they differ. */
export function safeEqual(a, b) {
  a = String(a);
  b = String(b);
  let diff = a.length ^ b.length;
  for (let i = 0; i < b.length; i++) diff |= a.charCodeAt(i % (a.length || 1)) ^ b.charCodeAt(i);
  return diff === 0;
}

/** One line of text for a header or a table: no control characters, no line ends. */
function oneLine(v, max) {
  const s = String(v == null ? "" : v).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, " ").replace(/\s+/g, " ").trim();
  return cut(s, max);
}

/** At most `max` UTF-16 units, never ending in half a character. */
function cut(s, max) {
  if (s.length <= max) return s;
  let end = max;
  const c = s.charCodeAt(end - 1);
  if (c >= 0xd800 && c <= 0xdbff) end--;
  return s.slice(0, end);
}

/** The text of a mail: line ends as \n, no other control characters. */
function cleanText(v) {
  const s = String(v == null ? "" : v).replace(/\r\n?/g, "\n").replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "");
  return cut(s, MAX_TEXT);
}

/** A failure's reason for the log: no addresses, no node addresses. */
export function redact(v) {
  return oneLine(v, 400)
    .replace(/([^\s@<>"',;:()]{1,2})[^\s@<>"',;:()]*@([a-z0-9.-]+)/gi, "$1***@$2")
    .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, "[ip]")
    .replace(/(^|[^0-9a-z:])(?:[0-9a-f]{0,4}:){3,7}[0-9a-f]{0,4}/gi, "$1[ip]")
    .slice(0, 240);
}

function address(v) {
  const a = String(v == null ? "" : v).trim().toLowerCase();
  return a.length <= 254 && ADDR_RE.test(a) && !a.includes("..") ? a : null;
}

function wholeNumber(v, min, max, otherwise) {
  const n = typeof v === "string" && /^\d{1,9}$/.test(v.trim()) ? Number(v.trim()) : v;
  return Number.isInteger(n) && n >= min && n <= max ? n : otherwise;
}

// ================================================================ storage ====

const TABLES = [
  "CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL)",
  `CREATE TABLE IF NOT EXISTS keys (
     id TEXT PRIMARY KEY, name TEXT NOT NULL, hash TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
     per_hour INTEGER NOT NULL, recipients TEXT, caller_may_choose INTEGER NOT NULL DEFAULT 0,
     created_at INTEGER NOT NULL, created_by TEXT NOT NULL DEFAULT '', last_used_at INTEGER, uses INTEGER NOT NULL DEFAULT 0,
     win INTEGER NOT NULL DEFAULT 0, win_count INTEGER NOT NULL DEFAULT 0, win_limited INTEGER NOT NULL DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS log (
     id INTEGER PRIMARY KEY, at INTEGER NOT NULL, key_id TEXT, key_name TEXT NOT NULL, result TEXT NOT NULL,
     subject TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '', recipients INTEGER NOT NULL DEFAULT 0)`,
  "CREATE INDEX IF NOT EXISTS log_at ON log (at)",
];

/** The tables, made by the first /admin request (a call never makes them). */
async function ensureSchema(db) {
  try {
    const v = await db.prepare("SELECT v FROM settings WHERE k = 'schema'").first("v");
    if (v === SCHEMA) return;
  } catch (e) {
    // no tables yet
  }
  await db.batch(TABLES.map((sql) => db.prepare(sql)).concat([db.prepare("INSERT OR REPLACE INTO settings (k, v) VALUES ('schema', ?)").bind(SCHEMA)]));
}

function config(raw) {
  let c = {};
  try {
    c = JSON.parse(raw || "{}") || {};
  } catch (e) {
    c = {};
  }
  const recipients = [];
  for (const a of Array.isArray(c.recipients) ? c.recipients : []) {
    const ok = address(a);
    if (ok && !recipients.includes(ok) && recipients.length < MAX_RECIPIENTS) recipients.push(ok);
  }
  return {
    recipients,
    sender_name: oneLine(c.sender_name, 60).replace(/["\\<>]/g, ""),
    subject_prefix: oneLine(c.subject_prefix, 30),
    total_per_hour: wholeNumber(c.total_per_hour, 1, MAX_TOTAL_PER_HOUR, DEFAULT_TOTAL_PER_HOUR),
  };
}

async function loadConfig(db) {
  return config(await db.prepare("SELECT v FROM settings WHERE k = 'config'").first("v"));
}

/** The recipients a key's mail goes to: the configured ones, or those of them the key is limited to. */
function recipientsOf(cfg, key) {
  let own = null;
  try {
    own = key.recipients ? JSON.parse(key.recipients) : null;
  } catch (e) {
    own = null;
  }
  if (!Array.isArray(own)) return cfg.recipients.slice();
  return cfg.recipients.filter((a) => own.includes(a));
}

function senderAddress(env) {
  return address(env.FROM);
}

function sendBinding(env) {
  const b = env[env.SEND_BINDING || "SEND_EMAIL"];
  return b && typeof b.send === "function" ? b : null;
}

async function logCall(env, e) {
  const db = env.HOOK_DB;
  try {
    await db.batch([
      db.prepare("INSERT INTO log (at, key_id, key_name, result, subject, detail, ip, recipients) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(e.at, e.key_id || null, oneLine(e.key_name, 60), e.result, oneLine(e.subject, 80), e.detail ? redact(e.detail) : "", oneLine(e.ip, 64), e.recipients || 0),
      db.prepare("DELETE FROM log WHERE id <= (SELECT max(id) FROM log) - ?").bind(LOG_KEEP),
    ]);
  } catch (err) {
    console.log("webhook: the call was not logged: " + err);
  }
}

// ================================================================ sending ====

/** An RFC 2047 encoded word when the text is not plain ASCII. */
function encodeWord(s) {
  if (/^[\x20-\x7e]*$/.test(s)) return s;
  const bytes = enc.encode(s);
  const words = [];
  for (let i = 0; i < bytes.length; ) {
    // whole UTF-8 characters, at most 39 bytes a word (a line stays under 78)
    let end = Math.min(i + 39, bytes.length);
    while (end < bytes.length && (bytes[end] & 0xc0) === 0x80) end--;
    words.push("=?UTF-8?B?" + toBase64(bytes.subarray(i, end)) + "?=");
    i = end;
  }
  return words.join("\r\n ");
}

function mailboxHeader(name, addr) {
  const n = oneLine(name, 60).replace(/["\\<>]/g, "");
  if (!n) return addr;
  return (/^[\x20-\x7e]*$/.test(n) ? `"${n}"` : encodeWord(n)) + ` <${addr}>`;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

/** Text as base64 lines of 76 characters, CRLF line ends inside. */
function base64Lines(text) {
  const b = toBase64(enc.encode(text.replace(/\r\n?|\n/g, "\r\n")));
  const lines = [];
  for (let i = 0; i < b.length; i += 76) lines.push(b.slice(i, i + 76));
  return lines.join("\r\n");
}

/** The HTML part: the caller's text as paragraphs, the footer under a rule; no images, no outside resources. */
function htmlOf(text, footer) {
  const paras = text
    .replace(/\r\n?/g, "\n")
    .split(/\n{2,}/)
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => `<p style="margin:0 0 12px">${escapeHtml(p).replace(/\n/g, "<br>")}</p>`)
    .join("\n");
  const foot = footer ? `\n<hr style="border:0;border-top:1px solid #ddd;margin:20px 0 12px">\n<p style="margin:0;color:#666;font-size:12px">${escapeHtml(footer).replace(/\n/g, "<br>")}</p>` : "";
  return `<!doctype html>\n<html lang="zh-CN"><head><meta charset="utf-8"></head>\n<body style="font-family:sans-serif;font-size:14px;line-height:1.6;color:#222">\n${paras}${foot}\n</body></html>\n`;
}

/**
 * The message as sent: multipart/alternative, the same words as plain text
 * and as simple HTML, as ordinary mail is (a bare text/plain mail of a line
 * or two from a new domain is what spam filters see most from scripts).
 * Everything a caller wrote is either one encoded line (the subject) or
 * inside a base64 part, so nothing of it can start a header, end the
 * message or close a part.
 */
export function buildMessage(m) {
  const boundary = "=_hook_" + (m.boundary || m.messageId.replace(/[^A-Za-z0-9]/g, "").slice(0, 24));
  const text = m.text.replace(/\s+$/, "");
  const footer = m.footer ? String(m.footer).split(/\r\n?|\n/).map((l) => oneLine(l, 300)).filter(Boolean).join("\n") : "";
  const plain = text + "\n" + (footer ? "\n-- \n" + footer + "\n" : "");
  const head = [
    "From: " + mailboxHeader(m.fromName, m.from),
    "To: " + m.to.join(",\r\n "),
    "Subject: " + encodeWord(oneLine(m.subject, MAX_TITLE + 40)),
    "Date: " + m.date.toUTCString().replace("GMT", "+0000"),
    `Message-ID: <${m.messageId}>`,
    "MIME-Version: 1.0",
    `Content-Type: multipart/alternative;\r\n boundary="${boundary}"`,
    "Auto-Submitted: auto-generated",
  ];
  const part = (type, body) => `--${boundary}\r\nContent-Type: ${type}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n${base64Lines(body)}\r\n`;
  return head.join("\r\n") + "\r\n\r\n" + part("text/plain", plain) + part("text/html", htmlOf(text, footer)) + `--${boundary}--\r\n`;
}

/** "2026-12-20 16:40 UTC" */
function utcStamp(d) {
  return d.toISOString().slice(0, 16).replace("T", " ") + " UTC";
}

async function sendMail(env, cfg, to, subject, text, footer) {
  const binding = sendBinding(env);
  const from = senderAddress(env);
  if (!binding || !from) return { ok: false, error: "not_configured", detail: !from ? "the variable FROM is not an address" : "no send_email binding" };
  const messageId = b64url(randomBytes(15)).replace(/[^a-z0-9]/gi, "x") + "@" + from.slice(from.lastIndexOf("@") + 1);
  const raw = buildMessage({ from, fromName: cfg.sender_name, to, subject, text, footer, messageId, date: new Date() });
  // fucf's binding takes the message object as it is; on Cloudflare it has to be an EmailMessage
  const Message = typeof EmailMessage === "function" ? EmailMessage : null;
  try {
    await binding.send(Message ? new Message(from, to, raw) : { from, to, raw });
  } catch (e) {
    return { ok: false, error: "send_failed", detail: String((e && e.message) || e) };
  }
  return { ok: true, messageId };
}

// =============================================================== call API ====

function presentedKey(request) {
  const m = /^Bearer[ \t]+(\S+)[ \t]*$/i.exec(request.headers.get("authorization") || "");
  if (m) return m[1];
  return (request.headers.get("x-webhook-key") || "").trim();
}

/** The key's row when the presented key is that key and it is on; null otherwise, without saying which. */
async function authenticate(env, presented) {
  const token = presented.length <= 128 ? presented : "";
  const m = KEY_RE.exec(token);
  const hash = await sha256Hex(token);
  let row = null;
  if (m && env.HOOK_DB) {
    try {
      row = await env.HOOK_DB.prepare("SELECT id, name, hash, enabled, per_hour, recipients, caller_may_choose, win, win_count, win_limited FROM keys WHERE id = ?").bind(m[1]).first();
    } catch (e) {
      row = null; // no tables yet: nobody has a key
    }
  }
  const same = safeEqual(hash, row && typeof row.hash === "string" ? row.hash : NO_HASH);
  return same && row && row.enabled === 1 ? row : null;
}

function pick(o, names) {
  for (const n of names) {
    const v = o[n];
    if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") return String(v);
    if (v && typeof v === "object") return JSON.stringify(v, null, 2);
  }
  return "";
}

/** What a call asks for: {title, text, to} or {error}. JSON, a form, or the bare text. */
export function readPayload(type, raw, url) {
  type = String(type || "").toLowerCase();
  let title = "";
  let text = "";
  let to = null;
  const fromObject = (o) => {
    title = pick(o, ["title", "subject"]);
    text = pick(o, ["body", "text", "message", "content"]);
    to = o.to === undefined || o.to === null || o.to === "" ? null : o.to;
  };
  if (type.includes("json") || (!type.startsWith("text/") && !type.includes("form") && /^\s*\{/.test(raw))) {
    let o = null;
    try {
      o = JSON.parse(raw);
    } catch (e) {
      return { error: "bad_json" };
    }
    if (!o || typeof o !== "object" || Array.isArray(o)) return { error: "bad_json" };
    fromObject(o);
  } else if (type.includes("x-www-form-urlencoded") && /^[^\s=&]{1,20}=/.test(raw)) {
    const o = {};
    for (const [k, v] of new URLSearchParams(raw)) if (!(k in o)) o[k] = v;
    fromObject(o);
  } else {
    text = raw;
  }
  if (!title) title = url.searchParams.get("title") || "";
  title = oneLine(title, MAX_TITLE);
  text = cleanText(text);
  if (!title && !text.trim()) return { error: "empty" };
  if (!title) title = oneLine(text.trim().split("\n")[0], 60);
  if (to !== null) {
    const list = (Array.isArray(to) ? to : String(to).split(/[,;\s]+/)).map((a) => String(a).trim().toLowerCase()).filter(Boolean);
    if (!list.length || list.length > MAX_RECIPIENTS) return { error: "recipient_not_allowed" };
    to = [...new Set(list)];
  }
  return { title, text, to };
}

function clientIp(request) {
  return request.headers.get("cf-connecting-ip") || (request.cf && request.cf.clientIp) || "";
}

async function handleSend(request, env, url) {
  if (request.method !== "POST") return fail(405, "method_not_allowed", null, { allow: "POST" });
  const unauthorized = () => fail(401, "unauthorized", { message: "a valid key is required" }, { "www-authenticate": 'Bearer realm="webhook"' });
  const declared = Number(request.headers.get("content-length") || 0);
  if (declared > MAX_REQUEST) return fail(413, "too_large", { max_bytes: MAX_REQUEST });
  const key = await authenticate(env, presentedKey(request));
  if (!key) return unauthorized();

  const body = new Uint8Array(await request.arrayBuffer());
  if (body.length > MAX_REQUEST) return fail(413, "too_large", { max_bytes: MAX_REQUEST });
  const asked = readPayload(request.headers.get("content-type"), dec.decode(body), url);
  if (asked.error) return fail(400, asked.error);

  const db = env.HOOK_DB;
  const cfg = await loadConfig(db);
  let to = recipientsOf(cfg, key);
  if (asked.to) {
    // a caller picks only among the key's own recipients, and only where the key says it may
    if (key.caller_may_choose !== 1 || !asked.to.every((a) => to.includes(a))) return fail(400, "recipient_not_allowed");
    to = to.filter((a) => asked.to.includes(a));
  }
  if (!to.length || !senderAddress(env) || !sendBinding(env)) return fail(503, "not_configured");

  const at = Date.now();
  const win = Math.floor(at / HOUR);
  const retry = Math.max(1, Math.ceil(((win + 1) * HOUR - at) / 1000));
  const limited = (scope) => fail(429, "rate_limited", { scope, retry_after: retry }, { "retry-after": String(retry) });
  const ip = clientIp(request);
  const subject = cfg.subject_prefix ? cfg.subject_prefix + " " + asked.title : asked.title;

  // this copy already says the key's hour is full: no write, but for one line in the log an hour
  if (key.win === win && key.win_count >= key.per_hour) {
    if (key.win_limited !== 1) {
      const first = await db.prepare("UPDATE keys SET win_limited = 1 WHERE id = ? AND win = ? AND win_limited = 0 RETURNING id").bind(key.id, win).all().catch(() => null);
      if (first && first.results && first.results.length) await logCall(env, { at, key_id: key.id, key_name: key.name, result: "limited", subject: asked.title, ip });
    }
    return limited("key");
  }
  const sentThisHour = await db.prepare("SELECT count(*) AS n FROM log WHERE at > ? AND result IN ('sent', 'test')").bind(at - HOUR).first("n");
  if (sentThisHour >= cfg.total_per_hour) return limited("all");

  // the key's hour is counted where D1 writes (its primary), in one statement: two calls at once take two places
  let taken;
  try {
    taken = await db
      .prepare(
        `UPDATE keys SET win_count = CASE WHEN win = ? THEN win_count + 1 ELSE 1 END, win_limited = CASE WHEN win = ? THEN win_limited ELSE 0 END,
           win = ?, last_used_at = ?, uses = uses + 1
         WHERE id = ? AND hash = ? AND enabled = 1 AND (win <> ? OR win_count < per_hour) RETURNING win_count, per_hour`
      )
      .bind(win, win, win, at, key.id, key.hash, win)
      .all();
  } catch (e) {
    console.log("webhook: the key's use was not counted: " + e);
    return fail(503, "try_later");
  }
  const place = taken && taken.results && taken.results[0];
  if (!place) return limited("key");

  const footer = `这封提醒由 ${url.host} 在 ${utcStamp(new Date(at))} 发出，调用它的是 webhook 密钥「${oneLine(key.name, 60)}」。\n收件人和密钥在 ${url.origin}/admin 管理。`;
  const sent = await sendMail(env, cfg, to, subject, asked.text, footer);
  await logCall(env, { at, key_id: key.id, key_name: key.name, result: sent.ok ? "sent" : "failed", subject: asked.title, detail: sent.ok ? "" : sent.detail, ip, recipients: to.length });
  if (!sent.ok) return fail(sent.error === "not_configured" ? 503 : 502, sent.error);
  return json({ ok: true, id: sent.messageId, recipients: to.length, remaining: Math.max(0, place.per_hour - place.win_count), build: await buildId() });
}

// ================================================================= Access ====

/**
 * Who Access says is signed in, from the session token it hands the Worker.
 * The edge removes every `Cf-Access-*` header a visitor sends and sets this
 * one only for a request an Access application let through, so its presence
 * already means that; the signature and claims are checked all the same, so
 * that a request that reached the Worker some other way gets nothing.
 */
export async function accessIdentity(request, env, url, nowMs) {
  const token = request.headers.get("cf-access-jwt-assertion") || "";
  if (!token) return { error: "access_required" };
  let keys = null;
  try {
    const set = JSON.parse(env.ACCESS_JWKS || "");
    keys = Array.isArray(set) ? set : set.keys;
  } catch (e) {
    keys = null;
  }
  if (!Array.isArray(keys) || !keys.length) return { error: "access_keys_missing" };
  const parts = token.split(".");
  if (parts.length !== 3 || token.length > 8192) return { error: "access_token_invalid" };
  const read = (p) => {
    const bytes = fromB64url(p);
    if (!bytes) return null;
    try {
      const o = JSON.parse(dec.decode(bytes));
      return o && typeof o === "object" ? o : null;
    } catch (e) {
      return null;
    }
  };
  const header = read(parts[0]);
  const claims = read(parts[1]);
  const sig = fromB64url(parts[2]);
  if (!header || !claims || !sig || header.alg !== "ES256" || sig.length !== 64) return { error: "access_token_invalid" };
  const jwk = keys.find((k) => k && k.kid === header.kid && k.kty === "EC" && k.crv === "P-256" && typeof k.x === "string" && typeof k.y === "string");
  if (!jwk) return { error: "access_key_unknown" };
  let ok = false;
  try {
    const key = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, enc.encode(parts[0] + "." + parts[1]));
  } catch (e) {
    ok = false;
  }
  if (!ok) return { error: "access_token_invalid" };
  const now = Math.floor(nowMs / 1000);
  const fits = claims.typ === "app" && typeof claims.sub === "string" && claims.sub !== "" && typeof claims.exp === "number" && now < claims.exp
    && typeof claims.iat === "number" && claims.iat <= now + 60 && String(claims.host || "").toLowerCase() === url.hostname.toLowerCase();
  if (!fits) return { error: "access_token_invalid" };
  const app = String(env.ACCESS_AUD || "").trim();
  if (app) {
    const ends = claims.apps && typeof claims.apps === "object" && typeof claims.apps[app] === "number" ? claims.apps[app] : claims.exp;
    if (!Array.isArray(claims.aud) || !claims.aud.includes(app) || now >= ends) return { error: "access_other_application" };
  }
  const email = typeof claims.email === "string" ? claims.email.toLowerCase() : "";
  const allowed = String(env.ADMIN_EMAILS || "").split(",").map((a) => a.trim().toLowerCase()).filter(Boolean);
  if (allowed.length && !(email && allowed.includes(email))) return { error: "not_an_administrator" };
  return { sub: claims.sub, email, name: oneLine(claims.name, 80), csrf: (await sha256Hex("webhook csrf\n" + token)).slice(0, 40) };
}

const ACCESS_MESSAGES = {
  access_required: "这个页面只能在 Access 登录之后打开。请确认已经为本域名的 /admin 路径建了 Access 应用",
  access_keys_missing: "还没有设置变量 ACCESS_JWKS（Access 的签名公钥），管理页不会打开",
  access_key_unknown: "Access 的签名密钥换过了，请把变量 ACCESS_JWKS 更新为最新的公钥",
  access_token_invalid: "Access 的登录凭证无效或已过期，请重新登录",
  access_other_application: "当前的 Access 登录不属于管理页的应用",
  not_an_administrator: "当前登录的账号不在管理员名单里",
};

// ============================================================= management ====

function keyView(k, win) {
  let own = null;
  try {
    own = k.recipients ? JSON.parse(k.recipients) : null;
  } catch (e) {
    own = null;
  }
  return {
    id: k.id,
    name: k.name,
    shown: "whk_" + k.id + "_…",
    enabled: k.enabled === 1,
    per_hour: k.per_hour,
    used_this_hour: k.win === win ? k.win_count : 0,
    recipients: Array.isArray(own) ? own : null,
    caller_may_choose: k.caller_may_choose === 1,
    created_at: k.created_at,
    created_by: k.created_by,
    last_used_at: k.last_used_at,
    uses: k.uses,
  };
}

async function adminState(env, url, me) {
  const db = env.HOOK_DB;
  const cfg = await loadConfig(db);
  const now = Date.now();
  const keys = ((await db.prepare("SELECT * FROM keys ORDER BY created_at, id").all()).results || []).map((k) => keyView(k, Math.floor(now / HOUR)));
  const log = (await db.prepare("SELECT id, at, key_id, key_name, result, subject, detail, ip, recipients FROM log ORDER BY id DESC LIMIT ?").bind(LOG_SHOWN).all()).results || [];
  const sentThisHour = await db.prepare("SELECT count(*) AS n FROM log WHERE at > ? AND result IN ('sent', 'test')").bind(now - HOUR).first("n");
  return {
    ok: true,
    me: { email: me.email, name: me.name, sub: me.sub },
    csrf: me.csrf,
    endpoint: url.origin + "/send",
    build: await buildId(),
    ready: { from: senderAddress(env), binding: !!sendBinding(env) },
    settings: cfg,
    sent_this_hour: sentThisHour || 0,
    keys,
    log,
    limits: { recipients: MAX_RECIPIENTS, keys: MAX_KEYS, per_hour: MAX_PER_HOUR, total_per_hour: MAX_TOTAL_PER_HOUR, default_per_hour: DEFAULT_PER_HOUR, request_bytes: MAX_REQUEST },
  };
}

/** A key's fields as the page sends them; {error} when one does not fit. */
function keyFields(b, cfg, partial) {
  const out = {};
  if (!partial || b.name !== undefined) {
    out.name = oneLine(b.name, 40);
    if (!out.name) return { error: "name_required" };
  }
  if (!partial || b.per_hour !== undefined) {
    out.per_hour = wholeNumber(b.per_hour === undefined || b.per_hour === "" ? DEFAULT_PER_HOUR : b.per_hour, 1, MAX_PER_HOUR, null);
    if (out.per_hour === null) return { error: "bad_per_hour" };
  }
  if (!partial || b.recipients !== undefined) {
    if (b.recipients === null || b.recipients === undefined) out.recipients = null;
    else {
      if (!Array.isArray(b.recipients)) return { error: "bad_recipients" };
      const list = [...new Set(b.recipients.map((a) => String(a).trim().toLowerCase()))];
      if (!list.length || !list.every((a) => cfg.recipients.includes(a))) return { error: "bad_recipients" };
      out.recipients = JSON.stringify(list);
    }
  }
  if (!partial || b.caller_may_choose !== undefined) out.caller_may_choose = b.caller_may_choose === true ? 1 : 0;
  if (b.enabled !== undefined) out.enabled = b.enabled === true ? 1 : 0;
  return out;
}

async function adminApi(request, env, url, me, path) {
  const db = env.HOOK_DB;
  await ensureSchema(db);
  if (request.method === "GET") {
    if (path === "state") return json(await adminState(env, url, me));
    return fail(404, "not_found");
  }
  if (request.method !== "POST") return fail(405, "method_not_allowed", null, { allow: "GET, POST" });

  // a change comes from this page: its own origin, the token only this session's page was given, and a JSON body no form can post
  if (request.headers.get("origin") !== url.origin) return fail(403, "csrf");
  if (!safeEqual(request.headers.get("x-csrf-token") || "", me.csrf)) return fail(403, "csrf");
  if (!(request.headers.get("content-type") || "").toLowerCase().startsWith("application/json")) return fail(415, "json_required");
  const raw = new Uint8Array(await request.arrayBuffer());
  if (raw.length > MAX_REQUEST) return fail(413, "too_large");
  let b = null;
  try {
    b = JSON.parse(dec.decode(raw) || "{}");
  } catch (e) {
    b = null;
  }
  if (!b || typeof b !== "object" || Array.isArray(b)) return fail(400, "bad_json");
  const who = me.email || me.sub;
  const cfg = await loadConfig(db);

  if (path === "settings") {
    const given = Array.isArray(b.recipients) ? b.recipients : String(b.recipients || "").split(/[\s,;]+/);
    const recipients = [];
    for (const a of given.map((x) => String(x).trim()).filter(Boolean)) {
      const ok = address(a);
      if (!ok) return fail(400, "bad_address", { address: oneLine(a, 80) });
      if (!recipients.includes(ok)) recipients.push(ok);
    }
    if (recipients.length > MAX_RECIPIENTS) return fail(400, "too_many_recipients", { max: MAX_RECIPIENTS });
    const total = wholeNumber(b.total_per_hour === undefined || b.total_per_hour === "" ? cfg.total_per_hour : b.total_per_hour, 1, MAX_TOTAL_PER_HOUR, null);
    if (total === null) return fail(400, "bad_total_per_hour");
    const next = config(JSON.stringify({ recipients, sender_name: b.sender_name, subject_prefix: b.subject_prefix, total_per_hour: total }));
    await db.prepare("INSERT OR REPLACE INTO settings (k, v) VALUES ('config', ?)").bind(JSON.stringify(next)).run();
    return json(await adminState(env, url, me));
  }

  if (path === "keys") {
    const f = keyFields(b, cfg, false);
    if (f.error) return fail(400, f.error);
    const count = await db.prepare("SELECT count(*) AS n FROM keys").first("n");
    if (count >= MAX_KEYS) return fail(400, "too_many_keys", { max: MAX_KEYS });
    const idBytes = randomBytes(10);
    let id = "";
    for (let i = 0; i < idBytes.length; i++) id += "abcdefghijklmnopqrstuvwxyz0123456789"[idBytes[i] % 36];
    const token = "whk_" + id + "_" + b64url(randomBytes(32));
    await db
      .prepare("INSERT INTO keys (id, name, hash, enabled, per_hour, recipients, caller_may_choose, created_at, created_by) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)")
      .bind(id, f.name, await sha256Hex(token), f.per_hour, f.recipients, f.caller_may_choose, Date.now(), oneLine(who, 120))
      .run();
    // the only time the key itself is answered: storage keeps its hash
    return json(Object.assign(await adminState(env, url, me), { created: { id, name: f.name, key: token } }));
  }

  const one = /^keys\/([a-z0-9]{10})(\/delete)?$/.exec(path);
  if (one) {
    const row = await db.prepare("SELECT id FROM keys WHERE id = ?").bind(one[1]).first();
    if (!row) return fail(404, "no_such_key");
    if (one[2]) {
      await db.prepare("DELETE FROM keys WHERE id = ?").bind(one[1]).run();
      return json(await adminState(env, url, me));
    }
    const f = keyFields(b, cfg, true);
    if (f.error) return fail(400, f.error);
    const names = Object.keys(f);
    if (!names.length) return fail(400, "nothing_to_change");
    await db.prepare(`UPDATE keys SET ${names.map((n) => n + " = ?").join(", ")} WHERE id = ?`).bind(...names.map((n) => f[n]), one[1]).run();
    return json(await adminState(env, url, me));
  }

  if (path === "test") {
    if (!cfg.recipients.length) return fail(400, "no_recipients");
    const at = Date.now();
    const sent = await sendMail(
      env,
      cfg,
      cfg.recipients,
      (cfg.subject_prefix ? cfg.subject_prefix + " " : "") + "webhook 提醒的收件设置已生效",
      `你好，\n\n${who} 刚在 webhook 管理页检查了提醒信的收件设置，这封信就是检查时发出的。\n\n以后每次有程序带着密钥调用 ${url.origin}/send，提醒都会像这样寄到下面这些地址：\n${cfg.recipients.join("\n")}\n\n如果这封信进了垃圾邮件，把它标记为「不是垃圾邮件」，以后的提醒就更容易直接进收件箱。`,
      `这封信由 ${url.host} 在 ${utcStamp(new Date(at))} 发出。收件人和密钥在 ${url.origin}/admin 管理。`
    );
    await logCall(env, { at, key_name: "管理页测试", result: sent.ok ? "test" : "test_failed", subject: "测试邮件", detail: sent.ok ? "" : sent.detail, ip: clientIp(request), recipients: cfg.recipients.length });
    const state = await adminState(env, url, me);
    return sent.ok ? json(Object.assign(state, { sent: { recipients: cfg.recipients.length } })) : fail(sent.error === "not_configured" ? 503 : 502, sent.error, { detail: redact(sent.detail), state });
  }
  return fail(404, "not_found");
}

const ADMIN_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

function page(body, status) {
  return new Response(body, { status, headers: Object.assign({ "content-type": "text/html; charset=utf-8", "content-security-policy": ADMIN_CSP, "x-frame-options": "DENY" }, PLAIN) });
}

function refusalPage(status, message) {
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");
  return page(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>无法打开管理页</title><link rel="stylesheet" href="/admin/app.css"></head><body><main class="refusal"><h1>无法打开管理页</h1><p>${esc(message)}</p></main></body></html>`, status);
}

async function handleAdmin(request, env, url) {
  const path = url.pathname;
  // the style sheet holds nothing to protect, and the refusal page uses it
  if (path === "/admin/app.css" && request.method === "GET") return new Response(ADMIN_CSS, { headers: Object.assign({ "content-type": "text/css; charset=utf-8" }, PLAIN) });
  const isApi = path.startsWith("/admin/api/");
  const me = await accessIdentity(request, env, url, Date.now());
  if (me.error) {
    const status = me.error === "access_required" || me.error === "access_token_invalid" ? 401 : 403;
    return isApi ? fail(status, me.error) : refusalPage(status, ACCESS_MESSAGES[me.error] || "无法确认登录状态");
  }
  if (!env.HOOK_DB) return isApi ? fail(503, "not_configured") : refusalPage(503, "还没有绑定 D1 数据库 HOOK_DB");
  if (isApi) return adminApi(request, env, url, me, path.slice("/admin/api/".length));
  if (request.method !== "GET" && request.method !== "HEAD") return fail(405, "method_not_allowed", null, { allow: "GET" });
  if (path === "/admin") return page(ADMIN_HTML, 200);
  if (path === "/admin/") return new Response(null, { status: 308, headers: { location: "/admin" } });
  if (path === "/admin/app.js") return new Response(ADMIN_JS, { headers: Object.assign({ "content-type": "text/javascript; charset=utf-8" }, PLAIN) });
  return fail(404, "not_found");
}

// ================================================================= router ====

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/send") return await handleSend(request, env, url);
      if (url.pathname === "/admin" || url.pathname.startsWith("/admin/")) return await handleAdmin(request, env, url);
      return fail(404, "not_found");
    } catch (e) {
      console.log("webhook: " + ((e && e.stack) || e));
      return fail(500, "internal_error");
    }
  },
};
