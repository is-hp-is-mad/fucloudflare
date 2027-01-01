// auth.fucloudflare.com — Self-contained OAuth 2.0 / OIDC Provider Worker
// Compatible with fucf Boa JS runtime (WebCrypto, KV, D1, Fetch API).
// Endpoints:
//   GET  /.well-known/openid-configuration
//   GET  /.well-known/jwks.json
//   GET  /authorize
//   POST /authorize/consent
//   POST /token
//   POST /revoke
//   GET|POST /userinfo
//   GET  /login
//   POST /login/password
//   POST /register
//   POST /logout
//   POST /login/passkey/begin
//   POST /login/passkey/finish
//   POST /register/passkey/begin
//   POST /register/passkey/finish
//   GET  /login/oauth/:provider
//   GET  /login/oauth/:provider/callback
//   GET  /account
//   POST /account/passkey/delete
//   POST /account/identity/link | unlink
//   POST /account/password | password/remove
//   POST /account/session/revoke
//   POST /account/consent-skip/revoke
//   POST /account/qr/create | auto | renew | revoke | renew-all | revoke-all
//   GET  /account/qr/waiting
//   POST /login/qr/begin | scan | poll | finish
//   GET  /qr/:id
//   POST /qr/claim | approve | refuse
//   GET  /qr/k
//   POST /qr/k/look | ask
//   GET  /qr/scan.js
//   GET  /healthz

const COOKIE_SID = "fucf_auth_sid";
// a sign-in for one authorization request only ("this site only" on the
// sign-in page) has a cookie of its own, named after that request
const COOKIE_ONCE = "fucf_auth_once_";
const COOKIE_EXT_STATE = "fucf_auth_ext";
const SESSION_TTL = 86400 * 7; // 7 days
const CODE_TTL = 300; // 5 minutes
const CHALLENGE_TTL = 300; // 5 minutes
const STATE_TTL = 600; // 10 minutes
// how long "remember in this browser" on the consent screen lasts
const CONSENT_SKIP_TTL = 86400 * 90; // 90 days
// sign-ins through a provider one browser may have under way at once (two
// tabs, a second click): each keeps its own binder in the one cookie
const EXT_BINDERS_KEPT = 4;
const ACCESS_TTL = 3600; // 1 hour
const REFRESH_TTL = 86400 * 30; // 30 days
const PBKDF_ITERS = 10000;
const PBKDF2_ITERS = 600000;

const _enc = new TextEncoder();
const _dec = new TextDecoder();
const _migratedDbs = new WeakSet();

// ---- Encoding & Crypto Helpers ----

function b64uEncode(input) {
  const u8 = input instanceof Uint8Array
    ? input
    : input instanceof ArrayBuffer
      ? new Uint8Array(input)
      : _enc.encode(String(input));
  let bin = "";
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uDecode(str) {
  let s = String(str).replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64Encode(u8) {
  let bin = "";
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin);
}

function b64Decode(str) {
  const bin = atob(String(str));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function randomToken(bytes = 32) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return b64uEncode(buf);
}

function hexEncode(buf) {
  const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, "0");
  return s;
}

async function sha256(data) {
  const bytes = typeof data === "string" ? _enc.encode(data) : data;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

async function sha256Hex(data) {
  return hexEncode(await sha256(data));
}

async function sha256B64u(data) {
  return b64uEncode(await sha256(data));
}

function timingSafeEqual(a, b) {
  const sa = String(a);
  const sb = String(b);
  if (sa.length !== sb.length) return false;
  let diff = 0;
  for (let i = 0; i < sa.length; i++) diff |= sa.charCodeAt(i) ^ sb.charCodeAt(i);
  return diff === 0;
}

async function hmacSha256Iter(saltHex, password, iters) {
  const key = await crypto.subtle.importKey(
    "raw",
    _enc.encode(String(password)),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  let acc = _enc.encode(saltHex);
  for (let i = 0; i < iters; i++) {
    acc = new Uint8Array(await crypto.subtle.sign("HMAC", key, acc));
  }
  return hexEncode(acc);
}

async function hashPassword(password, existingSaltHex) {
  const saltHex = existingSaltHex || hexEncode(crypto.getRandomValues(new Uint8Array(16)));
  if (typeof crypto.subtle.deriveBits === "function") {
    try {
      const baseKey = await crypto.subtle.importKey(
        "raw",
        _enc.encode(String(password)),
        { name: "PBKDF2" },
        false,
        ["deriveBits"]
      );
      const bits = await crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          salt: _enc.encode(saltHex),
          iterations: PBKDF2_ITERS,
          hash: "SHA-256",
        },
        baseKey,
        256
      );
      return "pbkdf2$" + PBKDF2_ITERS + "$" + saltHex + "$" + hexEncode(new Uint8Array(bits));
    } catch (_) {}
  }
  try {
    const derived = await hmacSha256Iter(saltHex, password, PBKDF_ITERS);
    return "hmac256$" + PBKDF_ITERS + "$" + saltHex + "$" + derived;
  } catch (_) {
    let acc = _enc.encode(saltHex + ":" + String(password));
    for (let i = 0; i < PBKDF_ITERS; i++) {
      acc = new Uint8Array(await crypto.subtle.digest("SHA-256", acc));
    }
    return "sha256$" + PBKDF_ITERS + "$" + saltHex + "$" + hexEncode(acc);
  }
}

async function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== "string") return false;
  const parts = storedHash.split("$");
  if (parts.length !== 4) return false;
  const scheme = parts[0];
  const iters = parseInt(parts[1], 10);
  const saltHex = parts[2];
  const expected = parts[3];
  if (!iters || iters < 1 || !saltHex || !expected) return false;

  if (scheme === "pbkdf2") {
    if (typeof crypto.subtle.deriveBits !== "function") return false;
    const baseKey = await crypto.subtle.importKey(
      "raw",
      _enc.encode(String(password)),
      { name: "PBKDF2" },
      false,
      ["deriveBits"]
    );
    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: _enc.encode(saltHex),
        iterations: iters,
        hash: "SHA-256",
      },
      baseKey,
      256
    );
    return timingSafeEqual(hexEncode(new Uint8Array(bits)), expected);
  }

  if (scheme === "hmac256") {
    const derived = await hmacSha256Iter(saltHex, password, iters);
    return timingSafeEqual(derived, expected);
  }

  if (scheme === "sha256") {
    let acc = _enc.encode(saltHex + ":" + String(password));
    for (let i = 0; i < iters; i++) {
      acc = new Uint8Array(await crypto.subtle.digest("SHA-256", acc));
    }
    return timingSafeEqual(hexEncode(acc), expected);
  }

  return false;
}

// ---- Signing Key & JWT (ES256 P-256) ----

async function getSigningKey(env) {
  const kvKey = "jwks:signing_key:v1";
  let stored = await env.AUTH_KV.get(kvKey, { type: "json" });
  if (!stored) {
    const kp = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    );
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
    const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
    if (rawPub.length !== 65 || rawPub[0] !== 0x04) {
      throw new Error("Unexpected P-256 public key format");
    }
    const x = b64uEncode(rawPub.subarray(1, 33));
    const y = b64uEncode(rawPub.subarray(33, 65));
    const kid = (await sha256B64u(rawPub)).slice(0, 16);
    stored = {
      kid,
      pkcs8_b64: b64Encode(pkcs8),
      raw_pub_b64: b64Encode(rawPub),
      jwk: { kty: "EC", crv: "P-256", x, y, use: "sig", alg: "ES256", kid },
    };
    await env.AUTH_KV.put(kvKey, JSON.stringify(stored));
  }
  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    b64Decode(stored.pkcs8_b64),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  const publicKey = await crypto.subtle.importKey(
    "raw",
    b64Decode(stored.raw_pub_b64),
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"]
  );
  return { kid: stored.kid, jwk: stored.jwk, privateKey, publicKey };
}

async function signJwt(env, payload, extraHeader) {
  const key = await getSigningKey(env);
  const header = Object.assign({ alg: "ES256", typ: "JWT", kid: key.kid }, extraHeader || {});
  const signingInput = b64uEncode(JSON.stringify(header)) + "." + b64uEncode(JSON.stringify(payload));
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key.privateKey,
    _enc.encode(signingInput)
  );
  return signingInput + "." + b64uEncode(sig);
}

async function verifyJwt(env, token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 3) return null;
  let header, payload;
  try {
    header = JSON.parse(_dec.decode(b64uDecode(parts[0])));
    payload = JSON.parse(_dec.decode(b64uDecode(parts[1])));
  } catch (_) {
    return null;
  }
  if (!header || header.alg !== "ES256") return null;
  const key = await getSigningKey(env);
  if (header.kid && header.kid !== key.kid) return null;
  const sigBytes = b64uDecode(parts[2]);
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key.publicKey,
    sigBytes,
    _enc.encode(parts[0] + "." + parts[1])
  );
  if (!ok) return null;
  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp === "number" && payload.exp < now) return null;
  return payload;
}

// ---- Minimal CBOR & WebAuthn Helpers ----

function cborDecode(u8) {
  let pos = 0;
  function readLen(ai) {
    if (ai < 24) return ai;
    if (ai === 24) return u8[pos++];
    if (ai === 25) { const v = (u8[pos] << 8) | u8[pos + 1]; pos += 2; return v; }
    if (ai === 26) {
      const v = ((u8[pos] << 24) >>> 0) + (u8[pos + 1] << 16) + (u8[pos + 2] << 8) + u8[pos + 3];
      pos += 4;
      return v;
    }
    throw new Error("Unsupported CBOR length");
  }
  function parse() {
    if (pos >= u8.length) throw new Error("Unexpected end of CBOR");
    const b = u8[pos++];
    const major = b >> 5;
    const ai = b & 0x1f;
    if (major === 0) return readLen(ai);
    if (major === 1) return -1 - readLen(ai);
    if (major === 2) {
      const len = readLen(ai);
      const slice = u8.subarray(pos, pos + len);
      pos += len;
      return slice;
    }
    if (major === 3) {
      const len = readLen(ai);
      const slice = u8.subarray(pos, pos + len);
      pos += len;
      return _dec.decode(slice);
    }
    if (major === 4) {
      const len = readLen(ai);
      const arr = [];
      for (let i = 0; i < len; i++) arr.push(parse());
      return arr;
    }
    if (major === 5) {
      const len = readLen(ai);
      const obj = {};
      for (let i = 0; i < len; i++) {
        const k = parse();
        obj[String(k)] = parse();
      }
      return obj;
    }
    if (major === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22) return null;
    }
    throw new Error("Unsupported CBOR major type " + major);
  }
  return parse();
}

// Convert ASN.1 DER ECDSA signature to 64-byte IEEE P1363 (r || s)
function derSigToP1363(der) {
  if (!(der instanceof Uint8Array)) throw new Error("Invalid ECDSA signature");
  if (der.length === 64 && der[0] !== 0x30) return der;
  if (der.length < 8 || der[0] !== 0x30) {
    throw new Error("Invalid ECDSA DER signature");
  }
  let idx = 2;
  if (der[1] & 0x80) {
    const lenBytes = der[1] & 0x7f;
    if (lenBytes === 0 || lenBytes > 2 || 2 + lenBytes >= der.length) {
      throw new Error("Invalid ECDSA DER length");
    }
    idx = 2 + lenBytes;
  }
  if (idx + 2 >= der.length || der[idx] !== 0x02) throw new Error("Expected INTEGER r");
  const rLen = der[idx + 1];
  if (rLen === 0 || idx + 2 + rLen + 2 >= der.length) throw new Error("Invalid INTEGER r length");
  const rBytes = der.subarray(idx + 2, idx + 2 + rLen);
  idx = idx + 2 + rLen;
  if (der[idx] !== 0x02) throw new Error("Expected INTEGER s");
  const sLen = der[idx + 1];
  if (sLen === 0 || idx + 2 + sLen > der.length) throw new Error("Invalid INTEGER s length");
  const sBytes = der.subarray(idx + 2, idx + 2 + sLen);

  const out = new Uint8Array(64);
  const copyPad = (src, dstOff) => {
    let s = src;
    while (s.length > 32 && s[0] === 0) s = s.subarray(1);
    if (s.length > 32) throw new Error("ECDSA coordinate > 32 bytes");
    out.set(s, dstOff + (32 - s.length));
  };
  copyPad(rBytes, 0);
  copyPad(sBytes, 32);
  return out;
}

function parseAttestationAuthData(authData) {
  if (authData.length < 55) throw new Error("authData too short");
  const rpIdHash = authData.subarray(0, 32);
  const flags = authData[32];
  const signCount = ((authData[33] << 24) >>> 0) + (authData[34] << 16) + (authData[35] << 8) + authData[36];
  if ((flags & 0x40) === 0) throw new Error("Missing attestedCredentialData flag");
  // aaguid: 37..53
  const credIdLen = (authData[53] << 8) | authData[54];
  const credId = authData.subarray(55, 55 + credIdLen);
  const coseBytes = authData.subarray(55 + credIdLen);
  const cose = cborDecode(coseBytes);
  // COSE EC2: 1=kty(2), 3=alg(-7), -1=crv(1=P-256), -2=x, -3=y
  if (cose["1"] !== 2 || cose["-1"] !== 1) {
    throw new Error("Only EC2 P-256 passkeys are supported");
  }
  const x = cose["-2"];
  const y = cose["-3"];
  if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) {
    throw new Error("Invalid COSE P-256 coordinates");
  }
  const rawPub = new Uint8Array(65);
  rawPub[0] = 0x04;
  rawPub.set(x, 1);
  rawPub.set(y, 33);
  return { rpIdHash, flags, signCount, credId, rawPub, alg: cose["3"] || -7 };
}

// ---- D1 Schema & Lazy Migration ----

async function ensureSchema(env) {
  const db = env.AUTH_DB;
  if (!db) throw new Error("AUTH_DB binding is not configured");
  if (_migratedDbs.has(db)) return;
  // (consent_skips: "remember in this browser" on the consent screen. The
  // browser keeps the id and a secret in a cookie; the row, with only the
  // secret's hash, is what the account page lists and revoking deletes.)
  // A database made by an older version lacks the newer tables: every
  // statement below is idempotent, so run them whenever one is missing.
  const wanted = ["users", "oauth_clients", "passkeys", "federated_identities", "consents", "tokens", "oauth_providers", "spent_tokens", "settings", "consent_skips", "qr_codes", "qr_logins", "qr_uses", "qr_ended", "attempts"];
  const present = await db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all();
  const names = new Set(((present && present.results) || []).map((r) => r.name));
  if (wanted.every((t) => names.has(t))) {
    await ensureColumns(db);
    await ensureUserEmails(db, names.has("user_emails"));
    _migratedDbs.add(db);
    return;
  }
  // the tables of sign-in by QR code came last: while their making cannot
  // reach the database's primary, everything else goes on without them
  const all = wanted.every((t) => names.has(t) || t.startsWith("qr_") || t === "attempts");
  const made = db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT UNIQUE,
      username TEXT,
      name TEXT,
      picture TEXT,
      role TEXT NOT NULL DEFAULT 'user',
      password_hash TEXT,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS oauth_clients (
      client_id TEXT PRIMARY KEY,
      client_secret_hash TEXT,
      name TEXT NOT NULL,
      redirect_uris TEXT NOT NULL,
      scopes TEXT NOT NULL DEFAULT 'openid profile email',
      require_pkce INTEGER NOT NULL DEFAULT 1,
      trusted INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS passkeys (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      name TEXT NOT NULL DEFAULT 'Passkey',
      public_key_b64 TEXT NOT NULL,
      alg INTEGER NOT NULL DEFAULT -7,
      sign_count INTEGER NOT NULL DEFAULT 0,
      transports TEXT,
      created_at INTEGER NOT NULL,
      last_used_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS federated_identities (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      provider TEXT NOT NULL,
      provider_user_id TEXT NOT NULL,
      email TEXT,
      username TEXT,
      name TEXT,
      avatar_url TEXT,
      raw_json TEXT,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS consents (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      client_id TEXT NOT NULL,
      scope TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS tokens (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      client_id TEXT NOT NULL,
      token_type TEXT NOT NULL,
      scope TEXT NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS oauth_providers (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      authorize_url TEXT NOT NULL,
      token_url TEXT NOT NULL,
      userinfo_url TEXT NOT NULL,
      client_id TEXT NOT NULL,
      client_secret TEXT NOT NULL,
      scopes TEXT NOT NULL DEFAULT 'read',
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS spent_tokens (
      jti TEXT PRIMARY KEY,
      expires_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS consent_skips (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      client_id TEXT NOT NULL,
      scope TEXT NOT NULL,
      secret_hash TEXT NOT NULL,
      ua TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      last_used_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS consent_skips_user ON consent_skips (user_id);
    CREATE INDEX IF NOT EXISTS consent_skips_client ON consent_skips (client_id);
    CREATE TABLE IF NOT EXISTS qr_codes (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      name TEXT NOT NULL,
      secret_hash TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL DEFAULT 0,
      max_uses INTEGER NOT NULL DEFAULT 0,
      uses INTEGER NOT NULL DEFAULT 0,
      last_used_at INTEGER,
      last_ua TEXT NOT NULL DEFAULT '',
      last_ip TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS qr_codes_user ON qr_codes (user_id);
    CREATE TABLE IF NOT EXISTS qr_logins (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      status TEXT NOT NULL,
      browser_hash TEXT NOT NULL,
      code_id TEXT,
      code_hash TEXT,
      user_id TEXT,
      number TEXT,
      tries INTEGER NOT NULL DEFAULT 0,
      return_to TEXT NOT NULL,
      once INTEGER NOT NULL DEFAULT 0,
      app_name TEXT NOT NULL DEFAULT '',
      ua TEXT NOT NULL DEFAULT '',
      ip TEXT NOT NULL DEFAULT '',
      ip_key TEXT NOT NULL DEFAULT '',
      country TEXT NOT NULL DEFAULT '',
      approver TEXT,
      finish TEXT,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS qr_logins_address ON qr_logins (ip_key, created_at);
    CREATE INDEX IF NOT EXISTS qr_logins_expires ON qr_logins (expires_at);
    CREATE INDEX IF NOT EXISTS qr_logins_user ON qr_logins (user_id);
    CREATE INDEX IF NOT EXISTS qr_logins_code ON qr_logins (code_id, created_at);
    CREATE INDEX IF NOT EXISTS qr_logins_approver ON qr_logins (approver);
    CREATE TABLE IF NOT EXISTS qr_uses (
      id TEXT PRIMARY KEY,
      code_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      auto INTEGER NOT NULL DEFAULT 0,
      once INTEGER NOT NULL DEFAULT 0,
      app_name TEXT NOT NULL DEFAULT '',
      ua TEXT NOT NULL DEFAULT '',
      ip TEXT NOT NULL DEFAULT '',
      country TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS qr_uses_code ON qr_uses (code_id, created_at);
    CREATE INDEX IF NOT EXISTS qr_uses_user ON qr_uses (user_id);
    CREATE TABLE IF NOT EXISTS qr_ended (
      code_id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      made_before INTEGER NOT NULL,
      ended_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS qr_ended_user ON qr_ended (user_id);
    CREATE TABLE IF NOT EXISTS attempts (
      key TEXT PRIMARY KEY,
      n INTEGER NOT NULL,
      until INTEGER NOT NULL
    );
  `);
  try {
    await made;
  } catch (e) {
    if (all) return;
    throw e;
  }

  const now = Math.floor(Date.now() / 1000);
  const existing = await db.prepare("SELECT client_id FROM oauth_clients WHERE client_id = ?")
    .bind("dashboard-fucloudflare").first();
  if (!existing) {
    // a trusted client skips the consent screen, so it sends codes only to
    // this install's own panel when that is known, not to other hosts
    const redirects = env.PANEL_ORIGIN
      ? [String(env.PANEL_ORIGIN).replace(/\/$/, "") + "/client/v4/auth/oauth/callback"]
      : [
          "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback",
          "http://127.0.0.1:8787/client/v4/auth/oauth/callback",
          "http://localhost:8787/client/v4/auth/oauth/callback",
        ];
    await db.prepare(
      "INSERT INTO oauth_clients (client_id, client_secret_hash, name, redirect_uris, scopes, require_pkce, trusted, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    ).bind(
      "dashboard-fucloudflare",
      null,
      "fucloudflare Dashboard",
      JSON.stringify(redirects),
      "openid profile email offline_access",
      1,
      1,
      now
    ).run();
  }
  await ensureColumns(db);
  await ensureUserEmails(db, names.has("user_emails"));
  _migratedDbs.add(db);
}

// Every address a user has, one row each: given at sign-up ("register"),
// reported by a sign-in provider ("oauth:<id>"), or added by an
// administrator ("admin"); `source` lists all of them, space-separated.
// users.email stays the primary address, the one apps are told, and is
// always one of these. A database from before this table gets it here,
// with each user's address as given at sign-up and not verified; the
// insert is repeated on every start and adds only what is missing.
async function ensureUserEmails(db, hadTable) {
  try {
    if (!hadTable) {
      await db.prepare(`CREATE TABLE IF NOT EXISTS user_emails (
        user_id TEXT NOT NULL,
        email TEXT NOT NULL,
        verified INTEGER NOT NULL DEFAULT 0,
        source TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, email)
      )`).run();
      await db.prepare("CREATE INDEX IF NOT EXISTS user_emails_email ON user_emails (email)").run();
    }
    if (hadTable) {
      // Asked before it is written: this runs once in every fresh isolate,
      // and a write, even one that changes nothing, goes to the database's
      // primary and waits for its answer. A read is answered here.
      const missing = await db.prepare(`SELECT 1 AS missing FROM users u
        WHERE u.email IS NOT NULL AND trim(u.email) != ''
          AND NOT EXISTS (SELECT 1 FROM user_emails e WHERE e.user_id = u.id AND e.email = lower(trim(u.email)))
        LIMIT 1`).first();
      if (!missing) return;
    }
    await db.prepare(`INSERT OR IGNORE INTO user_emails (user_id, email, verified, source, created_at)
      SELECT id, lower(trim(email)), 0, 'register', created_at FROM users
      WHERE email IS NOT NULL AND trim(email) != ''`).run();
  } catch (_) {
    // read-only here: a peer adds them
  }
}

// Columns newer versions added to tables an older one made. A node whose
// copy of the database is read-only gets them from its peers.
const NEW_COLUMNS = {
  users: {
    totp_secret: "TEXT",
    totp_enabled: "INTEGER NOT NULL DEFAULT 0",
    backup_codes: "TEXT NOT NULL DEFAULT '[]'",
    mfa_always: "INTEGER NOT NULL DEFAULT 0",
  },
  oauth_clients: {
    allow_all: "INTEGER NOT NULL DEFAULT 1",
    allow_list: "TEXT NOT NULL DEFAULT '[]'",
    allow_url: "TEXT NOT NULL DEFAULT ''",
    allow_url_auth: "TEXT NOT NULL DEFAULT ''",
    login_methods: "TEXT NOT NULL DEFAULT '[]'",
    mfa_policy: "TEXT NOT NULL DEFAULT 'off'",
    mfa_methods: "TEXT NOT NULL DEFAULT '[]'",
    passkey_skips_mfa: "INTEGER NOT NULL DEFAULT 1",
    // an app that is not trusted: "ask" (every authorization shows the
    // consent screen, which offers to remember the yes in that browser) or
    // "always" (it asks every time and offers nothing to remember)
    consent_mode: "TEXT NOT NULL DEFAULT 'ask'",
  },
  qr_codes: {
    // a new device is signed in without the owner's yes; an older version
    // does not know it and goes on asking
    auto: "INTEGER NOT NULL DEFAULT 0",
  },
};

async function ensureColumns(db) {
  for (const [table, cols] of Object.entries(NEW_COLUMNS)) {
    const info = await db.prepare(`PRAGMA table_info(${table})`).all();
    const have = new Set(((info && info.results) || []).map((r) => r.name));
    for (const [name, def] of Object.entries(cols)) {
      if (have.has(name)) continue;
      try {
        await db.prepare(`ALTER TABLE ${table} ADD COLUMN ${name} ${def}`).run();
      } catch (_) {
        // read-only here, or a peer added it meanwhile
      }
    }
  }
}

// ---- HTTP / Cookie / Session Helpers ----

// A browser may send its cookies in several Cookie fields (Firefox does over
// HTTP/2 and HTTP/3); an edge that hands them on as one header joined with
// ", " gave this only the first cookie. So a comma that starts the next
// name=value splits too, and a value that is not proper %-encoding is taken
// as it is rather than failing the request.
function parseCookies(request) {
  const hdr = request.headers.get("cookie") || "";
  const out = {};
  hdr.split(/;|,(?=\s*[^\s;,=]+=)/).forEach((part) => {
    const idx = part.indexOf("=");
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      if (!k) return;
      try {
        out[k] = decodeURIComponent(v);
      } catch (_) {
        out[k] = v;
      }
    }
  });
  return out;
}

function makeCookie(name, value, maxAge, urlObj) {
  const secure = urlObj.protocol === "https:" ? "; Secure" : "";
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
}

function clearCookie(name, urlObj) {
  const secure = urlObj.protocol === "https:" ? "; Secure" : "";
  return `${name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`;
}

function securityHeaders(extra) {
  const h = new Headers({
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    // "no-referrer" makes browsers send `Origin: null` with same-site form posts
    "referrer-policy": "same-origin",
    // the sign-in page reads QR codes with the camera when asked to
    "permissions-policy": "camera=(self), microphone=(), geolocation=()",
    "content-security-policy":
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' https: http:;",
  });
  if (extra) {
    // a list (several cookies) is one header field each
    Object.keys(extra).forEach((k) => Array.isArray(extra[k]) ? extra[k].forEach((v) => h.append(k, v)) : h.set(k, extra[k]));
  }
  return h;
}

function htmlResponse(html, status = 200, extraHeaders = {}) {
  const headers = securityHeaders(Object.assign({ "content-type": "text/html; charset=utf-8", "cache-control": "no-store" }, extraHeaders));
  return new Response(html, { status, headers });
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  const headers = securityHeaders(Object.assign({ "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }, extraHeaders));
  return new Response(JSON.stringify(data), { status, headers });
}

function escapeHtml(s) {
  return String(s === null || s === undefined ? "" : s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function safeReturnTo(val, fallback = "/account") {
  if (typeof val !== "string") return fallback;
  const trimmed = val.trim();
  if (
    !trimmed.startsWith("/") ||
    trimmed.startsWith("//") ||
    trimmed.includes("\\") ||
    /[\x00-\x1f\x7f]/.test(trimmed)
  ) {
    return fallback;
  }
  try {
    const parsed = new URL(trimmed, "https://placeholder.invalid");
    if (parsed.origin !== "https://placeholder.invalid") return fallback;
    // the parsed form: quotes, angle brackets and spaces come back
    // percent-encoded, so the value is safe wherever a page writes it
    return parsed.pathname + parsed.search + parsed.hash;
  } catch (_) {
    return fallback;
  }
}

// A value written into an inline <script>: JSON, with the characters that
// could end the script element or the string escaped (`</script>` in a
// value would otherwise close the script and start the attacker's HTML).
function scriptJson(value) {
  return JSON.stringify(value)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

function verifySameOrigin(request, url) {
  const origin = request.headers.get("origin");
  const secFetchSite = (request.headers.get("sec-fetch-site") || "").toLowerCase();
  if (origin) {
    // a form post under a strict referrer policy; Sec-Fetch-Site is set by the browser itself
    if (origin === "null") return secFetchSite === "same-origin";
    try {
      return new URL(origin).origin === url.origin;
    } catch (_) {
      return false;
    }
  }
  const referer = request.headers.get("referer");
  if (referer) {
    try {
      return new URL(referer).origin === url.origin;
    } catch (_) {
      return false;
    }
  }
  if (secFetchSite && secFetchSite !== "same-origin" && secFetchSite !== "none") {
    return false;
  }
  return true;
}

async function consumeSingleUseToken(env, jti, ttlSeconds) {
  const now = Math.floor(Date.now() / 1000);
  try {
    // (with what ran out long ago: nothing asks for it any more)
    await env.AUTH_DB.batch([
      env.AUTH_DB.prepare("INSERT INTO spent_tokens (jti, expires_at) VALUES (?, ?)").bind(jti, now + ttlSeconds),
      env.AUTH_DB.prepare("DELETE FROM spent_tokens WHERE expires_at < ?").bind(now - 3600),
    ]);
    return true;
  } catch (_) {
    return false;
  }
}

// Tries at something that can be guessed (a password, a code), each counted
// before it is looked at: one statement at the database's primary, so that
// tries sent side by side are all counted. `limits`: [key, most] each, in
// `seconds`. True: this one may be made. What came right is taken back with
// `triedRight`.
async function mayTry(env, limits, seconds) {
  const now = Math.floor(Date.now() / 1000);
  const db = env.AUTH_DB;
  const steps = limits.map(([key]) => db.prepare(
    `INSERT INTO attempts (key, n, until) VALUES (?1, 1, ?3)
     ON CONFLICT (key) DO UPDATE SET n = CASE WHEN until <= ?2 THEN 1 ELSE n + 1 END, until = CASE WHEN until <= ?2 THEN ?3 ELSE until END`
  ).bind(key, now, now + seconds));
  for (const [key] of limits) steps.push(db.prepare("SELECT n FROM attempts WHERE key = ?").bind(key));
  steps.push(db.prepare("DELETE FROM attempts WHERE until < ?").bind(now - 60));
  let out;
  try {
    out = await db.batch(steps);
  } catch (e) {
    if (/no such table/i.test(String((e && e.message) || e))) return true; // see ensureSchema
    throw e;
  }
  return limits.every(([, most], i) => Number(out[limits.length + i].results[0].n) <= most);
}

async function triedRight(env, limits, all = false) {
  const db = env.AUTH_DB;
  const sql = all ? "DELETE FROM attempts WHERE key = ?" : "UPDATE attempts SET n = max(n - 1, 0) WHERE key = ?";
  try { await db.batch(limits.map(([key]) => db.prepare(sql).bind(key))); } catch (_) {}
}

async function parseRequestParams(request) {
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  const raw = await request.text();
  if (ct.includes("application/json")) {
    return raw ? JSON.parse(raw) : {};
  }
  const sp = new URLSearchParams(raw);
  const out = {};
  sp.forEach((v, k) => { out[k] = v; });
  return out;
}

async function loadSession(env, sid) {
  if (!sid) return null;
  const sess = await env.AUTH_KV.get("session:" + sid, { type: "json" });
  if (!sess || !sess.user_id) return null;
  const now = Math.floor(Date.now() / 1000);
  if (sess.expires_at && sess.expires_at < now) return null;
  if (await codeEnded(env, sess.code)) return null;
  if (endedFor(env, sess.user_id, sess.created_at)) return null;
  const user = await env.AUTH_DB.prepare(
    "SELECT id, email, username, name, picture, role, created_at FROM users WHERE id = ?"
  ).bind(sess.user_id).first();
  if (!user) return null;
  return { sid, sess, user };
}

// Who is signed in. With `pendingId`, for the steps that answer that
// authorization request: a sign-in made for it alone comes first, whatever
// session this browser has besides. Without it such a sign-in is nobody:
// it opens no account page and answers no other request.
async function getSession(request, env, pendingId = "") {
  const cookies = parseCookies(request);
  if (pendingId) {
    const once = await loadSession(env, cookies[await onceCookieName(pendingId)]);
    if (once && once.sess.once === pendingId && (await env.AUTH_KV.get("pending_auth:" + pendingId))) return once;
  }
  const session = await loadSession(env, cookies[COOKIE_SID]);
  return session && !session.sess.once ? session : null;
}

// ---- "This site only": a sign-in for one authorization request ----
//
// The person signs in to answer the request of one app and stays signed out
// of this service: the session is bound to that request, is good for no
// longer than the request, is not listed on the account page, and ends (its
// entry and its cookie) with the answer, yes or no. The session the browser
// may already have here is neither used nor touched.

async function onceCookieName(pendingId) {
  return COOKIE_ONCE + (await sha256Hex("once:" + pendingId)).slice(0, 16);
}

// The authorization request a return_to of ours goes back to, or "".
function pendingOf(returnTo) {
  const path = safeReturnTo(returnTo, "");
  if (!path) return "";
  const u = new URL(path, "https://placeholder.invalid");
  return u.pathname === "/authorize" ? u.searchParams.get("pending") || "" : "";
}

// Whether a sign-in is asked to be for one request only (`once`), and which:
// { once: "<pending id>" or "" }, or { error } when there is no such request
// (any more). It is never turned into an ordinary sign-in instead.
async function onceFor(env, once, returnTo) {
  if (!(once === true || once === 1 || once === "1")) return { once: "" };
  const pendingId = pendingOf(returnTo);
  if (!pendingId || !(await env.AUTH_KV.get("pending_auth:" + pendingId))) {
    return { error: jsonResponse({ error: "request_expired" }, 400) };
  }
  return { once: pendingId };
}

// Signs `userId` in; the Set-Cookie values that say so to the browser. The
// newest sign-in answers the request in `returnTo`: one made earlier for that
// request alone ends here, or it would go on answering in its place.
async function signIn(env, request, url, userId, amr, once, returnTo, via = "", code = null, qr = "", more = {}) {
  const cookies = [];
  const pendingId = pendingOf(returnTo);
  if (pendingId) {
    const name = await onceCookieName(pendingId);
    const old = await loadSession(env, parseCookies(request)[name]);
    if (old && old.sess.once === pendingId) {
      await env.AUTH_KV.delete("session:" + old.sid);
      if (!once) cookies.push(clearCookie(name, url));
    }
  }
  // This browser's session here before, whose cookie goes now: it goes too,
  // as nobody could sign out of it any more. The same account takes over what
  // was opened with it, somebody else does not.
  const before = once ? null : await loadSession(env, parseCookies(request)[COOKIE_SID]);
  const same = !!before && before.sess.user_id === userId;
  const sid = await createSession(env, request, userId, amr, once, via, code, qr, same ? famOf(before.sess) : "", more);
  if (before) {
    if (!same) signInOver(env, before.sess);
    await env.AUTH_KV.delete("session:" + before.sid);
    await dropIndex(env, before.sess.user_id, before.sid);
  }
  cookies.push(once
    ? makeCookie(await onceCookieName(once), sid, STATE_TTL, url)
    : makeCookie(COOKIE_SID, sid, SESSION_TTL, url));
  return cookies;
}

// The request is answered: a sign-in made only for it ends here.
async function endOnce(env, session, url, res) {
  if (!session.sess.once) return res;
  await env.AUTH_KV.delete("session:" + session.sid);
  const headers = new Headers(res.headers);
  headers.append("set-cookie", clearCookie(await onceCookieName(session.sess.once), url));
  return new Response(null, { status: res.status, headers }); // always a redirect
}

// `via`: what the account page says of it: "qr" or "code:<name>" for a sign-in
// by QR code. `code`: the fixed code it was opened with, { id, made } (see
// codeEnded), so that it can be ended with that code. `qr`: which kind of QR
// code it was, for the sign-in rules (see openedBy). `fam`: see famOf.
async function createSession(env, request, userId, amr = ["pwd"], once = "", via = "", code = null, qr = "", fam = "", more = {}) {
  const sid = randomToken(24);
  const csrfToken = randomToken(24);
  const now = Math.floor(Date.now() / 1000);
  const ttl = once ? STATE_TTL : SESSION_TTL;
  const sess = {
    sid,
    csrf_token: csrfToken,
    user_id: userId,
    amr,
    ua: (request.headers.get("user-agent") || "").slice(0, 120),
    ip: requestIp(request),
    created_at: now,
    expires_at: now + ttl,
    ...more,
  };
  if (once) sess.once = once;
  if (code) sess.code = code;
  if (qr) sess.qr = qr;
  if (fam) sess.fam = fam;
  await env.AUTH_KV.put("session:" + sid, JSON.stringify(sess), { expirationTtl: ttl });
  if (!once) await env.AUTH_KV.put(`sess_idx:${userId}:${sid}`, JSON.stringify(Object.assign({ sid, ua: sess.ua, ip: sess.ip, created_at: now }, via ? { via } : {}, code ? { code } : {}, fam ? { fam } : {})), { expirationTtl: ttl });
  return sid;
}

// What the sites behind Access know a session by: a part of its id that says
// nothing of the rest, or what the session it took over from was known by.
function famOf(sess) {
  return String(sess.fam || (sess.sid ? "s" + String(sess.sid).slice(0, 14) : ""));
}

// A session ended before its time: every site behind Access that was opened
// with it ends too. The node this runs on tells the fleet (it takes the header
// off the answer, see ENDED_HEADER in src/edge/access/rules.rs). Not for a
// sign-in for one request alone, which ends as soon as that is answered.
function signInOver(env, sess, userId = "") {
  const fam = famOf(sess);
  if (env.ENDED_SIGN_INS && fam && !sess.once) env.ENDED_SIGN_INS.push([fam, String(sess.user_id || userId), Number(sess.expires_at) || nowSec() + SESSION_TTL]);
}

// A session's line in its account's list goes too. One that stays by a fault
// of the store says less than an answer that never came would lose.
async function dropIndex(env, userId, sid) {
  try { await env.AUTH_KV.delete(`sess_idx:${userId}:${sid}`); } catch (e) { console.error("sessions: a line of the list stays until it expires: " + (e && e.message)); }
}

// What the account page says of how a session was opened (`via` above).
async function viaOf(env, session) {
  const entry = await env.AUTH_KV.get(`sess_idx:${session.user.id}:${session.sid}`, { type: "json" });
  return (entry && entry.via) || "";
}

async function getUserProviders(env, userId) {
  const res = await env.AUTH_DB.prepare(
    "SELECT id, provider, provider_user_id, email, username, name, avatar_url, created_at FROM federated_identities WHERE user_id = ?"
  ).bind(userId).all();
  return (res && res.results) || [];
}

// ---- A user's email addresses ----
//
// Nothing here sends mail yet, so an address is verified only when a
// sign-in provider says so (email_verified: true) or an administrator marks
// it; users cannot add one themselves.

function normEmail(v) {
  return String(v || "").trim().toLowerCase();
}

function validEmail(e) {
  return e.length <= 254 && /^[^\s@<>"]+@[^\s@<>"]+$/.test(e);
}

function emailSources(row) {
  return String((row && row.source) || "").split(/\s+/).filter(Boolean);
}

async function userEmails(env, userId) {
  try {
    const res = await env.AUTH_DB.prepare("SELECT email, verified, source, created_at FROM user_emails WHERE user_id = ? ORDER BY created_at, email")
      .bind(userId).all();
    return ((res && res.results) || []).map((r) => Object.assign({}, r, { verified: Number(r.verified) === 1 }));
  } catch (_) {
    return [];
  }
}

async function verifiedEmails(env, userId) {
  return (await userEmails(env, userId)).filter((r) => r.verified).map((r) => r.email);
}

const ID_FORM = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// User names that can be chosen: letters, digits and . _ - (names chosen before there was a rule stay as they are).
const USER_NAME_FORM = /^[\p{L}\p{N}][\p{L}\p{M}\p{N}._-]{0,39}$/u;
const userNameOk = (s) => USER_NAME_FORM.test(s) && !ID_FORM.test(s);

// Adds an account, unless its user name is another's already (or an address
// another signs in with), or its address `email` is: in one statement, so
// that of two at the same moment one gets it. Whether it did.
async function addUser(env, u, now) {
  const low = String(u.username).toLowerCase();
  const done = await env.AUTH_DB.prepare(
    `INSERT INTO users (id, email, username, name, picture, role, password_hash, created_at, updated_at)
     SELECT ?, ?, ?, ?, ?, 'user', ?, ?, ? WHERE NOT EXISTS
       (SELECT 1 FROM users WHERE lower(username) = ? OR lower(email) = ? OR lower(email) = ?)`
  ).bind(u.id, u.email || null, u.username, u.name || null, u.picture || null, u.password_hash || null, now, now, low, low, u.email || null).run();
  return Number(done && done.meta && done.meta.changes) > 0;
}

// Whether the account is the first with its user name. Accounts made by other
// sites' sign-ins once took the name they have there, somebody's here or not:
// a name on a list means the one who had it first.
async function namedFirst(env, user) {
  if (!user.username) return true;
  const row = await env.AUTH_DB.prepare("SELECT id FROM users WHERE lower(username) = ? ORDER BY created_at, id LIMIT 1")
    .bind(String(user.username).toLowerCase()).first();
  return !row || row.id === user.id;
}

// A user name for an account made by a provider's sign-in, out of the one it
// has there.
function nameFrom(theirs, fallback) {
  const clean = String(theirs || "").normalize("NFKC").replace(/@.*$/, "").replace(/[^\p{L}\p{M}\p{N}._-]+/gu, "-").replace(/^[^\p{L}\p{N}]+/u, "").slice(0, 30);
  return userNameOk(clean) ? clean : fallback;
}

// The user with `verified_emails` set, which is what an app's list matches.
async function withVerifiedEmails(env, user) {
  return Object.assign({}, user, { verified_emails: await verifiedEmails(env, user.id) });
}

// Whether the primary address (users.email, the one apps are told) is verified.
async function primaryVerified(env, user) {
  const email = normEmail(user && user.email);
  if (!email) return false;
  const row = await env.AUTH_DB.prepare("SELECT verified FROM user_emails WHERE user_id = ? AND email = ?")
    .bind(user.id, email).first().catch(() => null);
  return !!row && Number(row.verified) === 1;
}

// Adds `source` to the address (the address too, if new). `verified` only
// ever raises the mark: taking it away is an administrator's call.
async function addEmail(env, userId, email, source, verified) {
  const e = normEmail(email);
  if (!e || !validEmail(e)) return false;
  const db = env.AUTH_DB;
  const row = await db.prepare("SELECT verified, source FROM user_emails WHERE user_id = ? AND email = ?").bind(userId, e).first();
  if (!row) {
    await db.prepare("INSERT OR IGNORE INTO user_emails (user_id, email, verified, source, created_at) VALUES (?, ?, ?, ?, ?)")
      .bind(userId, e, verified ? 1 : 0, source, Math.floor(Date.now() / 1000)).run();
    return true;
  }
  const sources = emailSources(row);
  if (!sources.includes(source)) sources.push(source);
  await db.prepare("UPDATE user_emails SET verified = ?, source = ? WHERE user_id = ? AND email = ?")
    .bind(verified || Number(row.verified) === 1 ? 1 : 0, sources.join(" "), userId, e).run();
  return true;
}

// Takes `source` off an address; one nothing else gave goes, except the
// primary address, which stays (it is what apps are told) as it was.
async function dropEmailSource(env, userId, row, source, primary) {
  const rest = emailSources(row).filter((s) => s !== source);
  if (rest.length) {
    await env.AUTH_DB.prepare("UPDATE user_emails SET source = ? WHERE user_id = ? AND email = ?").bind(rest.join(" "), userId, row.email).run();
  } else if (row.email !== primary) {
    await env.AUTH_DB.prepare("DELETE FROM user_emails WHERE user_id = ? AND email = ?").bind(userId, row.email).run();
  }
}

async function primaryOf(env, userId) {
  const u = await env.AUTH_DB.prepare("SELECT email FROM users WHERE id = ?").bind(userId).first();
  return normEmail(u && u.email);
}

// What a sign-in provider says each time it is linked or used: its address
// now, verified only when it says so, and none it reported before.
async function syncProviderEmail(env, userId, providerId, email, verified) {
  const source = "oauth:" + providerId;
  let want = normEmail(email);
  if (!want || !validEmail(want) || want.endsWith(`@${providerId}.local`)) want = "";
  const primary = await primaryOf(env, userId);
  for (const row of await userEmails(env, userId)) {
    if (row.email !== want && emailSources(row).includes(source)) await dropEmailSource(env, userId, row, source, primary);
  }
  if (want) await addEmail(env, userId, want, source, verified === true);
}

async function dropProviderEmails(env, userId, providerId) {
  const source = "oauth:" + providerId;
  const primary = await primaryOf(env, userId);
  for (const row of await userEmails(env, userId)) {
    if (emailSources(row).includes(source)) await dropEmailSource(env, userId, row, source, primary);
  }
}

// After the primary address went: the oldest verified one left, else the
// oldest left, else none (an address another account has as its own is skipped).
async function repickPrimary(env, userId) {
  const rows = await userEmails(env, userId);
  const order = rows.filter((r) => r.verified).concat(rows.filter((r) => !r.verified));
  const now = Math.floor(Date.now() / 1000);
  for (const r of order) {
    try {
      await env.AUTH_DB.prepare("UPDATE users SET email = ?, updated_at = ? WHERE id = ?").bind(r.email, now, userId).run();
      return r.email;
    } catch (_) {
      // somebody else's primary address
    }
  }
  await env.AUTH_DB.prepare("UPDATE users SET email = NULL, updated_at = ? WHERE id = ?").bind(now, userId).run();
  return null;
}

function emailSourceText(src, providers = []) {
  if (src === "register") return t("注册时填写", "given at sign-up");
  if (src === "admin") return t("管理员添加", "added by an administrator");
  if (src.startsWith("oauth:")) {
    const id = src.slice(6);
    const p = providers.find((x) => x.id === id);
    const name = p ? p.name : id;
    return t(`来自 ${name}`, `from ${name}`);
  }
  return escapeHtml(src);
}

function emailTags(row, primary) {
  return (row.email === primary ? ` <span class="tag pri">${t("主要", "Primary")}</span>` : "")
    + (row.verified ? ` <span class="tag ok">${t("已验证", "Verified")}</span>` : ` <span class="tag">${t("未验证", "Not verified")}</span>`);
}

// ---- Settings an admin changes on /admin ----

// Registration has no default here: see registrationOpen.
const SETTING_DEFAULTS = {};

async function getSetting(env, key) {
  const row = await env.AUTH_DB.prepare("SELECT value FROM settings WHERE key = ?").bind(key).first();
  return row ? row.value : SETTING_DEFAULTS[key];
}

async function setSetting(env, key, value) {
  await env.AUTH_DB.prepare("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
    .bind(key, String(value)).run();
}

// Anybody may create the first account; after that, only while an
// administrator has opened registration on /admin (or REGISTRATION=open). Addresses are not
// verified here, and whatever trusts this provider (the panel, Access)
// takes the address it names: open sign-up by default would let anybody
// claim anybody's address.
async function registrationOpen(env) {
  // what /admin set, else the REGISTRATION variable ("open" or "closed")
  const set = (await getSetting(env, "registration")) ?? env.REGISTRATION;
  if (set === "open") return true;
  if (set === "closed") return false;
  const any = await env.AUTH_DB.prepare("SELECT id FROM users LIMIT 1").first();
  return !any;
}

async function listConfiguredOAuthProviders(env) {
  const providers = [];
  if (env.LINUXDO_CLIENT_ID && env.LINUXDO_CLIENT_SECRET) {
    providers.push({
      id: "linuxdo",
      name: "Linux.do Connect",
      authorize_url: "https://connect.linux.do/oauth2/authorize",
      token_url: "https://connect.linux.do/oauth2/token",
      userinfo_url: "https://connect.linux.do/api/user",
      client_id: env.LINUXDO_CLIENT_ID,
      client_secret: env.LINUXDO_CLIENT_SECRET,
      scopes: "read",
    });
  }
  if (env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET) {
    providers.push({
      id: "github",
      name: "GitHub",
      authorize_url: "https://github.com/login/oauth/authorize",
      token_url: "https://github.com/login/oauth/access_token",
      userinfo_url: "https://api.github.com/user",
      client_id: env.GITHUB_CLIENT_ID,
      client_secret: env.GITHUB_CLIENT_SECRET,
      scopes: "read:user user:email",
    });
  }
  if (env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET) {
    providers.push({
      id: "google",
      name: "Google",
      authorize_url: "https://accounts.google.com/o/oauth2/v2/auth",
      token_url: "https://oauth2.googleapis.com/token",
      userinfo_url: "https://openidconnect.googleapis.com/v1/userinfo",
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      scopes: "openid email profile",
    });
  }
  const rows = await env.AUTH_DB.prepare(
    "SELECT id, name, authorize_url, token_url, userinfo_url, client_id, client_secret, scopes FROM oauth_providers WHERE enabled = 1"
  ).all();
  if (rows && Array.isArray(rows.results)) {
    for (const r of rows.results) {
      const idx = providers.findIndex((p) => p.id === r.id);
      if (idx >= 0) providers[idx] = r;
      else providers.push(r);
    }
  }
  return providers;
}

// ---- UI: the fucloudflare panel's look (warm neutrals, clay, serif titles) ----

const UI_CSS = `
:root{color-scheme:light;
  --g000:#fff;--g050:#faf9f5;--g100:#f5f4ed;--g150:#f0eee6;--g200:#e8e6dc;--g250:#dedcd1;--g300:#d1cfc5;--g400:#b0aea5;--g450:#9c9a92;
  --g500:#87867f;--g600:#5e5d59;--g650:#4d4c48;--g700:#3d3d3a;--g750:#30302e;--g800:#262624;--g850:#1f1e1d;--g950:#141413;
  --clay:#d97757;--clay-hover:#c6613f;--clay-dark:#c46849;--ease:cubic-bezier(.165,.85,.45,1);
  --canvas:var(--g050);--base:var(--g000);--tint:var(--g150);--control:var(--g000);--interact:var(--g250);
  --line:var(--g300);--hairline:var(--g200);--hover:var(--g150);
  --fg:var(--g950);--strong:var(--g950);--sub:var(--g600);--placeholder:var(--g450);--link:#b4532e;
  --pri-bg:var(--g950);--pri-fg:var(--g050);
  --ok:#3f6b2a;--ok-tint:rgba(120,140,93,.16);--bad:#b53b30;--bad-fill:#bf4d43;--bad-tint:rgba(191,77,67,.1);
  --info-tint:rgba(217,119,87,.12);
  --shadow:0 2px 8px rgba(0,0,0,.04);
  --sans:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue","PingFang SC","Hiragino Sans GB","Noto Sans SC","Microsoft YaHei",sans-serif;
  --serif:ui-serif,"Iowan Old Style","Palatino Linotype",Georgia,"Songti SC","Noto Serif SC","Source Han Serif SC",serif;
  --mono:ui-monospace,"SF Mono","Cascadia Mono",Consolas,monospace}
:root[data-mode="dark"]{color-scheme:dark;
  --canvas:var(--g800);--base:var(--g750);--tint:var(--g700);--control:var(--g750);--interact:var(--g650);
  --line:var(--g650);--hairline:var(--g700);--hover:var(--g800);
  --fg:var(--g100);--strong:var(--g050);--sub:var(--g400);--placeholder:var(--g500);--link:#e5937a;
  --pri-bg:var(--g050);--pri-fg:var(--g950);
  --ok:#a9c48a;--ok-tint:rgba(143,174,110,.18);--bad:#f0877b;--bad-fill:#c9574c;--bad-tint:rgba(201,87,76,.2);
  --info-tint:rgba(217,119,87,.18);--shadow:0 2px 8px rgba(0,0,0,.2)}
*{box-sizing:border-box}
html,body{margin:0;min-height:100dvh;overflow-x:clip}
body{font:14px/1.55 var(--sans);background:var(--canvas);color:var(--fg);-webkit-font-smoothing:antialiased}
html[data-lang=zh] [data-l=en],html[data-lang=en] [data-l=zh]{display:none}
a{color:var(--link);text-decoration:none}a:hover{text-decoration:underline;text-underline-offset:3px}
.hidden{display:none!important}
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;height:56px;padding:0 20px;border-bottom:1px solid var(--hairline)}
.brand{display:flex;align-items:center;gap:10px;color:var(--strong);font:500 17px/1 var(--serif);letter-spacing:-.01em;text-decoration:none}
.brand:hover{text-decoration:none}
.mark{display:grid;place-items:center;width:28px;height:28px;border-radius:8px;background:var(--clay);color:#fff;flex:none}
.tools{display:flex;align-items:center;gap:4px}
main{width:min(30rem,100%);margin:0 auto;padding:40px 16px 64px}
main.wide{width:min(46rem,100%)}
h1{font:500 28px/1.2 var(--serif);letter-spacing:-.015em;color:var(--strong);margin:0 0 6px}
h2{font:500 19px/1.3 var(--serif);letter-spacing:-.01em;color:var(--strong);margin:0}
.sub{color:var(--sub);font-size:13.5px;margin:0 0 20px}
.card{background:var(--base);border:1px solid var(--hairline);border-radius:16px;box-shadow:var(--shadow);margin-bottom:18px}
.card>.hd{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:16px 20px;border-bottom:1px solid var(--hairline)}
.card>.hd:last-child{border-bottom:0}
.card>.bd{padding:6px 20px}
.login{background:var(--base);border:.5px solid var(--line);border-radius:32px;padding:32px 28px;
  box-shadow:0 4px 24px rgba(0,0,0,.016),0 4px 32px rgba(0,0,0,.016),0 2px 64px rgba(0,0,0,.012),0 16px 32px rgba(0,0,0,.012)}
.stack{display:grid;gap:10px}
button,.btn{position:relative;display:inline-flex;align-items:center;justify-content:center;gap:8px;height:36px;padding:0 16px;border:0;border-radius:.6rem;
  background:var(--control);color:var(--fg);font:500 14px/1 var(--sans);cursor:pointer;white-space:nowrap;text-decoration:none;-webkit-user-select:none;user-select:none;
  backface-visibility:hidden;box-shadow:0 0 0 0 var(--control),0 0 0 1px var(--line);
  transition:color .1s ease-in-out,background-color .2s ease-in-out,box-shadow .2s ease-in-out,transform .15s var(--ease)}
button:hover,.btn:hover{text-decoration:none;color:var(--strong);box-shadow:0 0 0 1px var(--control),0 0 0 2px var(--line)}
button:active:not(:disabled),.btn:active{transform:scale(.985)}
button:focus-visible,.btn:focus-visible{outline:2px solid var(--clay-dark);outline-offset:3px}
button:disabled{opacity:.5;cursor:not-allowed}
.pri,.danger{overflow:hidden;background:var(--pri-bg);color:var(--pri-fg);box-shadow:none;will-change:transform}
.pri::after,.danger::after{content:"";position:absolute;inset:0;opacity:0;transform:translateY(8px);background:radial-gradient(at bottom,rgba(255,255,255,.2),transparent);transition:opacity .2s,transform .2s;pointer-events:none}
.pri:hover:not(:disabled),.danger:hover:not(:disabled){color:var(--pri-fg);box-shadow:none;transform:scaleY(1.015) scaleX(1.005)}
.pri:hover::after,.danger:hover::after{opacity:1;transform:translateY(0)}
.danger,.danger:hover:not(:disabled){background:var(--bad-fill);color:#fff}
.outbad{background:transparent;color:var(--bad);box-shadow:0 0 0 1px color-mix(in srgb,var(--bad-fill) 55%,transparent)}
.outbad:hover:not(:disabled){color:var(--bad);background:var(--bad-tint);box-shadow:0 0 0 2px color-mix(in srgb,var(--bad-fill) 55%,transparent)}
.ghost{background:transparent;box-shadow:none;color:var(--sub);padding:0 10px}
.ghost:hover:not(:disabled){background:var(--hover);box-shadow:none;color:var(--strong)}
.sm{height:30px;padding:0 12px;font-size:13px;border-radius:8px}
.wide-btn{width:100%;height:44px;font-size:15px}
.brandbtn{background:var(--clay-hover);color:#fff;box-shadow:none;overflow:hidden}
.brandbtn:hover:not(:disabled){color:#fff;box-shadow:0 0 0 2px var(--clay-hover)}
.divider{display:flex;align-items:center;gap:12px;margin:20px 0;color:var(--placeholder);font-size:12.5px}
.divider::before,.divider::after{content:"";flex:1;height:1px;background:var(--hairline)}
.tabs{display:flex;gap:4px;padding:4px;border-radius:12px;background:var(--tint);margin-bottom:16px}
.tab{flex:1;height:32px;background:transparent;box-shadow:none;color:var(--sub);font-size:13.5px;border-radius:9px}
.tab:hover:not(:disabled){background:transparent;box-shadow:none;color:var(--strong)}
.tab.on,.tab.on:hover{background:var(--base);color:var(--strong);box-shadow:0 1px 3px rgba(0,0,0,.08),0 0 0 .5px var(--line)}
label{display:block;font-size:13px;font-weight:500;color:var(--strong);margin:12px 0 6px}
input{width:100%;height:40px;padding:0 12px;border:1px solid var(--line);border-radius:.6rem;background:var(--control);color:var(--fg);font:14px/1.4 var(--sans);transition:border-color .2s}
input::placeholder{color:var(--placeholder)}
input:hover:not(:focus){border-color:var(--interact)}
input:focus{outline:1px solid var(--clay-dark);outline-offset:2px;border-color:var(--clay-dark)}
form .wide-btn{margin-top:18px}
.alert{padding:11px 14px;border-radius:12px;margin-bottom:14px;font-size:13.5px;overflow-wrap:anywhere;background:var(--bad-tint);color:var(--bad);border:1px solid color-mix(in srgb,var(--bad-fill) 30%,transparent)}
.alert.ok{background:var(--ok-tint);color:var(--ok);border-color:color-mix(in srgb,var(--ok) 30%,transparent)}
.tag{display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:500;background:var(--tint);color:var(--sub);white-space:nowrap;vertical-align:1px}
.tag.ok{background:var(--ok-tint);color:var(--ok)}
.tag.pri{background:color-mix(in srgb,var(--clay) 14%,transparent);color:var(--clay-hover)}
.row{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 0;border-bottom:1px solid var(--hairline)}
.row:last-child{border-bottom:0}
.row b{display:block;font-weight:500;color:var(--strong)}
.row small{display:block;margin-top:2px;color:var(--sub);font-size:12.5px;overflow-wrap:anywhere}
.mono{font-family:var(--mono);font-size:12px}
.empty{padding:18px 0;color:var(--sub);font-size:13.5px}
.who{display:flex;align-items:center;gap:14px}
.avatar{display:grid;place-items:center;width:44px;height:44px;border-radius:50%;background:color-mix(in srgb,var(--clay) 16%,transparent);color:var(--clay-hover);font:500 18px/1 var(--serif);flex:none}
.scopes{list-style:none;margin:0 0 22px;padding:0;border:1px solid var(--hairline);border-radius:12px}
.scopes li{padding:12px 14px;border-bottom:1px solid var(--hairline)}
.scopes li:last-child{border-bottom:0}
.scopes code{font-family:var(--mono);font-size:12px;color:var(--sub)}
.actions{display:flex;flex-wrap:wrap;gap:10px}.actions button{flex:1;height:42px}
.once{display:flex;gap:10px;align-items:flex-start;margin:0 0 16px;padding:12px 14px;border:1px solid var(--hairline);border-radius:12px;cursor:pointer}
.once input{width:16px;height:16px;margin:2px 0 0;flex:none}
.once small{display:block;margin-top:2px;color:var(--sub);font-weight:400;font-size:12.5px}
.app{display:flex;align-items:center;gap:12px;margin-bottom:18px}
.qr-tile{width:min(240px,100%);margin:14px auto;border-radius:16px;overflow:hidden;background:#fff;border:1px solid var(--hairline)}
.qr-tile svg{display:block;width:100%;height:auto}
.qr-panel{margin-top:16px;text-align:center}
.scan-view{width:min(300px,100%);aspect-ratio:1;margin:14px auto;border-radius:16px;overflow:hidden;background:#141413;border:1px solid var(--hairline)}
.scan-view video{display:block;width:100%;height:100%;object-fit:cover}
.check{display:flex;gap:8px;align-items:flex-start;margin:12px 0 0;font-weight:400;font-size:13px;color:var(--fg);cursor:pointer}
.check input{width:16px;height:16px;margin:2px 0 0;flex:none}
.warn{color:var(--bad)!important}
dialog{width:min(440px,calc(100vw - 32px));max-height:calc(100vh - 32px);margin:auto;padding:22px;overflow:auto;border:1px solid var(--hairline);border-radius:16px;background:var(--base);color:var(--fg);box-shadow:0 16px 48px rgba(0,0,0,.24)}
dialog::backdrop{background:rgba(20,20,19,.4)}
dialog h2{font-size:17px;margin:0 0 10px}dialog p{margin:0 0 8px;font-size:13.5px;color:var(--sub)}dialog .actions{margin-top:18px}
.uses{margin-top:6px;font-size:12.5px;color:var(--sub)}.uses summary{cursor:pointer}.uses ul{margin:6px 0 0;padding:0;list-style:none}.uses li{padding:4px 0;overflow-wrap:anywhere}
.qr-number{margin:18px 0 10px;text-align:center;font:500 56px/1 var(--mono);letter-spacing:.12em;text-indent:.12em;color:var(--strong)}
.qr-ask{display:flex;align-items:center;justify-content:space-between;gap:12px;background:var(--info-tint);color:var(--fg);border-color:color-mix(in srgb,var(--clay) 40%,transparent)}
#qr-waiting{position:sticky;top:8px;z-index:5}#qr-waiting .qr-ask{background:color-mix(in srgb,var(--clay) 14%,var(--base));box-shadow:0 4px 16px rgba(0,0,0,.12)}
.qr-ask b{display:block;font-weight:500;color:var(--strong)}.qr-ask small{color:var(--sub)}.qr-ask .btn{flex:none}
select{width:100%;height:40px;padding:0 10px;border:1px solid var(--line);border-radius:.6rem;background:var(--control);color:var(--fg);font:14px/1.4 var(--sans)}
.app i{display:grid;place-items:center;width:40px;height:40px;border-radius:10px;background:var(--tint);color:var(--sub);font:500 16px/1 var(--serif);font-style:normal}
.foot{margin-top:18px;text-align:center;font-size:12.5px;color:var(--placeholder)}
@media (max-width:520px){.login{border-radius:24px;padding:26px 20px}main{padding-top:24px}.top{padding:0 12px}.hide-sm{display:none}}
@media (max-width:400px){.top{padding:0 10px;gap:6px}.tools{gap:0}.tools .ghost{padding:0 7px}}
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
`;

// What the API's error codes mean to a person (the codes themselves stay, OAuth clients read them).
const ERROR_TEXT = {
  "Invalid credentials": ["邮箱、用户名或密码不正确。", "Wrong email, username or password."],
  "Email or username already exists": ["这个邮箱或用户名已被注册。", "This email or username is already taken."],
  username_form: ["用户名只能用文字、数字和 . _ -，最长 40 个字。", "A user name takes letters, digits and . _ - only, 40 at most."],
  "Email/username and password are required": ["请填写邮箱或用户名，以及密码。", "Enter your email or username, and your password."],
  "Valid email, username, and password (>= 8 chars) are required": ["请填写有效的邮箱、用户名和至少 8 位的密码。", "Enter a valid email, a username and a password of at least 8 characters."],
  csrf_origin_mismatch: ["请求来源与本站不一致，已拒绝。请直接在本页面操作。", "The request did not come from this site and was refused. Please use this page directly."],
  human_check_failed: ["没有通过人机验证，请再试一次。", "The human check was not passed. Please try again."],
  invalid_csrf_token: ["页面已过期，请刷新后重试。", "This page has expired. Reload it and try again."],
  invalid_challenge: ["验证已过期，请重试。", "The check expired. Please try again."],
  invalid_state: ["登录流程已过期，请重新开始。", "The sign-in flow expired. Please start again."],
  invalid_callback: ["第三方登录返回的数据不完整。", "The sign-in provider sent an incomplete answer."],
  token_exchange_failed: ["无法从第三方登录换取令牌。", "Could not get a token from the sign-in provider."],
  userinfo_failed: ["无法读取第三方账户信息。", "Could not read the account from the sign-in provider."],
  missing_provider_user_id: ["第三方账户缺少用户标识。", "The provider's account has no user id."],
  identity_already_linked: ["这个第三方账户已绑定到另一个用户。", "This account is already linked to another user."],
  credential_already_registered: ["这个通行密钥已经添加过了。", "This passkey is already registered."],
  "passkey not registered": ["这个通行密钥没有登记，请换一个或用密码登录。", "This passkey is not registered. Try another or use your password."],
  "passkey signature invalid": ["通行密钥验证失败。", "The passkey could not be verified."],
  "clientDataJSON verification failed": ["通行密钥验证失败（来源或质询不符）。", "The passkey could not be verified (origin or challenge mismatch)."],
  "rpIdHash mismatch": ["通行密钥不属于这个网站。", "This passkey belongs to another site."],
  "passkey sign_count rollback detected": ["检测到通行密钥可能被复制，已拒绝。", "This passkey may have been cloned; refused."],
  "user presence flag missing": ["需要在设备上确认。", "Confirmation on the device is required."],
  unknown_provider: ["没有这个登录方式。", "There is no such sign-in method."],
  login_required: ["请先登录。", "Please sign in first."],
  unauthorized: ["请先登录。", "Please sign in first."],
  forbidden: ["没有权限执行这个操作。", "You are not allowed to do this."],
  session_not_found: ["这个会话已不存在。", "This session no longer exists."],
  invalid_request: ["请求不完整或格式有误。", "The request is incomplete or malformed."],
  request_expired: ["这次授权请求已过期，请回到应用重新登录。", "This authorization request has expired. Go back to the app and sign in again."],
  registration_closed: ["注册已关闭，请联系管理员。", "Registration is closed. Ask an administrator."],
  oauth_no_cookie: ["这次登录没接上：浏览器回来时没带上开始登录时的记录，可能是在另一个浏览器里打开了登录链接，或者浏览器拦掉了这个网站的 cookie。请在这里重新登录一次。", "This sign-in could not be matched: the browser came back without the note it got when the sign-in started (the link may have opened in another browser, or cookies for this site are blocked). Please sign in again here."],
  oauth_other_browser: ["这次登录是在另一个浏览器或已经过期的页面里开始的，请在这里重新登录一次。", "This sign-in was started in another browser or on a page that has expired. Please sign in again here."],
  admin_only: ["只有管理员可以这样做。", "Only administrators can do this."],
  invalid_redirect_uri: ["回调地址不对：要 1 到 10 个 https 地址（只有本机可以用 http）。", "Those redirect URIs will not do: 1 to 10 https addresses (http only for this machine)."],
  redirect_uri_in_use: ["这是 fucf 自己的应用，登录要用到现有的回调地址：可以添加，不能去掉。", "This is one of fucf's own apps, and signing in uses the redirect URIs it has: more can be added, none taken away."],
  last_admin: ["至少要保留一位管理员。", "At least one administrator must remain."],
  invalid_code: ["验证码不对，或已经用过。", "That code is wrong or was already used."],
  password_tries: ["密码错误次数太多，请 15 分钟后再试，或者用别的方式登录。", "Too many wrong passwords. Try again in 15 minutes, or sign in another way."],
  sign_ins_many: ["登录太频繁了，请过一分钟再试。", "Too many sign-ins. Try again in a minute."],
  mfa_locked: ["错误次数太多，请 15 分钟后再试。", "Too many wrong tries. Try again in 15 minutes."],
  method_not_allowed: ["这个应用不接受这种验证方式。", "This app does not take that way of confirming."],
  login_method_not_allowed: ["这个应用要求用下面的方式登录。", "This app asks you to sign in one of the ways below."],
  totp_already_enabled: ["验证器应用已经设置好了。", "An authenticator app is already set up."],
  totp_not_enabled: ["先设置验证器应用。", "Set up an authenticator app first."],
  empty_allow_list: ["白名单是空的，这样谁都进不去。", "The list is empty: nobody could get in."],
  access_revoked: ["你已不在这个应用的白名单里。", "You are no longer on this app's list."],
  rule_sign_in_again: ["登录规则要看你是怎么登录的，请重新登录一次。", "A sign-in rule depends on how you signed in. Please sign in again."],
  rule_step_first: ["登录规则要求先通过一项验证，才能改账户的登录方式。", "A sign-in rule asks for one more check before the ways to sign in can be changed."],
  proof_first: ["要改账户的登录方式，请先确认是你本人。", "Before the ways to sign in to your account change, confirm that it is you."],
  password_short: ["新密码至少 8 位。", "The new password needs at least 8 characters."],
  only_way_in: ["这是你唯一的登录方式。先添加通行密钥或连接一个第三方账户，再移除密码。", "It is your only way in. Add a passkey or connect an account first, then remove the password."],
  rule_step_missing: ["登录规则要求的验证你还没有设置，现在也不能自己设置。请联系管理员在面板的 Access 里给你开放设置时间，或者用通行密钥登录后再设置。", "A sign-in rule asks for a check your account has not set up, and you cannot set it up now. Ask an administrator to open the time for it under Access in the panel, or sign in with a passkey first."],
  rule_refused: ["登录规则不允许这样操作。", "The sign-in rules do not allow this."],
  email_in_rule: ["登录规则里用到了这个邮箱，只有管理员能去掉它。", "A sign-in rule names this address. Only an administrator can take it off."],
  qr_busy: ["请求太多了，过一会儿再试。", "Too many requests. Try again in a while."],
  qr_gone: ["这次请求已过期、已被用过或已取消，请重新扫码。", "This request has expired, was used or was called off. Scan a new code."],
  qr_not_fresh: ["这个应用要求重新验证身份，不能用扫码，请用下面的其他方式登录。", "This app asks you to confirm who you are again, so a QR code will not do. Sign in another way."],
  qr_wrong_number: ["数字不对，请看那台设备上显示的两位数字。", "Wrong number. Type the two digits that device shows."],
  qr_too_many_tries: ["数字输错太多次，这次请求已取消。请在那台设备上重新来一次。", "Too many wrong numbers: this request is off. Start again on that device."],
  qr_code_gone: ["这张授权码无效：可能已停用、换新、过期或用完次数。", "This code is not valid: it was revoked, renewed, ran out or has no uses left."],
  qr_refused_lately: ["刚才的请求被拒绝了，请过 10 分钟再试。", "The last request was refused. Try again in 10 minutes."],
  qr_signs_in: ["这张授权码不用主人确认，再按一次就会直接登录。", "This code needs no yes from its owner: press once more and you are signed in."],
  qr_no_longer_auto: ["这张授权码的设置刚改过，请再试一次。", "This code was just changed. Try again."],
  qr_too_many_codes: ["授权码最多 10 张，先停用一张。", "Ten codes at most. Revoke one first."],
  invalid_email: ["邮箱地址格式不对。", "That is not a valid email address."],
  last_email: ["至少要保留一个邮箱。", "At least one address must remain."],
  primary_email: ["这是主要邮箱，先把另一个已验证的邮箱设为主要。", "This is your primary address. Make another verified one primary first."],
  email_not_verified: ["只有已验证的邮箱才能设为主要邮箱。", "Only a verified address can be made primary."],
  email_in_use: ["这个邮箱是另一个账户的主要邮箱。", "This address is another account's primary address."],
};

function errorText(code) {
  const known = ERROR_TEXT[code];
  return known ? t(known[0], known[1]) : escapeHtml(code);
}

// In the page: the same, for answers that arrive later.
const ERROR_SCRIPT = `var ERR=${scriptJson(ERROR_TEXT)};function E(code,zh,en){var k=code&&ERR[code];return k?L(k[0],k[1]):(code||L(zh,en));}`;

// A request the edge may want the human check for first (fucf's own sign-ins
// have one, see src/edge/signin.rs): the edge's script, which it mostly puts
// into the page itself, shows the check and sends the request again. Where it
// is not there yet, it is fetched and asked here.
const CHECK_SCRIPT = `var CHECK=function(r){return !!(r.headers&&r.headers.get&&r.headers.get("fcf-mitigated")==="challenge")};
  async function checked(path, init) {
    var had = !!window.fcf, r = await fetch(path, init);
    if (had || !CHECK(r)) return r;
    var asked = await r.clone().json().catch(function() { return null; });
    if (!window.fcf) await new Promise(function(done) {
      var s = document.createElement("script");
      s.src = "/cdn-cgi/challenge-platform/fcf.js?v=5"; s.onload = s.onerror = done;
      document.head.appendChild(s);
    });
    return asked && window.fcf && (await window.fcf.solve(asked)) ? fetch(path, init) : r;
  }`;

// Both languages; CSS shows the chosen one.
function t(zh, en) {
  return `<span data-l="zh">${escapeHtml(zh)}</span><span data-l="en">${escapeHtml(en)}</span>`;
}

const MARK_SVG = '<svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true"><path d="M6.5 18h11a3.2 3.2 0 0 0 .4-6.37A4.8 4.8 0 0 0 8.8 10.2a3.5 3.5 0 0 0-3.4 2.75A2.7 2.7 0 0 0 6.5 18z"/></svg>';
const KEY_SVG = '<svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="15" r="4"/><path d="M10.8 12.2 20 3M16 7l3 3M14 9l2 2"/></svg>';

// Theme and language before first paint; then the switches.
const HEAD_SCRIPT = `(function(){var d=document.documentElement;
try{var m=localStorage.getItem("cf_theme")||"auto";var dk=m==="dark"||(m==="auto"&&matchMedia("(prefers-color-scheme:dark)").matches);d.setAttribute("data-mode",dk?"dark":"light");
var l=localStorage.getItem("fucf_lang");if(l!=="zh"&&l!=="en")l=/^zh/i.test(navigator.language||"zh")?"zh":"en";d.setAttribute("data-lang",l);d.lang=l==="en"?"en":"zh-CN";}catch(e){d.setAttribute("data-mode","light");d.setAttribute("data-lang","zh");}})();`;

// A page's script whose request a sign-in rule holds back for one more step
// goes and asks for it (ownCallStopped).
const STEP_SCRIPT = `(function(){var f=window.fetch;window.fetch=async function(){var r=await f.apply(this,arguments);if(r.status===403){try{var d=await r.clone().json();if(d&&(d.error==="rule_step_first"||d.error==="proof_first")&&/^\\/(mfa|login)\\?/.test(d.redirect||""))location.href=d.redirect}catch(e){}}return r}})();`;
const SWITCH_SCRIPT = `(function(){var d=document.documentElement;
var order=["auto","light","dark"],names={auto:["跟随系统","Auto"],light:["浅色","Light"],dark:["深色","Dark"]};
function mode(){try{return localStorage.getItem("cf_theme")||"auto"}catch(e){return "auto"}}
function paint(){var m=mode(),dk=m==="dark"||(m==="auto"&&matchMedia("(prefers-color-scheme:dark)").matches);d.setAttribute("data-mode",dk?"dark":"light");
var b=document.getElementById("theme");if(b)b.innerHTML='<span data-l="zh">'+names[m][0]+'</span><span data-l="en">'+names[m][1]+'</span>';}
window.__setTheme=function(m){try{localStorage.setItem("cf_theme",m)}catch(e){}paint()};
var tb=document.getElementById("theme");if(tb)tb.onclick=function(){__setTheme(order[(order.indexOf(mode())+1)%3])};
var lb=document.getElementById("lang");if(lb)lb.onclick=function(){var n=d.getAttribute("data-lang")==="en"?"zh":"en";d.setAttribute("data-lang",n);d.lang=n==="en"?"en":"zh-CN";try{localStorage.setItem("fucf_lang",n)}catch(e){}};
matchMedia("(prefers-color-scheme:dark)").addEventListener("change",function(){if(mode()==="auto")paint()});paint();
window.L=function(zh,en){return d.getAttribute("data-lang")==="en"?en:zh};})();`;

function renderShell(title, bodyHtml, { wide = false, cls = wide ? "wide" : "", section = ["账户", "Account"], navRight = "", css = "" } = {}) {
  return `<!DOCTYPE html>
<html lang="zh-CN" data-lang="zh" data-mode="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>${escapeHtml(title)} · fucloudflare</title>
<style>${UI_CSS}${css}</style>
<script>${HEAD_SCRIPT}</script>
</head>
<body>
<header class="top">
  <a class="brand" href="/account"><span class="mark">${MARK_SVG}</span><span>fucloudflare <span class="hide-sm" style="color:var(--sub)">${t(...section)}</span></span></a>
  <div class="tools">
    ${navRight}
    <button type="button" class="ghost sm" id="lang" aria-label="Language / 语言"><span data-l="zh">English</span><span data-l="en">中文</span></button>
    <button type="button" class="ghost sm" id="theme" aria-label="Theme / 主题">${t("跟随系统", "Auto")}</button>
  </div>
</header>
<main class="${cls}">
${bodyHtml}
</main>
<script>${SWITCH_SCRIPT}${STEP_SCRIPT}</script>
</body>
</html>`;
}

// What the browser side of WebAuthn needs on every page that uses it.
const B64U_SCRIPT = `
  function b64uToBuf(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }
  function bufToB64u(buf) {
    var u8 = new Uint8Array(buf), s = "";
    for (var i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
    return btoa(s).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
  }
  // a challenge is either base64url bytes or a text token
  function challengeBuf(c) {
    if (/^[A-Za-z0-9_-]+$/.test(c)) { try { return b64uToBuf(c); } catch (e) {} }
    return new TextEncoder().encode(c).buffer;
  }`;

// `once`: "this site only" starts ticked (a sign-in that had it comes back
// here); the box is shown only when an app's request waits for this sign-in.
function renderLoginPage({ providers, returnTo, pendingId, errorMsg, canRegister = true, allowed = [], appName = "", canOnce = true, once = false, canQr = true, checks = false }) {
  // an app that takes only some ways of signing in shows only those
  providers = providers.filter((p) => methodIn(allowed, "oauth:" + p.id));
  const withPasskey = methodIn(allowed, "passkey"), withPassword = methodIn(allowed, "password");
  const withQr = canQr && methodIn(allowed, "qr");
  canRegister = canRegister && withPassword;
  const nextTarget = pendingId
    ? `/authorize?pending=${encodeURIComponent(pendingId)}`
    : safeReturnTo(returnTo, "/account");
  canOnce = canOnce && !!pendingOf(nextTarget);
  once = once && canOnce;

  const oauthButtons = providers.map((p) => {
    const qs = new URLSearchParams();
    qs.set("return_to", nextTarget);
    if (once) qs.set("once", "1");
    const cls = p.id === "linuxdo" ? "btn wide-btn brandbtn" : "btn wide-btn";
    return `<a class="${cls}" data-provider href="/login/oauth/${encodeURIComponent(p.id)}?${qs.toString()}">${t(`使用 ${p.name} 继续`, `Continue with ${p.name}`)}</a>`;
  }).join("\n");

  const body = `
<div class="login">
  <h1>${t("登录 fucloudflare", "Sign in to fucloudflare")}</h1>
  <p class="sub">${t("一个账户登录面板及所有接入的应用。", "One account for the dashboard and every connected app.")}</p>
  <div id="auth-err" class="alert${errorMsg ? "" : " hidden"}" role="alert">${errorMsg ? errorText(errorMsg) : ""}</div>
${canOnce ? `
  <label class="once"><input type="checkbox" id="once" autocomplete="off"${once ? " checked" : ""}>
    <span>${t("仅授权本网站", "This site only")}
      <small>${appName
        ? t(`这次登录只用来授权 ${appName}，不会登录 fucloudflare。下次授权需要重新登录。`, `This sign-in only authorizes ${appName} and does not sign you in to fucloudflare. The next authorization asks you to sign in again.`)
        : t("这次登录只用来授权当前应用，不会登录 fucloudflare。下次授权需要重新登录。", "This sign-in only authorizes the current app and does not sign you in to fucloudflare. The next authorization asks you to sign in again.")}</small></span></label>
` : ""}
  <div class="stack">
    ${withPasskey ? `<button type="button" id="btn-passkey" class="pri wide-btn">${KEY_SVG}${t("使用通行密钥登录", "Sign in with a passkey")}</button>` : ""}
    ${oauthButtons}
    ${withQr ? `<button type="button" id="btn-qr" class="wide-btn" aria-expanded="false" aria-controls="qr-panel">${QR_SVG}${t("用手机扫码登录", "Sign in with your phone")}</button>
    <button type="button" id="btn-scan" class="wide-btn" aria-expanded="false" aria-controls="scan-panel">${SCAN_SVG}${t("扫描已有的授权二维码", "Scan a sign-in code you have")}</button>` : ""}
  </div>
${withQr ? `
  <div id="qr-panel" class="qr-panel hidden" aria-live="polite">
    <div class="qr-tile" id="qr-code"></div>
    <p class="qr-number hidden" id="qr-number"></p>
    <p class="sub" id="qr-text" style="margin:0 0 10px"></p>
    <button type="button" class="sm" id="qr-again">${t("换一张", "New code")}</button>
    <button type="button" class="ghost sm" id="qr-close">${t("收起", "Close")}</button>
  </div>
  <div id="scan-panel" class="qr-panel hidden">
    <div class="scan-view hidden" id="scan-view"><video id="scan-video" playsinline muted></video></div>
    <p class="qr-number hidden" id="scan-number"></p>
    <p class="sub" id="scan-text" style="margin:0 0 10px" aria-live="polite"></p>
    <button type="button" class="sm hidden" id="scan-again">${t("再扫一次", "Scan again")}</button>
    <button type="button" class="sm" id="scan-pick">${t("选一张图片", "Pick a picture")}</button>
    <button type="button" class="ghost sm" id="scan-close">${t("收起", "Close")}</button>
    <input type="file" id="scan-file" accept="image/*" class="hidden" tabindex="-1">
  </div>
` : ""}
${withPassword ? `
  <div class="divider${withPasskey || withQr || providers.length ? "" : " hidden"}">${t("或使用邮箱和密码", "or use email and password")}</div>
` : ""}
  <div class="tabs${canRegister ? "" : " hidden"}" role="tablist">
    <button type="button" class="tab on" id="tab-login" role="tab">${t("登录", "Sign in")}</button>
    <button type="button" class="tab" id="tab-register" role="tab">${t("注册", "Create account")}</button>
  </div>

  <form id="form-login"${withPassword ? "" : ' class="hidden"'}>
    <label for="login-id">${t("邮箱或用户名", "Email or username")}</label>
    <input id="login-id" name="identifier" required autocomplete="username webauthn">
    <label for="login-pw">${t("密码", "Password")}</label>
    <input id="login-pw" name="password" type="password" required autocomplete="current-password">
    <button type="submit" class="pri wide-btn">${t("登录", "Sign in")}</button>
    ${checks ? `<p class="sub" style="margin:10px 0 0">${t("登录前会先做一次人机验证。", "A human check comes first.")}</p>` : ""}
  </form>

  <form id="form-register" class="hidden">
    <label for="reg-email">${t("邮箱", "Email")}</label>
    <input id="reg-email" name="email" type="email" required autocomplete="email">
    <label for="reg-user">${t("用户名", "Username")}</label>
    <input id="reg-user" name="username" required autocomplete="username">
    <label for="reg-name">${t("显示名称（可选）", "Display name (optional)")}</label>
    <input id="reg-name" name="name" autocomplete="name">
    <label for="reg-pw">${t("密码（至少 8 位）", "Password (at least 8 characters)")}</label>
    <input id="reg-pw" name="password" type="password" minlength="8" required autocomplete="new-password">
    <button type="submit" class="pri wide-btn">${t("创建账户", "Create account")}</button>
    ${checks ? `<p class="sub" style="margin:10px 0 0">${t("注册前会先做一次人机验证。", "A human check comes first.")}</p>` : ""}
  </form>
</div>
<p class="foot">${t("由 fucloudflare 提供的 OAuth 2.0 / OpenID Connect 登录", "OAuth 2.0 / OpenID Connect sign-in by fucloudflare")}</p>
<script>
(function() {
  var nextUrl = ${scriptJson(nextTarget)};
  var errBox = document.getElementById("auth-err");
  function showErr(msg) {
    errBox.textContent = msg;
    errBox.classList.remove("hidden");
  }
  ${B64U_SCRIPT}
  ${ERROR_SCRIPT}
  ${CHECK_SCRIPT}
  function busy(btn, on) { btn.disabled = on; }
  var onceBox = document.getElementById("once");
  function once() { return !!(onceBox && onceBox.checked); }
  // the providers' links say it too; pageshow: a page the browser kept comes
  // back with the box as it was left
  function syncOnce() {
    document.querySelectorAll("a[data-provider]").forEach(function(a) {
      var u = new URL(a.href);
      if (once()) u.searchParams.set("once", "1"); else u.searchParams.delete("once");
      a.href = u.pathname + u.search;
    });
  }
  if (onceBox) { onceBox.onchange = syncOnce; window.addEventListener("pageshow", syncOnce); syncOnce(); }

  function pick(login) {
    document.getElementById("tab-login").classList.toggle("on", login);
    document.getElementById("tab-register").classList.toggle("on", !login);
    document.getElementById("form-login").classList.toggle("hidden", !login);
    document.getElementById("form-register").classList.toggle("hidden", login);
    errBox.classList.add("hidden");
  }
  document.getElementById("tab-login").onclick = function() { pick(true); };
  document.getElementById("tab-register").onclick = function() { pick(false); };

  async function post(path, data) {
    var r = await checked(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(data) });
    var d = {};
    try { d = await r.json(); } catch (e) {}
    if (CHECK(r)) d = { error: "human_check_failed" };
    return { ok: r.ok, d: d };
  }

  document.getElementById("form-login").onsubmit = async function(e) {
    e.preventDefault();
    errBox.classList.add("hidden");
    var btn = this.querySelector("button[type=submit]"); busy(btn, true);
    try {
      var res = await post("/login/password", {
        identifier: document.getElementById("login-id").value,
        password: document.getElementById("login-pw").value,
        once: once(),
        return_to: nextUrl
      });
      if (!res.ok) return showErr(E(res.d.error, "登录失败", "Sign in failed"));
      location.href = res.d.redirect || nextUrl;
    } finally { busy(btn, false); }
  };

  document.getElementById("form-register").onsubmit = async function(e) {
    e.preventDefault();
    errBox.classList.add("hidden");
    var btn = this.querySelector("button[type=submit]"); busy(btn, true);
    try {
      var res = await post("/register", {
        email: document.getElementById("reg-email").value,
        username: document.getElementById("reg-user").value,
        name: document.getElementById("reg-name").value,
        password: document.getElementById("reg-pw").value,
        once: once(),
        return_to: nextUrl
      });
      if (!res.ok) return showErr(E(res.d.error, "注册失败", "Registration failed"));
      location.href = res.d.redirect || nextUrl;
    } finally { busy(btn, false); }
  };

  if (document.getElementById("btn-passkey")) document.getElementById("btn-passkey").onclick = async function() {
    errBox.classList.add("hidden");
    if (!window.PublicKeyCredential) return showErr(L("这个浏览器不支持通行密钥。", "This browser does not support passkeys."));
    var btn = this; busy(btn, true);
    try {
      var begin = await post("/login/passkey/begin", {});
      if (!begin.ok) return showErr(E(begin.d.error, "无法开始通行密钥登录", "Could not start passkey sign-in"));
      var beginData = begin.d;
      var pk = beginData.publicKey;
      pk.challenge = challengeBuf(pk.challenge);
      if (pk.allowCredentials) {
        pk.allowCredentials = pk.allowCredentials.map(function(c) {
          return Object.assign({}, c, { id: b64uToBuf(c.id) });
        });
      }
      var cred = await navigator.credentials.get({ publicKey: pk });
      var fin = await post("/login/passkey/finish", {
        challenge_id: beginData.challenge_id,
        id: cred.id,
        rawId: bufToB64u(cred.rawId),
        response: {
          clientDataJSON: bufToB64u(cred.response.clientDataJSON),
          authenticatorData: bufToB64u(cred.response.authenticatorData),
          signature: bufToB64u(cred.response.signature),
          userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null
        },
        once: once(),
        return_to: nextUrl
      });
      if (!fin.ok) return showErr(E(fin.d.error, "通行密钥验证失败", "Passkey verification failed"));
      location.href = fin.d.redirect || nextUrl;
    } catch (err) {
      showErr(err && err.name === "NotAllowedError" ? L("已取消或超时。", "Cancelled or timed out.") : (err && err.message) || L("通行密钥登录已取消", "Passkey sign-in cancelled"));
    } finally { busy(btn, false); }
  };
${withQr ? `
  ${QR_DRAW_SCRIPT}
  ${QR_WAIT_SCRIPT}
  // a code is made when asked for, never by just opening the page
  var qr = function(id) { return document.getElementById(id); }, stopQr = null, qrTurn = 0, qrOn = false;
  function qrShow(code, number, text) {
    qr("qr-code").classList.toggle("hidden", !code); qr("qr-number").classList.toggle("hidden", !number);
    if (code && code !== true) qr("qr-code").innerHTML = code;
    qr("qr-number").textContent = number || ""; qr("qr-text").textContent = text;
  }
  function qrClose() { qrTurn++; qrOn = false; busy(qr("btn-qr"), false); busy(qr("qr-again"), false); if (stopQr) stopQr(); stopQr = null; qr("qr-panel").classList.add("hidden"); qr("btn-qr").setAttribute("aria-expanded", "false"); qr("qr-code").textContent = ""; }
  async function qrOpen() {
    var turn = ++qrTurn;
    qrOn = true;
    if (stopQr) stopQr(); stopQr = null;
    errBox.classList.add("hidden");
    busy(qr("btn-qr"), true); busy(qr("qr-again"), true);
    var res;
    try { res = await post("/login/qr/begin", { return_to: nextUrl, once: once() }); } catch (e) { res = { ok: false, d: {} }; }
    if (turn !== qrTurn) return;
    busy(qr("btn-qr"), false); busy(qr("qr-again"), false);
    if (!res.ok) { qrClose(); return showErr(E(res.d.error, "暂时拿不到二维码，请再试一次", "Could not get a code, try again")); }
    qr("qr-panel").classList.remove("hidden"); qr("btn-qr").setAttribute("aria-expanded", "true");
    var hint = L("用已登录 fucloudflare 的手机，打开相机扫这个码。3 分钟内有效。", "Scan this with the camera of a phone that is signed in to fucloudflare. Good for 3 minutes.");
    qrShow(qrSvg(res.d.address), "", hint);
    stopQr = qrWait(res.d.id, res.d.expires_in, nextUrl, function(state, d) {
      if (turn !== qrTurn) return;
      if (state === "waiting") return;
      if (state === "scanned") return qrShow(false, d.number, L("已扫码。在手机上输入这个数字，再点同意。", "Scanned. Type this number on the phone, then agree."));
      if (state === "done") return qrShow(false, "", L("已同意，正在登录…", "Agreed, signing you in…"));
      qrShow(false, "", state === "refused" ? L("手机上拒绝了这次登录。", "The phone refused this sign-in.") : state === "expired" ? L("二维码已过期。", "This code has expired.") : E(d.error, "登录没有成功，请换一张再试。", "That did not work. Get a new code."));
    });
  }
  qr("btn-qr").onclick = function() { scanClose(); if (qrOn) qrClose(); else qrOpen(); };
  qr("qr-again").onclick = qrOpen;
  qr("qr-close").onclick = qrClose;
  // the code says whether it is for this site only, so a change makes another
  if (onceBox) onceBox.addEventListener("change", function() { if (qrOn) qrOpen(); });

  // Reading a fixed code the visitor has, with this device's camera or from a
  // picture. Only this site's own codes are taken, and only as text: no
  // address in a code is ever opened.
  var scanOn = false, scanTurn = 0, stopCam = null, stopScan = null, scanLoad = null;
  function scanSay(text) { if (qr("scan-text").textContent !== text) qr("scan-text").textContent = text; }
  var camTimer = 0, camAway = false;
  function camOff() { clearTimeout(camTimer); camAway = false; if (stopCam) stopCam(); stopCam = null; qr("scan-view").classList.add("hidden"); }
  // once a code was sent, whether it is for this site only is settled
  function settled(on) { if (onceBox) onceBox.disabled = on; }
  function scanReset() { scanTurn++; camOff(); if (stopScan) stopScan(); stopScan = null; settled(false); qr("scan-number").classList.add("hidden"); qr("scan-again").classList.add("hidden"); qr("scan-pick").classList.remove("hidden"); }
  function scanClose() { if (!scanOn) return; scanOn = false; scanReset(); qr("scan-panel").classList.add("hidden"); qr("btn-scan").setAttribute("aria-expanded", "false"); }
  // the code a text is: "<id>.<secret>", or "" when it is none of this site
  function ownCode(text) {
    var u, m;
    try { u = new URL(text); } catch (e) { return ""; }
    m = u.origin === location.origin && u.pathname === "/qr/k" && !u.search && /^#([A-Za-z0-9_-]{12}[.][A-Za-z0-9_-]{32})$/.exec(u.hash);
    return m ? m[1] : "";
  }
  function notOurs(list) {
    return list.some(function(x) { return String(x).indexOf(location.origin) === 0 && /^[/]qr[/][A-Za-z0-9_-]{22}$/.test(String(x).slice(location.origin.length)); })
      ? L("这是另一台设备登录页上的二维码，要用已经登录的手机去扫。这里只能扫账户页里做的授权二维码。", "That code is on another device's sign-in page: scan it with a phone that is signed in. This page takes the codes made on the account page.")
      : L("这不是本站的授权二维码。", "That is not a sign-in code of this site.");
  }
  function scanEnd(text) { stopScan = null; settled(false); qr("scan-number").classList.add("hidden"); qr("scan-again").classList.remove("hidden"); qr("scan-pick").classList.remove("hidden"); scanSay(text); }
  async function scanReady() {
    if (window.qrCamera) return true;
    if (!scanLoad) scanLoad = new Promise(function(done) {
      var s = document.createElement("script"); s.src = "/qr/scan.js";
      s.onload = done; s.onerror = function() { s.remove(); done(); };
      document.head.appendChild(s);
    });
    await scanLoad; scanLoad = null;
    return !!window.qrCamera;
  }
  async function scanOpen() {
    qrClose(); errBox.classList.add("hidden");
    scanOn = true; scanReset();
    var turn = scanTurn;
    qr("scan-panel").classList.remove("hidden"); qr("btn-scan").setAttribute("aria-expanded", "true");
    scanSay(L("正在打开摄像头…", "Opening the camera…"));
    var ready = await scanReady();
    if (turn !== scanTurn) return;
    if (!ready) return scanEnd(L("扫码功能没有加载出来，请再试一次。", "The scanner did not load. Try again."));
    qr("scan-view").classList.remove("hidden");
    var strange = 0, hint = L("把授权二维码放进画面里，会自动识别。没有摄像头也可以选一张图片。", "Hold the code in view: it is read by itself. Without a camera, pick a picture of it.");
    scanSay(hint);
    stopCam = window.qrCamera(qr("scan-video"), function(list) {
      if (turn !== scanTurn) return;
      var code = list.map(ownCode).filter(Boolean)[0];
      if (code) return scanUse(code);
      if (++strange > 1) scanSay(notOurs(list));
    }, function(why) {
      if (turn !== scanTurn) return;
      camOff(); qr("scan-again").classList.remove("hidden");
      scanSay(why === "denied" ? L("没有拿到摄像头权限。可以在浏览器里允许后再扫，或者选一张二维码图片。", "The camera was not allowed. Allow it in the browser and scan again, or pick a picture of the code.")
        : why === "failed" ? L("摄像头打不开，可能正被别的程序使用。可以选一张二维码图片。", "The camera did not open: another program may be using it. You can pick a picture of the code.")
          : L("这台设备没有可以用的摄像头，请选一张二维码图片。", "There is no camera to use here. Pick a picture of the code."));
    });
    camTimer = setTimeout(function() { if (turn === scanTurn && stopCam) { camOff(); scanEnd(L("一直没扫到，摄像头先关掉了。", "Nothing was read, so the camera is off again.")); } }, 120000);
  }
  // no camera behind the visitor's back: off with the page out of sight, on again after
  document.addEventListener("visibilitychange", function() {
    if (document.hidden) { if (stopCam) { camOff(); camAway = true; } }
    else if (camAway && scanOn) scanOpen();
  });
  async function scanUse(code) {
    scanReset(); settled(true); qr("scan-pick").classList.add("hidden");
    var turn = scanTurn;
    errBox.classList.add("hidden");
    scanSay(L("读到了，正在请求登录…", "Got it, asking to sign in…"));
    var res;
    try { res = await post("/login/qr/scan", { code: code, return_to: nextUrl, once: once() }); } catch (e) { res = { ok: false, d: {} }; }
    if (turn !== scanTurn) return;
    if (!res.ok) return scanEnd(E(res.d.error === "not_found" ? "" : res.d.error, "没有成功，请再试一次", "That did not work, try again"));
    var d = res.d;
    if (d.auto) scanSay(L("正在登录 " + d.account + " 的账户…", "Signing in to the account of " + d.account + "…"));
    else {
      qr("scan-number").textContent = d.number; qr("scan-number").classList.remove("hidden");
      scanSay(L("这是 " + d.account + " 的授权码。在已登录的设备上打开账户页 " + location.host + "/account，点开顶部的登录请求，输入上面的数字。", "This code is for the account of " + d.account + ". On a device that is signed in, open the account page " + location.host + "/account, open the request at the top and type the number above."));
    }
    stopScan = qrWait(d.id, d.expires_in, nextUrl, function(state, x) {
      if (turn !== scanTurn || state === "waiting" || state === "scanned") return;
      if (state === "done") { qr("scan-number").classList.add("hidden"); return scanSay(L("正在登录…", "Signing you in…")); }
      scanEnd(state === "refused" ? L("对方没有同意这次登录。", "The owner did not agree.") : state === "expired" ? L("等太久了，这次请求已过期。", "This took too long and the request expired.") : E(x.error, "登录没有成功，请再试一次。", "The sign-in did not work. Try again."));
    }, d.auto);
  }
  qr("btn-scan").onclick = function() { if (scanOn) scanClose(); else scanOpen(); };
  qr("scan-again").onclick = scanOpen;
  qr("scan-close").onclick = scanClose;
  qr("scan-pick").onclick = function() { qr("scan-file").click(); };
  qr("scan-file").onchange = async function() {
    var file = this.files[0]; this.value = "";
    if (!file || !scanOn) return;
    scanReset(); qr("scan-again").classList.remove("hidden");
    var turn = scanTurn, list = null;
    scanSay(L("正在识别…", "Reading it…"));
    if (await scanReady()) list = await window.qrPicture(file).catch(function() { return null; });
    if (turn !== scanTurn) return;
    var code = (list || []).map(ownCode).filter(Boolean)[0];
    if (code) return scanUse(code);
    scanSay(!list ? L("这张图片打不开，请换一张。", "This picture does not open. Try another.") : list.length ? notOurs(list) : L("这张图片里没找到二维码，请换一张清楚一点的。", "No code was found in this picture. Try a clearer one."));
  };
` : ""}
})();
</script>
`;
  return renderShell("登录 Sign in", body);
}

function renderConsentPage({ client, user, scope, pendingId, csrfToken = "", redirectUri = "", canRemember = false, once = false }) {
  let scopes = scope.split(/\s+/).filter(Boolean);
  // a plain OAuth 2 request (no `openid`) is given everything (see
  // userClaims), so that is what the page lists
  if (!scopes.includes("openid")) scopes = [...new Set(["profile", "email", ...scopes])];
  let backTo = "";
  try { backTo = new URL(redirectUri).host; } catch (_) {}
  const scopeDesc = {
    openid: ["确认你的身份", "Confirm who you are (OpenID)"],
    profile: ["读取你的名称、用户名、头像、角色和绑定的第三方登录", "Read your name, username, avatar, role and linked sign-ins"],
    email: ["读取你的邮箱地址", "Read your email address"],
    offline_access: ["在你离线时保持访问（刷新令牌）", "Keep access while you are away (refresh token)"],
  };
  const items = scopes.map((s) => {
    const [zh, en] = scopeDesc[s] || ["访问所请求的权限", "Access the requested scope"];
    return `<li>${t(zh, en)}<br><code>${escapeHtml(s)}</code></li>`;
  }).join("");
  const initial = escapeHtml((client.name || "?").trim().slice(0, 1).toUpperCase());

  const body = `
<div class="login">
  <div class="app"><i>${initial}</i><div><b style="color:var(--strong);font-weight:500">${escapeHtml(client.name)}</b><br><small style="color:var(--sub)">${t("请求访问你的 fucloudflare 账户", "wants to access your fucloudflare account")}</small></div></div>
  <h1>${t(`授权 ${client.name}`, `Authorize ${client.name}`)}</h1>
  <p class="sub">${t("当前登录：", "Signed in as ")}<b style="color:var(--strong);font-weight:500">${escapeHtml(user.email || user.username || user.id)}</b></p>
  <p style="margin:0 0 10px;font-size:13.5px">${t("它将能够：", "It will be able to:")}</p>
  <ul class="scopes">${items}</ul>
  ${backTo ? `<p class="sub" style="margin:0 0 10px">${t("允许后会回到", "Allowing takes you back to")} <span class="mono">${escapeHtml(backTo)}</span></p>` : ""}
  ${once ? `<p class="sub" style="margin:0 0 10px">${t("仅授权本网站：选完后不会保持 fucloudflare 登录。", "This site only: you will not stay signed in to fucloudflare.")}</p>` : ""}
  <form method="POST" action="/authorize/consent" class="actions">
    <input type="hidden" name="pending_id" value="${escapeHtml(pendingId)}">
    <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
    ${canRemember ? `<label style="display:flex;gap:8px;align-items:center;font-weight:400;font-size:13px;margin:0 0 12px;flex-basis:100%"><input type="checkbox" name="remember" value="1" style="width:auto;height:auto"> ${t("在这个浏览器上记住，以后不再询问（可在账户页撤销）", "Remember in this browser and don't ask again (revoke it on your account page)")}</label>` : ""}
    <button type="submit" name="decision" value="deny">${t("拒绝", "Deny")}</button>
    <button type="submit" name="decision" value="allow" class="pri">${t("允许", "Allow")}</button>
  </form>
</div>
<p class="foot">${t("授权后可随时在账户页撤销会话和记住的授权。", "You can revoke sessions and remembered approvals any time from your account page.")}</p>
`;
  return renderShell("授权 Authorize", body);
}

function renderAccountPage({ env, user, passkeys, identities, sessions, allProviders, csrfToken = "", twoStep = null, emails = [], skips = [], qrCodes = [], qrUses = [], qrRequests = [] }) {
  const primary = normEmail(user.email);
  const emailRows = emails.map((e) => `
      <div class="row">
        <div><b><span class="mono">${escapeHtml(e.email)}</span>${emailTags(e, primary)}</b>
          <small>${emailSources(e).map((x) => emailSourceText(x, allProviders)).join(" · ")}</small></div>
        <div style="display:flex;gap:6px">${e.verified && e.email !== primary ? `<button type="button" class="sm" data-action="primary-email" data-id="${escapeHtml(e.email)}">${t("设为主要", "Make primary")}</button>` : ""}
        ${e.email !== primary && emails.length > 1 ? `<button type="button" class="outbad sm" data-action="del-email" data-id="${escapeHtml(e.email)}">${t("删除", "Remove")}</button>` : ""}</div>
      </div>`).join("") || `<p class="empty">${t("还没有邮箱。", "No addresses yet.")}</p>`;
  const linkedMap = {};
  identities.forEach((i) => { linkedMap[i.provider] = i; });

  const passkeyRows = passkeys.length
    ? passkeys.map((pk) => `
      <div class="row">
        <div><b>${escapeHtml(pk.name)}</b><small>${t(`创建于 ${fmtDate(pk.created_at)}`, `added ${fmtDate(pk.created_at)}`)} · ${pk.uses
          ? t(`登录 ${pk.uses} 次，上次 ${fmtDate(pk.last_used_at)}`, `${pk.uses} sign-in${pk.uses === 1 ? "" : "s"}, last ${fmtDate(pk.last_used_at)}`)
          : pk.last_used_at > pk.created_at ? t(`上次使用 ${fmtDate(pk.last_used_at)}`, `last used ${fmtDate(pk.last_used_at)}`) : t("还没用它登录过", "not used to sign in yet")}</small></div>
        <button type="button" class="outbad sm" data-action="del-passkey" data-id="${escapeHtml(pk.id)}">${t("删除", "Remove")}</button>
      </div>`).join("")
    : `<p class="empty">${t("还没有通行密钥。添加一个，下次用指纹、面容或安全密钥直接登录。", "No passkeys yet. Add one to sign in with your fingerprint, face or security key.")}</p>`;

  const identityRows = allProviders.map((p) => {
    const linked = linkedMap[p.id];
    if (linked) {
      return `
      <div class="row">
        <div><b>${escapeHtml(p.name)} <span class="tag ok">${t("已连接", "Connected")}</span></b><small>${escapeHtml(linked.username || linked.email || linked.provider_user_id)}</small></div>
        <button type="button" class="outbad sm" data-action="unlink-provider" data-id="${escapeHtml(p.id)}">${t("解除绑定", "Unlink")}</button>
      </div>`;
    }
    return `
      <div class="row">
        <div><b>${escapeHtml(p.name)}</b><small>${t("未连接", "Not connected")}</small></div>
        <button type="button" class="sm" data-action="link-provider" data-id="${escapeHtml(p.id)}">${t("连接", "Connect")}</button>
      </div>`;
  }).join("") || `<p class="empty">${t("还没有配置第三方登录。", "No external sign-in providers are configured.")}</p>`;

  const sessionRows = sessions.map((s) => `
    <div class="row">
      <div><b><span class="mono">${escapeHtml(s.sid.slice(0, 10))}…</span> ${s.current ? `<span class="tag pri">${t("当前", "This device")}</span>` : ""}</b>
        <small>${addressHtml(env, s.ip)} · ${escapeHtml((s.ua || "Browser").slice(0, 72))}</small>${s.via ? `<small>${s.via === "qr" ? t("扫码登录", "signed in by QR code") : t(`用授权码“${String(s.via).slice(5)}”登录`, `signed in with the code \u201c${String(s.via).slice(5)}\u201d`)}</small>` : ""}</div>
      <button type="button" class="outbad sm" data-action="revoke-session" data-id="${escapeHtml(s.ref)}">${s.current ? t("退出", "Sign out") : t("撤销", "Revoke")}</button>
    </div>
  `).join("") || `<p class="empty">${t("没有活动会话。", "No active sessions.")}</p>`;

  const skipRows = skips.map((k) => `
    <div class="row">
      <div><b>${escapeHtml(k.client_name || k.client_id)}</b>
        <small>${escapeHtml((k.ua || "Browser").slice(0, 72))} · ${t("记住于", "remembered")} ${fmtDate(k.created_at)}${k.last_used_at ? " · " + t("上次用于", "last used") + " " + fmtDate(k.last_used_at) : ""} · ${t("到期", "until")} ${fmtDate(k.expires_at)}</small>
        <small class="mono">${escapeHtml(k.scope)}</small></div>
      <button type="button" class="outbad sm" data-action="revoke-skip" data-id="${escapeHtml(k.id)}">${t("撤销", "Revoke")}</button>
    </div>`).join("") || `<p class="empty">${t("没有记住的授权。在授权确认页勾选“在这个浏览器上记住”后会出现在这里。", "Nothing remembered. Ticking \u201cremember in this browser\u201d on a consent screen lists it here.")}</p>`;

  const display = user.name || user.username || user.email || "";
  const body = `
${renderQrWaiting(qrRequests, qrCodes.length > 0)}
<div class="card"><div class="hd">
  <div class="who"><span class="avatar">${escapeHtml(display.trim().slice(0, 1).toUpperCase() || "?")}</span>
    <div><h1 style="font-size:24px;margin:0">${escapeHtml(display)}</h1>
    <p class="sub" style="margin:2px 0 0">${escapeHtml(user.email || "")} <span class="tag">${escapeHtml(user.role)}</span></p></div></div>
  <form method="POST" action="/logout" style="margin:0">
    <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
    <button type="submit" class="sm">${t("退出登录", "Sign out")}</button>
  </form>
</div></div>

<div class="card">
  <div class="hd"><div><h2>${t("邮箱", "Email addresses")}</h2><small style="color:var(--sub)">${t("应用看到的是主要邮箱。只有已验证的邮箱（第三方登录确认过的，或管理员标记的）能让你进入只对名单开放的应用。暂时不能在这里添加邮箱。", "Apps are told your primary address. Only a verified address (confirmed by a sign-in provider, or marked by an administrator) gets you into an app that takes only those on its list. Addresses cannot be added here yet.")}</small></div></div>
  <div class="bd">${emailRows}</div>
</div>

<div class="card">
  <div class="hd"><h2>${t("通行密钥", "Passkeys")}</h2><button type="button" id="btn-add-pk" class="pri sm">${t("添加通行密钥", "Add a passkey")}</button></div>
  <div class="bd"><div id="pk-msg" class="alert hidden" style="margin-top:12px"></div>${passkeyRows}</div>
</div>

${twoStep ? renderPasswordCard(!!twoStep.password_hash) : ""}

${twoStep ? renderTwoStepCard({ user: twoStep, hasPasskey: passkeys.length > 0 }) : ""}

${renderQrCodesCard(env, qrCodes, sessions, qrUses)}

<div class="card">
  <div class="hd"><h2>${t("已连接的账户", "Connected accounts")}</h2></div>
  <div class="bd">${identityRows}</div>
</div>

<div class="card">
  <div class="hd"><h2>${t("登录会话", "Sessions")}</h2></div>
  <div class="bd">${sessionRows}</div>
</div>

<div class="card">
  <div class="hd"><div><h2>${t("记住的授权", "Remembered approvals")}</h2><small style="color:var(--sub)">${t("这些应用在对应的浏览器上不再弹授权确认页。撤销后那个浏览器下次会重新询问。", "These apps skip the consent screen in the browser that remembered them. Revoked, that browser asks again next time.")}</small></div></div>
  <div class="bd">${skipRows}</div>
</div>

<script>
(function() {
  var csrfToken = ${scriptJson(csrfToken)};
  ${B64U_SCRIPT}
  ${ERROR_SCRIPT}
  var msgEl = document.getElementById("pk-msg");
  function showMsg(txt, ok) {
    msgEl.textContent = txt;
    msgEl.className = "alert" + (ok ? " ok" : "");
  }

  document.getElementById("btn-add-pk").onclick = async function() {
    if (!window.PublicKeyCredential) return showMsg(L("这个浏览器不支持通行密钥。", "This browser does not support passkeys."));
    var btn = this; btn.disabled = true;
    try {
      var r1 = await fetch("/register/passkey/begin", { method: "POST", headers: { "content-type": "application/json", "x-csrf-token": csrfToken }, body: "{}" });
      var d1 = await r1.json();
      if (!r1.ok) return showMsg(E(d1.error, "无法开始添加通行密钥", "Could not start adding a passkey"));
      var pk = d1.publicKey;
      pk.challenge = challengeBuf(pk.challenge);
      pk.user.id = b64uToBuf(pk.user.id);
      if (pk.excludeCredentials) pk.excludeCredentials = pk.excludeCredentials.map(function(c) { return Object.assign({}, c, { id: b64uToBuf(c.id) }); });
      var cred = await navigator.credentials.create({ publicKey: pk });
      var r2 = await fetch("/register/passkey/finish", {
        method: "POST",
        headers: { "content-type": "application/json", "x-csrf-token": csrfToken },
        body: JSON.stringify({
          challenge_id: d1.challenge_id,
          name: L("通行密钥", "Passkey") + " (" + new Date().toISOString().slice(0, 10) + ")",
          id: cred.id,
          rawId: bufToB64u(cred.rawId),
          response: {
            clientDataJSON: bufToB64u(cred.response.clientDataJSON),
            attestationObject: bufToB64u(cred.response.attestationObject)
          }
        })
      });
      var d2 = await r2.json();
      if (!r2.ok) return showMsg(E(d2.error, "添加通行密钥失败", "Adding the passkey failed"));
      location.reload();
    } catch (e) {
      showMsg(e && e.name === "NotAllowedError" ? L("已取消或超时。", "Cancelled or timed out.") : (e && e.message) || L("已取消", "Cancelled"));
    } finally { btn.disabled = false; }
  };

  var confirmText = {
    "del-passkey": ["删除这个通行密钥？", "Remove this passkey?"],
    "unlink-provider": ["解除与这个账户的绑定？", "Unlink this account?"],
    "revoke-session": ["撤销这个会话？", "Revoke this session?"],
    "revoke-skip": ["撤销这条记住的授权？那个浏览器下次会重新询问。", "Revoke this? That browser will ask again next time."],
    "del-email": ["删除这个邮箱？", "Remove this address?"],
    "primary-email": ["把这个邮箱设为主要邮箱？应用之后看到的是它。", "Make this your primary address? Apps are told this one from now on."]
  };
  var paths = { "link-provider": ["/account/identity/link", "provider"], "del-passkey": ["/account/passkey/delete", "id"], "unlink-provider": ["/account/identity/unlink", "provider"], "revoke-session": ["/account/session/revoke", "sid"], "revoke-skip": ["/account/consent-skip/revoke", "id"],
    "del-email": ["/account/email/remove", "email"], "primary-email": ["/account/email/primary", "email"] };
  document.addEventListener("click", async function(e) {
    var btn = e.target && e.target.closest ? e.target.closest("[data-action]") : null;
    if (!btn) return;
    var act = btn.getAttribute("data-action");
    if (!paths[act] || (confirmText[act] && !confirm(L(confirmText[act][0], confirmText[act][1])))) return;
    var body = {}; body[paths[act][1]] = btn.getAttribute("data-id") || "";
    btn.disabled = true;
    var r = await fetch(paths[act][0], { method: "POST", headers: { "content-type": "application/json", "x-csrf-token": csrfToken }, body: JSON.stringify(body) });
    if (!r.ok) { var d = {}; try { d = await r.json(); } catch (x) {} btn.disabled = false; if (!d.redirect) alert(E(d.error, "操作失败", "That did not work")); return; }
    if (act === "link-provider") { location.href = (await r.json()).redirect; return; }
    location.reload();
  });
  ${PASSWORD_SCRIPT}
  ${TWO_STEP_SCRIPT}
  ${QR_CODES_SCRIPT}
})();
</script>
`;
  const navRight = user.role === "admin" ? `<a class="btn ghost sm" href="/admin">${t("管理", "Admin")}</a>` : "";
  return renderShell("账户 Account", body, { wide: true, navRight });
}

// ---- Administration (/admin): everything about this sign-in service is set here ----

const PROVIDER_PRESETS = {
  linuxdo: { name: "Linux.do Connect", authorize_url: "https://connect.linux.do/oauth2/authorize", token_url: "https://connect.linux.do/oauth2/token", userinfo_url: "https://connect.linux.do/api/user", scopes: "read" },
  github: { name: "GitHub", authorize_url: "https://github.com/login/oauth/authorize", token_url: "https://github.com/login/oauth/access_token", userinfo_url: "https://api.github.com/user", scopes: "read:user user:email" },
  google: { name: "Google", authorize_url: "https://accounts.google.com/o/oauth2/v2/auth", token_url: "https://oauth2.googleapis.com/token", userinfo_url: "https://openidconnect.googleapis.com/v1/userinfo", scopes: "openid email profile" },
};
const BUILTIN_CLIENT = "dashboard-fucloudflare";

function fmtDate(sec) {
  return sec ? new Date(sec * 1000).toISOString().slice(0, 10) : "";
}

// To the minute, in the reader's own time once the page has run its script.
function fmtDateTime(sec) {
  return `<time data-at="${Number(sec) || 0}">${sec ? new Date(sec * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC" : ""}</time>`;
}

async function requireAdmin(request, env) {
  const session = await getSession(request, env);
  if (!session) return { error: jsonResponse({ error: "login_required" }, 401) };
  if (session.user.role !== "admin") return { error: jsonResponse({ error: "admin_only" }, 403) };
  const ruled = await strictGate(request, env, session);
  if (ruled) return { error: await ownCallStopped(request, env, session, ruled, "/admin") };
  // (what an administrator does stays when the code that opened the session is called off)
  const unproved = session.sess.code ? await proofFirst(env, session, "/admin", SESSION_TTL) : null;
  if (unproved) return { error: unproved };
  return { session };
}

function validUrl(v, allowLocalHttp) {
  try {
    const u = new URL(String(v));
    if (u.protocol === "https:") return true;
    return allowLocalHttp && u.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
  } catch (e) { return false; }
}

// A call fucf itself makes for its API and MCP (/client/v4/auth_service/clients and what
// is below it): the key is a variable that fucf sets for that one run of the script
// and never otherwise (an administrator cannot set it), so no visitor can present it.
function internalCall(request, env) {
  const key = env.FUCF_INTERNAL_KEY;
  const got = request.headers.get("x-fucf-internal");
  return typeof key === "string" && key.length >= 32 && !!got && timingSafeEqual(String(got), key);
}
const INTERNAL_ACTIONS = ["clients-list", "client-policy", "client-create", "client-update", "client-secret-reset", "rules-people", "rules-check", "person-sessions"];
// apps fucf itself signs in with (the panel's single sign-on, Access): a new
// secret, or a redirect URI taken away, would lock it out
const FUCF_CLIENTS = ["dashboard-fucloudflare", "fucf-access"];

// The redirect URIs an app is registered with; none for no app.
function redirectsOf(c) {
  try {
    const uris = JSON.parse((c && c.redirect_uris) || "[]");
    return Array.isArray(uris) ? uris : [];
  } catch { return []; }
}

// The redirect URIs an administrator gives an app, each once: 1 to 10, https
// (or http to this machine). null when they are not that.
function redirectsGiven(v) {
  const uris = Array.isArray(v) ? [...new Set(v.map(String))] : [];
  return uris.length && uris.length <= 10 && uris.every((u) => validUrl(u, true)) ? uris : null;
}

function clientView(c, admins) {
  const p = clientPolicy(c);
  return {
    client_id: c.client_id, name: c.name, redirect_uris: redirectsOf(c), trusted: !!c.trusted, consent: p.consent, created_at: c.created_at,
    allow_all: p.allowAll, allow_list: p.allowList, allow_url: p.allowUrl, allow_url_auth: p.hasAllowUrlAuth,
    login_methods: p.loginMethods, mfa_policy: p.mfa, mfa_methods: p.mfaMethods, passkey_skips_mfa: p.passkeySkips,
    admins_not_listed: adminsUnlisted(c, admins),
  };
}

async function adminsWithEmails(env) {
  const admins = [];
  for (const a of (await env.AUTH_DB.prepare("SELECT id, email, username FROM users WHERE role = 'admin'").all()).results || []) admins.push(await withVerifiedEmails(env, a));
  return admins;
}

async function handleAdminApi(request, env, url) {
  let body;
  if (internalCall(request, env)) {
    body = await parseRequestParams(request);
    if (!INTERNAL_ACTIONS.includes(body.action)) return jsonResponse({ error: "invalid_request" }, 400);
  } else {
    if (!verifySameOrigin(request, url)) return jsonResponse({ error: "csrf_origin_mismatch" }, 403);
    const gate = await requireAdmin(request, env);
    if (gate.error) return gate.error;
    const { session } = gate;
    body = await parseRequestParams(request);
    const supplied = request.headers.get("x-csrf-token") || body.csrf_token;
    if (!supplied || !session.sess.csrf_token || !timingSafeEqual(String(supplied), session.sess.csrf_token)) {
      return jsonResponse({ error: "invalid_csrf_token" }, 403);
    }
  }
  const db = env.AUTH_DB;
  const now = Math.floor(Date.now() / 1000);
  const id = String(body.id || "");
  switch (body.action) {
    case "clients-list": {
      const admins = await adminsWithEmails(env);
      const clients = ((await db.prepare("SELECT * FROM oauth_clients ORDER BY created_at").all()).results) || [];
      return jsonResponse({ ok: true, clients: clients.map((c) => clientView(c, admins)) });
    }
    // for the panel's Access pages: who there is and what each could sign in
    // and confirm with (names and kinds, never a secret)
    case "rules-people": {
      const sure = async (sql) => (await db.prepare(sql).all()).results || [];
      const all = (sql) => sure(sql).catch(() => []);
      const users = await sure("SELECT id, email, username, name, role, password_hash IS NOT NULL AS pw, totp_enabled, created_at FROM users ORDER BY created_at LIMIT 2001");
      const by = {};
      const of = (uid) => (by[uid] = by[uid] || { emails: [], passkeys: 0, providers: [], qr_codes: 0, qr_auto: 0 });
      for (const r of await all("SELECT user_id, email FROM user_emails WHERE verified = 1 ORDER BY created_at, email")) of(r.user_id).emails.push(normEmail(r.email));
      for (const r of await all("SELECT user_id, COUNT(*) AS n FROM passkeys GROUP BY user_id")) of(r.user_id).passkeys = Number(r.n);
      for (const r of await all("SELECT DISTINCT user_id, provider FROM federated_identities")) of(r.user_id).providers.push(String(r.provider));
      for (const r of await all(`SELECT user_id, COUNT(*) AS n, SUM(auto) AS a FROM qr_codes WHERE (expires_at = 0 OR expires_at > ${now}) AND (max_uses = 0 OR uses < max_uses) GROUP BY user_id`)) Object.assign(of(r.user_id), { qr_codes: Number(r.n), qr_auto: Number(r.a) || 0 });
      return jsonResponse({
        ok: true, more: users.length > 2000,
        people: users.slice(0, 2000).map((u) => Object.assign({ id: u.id, email: u.email || "", username: u.username || "", name: u.name || "", role: u.role || "user",
          password: Number(u.pw) === 1, totp: Number(u.totp_enabled) === 1, created_at: u.created_at }, of(u.id))),
        providers: (await listConfiguredOAuthProviders(env)).map((p) => ({ id: p.id, name: p.name })),
      });
    }
    // what an app itself would say to this account signed in this way
    case "rules-check": {
      const user = await fullUser(env, String(body.user_id || ""));
      const client = await db.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").bind(String(body.client_id || "")).first();
      if (!user || !client) return jsonResponse({ ok: true, user: !!user, client: !!client });
      const first = String(body.first || ""), policy = clientPolicy(client);
      const amr = [{ password: "pwd", passkey: "hwk" }[first] || (first.startsWith("qr") ? QR_AMR : first.replace(/^oauth:/, ""))];
      return jsonResponse({
        ok: true, user: true, client: true, name: client.name,
        method: methodIn(policy.loginMethods, firstFactor(amr)), listed: await accessAllowed(env, client, user),
        mfa: await mfaNeeded(env, user, { amr, mfa_via: parseList(body.steps) }, policy),
      });
    }
    case "person-sessions": {
      const uid = String(body.user_id || "");
      const list = (await sessionsOf(env, uid)).filter((s) => !endedFor(env, uid, s.created_at)).sort((a, b) => b.created_at - a.created_at).slice(0, 100);
      return jsonResponse({ ok: true, sessions: await Promise.all(list.map(async (s) => {
        const sess = (await env.AUTH_KV.get("session:" + s.sid, { type: "json" })) || {};
        return { ua: uaName(s.ua), ip: s.ip || "", created_at: s.created_at, first: openedBy(sess), steps: stepsOf(sess), via: s.via || "" };
      })) });
    }
    case "registration": {
      if (body.value !== "open" && body.value !== "closed") return jsonResponse({ error: "invalid_request" }, 400);
      await setSetting(env, "registration", body.value);
      return jsonResponse({ ok: true });
    }
    case "role": {
      if (body.role !== "admin" && body.role !== "user") return jsonResponse({ error: "invalid_request" }, 400);
      if (body.role === "user") {
        const admins = await db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND id != ?").bind(id).first();
        if (!admins || Number(admins.n) < 1) return jsonResponse({ error: "last_admin" }, 409);
      }
      await db.prepare("UPDATE users SET role = ?, updated_at = ? WHERE id = ?").bind(body.role, now, id).run();
      return jsonResponse({ ok: true });
    }
    case "client-create": {
      const name = String(body.name || "").trim().slice(0, 80);
      if (!name) return jsonResponse({ error: "invalid_request" }, 400);
      const uris = redirectsGiven(body.redirect_uris);
      if (!uris) return jsonResponse({ error: "invalid_redirect_uri" }, 400);
      const scopes = String(body.scopes || "openid profile email").split(/\s+/).filter((x) => /^[a-z_:.]{1,40}$/.test(x)).join(" ") || "openid";
      if (body.consent !== undefined && !CONSENT_MODES.includes(body.consent)) return jsonResponse({ error: "invalid_request" }, 400);
      const consent = body.consent !== undefined ? body.consent : (body.trusted ? "skip" : "ask");
      const clientId = "app_" + randomToken(12);
      const secret = body.confidential ? "sec_" + randomToken(32) : null;
      await db.prepare("INSERT INTO oauth_clients (client_id, client_secret_hash, name, redirect_uris, scopes, require_pkce, trusted, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(clientId, secret ? await sha256Hex(secret) : null, name, JSON.stringify(uris), scopes, secret ? 0 : 1, consent === "skip" ? 1 : 0, now).run();
      if (consent === "always") await db.prepare("UPDATE oauth_clients SET consent_mode = 'always' WHERE client_id = ?").bind(clientId).run();
      const made = await db.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").bind(clientId).first();
      return jsonResponse({ ok: true, client_id: clientId, client_secret: secret, client: clientView(made, await adminsWithEmails(env)) });
    }
    // the redirect URIs of an app that is there, the whole list. fucf's own
    // apps only gain some: it signs in with those they have.
    case "client-update": {
      const existing = await db.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").bind(id).first();
      if (!existing) return jsonResponse({ error: "invalid_request" }, 404);
      const uris = redirectsGiven(body.redirect_uris);
      if (!uris) return jsonResponse({ error: "invalid_redirect_uri" }, 400);
      if (FUCF_CLIENTS.includes(id) && !redirectsOf(existing).every((u) => uris.includes(u))) return jsonResponse({ error: "redirect_uri_in_use" }, 403);
      const list = JSON.stringify(uris);
      await db.prepare("UPDATE oauth_clients SET redirect_uris = ? WHERE client_id = ?").bind(list, id).run();
      return jsonResponse({ ok: true, client: clientView(Object.assign({}, existing, { redirect_uris: list }), await adminsWithEmails(env)) });
    }
    // a confidential app's new secret, answered this once; the old one stops
    // working at once (only its hash was kept, so it cannot be shown again)
    case "client-secret-reset": {
      const existing = await db.prepare("SELECT client_id, client_secret_hash FROM oauth_clients WHERE client_id = ?").bind(id).first();
      if (!existing) return jsonResponse({ error: "invalid_request" }, 404);
      if (FUCF_CLIENTS.includes(id)) return jsonResponse({ error: "managed_by_fucf" }, 403);
      if (!existing.client_secret_hash) return jsonResponse({ error: "public_client" }, 409);
      const secret = "sec_" + randomToken(32);
      await db.prepare("UPDATE oauth_clients SET client_secret_hash = ? WHERE client_id = ?").bind(await sha256Hex(secret), id).run();
      return jsonResponse({ ok: true, client_id: id, client_secret: secret });
    }
    case "client-policy": {
      const existing = await db.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").bind(id).first();
      if (!existing) return jsonResponse({ error: "invalid_request" }, 404);
      const upd = clientPolicyUpdate(body, existing);
      if (upd.error) return jsonResponse({ error: upd.error }, 400);
      const cols = Object.keys(upd.set);
      if (cols.length) {
        await db.prepare(`UPDATE oauth_clients SET ${cols.map((c) => c + " = ?").join(", ")} WHERE client_id = ?`)
          .bind(...cols.map((c) => upd.set[c]), id).run();
      }
      await env.AUTH_KV.delete("allow_cache:" + id);
      // the consent screen back on: earlier consents go, so users see it again
      if (upd.set.trusted === 0 && Number(existing.trusted) === 1) {
        await db.prepare("DELETE FROM consents WHERE client_id = ?").bind(id).run();
      }
      // no longer "ask": what browsers remembered for it goes too, so it
      // does not come back if the app is set to "ask" again later
      if (consentOf(existing) === "ask" && consentOf(Object.assign({}, existing, upd.set)) !== "ask") {
        await db.prepare("DELETE FROM consent_skips WHERE client_id = ?").bind(id).run();
      }
      const now_ = await db.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").bind(id).first();
      const admins = await adminsWithEmails(env);
      const client = clientView(now_, admins);
      return jsonResponse(client.admins_not_listed ? { ok: true, client, warning: "admins_not_listed", message: ADMIN_HINT_EN } : { ok: true, client });
    }
    case "user-reset-mfa": {
      await db.prepare("UPDATE users SET totp_secret = NULL, totp_enabled = 0, backup_codes = '[]', mfa_always = 0, updated_at = ? WHERE id = ?").bind(now, id).run();
      await triedRight(env, mfaTries(id), true);
      return jsonResponse({ ok: true });
    }
    // a user's addresses: an administrator marks one verified or not, adds
    // one (verified, as the administrator vouches for it) or removes one
    case "email-verify":
    case "email-add":
    case "email-remove": {
      const email = normEmail(body.email);
      if (!email || !validEmail(email)) return jsonResponse({ error: "invalid_email" }, 400);
      const user = await db.prepare("SELECT id, email FROM users WHERE id = ?").bind(id).first();
      if (!user) return jsonResponse({ error: "invalid_request" }, 404);
      if (body.action === "email-add") {
        await addEmail(env, id, email, "admin", true);
        return jsonResponse({ ok: true });
      }
      const row = await db.prepare("SELECT email FROM user_emails WHERE user_id = ? AND email = ?").bind(id, email).first();
      if (!row) return jsonResponse({ error: "invalid_request" }, 404);
      if (body.action === "email-verify") {
        await db.prepare("UPDATE user_emails SET verified = ? WHERE user_id = ? AND email = ?").bind(body.verified ? 1 : 0, id, email).run();
        return jsonResponse({ ok: true });
      }
      await db.prepare("DELETE FROM user_emails WHERE user_id = ? AND email = ?").bind(id, email).run();
      if (normEmail(user.email) === email) return jsonResponse({ ok: true, primary: await repickPrimary(env, id) });
      return jsonResponse({ ok: true });
    }
    // anybody's fixed sign-in code stops working; `sessions`: what it opened ends too
    case "qr-code-revoke": {
      const code = await db.prepare("SELECT user_id FROM qr_codes WHERE id = ?").bind(id).first().catch(noTable);
      if (!code) return jsonResponse({ error: "qr_code_gone" }, 404);
      return jsonResponse({ ok: true, ended: await revokeCode(env, code.user_id, id, body.sessions === true) });
    }
    // every browser's remembered yes to this app: gone, so all are asked again
    case "client-skips-clear": {
      const r = await db.prepare("DELETE FROM consent_skips WHERE client_id = ?").bind(id).run();
      return jsonResponse({ ok: true, cleared: (r && r.meta && r.meta.changes) || 0 });
    }
    case "client-delete": {
      if (id === BUILTIN_CLIENT) return jsonResponse({ error: "forbidden" }, 403);
      await db.prepare("DELETE FROM consent_skips WHERE client_id = ?").bind(id).run().catch(() => {});
      await db.prepare("DELETE FROM oauth_clients WHERE client_id = ?").bind(id).run();
      await db.prepare("DELETE FROM consents WHERE client_id = ?").bind(id).run().catch(() => {});
      return jsonResponse({ ok: true });
    }
    case "provider-save": {
      const p = {
        id: String(body.id || "").trim().toLowerCase(), name: String(body.name || "").trim().slice(0, 60),
        authorize_url: String(body.authorize_url || ""), token_url: String(body.token_url || ""), userinfo_url: String(body.userinfo_url || ""),
        client_id: String(body.client_id || "").trim(), client_secret: String(body.client_secret || ""), scopes: String(body.scopes || "").trim().slice(0, 200),
      };
      if (!/^[a-z0-9_-]{1,32}$/.test(p.id) || !p.name || !p.client_id || ![p.authorize_url, p.token_url, p.userinfo_url].every((u) => validUrl(u, false))) {
        return jsonResponse({ error: "invalid_request" }, 400);
      }
      const existing = await db.prepare("SELECT client_secret FROM oauth_providers WHERE id = ?").bind(p.id).first();
      if (existing && !body.editing) return jsonResponse({ error: "invalid_request", error_description: "id in use" }, 409);
      const secret = p.client_secret || (existing && existing.client_secret);
      if (!secret) return jsonResponse({ error: "invalid_request" }, 400);
      await db.prepare(`INSERT INTO oauth_providers (id, name, authorize_url, token_url, userinfo_url, client_id, client_secret, scopes, enabled, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name, authorize_url = excluded.authorize_url,
        token_url = excluded.token_url, userinfo_url = excluded.userinfo_url, client_id = excluded.client_id, client_secret = excluded.client_secret, scopes = excluded.scopes`)
        .bind(p.id, p.name, p.authorize_url, p.token_url, p.userinfo_url, p.client_id, secret, p.scopes || "read", now).run();
      return jsonResponse({ ok: true });
    }
    case "provider-toggle": {
      await db.prepare("UPDATE oauth_providers SET enabled = ? WHERE id = ?").bind(body.enabled ? 1 : 0, id).run();
      return jsonResponse({ ok: true });
    }
    case "provider-trust-email": {
      if (!/^[a-z0-9_-]{1,32}$/.test(id)) return jsonResponse({ error: "invalid_request" }, 400);
      await setSetting(env, "trust_email:" + id, body.trust ? "1" : "0");
      return jsonResponse({ ok: true });
    }
    case "provider-delete": {
      await db.prepare("DELETE FROM oauth_providers WHERE id = ?").bind(id).run();
      return jsonResponse({ ok: true });
    }
    default:
      return jsonResponse({ error: "invalid_request" }, 400);
  }
}

// ---- fucf's sign-in rules ----
//
// While this is fucf's built-in service, the fleet's administrators may set
// rules in the panel: "this account, signed in this way, must pass that as
// well before it gets into this app". They arrive as FUCF_ACCESS_RULES
// (src/edge/access/rules.rs has the format and the whole story) and hold
// besides what each app here says for itself. Without the variable, as when
// this file runs as a Worker of its own, there are none.
//
// They are asked wherever something is given out: a code for an app, tokens
// for a code or for a refresh token, the claims of an access token, this
// service's own pages, and (`strictGate`) whatever would change how an
// account can sign in. What is known of a sign-in for that is kept with the
// session, the code and the refresh token: how it was opened, when, and
// which steps were passed since.
//
// What cannot be told is a no: a rule that asks how somebody signed in does
// not let a session through that does not say.

const RULES_AUTH = "auth"; // this service's own pages, among the apps
const RULES_EMAILS_KEPT = 20;

// ==== sign-in rules, the decision (the same as `decide` in src/edge/access/rules.rs)
// true, false, or null: not known.
function ruleAny(list) {
  let out = false;
  for (const x of list) {
    if (x === true) return true;
    if (x === null) out = null;
  }
  return out;
}
function ruleNames(sel, f, groups, inGroup) {
  if (sel === "everyone") return true;
  const i = String(sel).indexOf(":");
  if (i < 0) return null;
  const kind = sel.slice(0, i), value = sel.slice(i + 1);
  const mail = (found) => (found ? true : f.more ? null : false);
  if (kind === "user") return f.uid === value;
  if (kind === "email") return mail(f.emails.includes(value));
  if (kind === "domain") return mail(f.emails.some((e) => e.includes("@") && e.slice(e.lastIndexOf("@") + 1) === value));
  if (kind === "role") return f.role ? f.role === value : null;
  if (kind === "group" && !inGroup) {
    const g = groups.find((x) => x.id === value);
    return g ? ruleAny(g.members.map((m) => ruleNames(m, f, groups, true))) : null;
  }
  return null;
}
function ruleMethod(named, first) {
  if (!first) return null;
  if (named === first || first.startsWith(named + ":")) return true;
  return named.startsWith(first + ":") ? null : false;
}
// An address as [bits, value], or null.
function ruleIp(text) {
  const four = (s) => {
    const p = s.split(".");
    if (p.length !== 4 || !p.every((x) => /^(0|[1-9][0-9]{0,2})$/.test(x) && Number(x) < 256)) return null;
    return p.reduce((n, x) => n * 256n + BigInt(x), 0n);
  };
  const s = String(text || "").trim().toLowerCase();
  if (!s.includes(":")) {
    const v = four(s);
    return v === null ? null : [32, v];
  }
  let t = s;
  const dot = t.lastIndexOf(":");
  if (t.slice(dot + 1).includes(".")) {
    const v = four(t.slice(dot + 1));
    if (v === null) return null;
    t = t.slice(0, dot + 1) + (v >> 16n).toString(16) + ":" + (v & 0xffffn).toString(16);
  }
  const sides = t.split("::");
  if (sides.length > 2) return null;
  const parts = (x) => (x ? x.split(":") : []);
  const a = parts(sides[0]), b = sides.length === 2 ? parts(sides[1]) : [];
  if (sides.length === 2 ? a.length + b.length > 7 : a.length !== 8) return null;
  const all = a.concat(new Array(8 - a.length - b.length).fill("0"), b);
  if (!all.every((x) => /^[0-9a-f]{1,4}$/.test(x))) return null;
  return [128, all.reduce((n, x) => n * 65536n + BigInt("0x" + x), 0n)];
}
function ruleInNet(ip, net) {
  const slash = net.indexOf("/");
  const base = ruleIp(slash < 0 ? net : net.slice(0, slash));
  if (!base || !ip) return null;
  const len = slash < 0 ? base[0] : Number(net.slice(slash + 1));
  if (!Number.isInteger(len) || len < 0 || len > base[0]) return null;
  // (an IPv4 address written as an IPv6 one is that IPv4 address)
  const at = ip[0] === 128 && ip[1] >> 32n === 0xffffn ? [32, ip[1] & 0xffffffffn] : ip;
  if (at[0] !== base[0]) return false;
  const shift = BigInt(base[0] - len);
  return at[1] >> shift === base[1] >> shift;
}
function ruleFrom(sel, f) {
  const i = String(sel).indexOf(":");
  const kind = sel.slice(0, i), value = sel.slice(i + 1);
  if (kind === "country") return f.country ? f.country === value : null;
  if (kind === "ip") return ruleInNet(ruleIp(f.ip), value);
  return null;
}
function ruleParts(rule, f, groups) {
  const who = ruleAny(rule.who.map((s) => ruleNames(s, f, groups, false)));
  const except = ruleAny((rule.except || []).map((s) => ruleNames(s, f, groups, false)));
  const both = who === false || except === true ? false : who === true && except === false ? true : null;
  const methods = rule.methods || [], from = rule.from || [];
  const how = methods.length ? ruleAny(methods.map((m) => ruleMethod(m, f.first))) : true;
  const inside = from.length ? ruleAny(from.map((s) => ruleFrom(s, f))) : true;
  return { who: both, method: how, from: from.length && rule.from_outside && inside !== null ? !inside : inside };
}
function rulePassed(step, f, maxAge, now) {
  const fresh = (at) => at > 0 && (!maxAge || now <= at + maxAge);
  if (step === "passkey" && f.first === "passkey" && fresh(f.at)) return true;
  return Object.keys(f.steps).some((m) => (m === step || (step === "oauth" && m.startsWith("oauth:")))
    && (m !== f.first || m === "passkey") && fresh(Number(f.steps[m]) || 0));
}
// { effect: "none" | "allow" | "passed" | "step" | "block" | "unknown", rule, missing, lacking }
function decideRules(rules, f, refs, now) {
  const say = (effect, rule, more) => Object.assign({ effect, rule, missing: [], lacking: "" }, more);
  for (const rule of rules.rules) {
    if (rule.enabled === false || !rule.apps.some((a) => a === "*" || refs.includes(a))) continue;
    const p = ruleParts(rule, f, rules.groups);
    if (p.who === false || p.method === false || p.from === false) continue;
    const lacking = ["who", "method", "from"].find((k) => p[k] === null);
    if (lacking) return say("unknown", rule.id, { lacking });
    if (rule.action === "allow") return say("allow", rule.id);
    if (rule.action !== "require") return say("block", rule.id);
    const steps = rule.steps || [];
    const missing = steps.filter((s) => !rulePassed(s, f, rule.step_max_age || 0, now));
    const done = steps.length > 0 && (rule.steps_all ? !missing.length : missing.length < steps.length);
    return done ? say("passed", rule.id) : say("step", rule.id, { missing });
  }
  return say("none", "");
}
// ==== end of the decision

const ruleOk = (d) => d.effect === "none" || d.effect === "allow" || d.effect === "passed";
const RULES_BROKEN = { effect: "unknown", rule: "", missing: [], lacking: "rules" };

// The rules of this run, or null. `broken`: there are some and they cannot be
// read, so nobody gets past them.
let rulesRead = { text: "", rules: null };
function rulesOf(env) {
  const text = env.FUCF_ACCESS_RULES;
  if (text === undefined || text === null || text === "") return null;
  if (rulesRead.text === text) return rulesRead.rules;
  let rules = null;
  try {
    const r = JSON.parse(text);
    const lists = [r.rules, r.groups].every(Array.isArray)
      && r.rules.every((x) => x && typeof x.id === "string" && [x.apps, x.who, x.except || [], x.methods || [], x.from || [], x.steps || []].every((l) => Array.isArray(l) && l.every((s) => typeof s === "string")))
      && r.groups.every((g) => g && Array.isArray(g.members) && g.members.every((s) => typeof s === "string"));
    if (lists) rules = { rules: r.rules, groups: r.groups, ended: r.ended || {}, enroll: r.enroll || {}, access: String(r.access_client || "fucf-access") };
  } catch (_) {}
  rulesRead = { text, rules: rules || { broken: true, rules: [], groups: [], ended: {}, enroll: {}, access: "" } };
  return rulesRead.rules;
}

// Whether what was opened at `at` (0: not known) for this user is over: an
// administrator ended everything the account had open.
function endedFor(env, userId, at) {
  const rules = rulesOf(env);
  const until = rules && Number(rules.ended[userId]);
  return !!until && !(Number(at) > until);
}

const rulesName = (rules, kinds) => rules.rules.some((r) => (r.who.concat(r.except || [])).some((s) => kinds.some((k) => s.startsWith(k))))
  || rules.groups.some((g) => g.members.some((s) => kinds.some((k) => s.startsWith(k))));

// How a session was opened, as the rules name it: firstFactor, and of a QR
// code which kind ("qr:phone", "qr:code", "qr:auto"; plain "qr": not known).
function openedBy(sess) {
  const first = firstFactor(sess.amr) || "";
  return first === "qr" && sess.qr ? "qr:" + sess.qr : first;
}

// The steps passed in a session since, with when. (One from before times were
// kept: when it was opened, so none counts for longer than it should.)
function stepsOf(sess) {
  const out = {};
  for (const m of Array.isArray(sess.mfa_via) ? sess.mfa_via : []) out[m === "backup" ? "totp" : m] = Number(sess.created_at) || 0;
  return Object.assign(out, sess.steps || {});
}

// What goes with a code or a refresh token: enough to ask the rules again.
function signOf(session, request) {
  const { ip, country } = whereFrom(request);
  const s = session.sess;
  // `sid`, `until`: for the sites behind Access, which end with it (one for this request alone ends nothing)
  return { first: openedBy(s), steps: stepsOf(s), at: Number(s.created_at) || 0, ip, country, sid: famOf(s), until: s.once ? 0 : Number(s.expires_at) || 0 };
}

// What the rules are asked about. `sign`: see signOf (null: nothing is known).
async function ruleFacts(env, rules, user, sign) {
  const s = sign || {};
  let emails = [], more = false;
  if (rulesName(rules, ["email:", "domain:"])) {
    try {
      const res = await env.AUTH_DB.prepare("SELECT email FROM user_emails WHERE user_id = ? AND verified = 1").bind(user.id).all();
      emails = ((res && res.results) || []).map((r) => normEmail(r.email));
    } catch (_) {
      more = true; // (not read: whatever a rule asks of them is not known)
    }
  }
  return {
    uid: user.id, first: s.first || "", steps: s.steps || {}, at: Number(s.at) || 0, ip: s.ip || "", country: s.country || "",
    role: user.role || "user", more, emails,
  };
}

// The names an app goes by in the rules. `hint`: for Access, which of its
// applications the visitor wants (Access checks that itself once more).
function ruleRefs(rules, clientId, hint) {
  return ["client:" + clientId].concat(hint && clientId === rules.access ? ["access:" + hint] : []);
}

// The rules on a user with `sign` for an app: null when they let them in.
async function ruledOut(env, user, sign, refs) {
  const rules = rulesOf(env);
  if (!rules) return null;
  if (rules.broken) return RULES_BROKEN;
  const d = decideRules(rules, await ruleFacts(env, rules, user, sign), refs, nowSec());
  return ruleOk(d) ? null : d;
}

// The steps this account could take now, of those a rule still wants.
async function stepsAtHand(env, user, first, missing, all) {
  const own = [];
  if (Number(user.totp_enabled) === 1) own.push("totp");
  if (await env.AUTH_DB.prepare("SELECT id FROM passkeys WHERE user_id = ? LIMIT 1").bind(user.id).first()) own.push("passkey");
  if (user.password_hash && first !== "password") own.push("password");
  for (const i of await getUserProviders(env, user.id)) if (first !== "oauth:" + i.provider) own.push("oauth:" + i.provider);
  const fits = (step) => own.filter((m) => m === step || (step === "oauth" && m.startsWith("oauth:")));
  const lack = missing.filter((s) => !fits(s).length);
  const methods = [...new Set(missing.flatMap(fits))];
  if (methods.includes("totp") && parseList(user.backup_codes).length) methods.splice(methods.indexOf("totp") + 1, 0, "backup");
  return { methods, lack, can: all ? !lack.length : methods.length > 0 };
}

// What to do about a decision that does not let a session in: null, or
// { kind, decision, methods, lack }, with `kind`
//   "login":  sign in again (nobody can tell how this session was opened),
//   "mfa":    a step to pass, `methods` are those at hand,
//   "enroll": the step is not set up, and this account may do so now,
//   "lack":   the step is not set up, and may not be now,
//   "ruled":  refused.
async function ruleKind(env, session, d) {
  if (!d) return null;
  if (d.effect === "unknown") return { kind: d.lacking === "method" ? "login" : "ruled", decision: d };
  if (d.effect !== "step") return { kind: "ruled", decision: d };
  const rules = rulesOf(env);
  const rule = rules.rules.find((r) => r.id === d.rule) || {};
  const user = await fullUser(env, session.user.id);
  if (!user) return { kind: "login", decision: d };
  const at = await stepsAtHand(env, user, firstFactor(session.sess.amr), d.missing, !!rule.steps_all);
  if (at.can) return { kind: "mfa", decision: d, methods: at.methods, lack: [] };
  return { kind: maySetUp(env, session) ? "enroll" : "lack", decision: d, methods: [], lack: at.lack };
}

// Whether an account that lacks the step a rule asks for may set one up in
// this session. A password alone must not do, or whoever stole one would
// just set up the second step themselves: it takes a passkey or an
// authenticator code already, or an administrator who opened the time for it.
function maySetUp(env, session) {
  const rules = rulesOf(env);
  if (!rules) return true;
  const steps = stepsOf(session.sess);
  return firstFactor(session.sess.amr) === "passkey" || !!steps.passkey || !!steps.totp || Number(rules.enroll[session.user.id]) > nowSec();
}

// This service's own pages under the rules (the app "auth").
async function ownGate(request, env, session) {
  return ruleKind(env, session, await ruledOut(env, session.user, signOf(session, request), [RULES_AUTH]));
}

// Before anything that changes how the account can sign in, or that an
// administrator does here: every rule on this account must be met, whatever
// app it is for. Otherwise a sign-in that a rule holds back from one app
// could make itself another way in. `adding`: a new step is set up, which an
// account without one may do when maySetUp says so.
async function strictGate(request, env, session, adding = false) {
  const rules = rulesOf(env);
  if (!rules) return null;
  if (rules.broken) return { kind: "ruled", decision: RULES_BROKEN };
  const facts = await ruleFacts(env, rules, session.user, signOf(session, request));
  const named = [...new Set(rules.rules.flatMap((r) => r.apps))].filter((a) => a !== "*");
  const apps = [[RULES_AUTH], ["client:"]].concat(named.filter((a) => a !== RULES_AUTH).map((a) => (a.startsWith("access:") ? ["client:" + rules.access, a] : [a])));
  let first = null;
  const says = async (d, own) => {
    if (ruleOk(d)) return null;
    const rule = rules.rules.find((r) => r.id === d.rule) || {};
    // (kept out of an app however they sign in and wherever they are: nothing
    // here gets around that. These pages themselves are kept shut.)
    if (!own && rule.action === "block" && !(rule.methods || []).length && !(rule.from || []).length) return null;
    const g = await ruleKind(env, session, d);
    return g.kind === "enroll" && adding ? null : g;
  };
  for (const refs of apps) {
    const own = refs[0] === RULES_AUTH;
    const found = [await says(decideRules(rules, facts, refs, nowSec()), own)];
    // what is asked for in other places holds here too: what is set up here
    // would count there
    for (const r of rules.rules) {
      const anywhere = decideRules({ rules: [Object.assign({}, r, { from: [] })], groups: rules.groups }, facts, refs, nowSec());
      if (anywhere.effect === "none") continue;
      if (r.action === "require") found.push(await says(anywhere, own));
      if (!(r.from || []).length) break;
    }
    for (const g of found.filter(Boolean)) {
      if (g.kind !== "mfa") return g;
      first = first || g;
    }
  }
  return first;
}

// When the person last showed who they are: as they signed in, or with a step
// since. A sign-in by QR code shows an open session elsewhere, or a picture,
// and not that.
function provedAt(sess) {
  const in_ = sess.code || sess.qr || firstFactor(sess.amr) === "qr" ? 0 : Number(sess.created_at) || 0;
  return Math.max(in_, Number(sess.proved) || 0, ...Object.values(sess.steps || {}).map((at) => Number(at) || 0));
}

// Before another way in is made (a passkey, a code, a linked account, an
// authenticator): the person shows once more that it is them, unless they
// just did. What a borrowed session leaves behind would outlive it. The
// answer that asks for it, or null. `within`: how long ago is soon enough.
async function proofFirst(env, session, back = "/account", within = PROOF_FOR) {
  if (provedAt(session.sess) > nowSec() - within) return null;
  const user = await fullUser(env, session.user.id);
  const redirect = user && (await secondFactors(env, user, "", { mfaMethods: [] })).length
    ? await askStep(env, back, false, { fresh: true })
    : "/login?error=proof_first&return_to=" + encodeURIComponent(back);
  return jsonResponse({ error: "proof_first", redirect }, 403);
}
const PROOF_FOR = 900;

// What the step page's answer does to the session. Shown only to prove that
// it is them still (`proofFirst`), what they signed in with is no second step.
async function passed(env, session, method, request, fresh) {
  const again = method === firstFactor(session.sess.amr);
  if (!(fresh && again)) return markMfa(env, session, method, request);
  session.sess.proved = nowSec();
  const ttl = Math.max(60, (session.sess.expires_at || nowSec() + SESSION_TTL) - nowSec());
  await env.AUTH_KV.put("session:" + session.sid, JSON.stringify(session.sess), { expirationTtl: ttl });
}

// A request for a step in front of a page of our own, kept like an app's: the
// page for the second step then answers it the same way.
async function askStep(env, back, strict, more = {}) {
  const id = randomToken(18);
  await env.AUTH_KV.put("pending_auth:" + id, JSON.stringify(Object.assign({ own: back, strict: !!strict }, more)), { expirationTtl: STATE_TTL });
  return "/mfa?pending=" + encodeURIComponent(id);
}

// The answer to a page load that a gate above stops.
async function ownPageStopped(request, env, url, session, g, back, strict) {
  ruleNote(env, request, { what: g.kind === "mfa" || g.kind === "login" ? "step" : "refused", session, app: RULES_AUTH, g });
  if (g.kind === "login") return Response.redirect(url.origin + "/login?error=rule_sign_in_again&return_to=" + encodeURIComponent(back), 302);
  if (g.kind === "mfa") return Response.redirect(url.origin + (await askStep(env, back, strict)), 302);
  return htmlResponse(renderRuledPage({ user: session.user, g, again: back, csrfToken: session.sess.csrf_token || "" }), 403);
}

// The same for a request of a page's script.
async function ownCallStopped(request, env, session, g, back) {
  ruleNote(env, request, { what: g.kind === "mfa" || g.kind === "login" ? "step" : "refused", session, app: RULES_AUTH, g });
  const error = { login: "rule_sign_in_again", mfa: "rule_step_first", enroll: "rule_step_missing", lack: "rule_step_missing" }[g.kind] || "rule_refused";
  return jsonResponse(Object.assign({ error }, g.kind === "mfa" ? { redirect: await askStep(env, back, true) } : {}), 403);
}

// The claim `fucf` in the ID tokens of fucf's own apps: what the edge and the
// panel ask the rules with at every request (`Sign` in rules.rs).
async function signClaim(env, user, sign) {
  if (!sign || (!sign.first && !sign.sid)) return {};
  const emails = (await verifiedEmails(env, user.id)).map(normEmail);
  const primary = normEmail(user.email);
  const rules = rulesOf(env);
  const kept = emails.length < 2 || (rules && rulesName(rules, ["email:", "domain:"])) ? emails.slice(0, RULES_EMAILS_KEPT) : emails.filter((e) => e === primary);
  return { fucf: Object.assign({ first: sign.first, steps: sign.steps || {}, at: Number(sign.at) || 0, sid: sign.sid || "", until: Number(sign.until) || 0, role: user.role || "user", emails: kept }, kept.length < emails.length ? { more: true } : {}) };
}

// A line for the decision log of the node this runs on (it takes the header
// off the answer, see NOTE_HEADER in rules.rs). Only while there are rules.
function ruleNote(env, request, { what, session, user, sign, app, g, why }) {
  if (!env.RULE_NOTES) return;
  const u = user || session.user;
  const s = sign || signOf(session, request);
  const d = g && g.decision;
  env.RULE_NOTES.push({
    what, uid: u.id, name: u.email || u.username || "", app, first: s.first || "", steps: Object.keys(s.steps || {}),
    rule: d ? d.rule : "", why: why || (!d ? "" : d.effect === "unknown" ? "unknown:" + d.lacking : g.kind === "lack" || g.kind === "enroll" ? "none" : d.effect),
    ip: s.ip || "", country: s.country || "", ua: (request.headers.get("user-agent") || "").slice(0, 200),
  });
}

const STEP_NAMES = {
  totp: ["验证器应用的 6 位数字", "a code from an authenticator app"],
  passkey: ["通行密钥", "a passkey"],
  password: ["密码", "the password"],
  oauth: ["已绑定的第三方账号", "a linked provider account"],
};
function stepName(step, providers = []) {
  if (STEP_NAMES[step]) return STEP_NAMES[step];
  const id = String(step).replace(/^oauth:/, "");
  const name = (providers.find((p) => p.id === id) || {}).name || id;
  return [`已绑定的 ${name} 账号`, `the linked ${name} account`];
}

// Refused by a rule: what is the matter, and what the person can do.
function renderRuledPage({ client = null, user, g, again = "", csrfToken, pendingId = "", once = false, providers = [] }) {
  const d = g.decision;
  const lack = (g.lack || []).map((s) => stepName(s, providers));
  const zh = lack.map((x) => x[0]).join("、"), en = lack.map((x) => x[1]).join(", ");
  const text = g.kind === "lack" || g.kind === "enroll"
    ? [`这里的登录规则要求再通过一项验证：${zh}，而你的账户还没有设置它。为了防止别人拿到密码后自己加一个，这里不能直接设置。请联系管理员，让他在面板的 Access 里给你的账户开放设置时间，或者换用通行密钥登录后再设置。`,
      `A sign-in rule asks for one more check here: ${en}, and your account has not set it up. So that a stolen password is not enough to add one, it cannot be set up right here. Ask an administrator to open the time for it for your account (in the panel, under Access), or sign in with a passkey and set it up then.`]
    : d.effect === "unknown"
      ? ["这里的登录规则要看你所在的位置或账户信息，而现在无法确定，所以没有放行。换个网络再试，或联系管理员。", "A sign-in rule here depends on where you are or on your account, and that cannot be told now, so you were not let in. Try another network, or ask an administrator."]
      : ["登录规则不允许你的账户以这种方式进入。换一种登录方式，或联系管理员。", "The sign-in rules do not let your account in this way. Sign in another way, or ask an administrator."];
  const back = pendingId ? "/authorize?pending=" + encodeURIComponent(pendingId) : again || "/account";
  const body = `
<div class="login">
  ${client ? `<div class="app"><i>${escapeHtml(String(client.name || "?").slice(0, 1).toUpperCase())}</i><div><b>${escapeHtml(client.name)}</b><br><small style="color:var(--sub)">${escapeHtml(user.email || user.username || "")}</small></div></div>` : ""}
  <h1>${t("登录规则没有放行", "Not let in by a sign-in rule")}</h1>
  <p class="sub">${t(escapeHtml(text[0]), escapeHtml(text[1]))}</p>
  <div class="stack">
    <a class="btn pri wide-btn" href="/login?return_to=${encodeURIComponent(back)}${once ? "&once=1" : ""}">${t("换一种方式登录", "Sign in another way")}</a>
    <form method="POST" action="/logout">
      <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
      ${once ? `<input type="hidden" name="pending_id" value="${escapeHtml(pendingId)}">` : ""}
      <button type="submit" class="wide-btn">${t("退出登录", "Sign out")}</button>
    </form>
  </div>
</div>`;
  return renderShell("登录规则没有放行 Not let in", body);
}

// Whether a rule names this address or its domain: then it does not come off
// the account by the account's own hand, or a rule on it would no longer hold.
function ruleNamesEmail(env, email) {
  const rules = rulesOf(env);
  if (!rules) return false;
  const e = normEmail(email);
  const says = (s) => s === "email:" + e || s === "domain:" + e.slice(e.lastIndexOf("@") + 1);
  return rules.broken || rules.rules.some((r) => r.who.concat(r.except || []).some(says)) || rules.groups.some((g) => g.members.some(says));
}

// ---- Who may use an app, how they sign in to it, and the second step ----
//
// Each app (OAuth client) says who may use it (everybody with an account,
// or a list here and/or one the app serves at a URL), which ways of signing
// in it takes, and whether a second step is asked: "off" (only for users who
// asked for it on every sign-in), "if_present" (for users who have one set
// up) or "required" (everybody; who has none sets one up on the spot). A
// passkey sign-in counts as both steps unless the app says otherwise.

const MFA_POLICIES = ["off", "if_present", "required"];
const MFA_METHODS = ["totp", "passkey", "password", "oauth"];
const LOGIN_METHODS = ["password", "passkey", "qr", "oauth"];
const MFA_FREE_TRIES = 5;
const MFA_LOCK_TTL = 900; // 15 minutes
const TOTP_SETUP_TTL = 600;
const ALLOW_CACHE_TTL = 60;

function parseList(v) {
  if (Array.isArray(v)) return v.map(String);
  try {
    const a = JSON.parse(v || "[]");
    return Array.isArray(a) ? a.map(String) : [];
  } catch (_) {
    return [];
  }
}

function flag(v, dflt) {
  return v === undefined || v === null ? dflt : Number(v) === 1;
}

function clientPolicy(c) {
  return {
    allowAll: flag(c.allow_all, true),
    allowList: parseList(c.allow_list),
    allowUrl: String(c.allow_url || ""),
    hasAllowUrlAuth: !!c.allow_url_auth,
    loginMethods: parseList(c.login_methods),
    mfa: MFA_POLICIES.includes(c.mfa_policy) ? c.mfa_policy : "off",
    mfaMethods: parseList(c.mfa_methods),
    passkeySkips: flag(c.passkey_skips_mfa, true),
    consent: consentOf(c),
  };
}

// How an app's consent screen is shown: "skip" (a trusted app, our own:
// never), "ask" (the default: every authorization, unless the user ticked
// "remember in this browser" there before, see consent_skips) or "always"
// (every authorization, with nothing to remember).
const CONSENT_MODES = ["skip", "ask", "always"];
function consentOf(c) {
  if (Number(c.trusted) === 1) return "skip";
  return c.consent_mode === "always" ? "always" : "ask";
}

// The cookie that remembers a yes to one app in one browser.
async function consentSkipCookieName(clientId) {
  return "fucf_cs_" + (await sha256Hex("consent-skip:" + clientId)).slice(0, 16);
}
function consentSkipCookie(name, value, maxAge, urlObj) {
  const secure = urlObj.protocol === "https:" ? "; Secure" : "";
  return `${name}=${encodeURIComponent(value)}; Path=/authorize; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
}

// Whether this browser remembered a yes to this app for this user that
// covers every scope asked for now. The cookie holds "<id>.<secret>"; the
// row must be this user's and this app's, unexpired, with the secret's hash.
async function consentSkipValid(request, env, userId, clientId, scope) {
  const raw = parseCookies(request)[await consentSkipCookieName(clientId)];
  if (!raw) return false;
  const [id, secret] = String(raw).split(".");
  if (!id || !secret || id.length > 64 || secret.length > 128) return false;
  const row = await env.AUTH_DB.prepare("SELECT * FROM consent_skips WHERE id = ?").bind(id).first();
  const now = Math.floor(Date.now() / 1000);
  if (!row || row.user_id !== userId || row.client_id !== clientId || Number(row.expires_at) < now) return false;
  if (!timingSafeEqual(await sha256Hex(secret), String(row.secret_hash))) return false;
  const agreed = String(row.scope || "").split(/\s+/).filter(Boolean);
  if (!String(scope || "").split(/\s+/).filter(Boolean).every((x) => agreed.includes(x))) return false;
  // when it was last used, at most once a day (each write is a trip to the primary)
  if (!row.last_used_at || now - Number(row.last_used_at) > 86400) {
    await env.AUTH_DB.prepare("UPDATE consent_skips SET last_used_at = ? WHERE id = ?").bind(now, id).run().catch(() => {});
  }
  return true;
}

// The admin page's tag for how an app asks.
function consentTag(c) {
  const m = consentOf(c);
  if (m === "skip") return ` <span class="tag ok">${t("免确认", "No consent screen")}</span>`;
  if (m === "always") return ` <span class="tag">${t("每次确认，不能记住", "Asks every time")}</span>`;
  return ` <span class="tag">${t("每次确认", "Asks, may be remembered")}</span>`;
}

// The OpenID Connect `prompt` values of a request: a space-separated set.
function promptsOf(params) {
  return new Set(String((params && params.prompt) || "").split(/\s+/).filter(Boolean));
}

// The way a session was opened: amr[0] is the first step, whatever came after.
function firstFactor(amr) {
  const a = Array.isArray(amr) ? amr : [];
  if (a[0] === "pwd") return "password";
  if (a[0] === "hwk") return "passkey";
  if (a[0] === QR_AMR) return "qr";
  return a[0] ? "oauth:" + a[0] : null;
}

// Whether `method` ("password", "passkey", "qr", "oauth:linuxdo", "totp"…) is in
// `list` (an empty list takes them all; "oauth" takes every provider).
function methodIn(list, method) {
  if (!list.length) return true;
  if (!method) return false;
  if (list.includes(method)) return true;
  return method.startsWith("oauth:") && list.includes("oauth");
}

// Whether `user` is on `list`: by id, user name, or one of their verified
// addresses (`user.verified_emails`, see withVerifiedEmails). An address
// nobody verified never matches: anybody may sign up giving any address.
// Nor does a user name that looks like an address or an id: an entry with an
// @ is an address, one in the form of an id is an id.
function identMatches(list, user) {
  const low = (s) => String(s).trim().toLowerCase();
  const id = low(user.id), name = low(user.username || ""), mails = (user.verified_emails || []).map(low);
  return list.map(low).some((x) => x && (x.includes("@") ? mails.includes(x) : x === id || (x === name && !ID_FORM.test(x))));
}

// The list an app serves at its URL (JSON array of user names, ids or
// verified addresses, or {"users": [...]}, or one per line), fetched with the app's
// Authorization value if it set one, and kept for a minute. Null when it
// cannot be read: then only the list kept here lets anybody in.
async function remoteAllowList(env, client) {
  const url = String(client.allow_url || "");
  if (!url) return null;
  const key = "allow_cache:" + client.client_id;
  const cached = await env.AUTH_KV.get(key, { type: "json" });
  if (cached && cached.url === url && Array.isArray(cached.list)) return cached.list;
  try {
    const headers = { accept: "application/json, text/plain", "user-agent": "fucloudflare-auth/1.0" };
    if (client.allow_url_auth) headers.authorization = String(client.allow_url_auth);
    const res = await fetch(url, { headers, redirect: "manual" });
    if (!res.ok) return null;
    const text = (await res.text()).slice(0, 1 << 20);
    let raw;
    try {
      const v = JSON.parse(text);
      raw = Array.isArray(v) ? v : (v && (v.users || v.emails || v.allow || v.allowlist)) || [];
    } catch (_) {
      raw = text.split(/\r?\n/);
    }
    if (!Array.isArray(raw)) return null;
    const list = raw
      .map((x) => (typeof x === "string" || typeof x === "number" ? String(x) : (x && (x.email || x.username || x.id)) || ""))
      .map((s) => String(s).trim())
      .filter(Boolean)
      .slice(0, 50000);
    await env.AUTH_KV.put(key, JSON.stringify({ url, list }), { expirationTtl: ALLOW_CACHE_TTL });
    return list;
  } catch (_) {
    return null;
  }
}

async function accessAllowed(env, client, user) {
  const p = clientPolicy(client);
  if (p.allowAll) return true;
  // administrators are never kept out by an app's list
  if (user && user.role === "admin") return true;
  if (!user) return false;
  const who = await withVerifiedEmails(env, user);
  if (!(await namedFirst(env, user))) who.username = null;
  if (identMatches(p.allowList, who)) return true;
  const remote = await remoteAllowList(env, client);
  return !!(remote && identMatches(remote, who));
}

async function fullUser(env, userId) {
  return env.AUTH_DB.prepare("SELECT * FROM users WHERE id = ?").bind(userId).first();
}

// What this user could show as a second step after `first`, among what the app takes.
async function secondFactors(env, user, first, policy) {
  const out = [];
  const ok = (m) => methodIn(policy.mfaMethods, m) && m !== first;
  if (Number(user.totp_enabled) === 1 && ok("totp")) {
    out.push("totp");
    if (parseList(user.backup_codes).length) out.push("backup");
  }
  if (ok("passkey")) {
    const pk = await env.AUTH_DB.prepare("SELECT id FROM passkeys WHERE user_id = ? LIMIT 1").bind(user.id).first();
    if (pk) out.push("passkey");
  }
  if (user.password_hash && ok("password")) out.push("password");
  for (const ident of await getUserProviders(env, user.id)) {
    if (ok("oauth:" + ident.provider)) out.push("oauth:" + ident.provider);
  }
  return out;
}

// Whether a user has a second step of their own: an authenticator app, or a
// passkey where the app takes one as the second step.
async function hasOwnSecondFactor(env, user, policy) {
  if (Number(user.totp_enabled) === 1) return true;
  if (!methodIn(policy.mfaMethods, "passkey")) return false;
  return !!(await env.AUTH_DB.prepare("SELECT id FROM passkeys WHERE user_id = ? LIMIT 1").bind(user.id).first());
}

function mfaDone(sess, policy) {
  const first = firstFactor(sess.amr);
  // (a key that only noticed a touch is one step)
  if (policy.passkeySkips && first === "passkey" && !sess.touch_only) return true;
  return (Array.isArray(sess.mfa_via) ? sess.mfa_via : []).some((m) => methodIn(policy.mfaMethods, m === "backup" ? "totp" : m));
}

async function mfaNeeded(env, user, sess, policy) {
  if (mfaDone(sess, policy)) return false;
  if (policy.mfa === "required") return true;
  if (policy.mfa === "if_present") return hasOwnSecondFactor(env, user, policy);
  return Number(user.mfa_always) === 1 && hasOwnSecondFactor(env, user, policy);
}

// What stands between a signed-in session and this app: null when nothing.
// `kind`: "login" (signed in a way the app does not take), "denied" (not on
// its list), "mfa" (the second step is still to come) or, after what the app
// itself says, what fucf's sign-in rules say (see ruleKind; `rule`).
async function policyGate(request, env, client, session, hint = "") {
  if (!client) return null;
  const policy = clientPolicy(client);
  if (!methodIn(policy.loginMethods, firstFactor(session.sess.amr))) return { kind: "login", policy };
  const user = await fullUser(env, session.user.id);
  if (!user) return { kind: "login", policy };
  if (!(await accessAllowed(env, client, user))) return { kind: "denied", policy };
  if (await mfaNeeded(env, user, session.sess, policy)) return { kind: "mfa", policy };
  const rules = rulesOf(env);
  if (!rules) return null;
  const refs = ruleRefs(rules, client.client_id, hint);
  const g = await ruleKind(env, session, await ruledOut(env, user, signOf(session, request), refs));
  if (g) ruleNote(env, request, { what: g.kind === "mfa" || g.kind === "login" ? "step" : "refused", session, app: refs[refs.length - 1], g });
  return g && Object.assign(g, { policy, rule: true });
}

// The second step done: remembered on the session for every app after it.
async function markMfa(env, session, method, request = null) {
  const sess = session.sess;
  const via = new Set(Array.isArray(sess.mfa_via) ? sess.mfa_via : []);
  sess.steps = Object.assign(stepsOf(sess), { [method === "backup" ? "totp" : method]: nowSec() });
  via.add(method);
  sess.mfa_via = [...via];
  const amr = Array.isArray(sess.amr) ? sess.amr.slice() : [];
  for (const m of ["mfa", method === "totp" || method === "backup" ? "otp" : null]) {
    if (m && !amr.includes(m)) amr.push(m);
  }
  sess.amr = amr;
  const now = Math.floor(Date.now() / 1000);
  const ttl = Math.max(60, (sess.expires_at || now + SESSION_TTL) - now);
  await env.AUTH_KV.put("session:" + session.sid, JSON.stringify(sess), { expirationTtl: ttl });
  if (request) ruleNote(env, request, { what: "passed", session, app: "" });
}

// ---- TOTP (RFC 6238: 30 seconds, 6 digits, SHA-1) and backup codes ----

const B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Encode(bytes) {
  let bits = 0, value = 0, out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(s) {
  const clean = String(s || "").toUpperCase().replace(/[\s=-]/g, "");
  const out = [];
  let bits = 0, value = 0;
  for (const ch of clean) {
    const i = B32_ALPHABET.indexOf(ch);
    if (i < 0) throw new Error("not base32");
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

async function totpAt(secret, counter) {
  const key = await crypto.subtle.importKey("raw", base32Decode(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = c & 255;
    c = Math.floor(c / 256);
  }
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const off = mac[mac.length - 1] & 15;
  const bin = ((mac[off] & 127) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
  return String(bin % 1000000).padStart(6, "0");
}

// The time step `code` belongs to (one step either side of now), or -1.
async function totpStep(secret, code, nowSec) {
  const c = String(code || "").replace(/\s/g, "");
  if (!/^\d{6}$/.test(c)) return -1;
  const step = Math.floor(nowSec / 30);
  for (const s of [step, step - 1, step + 1]) {
    if (timingSafeEqual(await totpAt(secret, s), c)) return s;
  }
  return -1;
}

function otpauthUri(secret, account) {
  const label = encodeURIComponent("fucloudflare:" + (account || "account"));
  return `otpauth://totp/${label}?secret=${secret}&issuer=fucloudflare&algorithm=SHA1&digits=6&period=30`;
}

function newBackupCodes() {
  const codes = [];
  for (let i = 0; i < 10; i++) {
    const raw = base32Encode(crypto.getRandomValues(new Uint8Array(5))).toLowerCase();
    codes.push(raw.slice(0, 4) + "-" + raw.slice(4, 8));
  }
  return codes;
}

function normalizeBackup(code) {
  return String(code || "").toLowerCase().replace(/[^a-z0-9]/g, "");
}

async function hashBackupCodes(codes) {
  const out = [];
  for (const c of codes) out.push(await sha256Hex(normalizeBackup(c)));
  return out;
}

const mfaTries = (userId) => [["mfa:" + userId, MFA_FREE_TRIES]];

// A code from the user's authenticator app (each time step only once) or
// one of their backup codes (each only once). True when it fits.
async function checkCode(env, user, method, code) {
  if (method === "totp") {
    if (Number(user.totp_enabled) !== 1 || !user.totp_secret) return false;
    const step = await totpStep(user.totp_secret, code, Math.floor(Date.now() / 1000));
    if (step < 0) return false;
    const last = Number((await env.AUTH_KV.get("totp_last:" + user.id)) || -1);
    if (step <= last) return false;
    // (once, also for the same code sent twice at the same moment)
    if (!(await consumeSingleUseToken(env, `totp:${user.id}:${step}`, 120))) return false;
    await env.AUTH_KV.put("totp_last:" + user.id, String(step), { expirationTtl: 120 });
    return true;
  }
  if (method === "backup") {
    const codes = parseList(user.backup_codes);
    const h = await sha256Hex(normalizeBackup(code));
    const i = codes.findIndex((x) => timingSafeEqual(x, h));
    if (i < 0 || !normalizeBackup(code)) return false;
    codes.splice(i, 1);
    const r = await env.AUTH_DB.prepare("UPDATE users SET backup_codes = ?, updated_at = ? WHERE id = ? AND backup_codes = ?")
      .bind(JSON.stringify(codes), Math.floor(Date.now() / 1000), user.id, user.backup_codes).run();
    return !!(r && r.meta && r.meta.changes);
  }
  if (method === "password") {
    return !!user.password_hash && (await verifyPassword(String(code || ""), user.password_hash));
  }
  return false;
}

// Either the user's authenticator code or a backup code: what /account asks
// before turning the second step off or making new backup codes.
async function checkAnyCode(env, user, code) {
  if (!(await mayTry(env, mfaTries(user.id), MFA_LOCK_TTL))) return "mfa_locked";
  const c = String(code || "").trim();
  const ok = /^\d{6}$/.test(c.replace(/\s/g, "")) ? await checkCode(env, user, "totp", c) : await checkCode(env, user, "backup", c);
  if (!ok) return "invalid_code";
  await triedRight(env, mfaTries(user.id), true);
  return null;
}

// Every POST below: signed in, from this site, with the page's CSRF token.
// `forPending`: a step of the authorization request the body names, which a
// sign-in made for that request alone may take too.
async function sessionForPost(request, env, url, forPending = false) {
  if (!verifySameOrigin(request, url)) return { error: jsonResponse({ error: "csrf_origin_mismatch" }, 403) };
  let body = {};
  try { body = (await parseRequestParams(request)) || {}; } catch (_) {}
  const session = await getSession(request, env, forPending ? String(body.pending_id || "") : "");
  if (!session) return { error: jsonResponse({ error: "login_required" }, 401) };
  const supplied = request.headers.get("x-csrf-token") || body.csrf_token;
  if (!supplied || !session.sess.csrf_token || !timingSafeEqual(String(supplied), session.sess.csrf_token)) {
    return { error: jsonResponse({ error: "invalid_csrf_token" }, 403) };
  }
  return { session, body };
}

// The authorization request a second step is for, and its app.
async function pendingFor(env, pendingId) {
  if (!pendingId) return null;
  const pending = await env.AUTH_KV.get("pending_auth:" + pendingId, { type: "json" });
  if (!pending) return null;
  const client = await env.AUTH_DB.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").bind(pending.client_id).first();
  return client ? { pending, client } : null;
}

// The second step a waiting request is for: of an app, or of a page of our own
// (askStep). `methods`: what this session may show now, for the app's own
// second step and then for the sign-in rules; `taken`: what is accepted.
// Null when there is no such request (any more).
async function stepFor(request, env, session, pendingId) {
  if (!pendingId) return null;
  const own = await env.AUTH_KV.get("pending_auth:" + pendingId, { type: "json" });
  const p = own && own.own ? { pending: own, client: null } : await pendingFor(env, pendingId);
  if (!p) return null;
  const user = await fullUser(env, session.user.id);
  if (!user) return null;
  if (p.pending.fresh) {
    const any = await secondFactors(env, user, "", { mfaMethods: [] });
    return { client: null, user, rule: false, fresh: true, methods: any, taken: any, lack: [], canEnroll: false };
  }
  const policy = p.client && clientPolicy(p.client);
  const theirs = p.client ? await secondFactors(env, user, firstFactor(session.sess.amr), policy) : [];
  const out = { client: p.client, user, rule: false, methods: theirs, taken: theirs, lack: [],
    canEnroll: !!p.client && Number(user.totp_enabled) !== 1 && methodIn(policy.mfaMethods, "totp") };
  if (!rulesOf(env) || (p.client && (await mfaNeeded(env, user, session.sess, policy)))) return out;
  const g = p.client ? await policyGate(request, env, p.client, session, p.pending.hint)
    : p.pending.strict ? await strictGate(request, env, session) : await ownGate(request, env, session);
  if (!g || !(g.kind === "mfa" || g.kind === "enroll")) return out;
  const at = g.methods || [];
  return Object.assign(out, { rule: true, methods: at, taken: [...new Set(theirs.concat(at))], lack: g.lack || [],
    canEnroll: g.kind === "enroll" && g.lack.includes("totp") });
}

async function handleMfaPage(request, env, url) {
  const pendingId = url.searchParams.get("pending") || "";
  const session = await getSession(request, env, pendingId);
  if (!session) return Response.redirect(url.origin + "/authorize?pending=" + encodeURIComponent(pendingId), 302);
  const p = await stepFor(request, env, session, pendingId);
  if (!p) return jsonResponse({ error: "invalid_request", error_description: "Expired authorization request" }, 400);
  const providers = await listConfiguredOAuthProviders(env);
  return htmlResponse(renderMfaPage({
    client: p.client, user: p.user, methods: p.methods, providers, pendingId, rule: p.rule, lack: p.lack,
    canEnroll: p.canEnroll, fresh: !!p.fresh, csrfToken: session.sess.csrf_token || "",
  }));
}

// POST /mfa/verify {pending_id, method: totp|backup|password, code|password}
async function handleMfaVerify(request, env, url) {
  const gate = await sessionForPost(request, env, url, true);
  if (gate.error) return gate.error;
  const { session, body } = gate;
  const p = await stepFor(request, env, session, String(body.pending_id || ""));
  if (!p) return jsonResponse({ error: "invalid_request" }, 400);
  const user = p.user;
  const method = String(body.method || "");
  if (!["totp", "backup", "password"].includes(method) || !p.taken.includes(method)) {
    return jsonResponse({ error: "method_not_allowed" }, 400);
  }
  if (!(await mayTry(env, mfaTries(user.id), MFA_LOCK_TTL))) return jsonResponse({ error: "mfa_locked" }, 429);
  const ok = await checkCode(env, user, method, method === "password" ? body.password : body.code);
  if (!ok) {
    return jsonResponse({ error: method === "password" ? "Invalid credentials" : "invalid_code" }, 401);
  }
  await triedRight(env, mfaTries(user.id), true);
  await passed(env, session, method, request, p.fresh);
  return jsonResponse({ ok: true, redirect: "/authorize?pending=" + encodeURIComponent(String(body.pending_id)) });
}

// POST /mfa/passkey/begin {pending_id}: a passkey of this user as the second step.
async function handleMfaPasskeyBegin(request, env, url) {
  const gate = await sessionForPost(request, env, url, true);
  if (gate.error) return gate.error;
  const { session } = gate;
  const res = await env.AUTH_DB.prepare("SELECT id, transports FROM passkeys WHERE user_id = ?").bind(session.user.id).all();
  const keys = (res && res.results) || [];
  if (!keys.length) return jsonResponse({ error: "method_not_allowed" }, 400);
  const challenge = randomToken(32);
  const challengeId = randomToken(18);
  await env.AUTH_KV.put(
    "webauthn_chal:" + challengeId,
    JSON.stringify({ challenge, type: "mfa", rp_id: url.hostname, origin: url.origin, user_id: session.user.id, sid: session.sid }),
    { expirationTtl: CHALLENGE_TTL }
  );
  return jsonResponse({
    challenge_id: challengeId,
    publicKey: {
      challenge,
      rpId: url.hostname,
      timeout: 60000,
      userVerification: "preferred",
      allowCredentials: keys.map((k) => ({ type: "public-key", id: k.id, transports: parseList(k.transports) })),
    },
  });
}

async function handleMfaPasskeyFinish(request, env, url) {
  const gate = await sessionForPost(request, env, url, true);
  if (gate.error) return gate.error;
  const { session, body } = gate;
  const p = await stepFor(request, env, session, String(body.pending_id || ""));
  if (!p) return jsonResponse({ error: "invalid_request" }, 400);
  if (!p.taken.includes("passkey")) return jsonResponse({ error: "method_not_allowed" }, 400);
  const checked = await checkPasskeyAssertion(env, body, "mfa");
  if (checked.error) return checked.error;
  if (checked.chal.sid !== session.sid || checked.pk.user_id !== session.user.id) {
    return jsonResponse({ error: "passkey not registered" }, 401);
  }
  await passed(env, session, "passkey", request, p.fresh);
  return jsonResponse({ ok: true, redirect: "/authorize?pending=" + encodeURIComponent(String(body.pending_id)) });
}

// POST /account/totp/setup: a new secret for the authenticator app, kept
// aside until a code from it confirms it. {pending_id?}: set up on the way
// into an app that asks for a second step.
async function handleTotpSetup(request, env, url) {
  const gate = await sessionForPost(request, env, url, true);
  if (gate.error) return gate.error;
  const { session, body } = gate;
  const ruled = await strictGate(request, env, session, true);
  if (ruled) return ownCallStopped(request, env, session, ruled, "/account");
  const user = await fullUser(env, session.user.id);
  if (Number(user.totp_enabled) === 1) return jsonResponse({ error: "totp_already_enabled" }, 409);
  const unproved = await proofFirst(env, session, body.pending_id ? "/mfa?pending=" + encodeURIComponent(String(body.pending_id)) : "/account");
  if (unproved) return unproved;
  const secret = base32Encode(crypto.getRandomValues(new Uint8Array(20)));
  await env.AUTH_KV.put("totp_setup:" + user.id, JSON.stringify({ secret }), { expirationTtl: TOTP_SETUP_TTL });
  return jsonResponse({ secret, uri: otpauthUri(secret, user.email || user.username) });
}

// POST /account/totp/confirm {code, pending_id?}: the app's code turns the
// second step on; backup codes come back once. With a pending sign-in it
// also counts as that sign-in's second step.
async function handleTotpConfirm(request, env, url) {
  const gate = await sessionForPost(request, env, url, true);
  if (gate.error) return gate.error;
  const { session, body } = gate;
  const ruled = await strictGate(request, env, session, true);
  if (ruled) return ownCallStopped(request, env, session, ruled, "/account");
  const user = await fullUser(env, session.user.id);
  if (Number(user.totp_enabled) === 1) return jsonResponse({ error: "totp_already_enabled" }, 409);
  const setup = await env.AUTH_KV.get("totp_setup:" + user.id, { type: "json" });
  if (!setup) return jsonResponse({ error: "invalid_challenge" }, 400);
  if (!(await mayTry(env, mfaTries(user.id), MFA_LOCK_TTL))) return jsonResponse({ error: "mfa_locked" }, 429);
  const step = await totpStep(setup.secret, body.code, Math.floor(Date.now() / 1000));
  if (step < 0) return jsonResponse({ error: "invalid_code" }, 401);
  const codes = newBackupCodes();
  await env.AUTH_DB.prepare("UPDATE users SET totp_secret = ?, totp_enabled = 1, backup_codes = ?, updated_at = ? WHERE id = ?")
    .bind(setup.secret, JSON.stringify(await hashBackupCodes(codes)), Math.floor(Date.now() / 1000), user.id).run();
  await env.AUTH_KV.delete("totp_setup:" + user.id);
  await triedRight(env, mfaTries(user.id), true);
  await env.AUTH_KV.put("totp_last:" + user.id, String(step), { expirationTtl: 120 });
  await markMfa(env, session, "totp", request);
  const pendingId = String(body.pending_id || "");
  return jsonResponse({ ok: true, backup_codes: codes, redirect: pendingId ? "/authorize?pending=" + encodeURIComponent(pendingId) : "/account" });
}

// POST /account/totp/disable {code}: off again (an authenticator or backup code first).
async function handleTotpDisable(request, env, url) {
  const gate = await sessionForPost(request, env, url);
  if (gate.error) return gate.error;
  const { session, body } = gate;
  const ruled = await strictGate(request, env, session);
  if (ruled) return ownCallStopped(request, env, session, ruled, "/account");
  const user = await fullUser(env, session.user.id);
  if (Number(user.totp_enabled) !== 1) return jsonResponse({ ok: true });
  const err = await checkAnyCode(env, user, body.code);
  if (err) return jsonResponse({ error: err }, err === "mfa_locked" ? 429 : 401);
  await env.AUTH_DB.prepare("UPDATE users SET totp_secret = NULL, totp_enabled = 0, backup_codes = '[]', mfa_always = 0, updated_at = ? WHERE id = ?")
    .bind(Math.floor(Date.now() / 1000), user.id).run();
  return jsonResponse({ ok: true });
}

// POST /account/backup/regenerate {code}: ten new backup codes, the old ones void.
async function handleBackupRegenerate(request, env, url) {
  const gate = await sessionForPost(request, env, url);
  if (gate.error) return gate.error;
  const { session, body } = gate;
  const ruled = await strictGate(request, env, session);
  if (ruled) return ownCallStopped(request, env, session, ruled, "/account");
  const user = await fullUser(env, session.user.id);
  if (Number(user.totp_enabled) !== 1) return jsonResponse({ error: "totp_not_enabled" }, 409);
  const err = await checkAnyCode(env, user, body.code);
  if (err) return jsonResponse({ error: err }, err === "mfa_locked" ? 429 : 401);
  const codes = newBackupCodes();
  await env.AUTH_DB.prepare("UPDATE users SET backup_codes = ?, updated_at = ? WHERE id = ?")
    .bind(JSON.stringify(await hashBackupCodes(codes)), Math.floor(Date.now() / 1000), user.id).run();
  return jsonResponse({ ok: true, backup_codes: codes });
}

// POST /account/mfa/always {on}: ask for the second step on every sign-in,
// also for apps that do not ask for it themselves.
async function handleMfaAlways(request, env, url) {
  const gate = await sessionForPost(request, env, url);
  if (gate.error) return gate.error;
  const { session, body } = gate;
  const ruled = await strictGate(request, env, session);
  if (ruled) return ownCallStopped(request, env, session, ruled, "/account");
  const user = await fullUser(env, session.user.id);
  const on = body.on === true || body.on === "1" || body.on === 1;
  if (on && Number(user.totp_enabled) !== 1) {
    const pk = await env.AUTH_DB.prepare("SELECT id FROM passkeys WHERE user_id = ? LIMIT 1").bind(user.id).first();
    if (!pk) return jsonResponse({ error: "totp_not_enabled" }, 409);
  }
  await env.AUTH_DB.prepare("UPDATE users SET mfa_always = ?, updated_at = ? WHERE id = ?")
    .bind(on ? 1 : 0, Math.floor(Date.now() / 1000), user.id).run();
  return jsonResponse({ ok: true });
}

// What an administrator sets on an app (the admin API's "client-policy").
function clientPolicyUpdate(body, existing) {
  const out = {};
  if (body.allow_all !== undefined) out.allow_all = body.allow_all ? 1 : 0;
  if (body.allow_list !== undefined) {
    const list = (Array.isArray(body.allow_list) ? body.allow_list : String(body.allow_list || "").split(/[\s,]+/))
      .map((s) => String(s).trim()).filter(Boolean);
    if (list.length > 5000 || list.some((s) => s.length > 200)) return { error: "invalid_request" };
    out.allow_list = JSON.stringify([...new Set(list)]);
  }
  if (body.allow_url !== undefined) {
    const u = String(body.allow_url || "").trim();
    if (u && !validUrl(u, false)) return { error: "invalid_request" };
    out.allow_url = u;
  }
  // the Authorization value is write-only: empty keeps it, "-" clears it
  if (body.allow_url_auth !== undefined && body.allow_url_auth !== "") {
    out.allow_url_auth = body.allow_url_auth === "-" ? "" : String(body.allow_url_auth).slice(0, 2000);
  }
  if (body.login_methods !== undefined) {
    const list = parseList(body.login_methods).map((s) => s.trim()).filter(Boolean);
    if (!list.every((m) => LOGIN_METHODS.includes(m) || /^oauth:[a-z0-9_-]{1,32}$/.test(m))) return { error: "invalid_request" };
    out.login_methods = JSON.stringify([...new Set(list)]);
  }
  if (body.mfa_policy !== undefined) {
    if (!MFA_POLICIES.includes(body.mfa_policy)) return { error: "invalid_request" };
    out.mfa_policy = body.mfa_policy;
  }
  if (body.mfa_methods !== undefined) {
    const list = parseList(body.mfa_methods).map((s) => s.trim()).filter(Boolean);
    if (!list.every((m) => MFA_METHODS.includes(m) || /^oauth:[a-z0-9_-]{1,32}$/.test(m))) return { error: "invalid_request" };
    out.mfa_methods = JSON.stringify([...new Set(list)]);
  }
  if (body.passkey_skips_mfa !== undefined) out.passkey_skips_mfa = body.passkey_skips_mfa ? 1 : 0;
  // skipping the consent screen ("trusted"): set at creation, changed here
  if (body.trusted !== undefined) out.trusted = body.trusted === true || body.trusted === 1 || body.trusted === "1" || body.trusted === "true" ? 1 : 0;
  // `consent` says it all at once: "skip" is trusted, "ask" and "always" are not
  if (body.consent !== undefined) {
    if (!CONSENT_MODES.includes(body.consent)) return { error: "invalid_request" };
    out.trusted = body.consent === "skip" ? 1 : 0;
    if (body.consent !== "skip") out.consent_mode = body.consent;
  }
  const merged = Object.assign({}, existing, out);
  // an app that lets nobody in at all is a mistake, not a setting
  if (Number(merged.allow_all) === 0 && !parseList(merged.allow_list).length && !merged.allow_url) return { error: "empty_allow_list" };
  return { set: out };
}

// The second step of a sign-in to an app: whatever this user has that the
// app takes, or setting up an authenticator app when they have nothing.
function renderMfaPage({ client, user, methods, providers, pendingId, canEnroll, csrfToken, rule = false, fresh = false, lack = [] }) {
  const has = (m) => methods.includes(m);
  const oauth = methods.filter((m) => m.startsWith("oauth:")).map((m) => m.slice(6));
  const names = Object.fromEntries(providers.map((p) => [p.id, p.name]));
  const back = `/authorize?pending=${encodeURIComponent(pendingId)}`;
  const nothing = !methods.length;
  // (a page of our own has no app)
  const app = (client && client.name) || "fucloudflare Auth";
  const wants = lack.map((s) => stepName(s, providers));
  const body = `
<div class="login">
  <div class="app"><i>${escapeHtml(String(app).slice(0, 1).toUpperCase())}</i><div><b>${escapeHtml(app)}</b><br><small style="color:var(--sub)">${escapeHtml(user.email || user.username || "")}</small></div></div>
  <h1>${fresh ? t("确认是你本人", "Confirm it is you") : t("两步验证", "Two-step verification")}</h1>
  <p class="sub">${fresh ? t("要改账户的登录方式，先确认一次。", "The ways to sign in to your account are about to change: confirm once.") : rule && nothing && !canEnroll
    ? t(`登录规则要求再通过一项验证：${escapeHtml(wants.map((x) => x[0]).join("、"))}。你的账户现在可以设置它，请到账户页添加后再试。`, `A sign-in rule asks for one more check: ${escapeHtml(wants.map((x) => x[1]).join(", "))}. Your account may set it up now: add it on your account page, then try again.`)
    : rule && !nothing ? t("登录规则要求再通过一项验证，确认是你本人。", "A sign-in rule asks for one more check, to confirm it is you.")
    : nothing
    ? (canEnroll
      ? t("这个应用要求两步验证。先给你的账户设置一个验证器应用（如 Google Authenticator、1Password），之后每次登录输入它生成的 6 位数字。", "This app asks for a second step. Set up an authenticator app (Google Authenticator, 1Password…) for your account; after that, sign-ins ask for the 6 digits it shows.")
      : t("这个应用要求两步验证，但你的账户还没有它接受的验证方式。去账户页添加一个通行密钥后再试。", "This app asks for a second step, and your account has none it takes yet. Add a passkey on your account page, then try again."))
    : t("再确认一次是你本人。", "Confirm it is you once more.")}</p>
  <div id="auth-err" class="alert hidden" role="alert"></div>

  ${has("totp") ? `
  <form id="f-totp">
    <label for="totp-code" id="totp-label">${t("验证器应用中的 6 位数字", "The 6 digits from your authenticator app")}</label>
    <input id="totp-code" inputmode="numeric" autocomplete="one-time-code" maxlength="20" required>
    <button type="submit" class="pri wide-btn">${t("验证", "Verify")}</button>
    ${has("backup") ? `<p class="sub" style="margin:8px 0 0"><a href="#" id="use-backup">${t("手机不在身边？用备用码", "No phone? Use a backup code")}</a></p>` : ""}
  </form>` : ""}

  ${has("passkey") ? `<div class="stack" style="margin-top:12px"><button type="button" id="btn-pk" class="${has("totp") ? "" : "pri "}wide-btn">${KEY_SVG}${t("用通行密钥确认", "Confirm with a passkey")}</button></div>` : ""}

  ${oauth.length ? `<div class="stack" style="margin-top:12px">${oauth.map((id) => `<a class="btn wide-btn" href="/login/oauth/${encodeURIComponent(id)}?mfa=${encodeURIComponent(pendingId)}">${t(`用 ${names[id] || id} 确认`, `Confirm with ${names[id] || id}`)}</a>`).join("")}</div>` : ""}

  ${has("password") ? `
  ${methods.length > 1 ? `<div class="divider">${t("或输入密码", "or enter your password")}</div>` : ""}
  <form id="f-pw">
    <label for="mfa-pw">${t("密码", "Password")}</label>
    <input id="mfa-pw" type="password" autocomplete="current-password" required>
    <button type="submit" class="${methods.length > 1 ? "" : "pri "}wide-btn">${t("确认", "Confirm")}</button>
  </form>` : ""}

  ${nothing && canEnroll ? `
  <div id="enroll">
    <button type="button" id="btn-enroll" class="pri wide-btn">${t("设置验证器应用", "Set up an authenticator app")}</button>
    <div id="enroll-step" class="hidden">
      <p class="sub">${t("在验证器应用里扫描或打开下面的链接，或手动输入密钥：", "Open the link below in your authenticator app, or type in the key:")}</p>
      <p><a id="enroll-uri" class="mono" href="#">otpauth://</a></p>
      <p class="mono" id="enroll-secret" style="word-break:break-all;font-size:15px"></p>
      <form id="f-enroll">
        <label for="enroll-code">${t("应用显示的 6 位数字", "The 6 digits it shows")}</label>
        <input id="enroll-code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required>
        <button type="submit" class="pri wide-btn">${t("启用并继续", "Turn on and continue")}</button>
      </form>
    </div>
    <div id="enroll-codes" class="hidden">
      <p class="sub">${t("这是你的备用码，每个只能用一次。手机丢了靠它们登录，请现在保存，之后不会再显示。", "Your backup codes, each good once. They get you in if you lose your phone: keep them now, they are not shown again.")}</p>
      <pre class="mono" id="codes" style="font-size:14px;line-height:1.7"></pre>
      <a class="btn pri wide-btn" id="go-on" href="${escapeHtml(back)}">${t("我已保存，继续", "Saved, continue")}</a>
    </div>
  </div>` : ""}
  ${nothing && !canEnroll ? `<a class="btn wide-btn" href="/account">${t("去账户页", "Go to my account")}</a>` : ""}
</div>
<script>
(function() {
  var csrf = ${JSON.stringify(csrfToken)}, pending = ${JSON.stringify(pendingId)}, errBox = document.getElementById("auth-err");
  ${B64U_SCRIPT}
  ${ERROR_SCRIPT}
  function showErr(m) { errBox.textContent = m; errBox.classList.remove("hidden"); }
  async function post(path, data) {
    var r = await fetch(path, { method: "POST", headers: { "content-type": "application/json", "x-csrf-token": csrf }, body: JSON.stringify(data) });
    var d = {}; try { d = await r.json(); } catch (e) {}
    return { ok: r.ok, d: d };
  }
  var $ = function(id) { return document.getElementById(id); };
  var backup = false;
  if ($("use-backup")) $("use-backup").onclick = function(e) {
    e.preventDefault(); backup = !backup;
    $("totp-label").textContent = backup ? L("一个备用码", "One of your backup codes") : L("验证器应用中的 6 位数字", "The 6 digits from your authenticator app");
    $("totp-code").value = ""; $("totp-code").focus();
  };
  if ($("f-totp")) $("f-totp").onsubmit = async function(e) {
    e.preventDefault();
    var r = await post("/mfa/verify", { pending_id: pending, method: backup ? "backup" : "totp", code: $("totp-code").value });
    if (!r.ok) return showErr(E(r.d.error, "验证失败", "Verification failed"));
    location.href = r.d.redirect;
  };
  if ($("f-pw")) $("f-pw").onsubmit = async function(e) {
    e.preventDefault();
    var r = await post("/mfa/verify", { pending_id: pending, method: "password", password: $("mfa-pw").value });
    if (!r.ok) return showErr(E(r.d.error, "验证失败", "Verification failed"));
    location.href = r.d.redirect;
  };
  if ($("btn-pk")) $("btn-pk").onclick = async function() {
    if (!window.PublicKeyCredential) return showErr(L("这个浏览器不支持通行密钥。", "This browser does not support passkeys."));
    try {
      var b = await post("/mfa/passkey/begin", { pending_id: pending });
      if (!b.ok) return showErr(E(b.d.error, "无法开始", "Could not start"));
      var pk = b.d.publicKey;
      pk.challenge = challengeBuf(pk.challenge);
      pk.allowCredentials = (pk.allowCredentials || []).map(function(c) { return Object.assign({}, c, { id: b64uToBuf(c.id) }); });
      var cred = await navigator.credentials.get({ publicKey: pk });
      var f = await post("/mfa/passkey/finish", {
        pending_id: pending, challenge_id: b.d.challenge_id, id: cred.id, rawId: bufToB64u(cred.rawId),
        response: { clientDataJSON: bufToB64u(cred.response.clientDataJSON), authenticatorData: bufToB64u(cred.response.authenticatorData), signature: bufToB64u(cred.response.signature) }
      });
      if (!f.ok) return showErr(E(f.d.error, "通行密钥验证失败", "Passkey verification failed"));
      location.href = f.d.redirect;
    } catch (err) { showErr(err && err.name === "NotAllowedError" ? L("已取消或超时。", "Cancelled or timed out.") : (err && err.message) || "?"); }
  };
  if ($("btn-enroll")) $("btn-enroll").onclick = async function() {
    var r = await post("/account/totp/setup", { pending_id: pending });
    if (!r.ok) return showErr(E(r.d.error, "无法开始设置", "Could not start"));
    $("enroll-uri").textContent = L("在验证器应用中打开", "Open in the authenticator app");
    $("enroll-uri").href = r.d.uri;
    $("enroll-secret").textContent = r.d.secret.replace(/(.{4})/g, "$1 ").trim();
    this.classList.add("hidden"); $("enroll-step").classList.remove("hidden"); $("enroll-code").focus();
  };
  if ($("f-enroll")) $("f-enroll").onsubmit = async function(e) {
    e.preventDefault();
    var r = await post("/account/totp/confirm", { code: $("enroll-code").value, pending_id: pending });
    if (!r.ok) return showErr(E(r.d.error, "验证码不对", "That code did not fit"));
    $("enroll-step").classList.add("hidden");
    $("codes").textContent = r.d.backup_codes.join("\\n");
    $("go-on").href = r.d.redirect;
    $("enroll-codes").classList.remove("hidden");
  };
})();
</script>`;
  return renderShell("两步验证 Two-step verification", body);
}

function renderDeniedPage({ client, user, pendingId, csrfToken, once = false }) {
  const body = `
<div class="login">
  <div class="app"><i>${escapeHtml(String(client.name || "?").slice(0, 1).toUpperCase())}</i><div><b>${escapeHtml(client.name)}</b></div></div>
  <h1>${t("没有访问权限", "No access")}</h1>
  <p class="sub">${t(`你的账户（${user.email || user.username || ""}）不在这个应用的白名单里。如果你需要使用它，请联系管理员。`, `Your account (${user.email || user.username || ""}) is not on this app's list. Ask an administrator if you need it.`)}</p>
  <form method="POST" action="/logout">
    <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
    ${once ? `<input type="hidden" name="pending_id" value="${escapeHtml(pendingId)}">` : ""}
    <button type="submit" class="wide-btn">${t("换一个账户登录", "Sign in with another account")}</button>
  </form>
  ${once ? "" : `<p class="sub" style="margin-top:10px"><a href="/account">${t("返回我的账户", "Back to my account")}</a></p>`}
</div>`;
  return renderShell("没有访问权限 No access", body);
}

function renderTwoStepCard({ user, hasPasskey }) {
  const on = Number(user.totp_enabled) === 1;
  const left = parseList(user.backup_codes).length;
  const always = Number(user.mfa_always) === 1;
  return `
<div class="card">
  <div class="hd"><div><h2>${t("两步验证", "Two-step verification")} ${on ? `<span class="tag ok">${t("已开启", "On")}</span>` : ""}</h2>
    <small style="color:var(--sub)">${t("用验证器应用（基于时间的 6 位验证码）在登录时再确认一次。哪些应用要求它由管理员设置；你也可以要求每次登录都验证。", "An authenticator app (6-digit time-based codes) confirms it is you at sign-in. Administrators set which apps ask for it; you can also ask for it on every sign-in.")}</small></div>
    ${on ? "" : `<button type="button" id="tf-setup" class="pri sm">${t("设置验证器应用", "Set up an authenticator app")}</button>`}</div>
  <div class="bd">
    <div id="tf-msg" class="alert hidden" style="margin-top:12px"></div>
    <div id="tf-enroll" class="hidden" style="padding:8px 0">
      <p class="sub">${t("在验证器应用里打开下面的链接，或手动输入密钥：", "Open the link below in your authenticator app, or type in the key:")}</p>
      <p><a id="tf-uri" href="#">${t("在验证器应用中打开", "Open in the authenticator app")}</a></p>
      <p class="mono" id="tf-secret" style="word-break:break-all"></p>
      <label for="tf-code">${t("应用显示的 6 位数字", "The 6 digits it shows")}</label>
      <input id="tf-code" inputmode="numeric" autocomplete="one-time-code" maxlength="6">
      <button type="button" id="tf-confirm" class="pri" style="margin-top:10px">${t("启用", "Turn on")}</button>
    </div>
    <pre id="tf-codes" class="mono hidden" style="font-size:14px;line-height:1.7"></pre>
    ${on ? `
    <div class="row"><div><b>${t("备用码", "Backup codes")}</b><small>${t(`还剩 ${left} 个`, `${left} left`)}</small></div>
      <button type="button" class="sm" data-tf="regen">${t("重新生成", "Make new ones")}</button></div>
    <div class="row"><div><b>${t("关闭两步验证", "Turn it off")}</b><small>${t("要求它的应用会在下次登录时让你重新设置。", "Apps that ask for it have you set it up again next time.")}</small></div>
      <button type="button" class="outbad sm" data-tf="disable">${t("关闭", "Turn off")}</button></div>` : ""}
    ${on || hasPasskey ? `
    <div class="row"><div><b>${t("每次登录都要求两步验证", "Ask on every sign-in")}</b><small>${t("包括不要求它的应用。", "Also for apps that do not ask for it.")}</small></div>
      <button type="button" class="sm" data-tf="always" data-on="${always ? 0 : 1}">${always ? t("已开启，点此关闭", "On: turn off") : t("开启", "Turn on")}</button></div>` : ""}
  </div>
</div>`;
}

// The account page's two-step script (it shares csrfToken, E and L with the page).
const TWO_STEP_SCRIPT = `
  (function() {
    var $ = function(id) { return document.getElementById(id); };
    function say(t, ok) { var m = $("tf-msg"); m.textContent = t; m.className = "alert" + (ok ? " ok" : ""); }
    async function post(path, data) {
      var r = await fetch(path, { method: "POST", headers: { "content-type": "application/json", "x-csrf-token": csrfToken }, body: JSON.stringify(data) });
      var d = {}; try { d = await r.json(); } catch (e) {}
      return { ok: r.ok, d: d };
    }
    function showCodes(codes) { $("tf-codes").textContent = L("备用码（每个只能用一次，现在保存，之后不会再显示）：", "Backup codes (each good once; keep them now, they are not shown again):") + "\\n" + codes.join("\\n"); $("tf-codes").classList.remove("hidden"); }
    if ($("tf-setup")) $("tf-setup").onclick = async function() {
      var r = await post("/account/totp/setup", {});
      if (!r.ok) return say(E(r.d.error, "无法开始设置", "Could not start"));
      $("tf-uri").href = r.d.uri; $("tf-secret").textContent = r.d.secret.replace(/(.{4})/g, "$1 ").trim();
      $("tf-enroll").classList.remove("hidden"); this.classList.add("hidden"); $("tf-code").focus();
    };
    if ($("tf-confirm")) $("tf-confirm").onclick = async function() {
      var r = await post("/account/totp/confirm", { code: $("tf-code").value });
      if (!r.ok) return say(E(r.d.error, "验证码不对", "That code did not fit"));
      $("tf-enroll").classList.add("hidden"); say(L("两步验证已开启。", "Two-step verification is on."), true); showCodes(r.d.backup_codes);
    };
    document.addEventListener("click", async function(e) {
      var b = e.target.closest && e.target.closest("[data-tf]");
      if (!b) return;
      var act = b.getAttribute("data-tf"), r;
      if (act === "always") { r = await post("/account/mfa/always", { on: b.getAttribute("data-on") === "1" }); if (r.ok) location.reload(); else say(E(r.d.error, "操作失败", "That did not work")); return; }
      var code = prompt(L("输入验证器应用的 6 位数字或一个备用码", "Enter the 6 digits from your authenticator app, or a backup code"));
      if (!code) return;
      r = await post(act === "regen" ? "/account/backup/regenerate" : "/account/totp/disable", { code: code });
      if (!r.ok) return say(E(r.d.error, "操作失败", "That did not work"));
      if (act === "regen") showCodes(r.d.backup_codes); else location.reload();
    });
  })();
`;

// Whether an app's list leaves every administrator off it (they still get
// in). `admins` carry their verified_emails.
function adminsUnlisted(c, admins) {
  const p = clientPolicy(c);
  return !p.allowAll && !admins.some((a) => identMatches(p.allowList, a));
}

const ADMIN_HINT_ZH = "名单里没有管理员，不过管理员不受名单限制，仍然可以登录";
const ADMIN_HINT_EN = "No administrator is on the list; administrators still get in, the list does not apply to them";

// ---- OAuth2 / OIDC Core Logic ----

async function issueAuthCodeAndRedirect(request, env, pending, session) {
  const { amr, code: opened } = session.sess;
  const userId = session.user.id;
  const rules = rulesOf(env);
  // (Access keeps its own line of who came in to which of its applications)
  if (rules && !(pending.hint && pending.client_id === rules.access)) ruleNote(env, request, { what: "in", session, app: "client:" + pending.client_id });
  const code = randomToken(32);
  const now = Math.floor(Date.now() / 1000);
  await env.AUTH_KV.put(
    "auth_code:" + code,
    JSON.stringify({
      code,
      client_id: pending.client_id,
      redirect_uri: pending.redirect_uri,
      user_id: userId,
      scope: pending.scope,
      nonce: pending.nonce || null,
      code_challenge: pending.code_challenge || null,
      code_challenge_method: pending.code_challenge_method || null,
      auth_time: Math.max(Number(session.sess.created_at) || 0, provedAt(session.sess)) || now,
      amr: amr || ["pwd"],
      // for the sign-in rules, asked again when the code is traded
      sign: signOf(session, request),
      ...(pending.hint ? { hint: pending.hint } : {}),
      ...(opened ? { opened } : {}),
    }),
    { expirationTtl: CODE_TTL }
  );
  const redir = new URL(pending.redirect_uri);
  redir.searchParams.set("code", code);
  if (pending.state) redir.searchParams.set("state", pending.state);
  return Response.redirect(redir.toString(), 302);
}

const PARAM_MAX = 4096;

async function handleAuthorize(request, env, url) {
  const sp = url.searchParams;
  let pendingId = sp.get("pending");
  let params;
  // A request is kept under its id only for a step that comes back for it
  // (the login page, the second step, the consent page). One that is
  // answered at once, as for somebody signed in to an app they agreed to
  // before, is never kept: nothing could ask for it again, and each write
  // saved is a trip to the storage's primary the visitor does not wait for.
  let kept = !!pendingId;

  if (pendingId) {
    params = await env.AUTH_KV.get("pending_auth:" + pendingId, { type: "json" });
    if (!params) return jsonResponse({ error: "invalid_request", error_description: "Expired authorization request" }, 400);
    // a page of our own that a step stood in front of (askStep)
    if (params.own) return Response.redirect(url.origin + safeReturnTo(params.own), 302);
  } else {
    const responseType = sp.get("response_type");
    const clientId = sp.get("client_id");
    const redirectUri = sp.get("redirect_uri");
    const scope = sp.get("scope") || "openid profile email";
    const state = sp.get("state") || "";
    const codeChallenge = sp.get("code_challenge") || "";
    const codeChallengeMethod = sp.get("code_challenge_method") || "";
    const nonce = sp.get("nonce") || "";
    const prompt = sp.get("prompt") || "";

    if (!clientId || !redirectUri) {
      return jsonResponse({ error: "invalid_request", error_description: "client_id and redirect_uri are required" }, 400);
    }
    // (what is kept while the visitor signs in has to stay small)
    if ([state, nonce, scope, codeChallenge, prompt, codeChallengeMethod].some((v) => v.length > PARAM_MAX)) {
      return jsonResponse({ error: "invalid_request", error_description: `a parameter is longer than ${PARAM_MAX} characters` }, 400);
    }
    const client = await env.AUTH_DB.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").bind(clientId).first();
    if (!client) {
      return jsonResponse({ error: "unauthorized_client", error_description: "Unknown client_id" }, 400);
    }
    if (!redirectsOf(client).includes(redirectUri)) {
      return jsonResponse({ error: "invalid_request", error_description: "redirect_uri not registered" }, 400);
    }
    if (responseType !== "code") {
      const errUrl = new URL(redirectUri);
      errUrl.searchParams.set("error", "unsupported_response_type");
      if (state) errUrl.searchParams.set("state", state);
      return Response.redirect(errUrl.toString(), 302);
    }
    if (client.require_pkce && (!codeChallenge || codeChallengeMethod !== "S256")) {
      const errUrl = new URL(redirectUri);
      errUrl.searchParams.set("error", "invalid_request");
      errUrl.searchParams.set("error_description", "PKCE S256 is required");
      if (state) errUrl.searchParams.set("state", state);
      return Response.redirect(errUrl.toString(), 302);
    }
    params = {
      client_id: clientId,
      redirect_uri: redirectUri,
      scope,
      state,
      code_challenge: codeChallenge,
      code_challenge_method: codeChallengeMethod,
      nonce,
      prompt,
    };
    // which Access application the visitor is on the way to, for the rules
    const hint = sp.get("fucf_app") || "";
    if (/^[A-Za-z0-9_.-]{1,80}$/.test(hint)) params.hint = hint;
    // prompt=none asks for no page at all, so it goes with no other value
    const prompts = promptsOf(params);
    if (prompts.has("none") && prompts.size > 1) {
      const errUrl = new URL(redirectUri);
      errUrl.searchParams.set("error", "invalid_request");
      errUrl.searchParams.set("error_description", "prompt=none cannot be combined with other values");
      if (state) errUrl.searchParams.set("state", state);
      return Response.redirect(errUrl.toString(), 302);
    }
    // prompt=login: the session open now does not answer this request
    if (prompts.has("login")) params.relogin = true;
    // max_age: nor does one in which they showed who they are longer ago
    const maxAge = sp.get("max_age");
    if (maxAge !== null && /^\d{1,9}$/.test(maxAge)) {
      const open = await getSession(request, env);
      if (open && nowSec() - provedAt(open.sess) >= Number(maxAge)) params.relogin = true;
    }
    pendingId = randomToken(18);
  }
  const prompts = promptsOf(params);
  const keep = async () => {
    if (kept) return;
    await env.AUTH_KV.put("pending_auth:" + pendingId, JSON.stringify(params), { expirationTtl: STATE_TTL });
    kept = true;
  };
  // A kept request is good for one answer; false when it gave one already.
  const spend = async () => {
    if (!kept) return true;
    if (!(await consumeSingleUseToken(env, "pending_auth:" + pendingId, STATE_TTL))) return false;
    await env.AUTH_KV.delete("pending_auth:" + pendingId);
    return true;
  };

  const session = await getSession(request, env, kept ? pendingId : "");
  const once = !!(session && session.sess.once);
  const client = await env.AUTH_DB.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").bind(params.client_id).first();
  // the address was taken off the app while the request waited
  if (kept && !redirectsOf(client).includes(params.redirect_uri)) {
    return jsonResponse({ error: "invalid_request", error_description: "redirect_uri not registered" }, 400);
  }
  const appName = (client && client.name) || "";
  const allowed = client ? clientPolicy(client).loginMethods : [];
  const errorBack = (error) => {
    const errUrl = new URL(params.redirect_uri);
    errUrl.searchParams.set("error", error);
    if (params.state) errUrl.searchParams.set("state", params.state);
    return Response.redirect(errUrl.toString(), 302);
  };
  // prompt=login: only a session other than the one open when the request
  // came (a new sign-in) answers it; only a hash of that session is kept
  const sidMark = params.relogin && session ? await sha256Hex("relogin:" + session.sid) : "";
  if (params.relogin && params.stale_sid === undefined) params.stale_sid = sidMark;
  const freshEnough = await answersRelogin(params, session);
  if (!session || !freshEnough) {
    if (prompts.has("none")) return errorBack("login_required");
    await keep();
    const providers = await listConfiguredOAuthProviders(env);
    return htmlResponse(renderLoginPage({ providers, pendingId, canRegister: await registrationOpen(env), allowed, appName, once: sp.get("once") === "1", canQr: !params.relogin, checks: env.SIGN_IN_CHECK === "on" }));
  }

  // the app's own rules: how one signs in to it, who may, the second step
  const blocked = await policyGate(request, env, client, session, params.hint);
  if (blocked) {
    if (prompts.has("none")) {
      return errorBack({ login: "login_required", mfa: "interaction_required", enroll: "interaction_required" }[blocked.kind] || "access_denied");
    }
    await keep();
    if (blocked.kind === "login") {
      const providers = await listConfiguredOAuthProviders(env);
      return htmlResponse(renderLoginPage({ providers, pendingId, canRegister: await registrationOpen(env), allowed, appName, once, canQr: !params.relogin, checks: env.SIGN_IN_CHECK === "on", errorMsg: blocked.rule ? "rule_sign_in_again" : "login_method_not_allowed" }));
    }
    if (blocked.kind === "denied") {
      return htmlResponse(renderDeniedPage({ client, user: session.user, pendingId, csrfToken: session.sess.csrf_token || "", once }), 403);
    }
    if (blocked.kind === "ruled" || blocked.kind === "lack") {
      return htmlResponse(renderRuledPage({ client, user: session.user, g: blocked, pendingId, csrfToken: session.sess.csrf_token || "", once, providers: await listConfiguredOAuthProviders(env) }), 403);
    }
    return Response.redirect(url.origin + "/mfa?pending=" + encodeURIComponent(pendingId), 302);
  }
  // Whether this request may go through without the consent screen: never
  // with prompt=consent; for a trusted app, yes; for one set to "ask" (the
  // default), only when this browser remembered this user's yes to it and
  // that yes covers every scope asked for now; for "always", never.
  const mode = client ? consentOf(client) : "always";
  let skipConsent = false;
  if (!prompts.has("consent")) {
    if (mode === "skip") skipConsent = true;
    else if (mode === "ask") skipConsent = await consentSkipValid(request, env, session.user.id, params.client_id, params.scope);
  }

  if (skipConsent) {
    if (!(await spend())) {
      return jsonResponse({ error: "invalid_request", error_description: "pending_id already used" }, 400);
    }
    return endOnce(env, session, url, await issueAuthCodeAndRedirect(request, env, params, session));
  }

  // prompt=none cannot show the screen: the app hears that it needs a yes
  if (prompts.has("none")) {
    if (!(await spend())) {
      return jsonResponse({ error: "invalid_request", error_description: "pending_id already used" }, 400);
    }
    const errUrl = new URL(params.redirect_uri);
    errUrl.searchParams.set("error", "consent_required");
    if (params.state) errUrl.searchParams.set("state", params.state);
    return Response.redirect(errUrl.toString(), 302);
  }

  await keep();
  return htmlResponse(renderConsentPage({
    client: client || { name: params.client_id },
    user: session.user,
    scope: params.scope,
    pendingId,
    csrfToken: session.sess.csrf_token || "",
    redirectUri: params.redirect_uri,
    // a browser that keeps no sign-in is not asked to keep a yes either
    canRemember: mode === "ask" && !once,
    once,
  }));
}

// Whether `session` may answer the request as far as prompt=login goes: it
// was not open when the request came, and was not made with a QR code (that
// proves an open session on another device, not that the person showed again
// who they are).
async function answersRelogin(params, session) {
  if (!params.relogin) return true;
  return !!session && (await sha256Hex("relogin:" + session.sid)) !== params.stale_sid && firstFactor(session.sess.amr) !== "qr";
}

async function handleAuthorizeConsent(request, env, url) {
  const body = await parseRequestParams(request);
  const session = await getSession(request, env, String(body.pending_id || ""));
  if (!session) return jsonResponse({ error: "login_required" }, 401);
  const suppliedCsrf = request.headers.get("x-csrf-token") || body.csrf_token;
  if (!suppliedCsrf || !session.sess.csrf_token || !timingSafeEqual(String(suppliedCsrf), session.sess.csrf_token)) {
    return jsonResponse({ error: "invalid_csrf_token" }, 403);
  }
  const pendingId = body.pending_id;
  if (!pendingId) return jsonResponse({ error: "invalid_request", error_description: "missing pending_id" }, 400);
  const pending = await env.AUTH_KV.get("pending_auth:" + pendingId, { type: "json" });
  if (!pending) return jsonResponse({ error: "invalid_request", error_description: "expired pending_id" }, 400);
  const consentClient = await env.AUTH_DB.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").bind(pending.client_id).first();
  // the address was taken off the app while the page was open
  if (!redirectsOf(consentClient).includes(pending.redirect_uri)) {
    return jsonResponse({ error: "invalid_request", error_description: "redirect_uri not registered" }, 400);
  }
  if (!(await answersRelogin(pending, session)) || (await policyGate(request, env, consentClient, session, pending.hint))) {
    return jsonResponse({ error: "access_denied", redirect: "/authorize?pending=" + encodeURIComponent(pendingId) }, 403);
  }
  if (!(await consumeSingleUseToken(env, "pending_auth:" + pendingId, STATE_TTL))) {
    return jsonResponse({ error: "invalid_request", error_description: "pending_id already used" }, 400);
  }
  await env.AUTH_KV.delete("pending_auth:" + pendingId);

  if (body.decision === "deny") {
    const errUrl = new URL(pending.redirect_uri);
    errUrl.searchParams.set("error", "access_denied");
    if (pending.state) errUrl.searchParams.set("state", pending.state);
    return endOnce(env, session, url, Response.redirect(errUrl.toString(), 302));
  }

  const now = Math.floor(Date.now() / 1000);
  const consentId = `${session.user.id}:${pending.client_id}`;
  await env.AUTH_DB.prepare(
    "INSERT OR REPLACE INTO consents (id, user_id, client_id, scope, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).bind(consentId, session.user.id, pending.client_id, pending.scope, now, now).run();

  const res = await issueAuthCodeAndRedirect(request, env, pending, session);
  if (session.sess.once) return endOnce(env, session, url, res);
  // "remember in this browser": a row the account page can list and revoke,
  // and a cookie (only on this browser, only sent to /authorize) holding it
  const remember = body.remember === "1" || body.remember === true || body.remember === "on";
  if (!remember || !consentClient || consentOf(consentClient) !== "ask") return res;
  const id = randomToken(12);
  const secret = randomToken(32);
  await env.AUTH_DB.prepare(
    "INSERT INTO consent_skips (id, user_id, client_id, scope, secret_hash, ua, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(id, session.user.id, pending.client_id, pending.scope, await sha256Hex(secret),
    (request.headers.get("user-agent") || "").slice(0, 120), now, now + CONSENT_SKIP_TTL).run();
  const headers = new Headers(res.headers);
  headers.append("set-cookie", consentSkipCookie(await consentSkipCookieName(pending.client_id), id + "." + secret, CONSENT_SKIP_TTL, new URL(request.url)));
  return new Response(null, { status: res.status, headers });
}

// The claims about the user an app is given, in its ID token and from
// /userinfo. An OpenID Connect request (its scope has `openid`) gets what
// its scopes ask for (OIDC Core 5.4): `email` the primary address and
// whether that very address is verified; `profile` the name, user name,
// picture, and this provider's own `role` and linked `providers`. A plain
// OAuth 2 request (no `openid`) gets them all, as it always has.
async function userClaims(env, user, scope) {
  const words = String(scope || "").split(/\s+/).filter(Boolean);
  const oidc = words.includes("openid");
  const out = {};
  if (!oidc || words.includes("email")) {
    out.email = user.email || null;
    out.email_verified = await primaryVerified(env, user);
  }
  if (!oidc || words.includes("profile")) {
    out.name = user.name || user.username || null;
    out.preferred_username = user.username || user.email || user.id;
    out.picture = user.picture || null;
    out.role = user.role || "user";
    out.providers = (await getUserProviders(env, user.id)).map((p) => ({
      provider: p.provider,
      username: p.username,
      id: p.provider_user_id,
    }));
  }
  return out;
}

// The tokens of a sign-in or a refresh. `spend`: the single-use thing they
// are given for (`{ jti, ttl }`, an authorization code), noted as spent in
// the same database write as the refresh token: both or neither, and one
// trip to the database's primary instead of two. Null when it was spent
// already: nothing is issued then. `opened`: the fixed QR code the sign-in was
// made with, if any; the tokens carry it and end with it (see codeEnded).
// `sign`, `hint`: for the sign-in rules (see signOf), carried on by both tokens.
async function mintTokenSet(env, issuer, user, clientId, scope, nonce, authTime, amr, spend = null, opened = null, sign = null, hint = "", family = "") {
  const now = Math.floor(Date.now() / 1000);
  const jti = randomToken(16);

  const accessPayload = {
    iss: issuer,
    sub: user.id,
    aud: clientId,
    exp: now + ACCESS_TTL,
    iat: now,
    jti,
    scope,
    role: user.role || "user",
    ...(sign ? { sg: signPart(env, sign, hint) } : {}),
    ...(opened ? { opened } : {}),
  };
  const accessToken = await signJwt(env, accessPayload);

  const idPayload = {
    iss: issuer,
    sub: user.id,
    aud: clientId,
    exp: now + ACCESS_TTL,
    iat: now,
    auth_time: authTime || now,
    amr: amr || ["pwd"],
    // the access token's hash (OIDC Core 3.3.2.11): left half of its SHA-256
    at_hash: b64uEncode((await sha256(accessToken)).slice(0, 16)),
    ...(await userClaims(env, user, scope)),
    ...(FUCF_CLIENTS.includes(clientId) ? await signClaim(env, user, sign) : {}),
  };
  if (nonce) idPayload.nonce = nonce;
  const idToken = await signJwt(env, idPayload);

  // Its first part names the sign-in all its refresh tokens come from, and its
  // entry in `tokens` is named after it and a hash of the rest (see
  // refreshedTwice).
  const fam = family || randomToken(12).replace(/[^A-Za-z0-9_-]/g, "");
  const refreshToken = fam + "." + randomToken(32);
  const refreshHash = await sha256Hex(refreshToken);
  const refreshJti = refreshId(refreshToken, refreshHash);
  const noted = env.AUTH_DB.prepare(
    "INSERT INTO tokens (id, user_id, client_id, token_type, scope, revoked, expires_at, created_at) VALUES (?, ?, ?, ?, ?, 0, ?, ?)"
  ).bind(refreshJti, user.id, clientId, "refresh", scope, now + REFRESH_TTL, now);
  if (spend) {
    try {
      await env.AUTH_DB.batch([
        env.AUTH_DB.prepare("INSERT INTO spent_tokens (jti, expires_at) VALUES (?, ?)").bind(spend.jti, now + spend.ttl),
        noted,
      ]);
    } catch (_) {
      return null;
    }
  }
  await env.AUTH_KV.put(
    "refresh:" + refreshHash,
    JSON.stringify({ jti: refreshJti, user_id: user.id, client_id: clientId, scope, expires_at: now + REFRESH_TTL, auth_time: authTime || now, ...(sign ? { sign } : {}), ...(hint ? { hint } : {}), ...(opened ? { opened } : {}) }),
    { expirationTtl: REFRESH_TTL }
  );
  if (!spend) await noted.run();

  return {
    access_token: accessToken,
    id_token: idToken,
    refresh_token: refreshToken,
    token_type: "Bearer",
    expires_in: ACCESS_TTL,
    scope,
  };
}

const familyOf = (token) => (/^([A-Za-z0-9_-]{8,40})\.[A-Za-z0-9_-]{20,}$/.exec(String(token)) || [])[1] || "";
const refreshId = (token, hash) => familyOf(token) + "." + hash.slice(0, 32);

// A refresh token is good once. One that comes again, a while after it was
// traded, is in two hands: whoever traded it first and whoever holds it now.
// Nobody knows which of them is the app, so all that came of that sign-in
// ends, and the person signs in once more. (Soon after, it is the app itself
// asking twice: an answer that got lost, two tabs.)
async function refreshedTwice(env, token, hash) {
  const fam = familyOf(token);
  if (!fam) return;
  const id = refreshId(token, hash);
  const spent = await env.AUTH_DB.prepare("SELECT s.expires_at AS until FROM tokens t JOIN spent_tokens s ON s.jti = 'refresh:' || t.id WHERE t.id = ?").bind(id).first();
  if (!spent || nowSec() - (Number(spent.until) - REFRESH_TTL) < REFRESH_AGAIN) return;
  await env.AUTH_DB.prepare("UPDATE tokens SET revoked = 1 WHERE id > ? AND id < ? AND revoked = 0").bind(fam + ".", fam + "/").run();
}
const REFRESH_AGAIN = 60;

// What an access token says of the sign-in, for /userinfo to ask the rules
// with. Where it was made from only while a rule asks: apps can read this.
function signPart(env, s, hint) {
  const rules = rulesOf(env);
  const where = rules && rules.rules.some((r) => (r.from || []).length);
  return Object.assign({ f: s.first, s: s.steps, t: s.at }, where ? { i: s.ip, c: s.country } : {}, hint ? { h: hint } : {});
}

// Whether the sign-in a token or code stands on still counts under the rules;
// notes a no. `at`: when it was made, where the sign-in itself says nothing.
async function signRefused(request, env, user, clientId, sign, hint, at) {
  const rules = rulesOf(env);
  if (!rules) return false;
  const refs = ruleRefs(rules, clientId, hint);
  const over = endedFor(env, user.id, (sign && sign.at) || at || 0);
  const d = over ? null : await ruledOut(env, user, sign, refs);
  if (!over && !d) return false;
  ruleNote(env, request, { what: "refused", user, sign: sign || {}, app: refs[refs.length - 1], g: d && { kind: "", decision: d }, why: over ? "ended" : "" });
  return true;
}

async function handleToken(request, env, url) {
  const body = await parseRequestParams(request);
  let clientId = body.client_id || "";
  let clientSecret = body.client_secret || "";
  const authHdr = request.headers.get("authorization") || "";
  if (authHdr.toLowerCase().startsWith("basic ")) {
    try {
      const dec = atob(authHdr.slice(6).trim());
      const i = dec.indexOf(":");
      if (i >= 0) {
        clientId = decodeURIComponent(dec.slice(0, i));
        clientSecret = decodeURIComponent(dec.slice(i + 1));
      }
    } catch (_) {}
  }

  const grantType = body.grant_type;
  const issuer = env.ISSUER || url.origin;

  if (grantType === "authorization_code") {
    const code = body.code;
    if (!code) return jsonResponse({ error: "invalid_request", error_description: "missing code" }, 400);
    const codeData = await env.AUTH_KV.get("auth_code:" + code, { type: "json" });
    if (!codeData) return jsonResponse({ error: "invalid_grant", error_description: "invalid or expired code" }, 400);
    // A code is good once, whatever comes of it: `spent_tokens` says so
    // (one row per code, the database's primary takes one writer at a time),
    // and the code's own entry stays until it expires, so that a second try
    // is told "code already used" and not that the code was never there.
    //
    // What is wrong with the request is found by reading only. A good
    // exchange then makes one write to the database, the code spent and the
    // refresh token noted together: every write goes to the database's
    // primary and waits for it, so each one saved is time the person
    // signing in does not wait.
    const used = () => jsonResponse({ error: "invalid_grant", error_description: "code already used" }, 400);
    const effectiveClientId = clientId || codeData.client_id;
    let user = null;
    const refusal = await (async () => {
      if (clientId && codeData.client_id !== clientId) {
        return jsonResponse({ error: "invalid_grant", error_description: "client_id mismatch" }, 400);
      }
      const client = await env.AUTH_DB.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").bind(effectiveClientId).first();
      if (!client) return jsonResponse({ error: "invalid_client" }, 401);
      if (client.client_secret_hash) {
        if (!clientSecret || !(await sha256Hex(clientSecret).then((h) => timingSafeEqual(h, client.client_secret_hash)))) {
          return jsonResponse({ error: "invalid_client" }, 401);
        }
      }
      if (body.redirect_uri && body.redirect_uri !== codeData.redirect_uri) {
        return jsonResponse({ error: "invalid_grant", error_description: "redirect_uri mismatch" }, 400);
      }
      if (codeData.code_challenge) {
        const verifier = body.code_verifier || "";
        if (!verifier) return jsonResponse({ error: "invalid_grant", error_description: "missing code_verifier" }, 400);
        const computed = await sha256B64u(verifier);
        if (!timingSafeEqual(computed, codeData.code_challenge)) {
          return jsonResponse({ error: "invalid_grant", error_description: "PKCE verification failed" }, 400);
        }
      }
      user = await env.AUTH_DB.prepare("SELECT id, email, username, name, picture, role FROM users WHERE id = ?")
        .bind(codeData.user_id).first();
      if (!user) return jsonResponse({ error: "invalid_grant", error_description: "user not found" }, 400);
      if (await codeEnded(env, codeData.opened)) return jsonResponse({ error: "invalid_grant", error_description: "session ended" }, 400);
      if (await signRefused(request, env, user, effectiveClientId, codeData.sign, codeData.hint, codeData.auth_time)) return jsonResponse({ error: "invalid_grant", error_description: "refused by a sign-in rule" }, 400);
      return null;
    })();
    if (refusal) {
      // tried with the wrong client, secret, address or verifier: spent all the same
      return (await consumeSingleUseToken(env, "auth_code:" + code, CODE_TTL)) ? refusal : used();
    }

    const tokens = await mintTokenSet(env, issuer, user, effectiveClientId, codeData.scope, codeData.nonce, codeData.auth_time, codeData.amr, {
      jti: "auth_code:" + code,
      ttl: CODE_TTL,
    }, codeData.opened, codeData.sign, codeData.hint);
    return tokens ? jsonResponse(tokens) : used();
  }

  if (grantType === "refresh_token") {
    const rt = body.refresh_token;
    if (!rt) return jsonResponse({ error: "invalid_request", error_description: "missing refresh_token" }, 400);
    const rtHash = await sha256Hex(rt);
    const rtData = await env.AUTH_KV.get("refresh:" + rtHash, { type: "json" });
    if (!rtData) {
      await refreshedTwice(env, rt, rtHash);
      return jsonResponse({ error: "invalid_grant", error_description: "invalid or expired refresh_token" }, 400);
    }

    const dbTok = await env.AUTH_DB.prepare("SELECT revoked FROM tokens WHERE id = ?").bind(rtData.jti).first();
    if (dbTok && dbTok.revoked === 1) {
      return jsonResponse({ error: "invalid_grant", error_description: "token revoked" }, 400);
    }
    if (await codeEnded(env, rtData.opened)) return jsonResponse({ error: "invalid_grant", error_description: "session ended" }, 400);
    if (clientId && clientId !== rtData.client_id) {
      return jsonResponse({ error: "invalid_grant", error_description: "client_id mismatch" }, 400);
    }
    const rtClient = await env.AUTH_DB.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").bind(rtData.client_id).first();
    if (!rtClient) return jsonResponse({ error: "invalid_client" }, 401);
    if (rtClient.client_secret_hash) {
      if (!clientSecret || !(await sha256Hex(clientSecret).then((h) => timingSafeEqual(h, rtClient.client_secret_hash)))) {
        return jsonResponse({ error: "invalid_client" }, 401);
      }
    }

    if (!(await consumeSingleUseToken(env, "refresh:" + rtData.jti, REFRESH_TTL))) {
      await refreshedTwice(env, rt, rtHash);
      return jsonResponse({ error: "invalid_grant", error_description: "token already used" }, 400);
    }
    await env.AUTH_KV.delete("refresh:" + rtHash);
    await env.AUTH_DB.prepare("UPDATE tokens SET revoked = 1 WHERE id = ?").bind(rtData.jti).run();

    const user = await env.AUTH_DB.prepare("SELECT id, email, username, name, picture, role FROM users WHERE id = ?")
      .bind(rtData.user_id).first();
    if (!user) return jsonResponse({ error: "invalid_grant" }, 400);
    // taken off the app's list since: no new tokens
    if (!(await accessAllowed(env, rtClient, user))) {
      return jsonResponse({ error: "invalid_grant", error_description: "access_revoked" }, 400);
    }
    if (await signRefused(request, env, user, rtData.client_id, rtData.sign, rtData.hint, 0)) {
      return jsonResponse({ error: "invalid_grant", error_description: "refused by a sign-in rule" }, 400);
    }

    const tokens = await mintTokenSet(env, issuer, user, rtData.client_id, rtData.scope, null,
      rtData.auth_time || (rtData.sign && rtData.sign.at) || null, ["rt"], null, rtData.opened, rtData.sign, rtData.hint, familyOf(rt));
    return jsonResponse(tokens);
  }

  return jsonResponse({ error: "unsupported_grant_type" }, 400);
}

async function handleRevoke(request, env) {
  const body = await parseRequestParams(request);
  const tok = body.token;
  if (tok) {
    const rtHash = await sha256Hex(tok);
    const rtData = await env.AUTH_KV.get("refresh:" + rtHash, { type: "json" });
    if (rtData) {
      await env.AUTH_KV.delete("refresh:" + rtHash);
      await env.AUTH_DB.prepare("UPDATE tokens SET revoked = 1 WHERE id = ?").bind(rtData.jti).run();
    } else {
      const payload = await verifyJwt(env, tok);
      if (payload && payload.jti) {
        await env.AUTH_KV.put("revoked_jti:" + payload.jti, "1", { expirationTtl: ACCESS_TTL });
      }
    }
  }
  return jsonResponse({ revoked: true });
}

async function handleUserinfo(request, env) {
  const auth = request.headers.get("authorization") || "";
  if (!auth.toLowerCase().startsWith("bearer ")) {
    return jsonResponse({ error: "invalid_token" }, 401, { "www-authenticate": 'Bearer error="invalid_token"' });
  }
  const token = auth.slice(7).trim();
  const payload = await verifyJwt(env, token);
  // an access token only: an ID token (no jti, no scope) would get every
  // claim its scopes did not ask for
  if (!payload || !payload.sub || !payload.jti || typeof payload.scope !== "string") {
    return jsonResponse({ error: "invalid_token" }, 401, { "www-authenticate": 'Bearer error="invalid_token"' });
  }
  if ((await env.AUTH_KV.get("revoked_jti:" + payload.jti)) || (await codeEnded(env, payload.opened))) {
    return jsonResponse({ error: "invalid_token" }, 401);
  }
  const user = await env.AUTH_DB.prepare("SELECT id, email, username, name, picture, role FROM users WHERE id = ?")
    .bind(payload.sub).first();
  if (!user) return jsonResponse({ error: "invalid_token" }, 401);
  const sg = payload.sg;
  if (await signRefused(request, env, user, payload.aud, sg && { first: sg.f, steps: sg.s, at: sg.t, ip: sg.i, country: sg.c }, sg && sg.h, payload.iat)) {
    return jsonResponse({ error: "invalid_token" }, 401, { "www-authenticate": 'Bearer error="invalid_token"' });
  }
  return jsonResponse({ sub: user.id, ...(await userClaims(env, user, payload.scope)) });
}

// ---- WebAuthn Passkey Endpoints ----

const PASSKEY_A_MINUTE = 20;
async function handlePasskeyLoginBegin(request, env, url) {
  const challenge = randomToken(32);
  const challengeId = randomToken(18);
  const rpId = url.hostname;
  await env.AUTH_KV.put(
    "webauthn_chal:" + challengeId,
    JSON.stringify({ challenge, type: "auth", rp_id: rpId, origin: url.origin }),
    { expirationTtl: CHALLENGE_TTL }
  );
  return jsonResponse({
    challenge_id: challengeId,
    publicKey: {
      challenge,
      rpId,
      timeout: 60000,
      userVerification: "preferred",
      allowCredentials: [],
    },
  });
}

// A passkey's answer to a challenge of `type` ("auth", "mfa"): the
// challenge and the passkey when it holds, else the response to send.
async function checkPasskeyAssertion(env, body, type) {
  const fail = (error, status = 400) => ({ error: jsonResponse({ error }, status) });
  const chalId = body.challenge_id;
  if (!chalId || !body.response || !body.rawId) return fail("invalid_request");
  const chal = await env.AUTH_KV.get("webauthn_chal:" + chalId, { type: "json" });
  if (!chal || chal.type !== type) return fail("invalid_challenge");
  if (!(await consumeSingleUseToken(env, "webauthn_chal:" + chalId, CHALLENGE_TTL))) {
    return { error: jsonResponse({ error: "invalid_challenge", error_description: "challenge already used" }, 400) };
  }
  await env.AUTH_KV.delete("webauthn_chal:" + chalId);

  let clientData;
  const clientDataBytes = b64uDecode(body.response.clientDataJSON);
  try { clientData = JSON.parse(_dec.decode(clientDataBytes)); } catch (_) { return fail("clientDataJSON verification failed"); }
  if (clientData.type !== "webauthn.get" || clientData.challenge !== chal.challenge || clientData.origin !== chal.origin) {
    return fail("clientDataJSON verification failed");
  }

  const authData = b64uDecode(body.response.authenticatorData);
  if (authData.length < 37) return fail("invalid authenticatorData");
  const expectedRpHash = await sha256(chal.rp_id);
  for (let i = 0; i < 32; i++) {
    if (authData[i] !== expectedRpHash[i]) return fail("rpIdHash mismatch");
  }
  if ((authData[32] & 0x01) === 0) return fail("user presence flag missing");
  const signCount = ((authData[33] << 24) >>> 0) + (authData[34] << 16) + (authData[35] << 8) + authData[36];

  const credId = String(body.rawId);
  const pk = await env.AUTH_DB.prepare("SELECT * FROM passkeys WHERE id = ?").bind(credId).first();
  if (!pk) return fail("passkey not registered", 401);

  const clientHash = await sha256(clientDataBytes);
  const signedData = new Uint8Array(authData.length + clientHash.length);
  signedData.set(authData, 0);
  signedData.set(clientHash, authData.length);

  const pubKey = await crypto.subtle.importKey(
    "raw",
    b64Decode(pk.public_key_b64),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
  const sig64 = derSigToP1363(b64uDecode(body.response.signature));
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    pubKey,
    sig64,
    signedData
  );
  if (!ok) return fail("passkey signature invalid", 401);

  if ((signCount !== 0 || pk.sign_count !== 0) && signCount <= pk.sign_count) {
    return fail("passkey sign_count rollback detected", 401);
  }

  const now = Math.floor(Date.now() / 1000);
  await env.AUTH_DB.prepare("UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?")
    .bind(signCount, now, credId).run();
  // Synced passkeys (iCloud Keychain, Google Password Manager…) always report a
  // signature counter of 0, so the number of sign-ins is counted here.
  const uses = Number((await env.AUTH_KV.get("pk_uses:" + credId)) || 0) + 1;
  await env.AUTH_KV.put("pk_uses:" + credId, String(uses));
  return { chal, pk, verified: (authData[32] & 0x04) !== 0 };
}

async function handlePasskeyLoginFinish(request, env, url) {
  const body = await parseRequestParams(request);
  const { once, error } = await onceFor(env, body.once, body.return_to);
  if (error) return error;
  const checked = await checkPasskeyAssertion(env, body, "auth");
  if (checked.error) return checked.error;
  // (each sign-in, and its end, is told to every node: no account needs so many)
  if (!(await mayTry(env, [["in:" + checked.pk.user_id, PASSKEY_A_MINUTE]], 60))) return jsonResponse({ error: "sign_ins_many" }, 429);
  return jsonResponse(
    { ok: true, redirect: safeReturnTo(body.return_to, "/account") },
    200,
    { "set-cookie": await signIn(env, request, url, checked.pk.user_id, ["hwk", "pop"], once, body.return_to, "", null, "", checked.verified ? {} : { touch_only: 1 }) }
  );
}

async function handlePasskeyRegisterBegin(request, env, url) {
  const gate = await sessionForPost(request, env, url);
  if (gate.error) return gate.error;
  const { session } = gate;
  const ruled = await strictGate(request, env, session, true);
  if (ruled) return ownCallStopped(request, env, session, ruled, "/account");
  const unproved = await proofFirst(env, session);
  if (unproved) return unproved;

  const challenge = randomToken(32);
  const challengeId = randomToken(18);
  const rpId = url.hostname;
  await env.AUTH_KV.put(
    "webauthn_chal:" + challengeId,
    JSON.stringify({ challenge, type: "reg", user_id: session.user.id, sid: session.sid, rp_id: rpId, origin: url.origin }),
    { expirationTtl: CHALLENGE_TTL }
  );
  return jsonResponse({
    challenge_id: challengeId,
    publicKey: {
      challenge,
      rp: { name: "fucloudflare Auth", id: rpId },
      user: {
        id: b64uEncode(session.user.id),
        name: session.user.email || session.user.username || session.user.id,
        displayName: session.user.name || session.user.username || session.user.email || "User",
      },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "preferred", userVerification: "preferred" },
      timeout: 60000,
      attestation: "none",
    },
  });
}

async function handlePasskeyRegisterFinish(request, env, url) {
  const gate = await sessionForPost(request, env, url);
  if (gate.error) return gate.error;
  const { session, body } = gate;
  const ruled = await strictGate(request, env, session, true);
  if (ruled) return ownCallStopped(request, env, session, ruled, "/account");
  const chalId = body.challenge_id;
  if (!chalId || !body.response) return jsonResponse({ error: "invalid_request" }, 400);
  const chal = await env.AUTH_KV.get("webauthn_chal:" + chalId, { type: "json" });
  if (!chal || chal.type !== "reg" || chal.user_id !== session.user.id || (chal.sid && chal.sid !== session.sid)) {
    return jsonResponse({ error: "invalid_challenge" }, 400);
  }
  if (!(await consumeSingleUseToken(env, "webauthn_chal:" + chalId, CHALLENGE_TTL))) {
    return jsonResponse({ error: "invalid_challenge", error_description: "challenge already used" }, 400);
  }
  await env.AUTH_KV.delete("webauthn_chal:" + chalId);

  const clientData = JSON.parse(_dec.decode(b64uDecode(body.response.clientDataJSON)));
  if (clientData.type !== "webauthn.create" || clientData.challenge !== chal.challenge || clientData.origin !== chal.origin) {
    return jsonResponse({ error: "clientDataJSON verification failed" }, 400);
  }

  const att = cborDecode(b64uDecode(body.response.attestationObject));
  if (!att || !(att.authData instanceof Uint8Array)) {
    return jsonResponse({ error: "invalid attestationObject" }, 400);
  }
  const parsed = parseAttestationAuthData(att.authData);
  if ((parsed.flags & 0x01) === 0) {
    return jsonResponse({ error: "user presence flag missing" }, 400);
  }
  const expectedRpHash = await sha256(chal.rp_id);
  for (let i = 0; i < 32; i++) {
    if (parsed.rpIdHash[i] !== expectedRpHash[i]) return jsonResponse({ error: "rpIdHash mismatch" }, 400);
  }

  const credId = b64uEncode(parsed.credId);
  const existingCred = await env.AUTH_DB.prepare("SELECT user_id FROM passkeys WHERE id = ?").bind(credId).first();
  if (existingCred) {
    return jsonResponse({ error: "credential_already_registered" }, 409);
  }
  const now = Math.floor(Date.now() / 1000);
  await env.AUTH_DB.prepare(
    "INSERT INTO passkeys (id, user_id, name, public_key_b64, alg, sign_count, transports, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(
    credId,
    session.user.id,
    String(body.name || "Passkey").slice(0, 64),
    b64Encode(parsed.rawPub),
    parsed.alg,
    parsed.signCount,
    JSON.stringify(body.transports || []),
    now,
    now
  ).run();

  return jsonResponse({ ok: true, id: credId });
}

// ---- External OAuth2 Providers (Linux.do Connect, GitHub, Google, Custom) ----

// POST /account/identity/link {provider}: the address to go to, to link an
// account there to the one open here. Only so: a link that leads to a provider
// signs in with the account there and adds nothing to this one.
async function handleIdentityLink(request, env, url) {
  const gate = await sessionForPost(request, env, url);
  if (gate.error) return gate.error;
  const { session, body } = gate;
  const ruled = await strictGate(request, env, session, true);
  if (ruled) return ownCallStopped(request, env, session, ruled, "/account");
  const unproved = await proofFirst(env, session);
  if (unproved) return unproved;
  const to = new URL(url.origin + "/login/oauth/x?return_to=%2Faccount");
  const res = await handleExternalOAuthStart(request, env, to, String(body.provider || ""), session);
  if (res.status !== 302) return res;
  return jsonResponse({ ok: true, redirect: res.headers.get("location") }, 200, { "set-cookie": res.headers.get("set-cookie") });
}

async function handleExternalOAuthStart(request, env, url, providerId, linker = null) {
  const providers = await listConfiguredOAuthProviders(env);
  const prov = providers.find((p) => p.id === providerId);
  if (!prov) return jsonResponse({ error: "unknown_provider" }, 404);

  // ?mfa=<pending>: this provider as the second step of that sign-in, for
  // the account signed in here; it signs nobody in and links nothing
  const mfaPending = url.searchParams.get("mfa") || "";
  const session = await getSession(request, env, mfaPending);
  if (mfaPending && !session) return jsonResponse({ error: "login_required" }, 401);
  const state = randomToken(24);
  // the browser that starts this sign-in holds a secret the callback must
  // see again: a provider link with somebody else's state, finished in
  // another browser, signs nobody in and links nothing
  const binder = randomToken(24);
  const returnTo = mfaPending ? "/authorize?pending=" + encodeURIComponent(mfaPending) : safeReturnTo(url.searchParams.get("return_to"), "/account");
  // ?once=1: a sign-in for the app's request in return_to only. It is a
  // sign-in of its own: nothing is linked to the account open here, if any
  const { once, error } = await onceFor(env, mfaPending ? "" : url.searchParams.get("once"), returnTo);
  if (error) return error;
  // (an account page from before links were asked for by its button)
  if (url.searchParams.get("link") === "1") return Response.redirect(url.origin + "/account", 302);
  if (returnTo.length > PARAM_MAX) return jsonResponse({ error: "invalid_request" }, 400);
  await env.AUTH_KV.put(
    "oauth_state:" + state,
    JSON.stringify({
      state,
      binder,
      provider: providerId,
      return_to: returnTo,
      once,
      link_user_id: linker ? linker.user.id : null,
      mfa_user_id: mfaPending ? session.user.id : null,
      mfa_sid: mfaPending ? session.sid : null,
      created_at: Math.floor(Date.now() / 1000),
    }),
    { expirationTtl: STATE_TTL }
  );

  const callbackUrl = `${url.origin}/login/oauth/${encodeURIComponent(providerId)}/callback`;
  const authUrl = new URL(prov.authorize_url);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", prov.client_id);
  authUrl.searchParams.set("redirect_uri", callbackUrl);
  authUrl.searchParams.set("scope", prov.scopes || "read");
  authUrl.searchParams.set("state", state);
  // the binders of sign-ins this browser started earlier stay: one started in another
  // tab, or a click before this one, still finishes
  const binders = extBinders(request).filter((b) => b !== binder).slice(-(EXT_BINDERS_KEPT - 1)).concat(binder);
  return new Response(null, {
    status: 302,
    headers: securityHeaders({ location: authUrl.toString(), "set-cookie": makeCookie(COOKIE_EXT_STATE, binders.join("."), STATE_TTL, url) }),
  });
}

// The binders this browser holds for sign-ins through a provider (see
// handleExternalOAuthStart), oldest first.
function extBinders(request) {
  return String(parseCookies(request)[COOKIE_EXT_STATE] || "").split(".").filter((b) => /^[A-Za-z0-9_-]{16,64}$/.test(b));
}

// The cookie once `used` is done with: the other sign-ins under way keep theirs.
function extBindersAfter(request, used, url) {
  const left = extBinders(request).filter((b) => b !== used);
  return left.length ? makeCookie(COOKIE_EXT_STATE, left.join("."), STATE_TTL, url) : clearCookie(COOKIE_EXT_STATE, url);
}

// Whether an administrator said this provider's addresses are its users'
// (/admin, "Trust its email"): for a provider that does not say
// email_verified, such as GitHub. Off unless set.
async function trustsProviderEmail(env, providerId) {
  return (await getSetting(env, "trust_email:" + providerId)) === "1";
}

function normalizeExternalProfile(providerId, raw, trustEmail = false) {
  const id = String(raw.sub || raw.id || raw.user_id || raw.uid || "");
  const username = raw.username || raw.login || raw.preferred_username || raw.nickname || "";
  const name = raw.name || raw.display_name || username || "";
  const rawEmail = typeof raw.email === "string" ? raw.email.trim() : "";
  const emailVerified = raw.email_verified === true || (trustEmail === true && rawEmail.includes("@"));
  const email = rawEmail || (username ? `${username}@${providerId}.local` : null);
  let avatar = raw.picture || raw.avatar_url || "";
  if (!avatar && raw.avatar_template && providerId === "linuxdo") {
    avatar = "https://linux.do" + String(raw.avatar_template).replace("{size}", "120");
  }
  return { id, username, name, email, emailVerified, avatar };
}

async function handleExternalOAuthCallback(request, env, url, providerId) {
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  if (!code || !state) return jsonResponse({ error: "invalid_callback" }, 400);

  const st = await env.AUTH_KV.get("oauth_state:" + state, { type: "json" });
  if (!st || st.provider !== providerId) return jsonResponse({ error: "invalid_state" }, 400);
  const held = extBinders(request);
  if (!st.binder || !held.some((b) => timingSafeEqual(b, st.binder))) {
    // back to the sign-in page, which says so: nobody is signed in, and the state stays for
    // the browser that does hold its binder
    const back = new URL("/login", url.origin);
    back.searchParams.set("return_to", safeReturnTo(st.return_to, "/account"));
    back.searchParams.set("error", held.length ? "oauth_other_browser" : "oauth_no_cookie");
    if (st.once) back.searchParams.set("once", "1");
    return new Response(null, { status: 302, headers: securityHeaders({ location: back.toString() }) });
  }
  // linking an identity is for the account that asked for it, still signed in here
  let linker = null;
  if (st.link_user_id) {
    const now = (linker = await getSession(request, env));
    if (!now || now.user.id !== st.link_user_id) return jsonResponse({ error: "invalid_state" }, 400);
  }
  // and a second step for the session that asked for it
  let mfaSession = null;
  if (st.mfa_user_id) {
    mfaSession = await getSession(request, env, pendingOf(st.return_to));
    if (!mfaSession || mfaSession.sid !== st.mfa_sid || mfaSession.user.id !== st.mfa_user_id) return jsonResponse({ error: "invalid_state" }, 400);
  }
  if (!(await consumeSingleUseToken(env, "oauth_state:" + state, STATE_TTL))) {
    return jsonResponse({ error: "invalid_state", error_description: "state already used" }, 400);
  }
  await env.AUTH_KV.delete("oauth_state:" + state);

  const providers = await listConfiguredOAuthProviders(env);
  const prov = providers.find((p) => p.id === providerId);
  if (!prov) return jsonResponse({ error: "unknown_provider" }, 404);

  const callbackUrl = `${url.origin}/login/oauth/${encodeURIComponent(providerId)}/callback`;
  const tokenBody = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: callbackUrl,
    client_id: prov.client_id,
    client_secret: prov.client_secret,
  });
  const tokRes = await fetch(prov.token_url, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      accept: "application/json",
      "user-agent": "fucloudflare-auth/1.0",
    },
    body: tokenBody.toString(),
  });
  if (!tokRes.ok) {
    return jsonResponse({ error: "token_exchange_failed", status: tokRes.status }, 502);
  }
  const tokData = await tokRes.json();
  const accessToken = tokData.access_token;
  if (!accessToken) return jsonResponse({ error: "missing_access_token" }, 502);

  const userRes = await fetch(prov.userinfo_url, {
    method: "GET",
    headers: {
      authorization: "Bearer " + accessToken,
      accept: "application/json",
      "user-agent": "fucloudflare-auth/1.0",
    },
  });
  if (!userRes.ok) {
    return jsonResponse({ error: "userinfo_failed", status: userRes.status }, 502);
  }
  const rawUser = await userRes.json();
  const profile = normalizeExternalProfile(providerId, rawUser, await trustsProviderEmail(env, providerId));
  if (!profile.id) return jsonResponse({ error: "missing_provider_user_id" }, 502);

  const now = Math.floor(Date.now() / 1000);
  const fedId = `${providerId}:${profile.id}`;
  const existingFed = await env.AUTH_DB.prepare("SELECT user_id FROM federated_identities WHERE id = ?").bind(fedId).first();

  if (mfaSession) {
    // only the identity already linked to this very account counts
    if (!existingFed || existingFed.user_id !== st.mfa_user_id) return jsonResponse({ error: "method_not_allowed" }, 403);
    const step = await stepFor(request, env, mfaSession, pendingOf(st.return_to));
    await passed(env, mfaSession, "oauth:" + providerId, request, !!(step && step.fresh));
    return new Response(null, { status: 302, headers: securityHeaders({ location: url.origin + st.return_to, "set-cookie": extBindersAfter(request, st.binder, url) }) });
  }

  if (existingFed && st.link_user_id && existingFed.user_id !== st.link_user_id) {
    return jsonResponse({ error: "identity_already_linked" }, 409);
  }
  if (linker && !existingFed) {
    const ruled = await strictGate(request, env, linker, true);
    if (ruled) return ownPageStopped(request, env, url, linker, ruled, "/account", true);
  }

  let userId = st.link_user_id || (existingFed && existingFed.user_id) || null;
  const providerVerified = profile.emailVerified && profile.email && !profile.email.endsWith(`@${providerId}.local`)
    ? normEmail(profile.email) : null;
  if (!userId && providerVerified) {
    // only the one account that has this address verified: an address given
    // at sign-up proves nothing, and whoever gave it would get this sign-in
    const owners = await env.AUTH_DB.prepare("SELECT DISTINCT user_id FROM user_emails WHERE email = ? AND verified = 1 LIMIT 2")
      .bind(providerVerified).all();
    const found = (owners && owners.results) || [];
    if (found.length === 1) userId = found[0].user_id;
  }
  if (!userId && !(await registrationOpen(env))) {
    const back = new URL("/login", url.origin);
    back.searchParams.set("error", "registration_closed");
    // an app's request still waits: another account can answer it, with
    // "this site only" as it was ticked
    if (pendingOf(st.return_to)) back.searchParams.set("return_to", safeReturnTo(st.return_to));
    if (st.once) back.searchParams.set("once", "1");
    return Response.redirect(back.toString(), 302);
  }
  if (!userId) {
    userId = crypto.randomUUID();
    // the provider's verified address is the new account's own, unless
    // another account already names it (that one keeps it)
    const taken = providerVerified && await env.AUTH_DB.prepare("SELECT id FROM users WHERE lower(email) = ?").bind(providerVerified).first();
    const verifiedEmail = taken ? null : providerVerified;
    const base = nameFrom(profile.username || profile.id, "user");
    // (their name there; where somebody has it here, with a few letters more)
    let made = false;
    for (let n = 0; n < 5 && !made; n++) {
      const username = n === 0 && base !== "user" ? base : `${base}-${randomToken(6).replace(/[^A-Za-z0-9]/g, "").slice(0, 5).toLowerCase() || n}`;
      made = await addUser(env, { id: userId, email: verifiedEmail, username, name: profile.name, picture: profile.avatar }, now);
    }
    if (!made) return jsonResponse({ error: "Email or username already exists" }, 409);
  }

  await env.AUTH_DB.prepare(
    "INSERT OR REPLACE INTO federated_identities (id, user_id, provider, provider_user_id, email, username, name, avatar_url, raw_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(
    fedId,
    userId,
    providerId,
    profile.id,
    profile.email,
    profile.username,
    profile.name,
    profile.avatar,
    JSON.stringify(rawUser).slice(0, 4096),
    now,
    now
  ).run();
  // the provider's address, verified only when the provider says it is
  await syncProviderEmail(env, userId, providerId, profile.email, profile.emailVerified);

  const cookies = await signIn(env, request, url, userId, [providerId], st.once || "", st.return_to,
    // a session that only now linked this provider showed nothing new: opened
    // with a fixed QR code, it stays one of that code
    ...(linker && linker.sess.code && !existingFed ? [await viaOf(env, linker), linker.sess.code] : []));
  const redirPath = safeReturnTo(st.return_to, "/account");
  const headers = securityHeaders({
    location: url.origin + redirPath,
    "set-cookie": cookies,
  });
  headers.append("set-cookie", extBindersAfter(request, st.binder, url));
  return new Response(null, { status: 302, headers });
}

// ---- Local Password, Register, Account, Logout ----

// wrong passwords in a quarter of an hour: from one address (an IPv6 /64), and for one account
const PW_TRIES_ADDRESS = 20, PW_TRIES_ACCOUNT = 100, PW_TRIES_SECONDS = 900;

let nobodys = null;
function nobodysHash() {
  nobodys = nobodys || hashPassword(randomToken(18));
  return nobodys;
}

async function handlePasswordLogin(request, env, url) {
  const body = await parseRequestParams(request);
  const identifier = String(body.identifier || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (!identifier || !password) return jsonResponse({ error: "Email/username and password are required" }, 400);
  const { once, error } = await onceFor(env, body.once, body.return_to);
  if (error) return error;

  const limits = [["pw@" + addressKey(requestIp(request)), PW_TRIES_ADDRESS], ["pw:" + (await sha256Hex(identifier)), PW_TRIES_ACCOUNT]];
  if (!(await mayTry(env, limits, PW_TRIES_SECONDS))) return jsonResponse({ error: "password_tries" }, 429);
  const user = await env.AUTH_DB.prepare(
    // (an address is its account's before it is anybody's user name, and a name that two have is the one's with a password)
    "SELECT * FROM users WHERE lower(email) = ? OR lower(username) = ? ORDER BY lower(coalesce(email, '')) = ? DESC, password_hash IS NULL, created_at LIMIT 1"
  ).bind(identifier, identifier, identifier).first();
  // (an account that is not there, or has no password, takes as long to answer)
  const right = await verifyPassword(password, (user && user.password_hash) || (await nobodysHash()));
  if (!user || !user.password_hash || !right) return jsonResponse({ error: "Invalid credentials" }, 401);
  await triedRight(env, limits);
  return jsonResponse(
    { ok: true, redirect: safeReturnTo(body.return_to, "/account") },
    200,
    { "set-cookie": await signIn(env, request, url, user.id, ["pwd"], once, body.return_to) }
  );
}

async function handleRegister(request, env, url) {
  if (!(await registrationOpen(env))) return jsonResponse({ error: "registration_closed" }, 403);
  const body = await parseRequestParams(request);
  const email = String(body.email || "").trim().toLowerCase();
  const username = String(body.username || "").normalize("NFKC").trim();
  const name = String(body.name || username).trim();
  const password = String(body.password || "");
  if (!validEmail(email) || !username || password.length < 8) {
    return jsonResponse({ error: "Valid email, username, and password (>= 8 chars) are required" }, 400);
  }
  if (!userNameOk(username)) return jsonResponse({ error: "username_form" }, 400);
  const { once, error } = await onceFor(env, body.once, body.return_to);
  if (error) return error;
  const dup = await env.AUTH_DB.prepare("SELECT id FROM users WHERE lower(email) = ? OR lower(username) = ?")
    .bind(email, username.toLowerCase()).first();
  if (dup) return jsonResponse({ error: "Email or username already exists" }, 409);

  const userId = crypto.randomUUID();
  const pwHash = await hashPassword(password);
  const now = Math.floor(Date.now() / 1000);
  if (!(await addUser(env, { id: userId, email, username, name, password_hash: pwHash }, now))) return jsonResponse({ error: "Email or username already exists" }, 409);
  // nothing checked that this address is theirs
  await addEmail(env, userId, email, "register", false);

  return jsonResponse(
    { ok: true, redirect: safeReturnTo(body.return_to, "/account") },
    201,
    { "set-cookie": await signIn(env, request, url, userId, ["pwd"], once, body.return_to) }
  );
}

// What the account page calls a session: its id opens the account, and is not for a page to hold.
const sessionRef = async (sid) => (await sha256Hex("session-ref:" + sid)).slice(0, 32);

async function handleAccountPage(request, env) {
  const session = await getSession(request, env);
  const url = new URL(request.url);
  if (!session) return Response.redirect(url.origin + "/login?return_to=%2Faccount", 302);
  const own = await ownGate(request, env, session);
  if (own && own.kind !== "enroll") return ownPageStopped(request, env, url, session, own, "/account", false);

  const pkRes = await env.AUTH_DB.prepare("SELECT id, name, sign_count, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY created_at")
    .bind(session.user.id).all();
  const passkeys = (pkRes && pkRes.results) || [];
  for (const pk of passkeys) pk.uses = Number((await env.AUTH_KV.get("pk_uses:" + pk.id)) || 0);
  const identities = await getUserProviders(env, session.user.id);
  const allProviders = await listConfiguredOAuthProviders(env);

  const sessions = [];
  for (const s of await sessionsOf(env, session.user.id)) sessions.push(Object.assign({}, s, { current: s.sid === session.sid, ref: await sessionRef(s.sid) }));
  return htmlResponse(renderAccountPage({
    env,
    user: session.user,
    passkeys,
    identities,
    sessions,
    allProviders,
    csrfToken: session.sess.csrf_token || "",
    twoStep: await fullUser(env, session.user.id),
    emails: await userEmails(env, session.user.id),
    qrCodes: await qrCodesOf(env, session.user.id),
    qrUses: await qrUsesOf(env, session.user.id),
    qrRequests: await qrWaiting(env, session.user.id),
    skips: (((await env.AUTH_DB.prepare(
      "SELECT s.id, s.client_id, s.scope, s.ua, s.created_at, s.expires_at, s.last_used_at, c.name AS client_name FROM consent_skips s LEFT JOIN oauth_clients c ON c.client_id = s.client_id WHERE s.user_id = ? AND s.expires_at > ? ORDER BY s.created_at DESC"
    ).bind(session.user.id, Math.floor(Date.now() / 1000)).all()) || {}).results) || [],
  }));
}

// POST /account/password {current, password, others}: another password, or a
// first one. /account/password/remove: none any more, where there is another
// way in.
async function handleAccountPassword(request, env, url, remove) {
  const gate = await sessionForPost(request, env, url);
  if (gate.error) return gate.error;
  const { session, body } = gate;
  const ruled = await strictGate(request, env, session, true);
  if (ruled) return ownCallStopped(request, env, session, ruled, "/account");
  const user = await fullUser(env, session.user.id);
  const now = nowSec();
  if (remove || !user.password_hash) {
    const unproved = await proofFirst(env, session);
    if (unproved) return unproved;
  } else {
    if (!(await mayTry(env, mfaTries(user.id), MFA_LOCK_TTL))) return jsonResponse({ error: "mfa_locked" }, 429);
    if (!(await verifyPassword(String(body.current || ""), user.password_hash))) return jsonResponse({ error: "Invalid credentials" }, 401);
    await triedRight(env, mfaTries(user.id), true);
  }
  if (remove) {
    const key = await env.AUTH_DB.prepare("SELECT id FROM passkeys WHERE user_id = ? LIMIT 1").bind(user.id).first();
    if (!key && !(await getUserProviders(env, user.id)).length) return jsonResponse({ error: "only_way_in" }, 409);
    await env.AUTH_DB.prepare("UPDATE users SET password_hash = NULL, updated_at = ? WHERE id = ?").bind(now, user.id).run();
    return jsonResponse({ ok: true });
  }
  const password = String(body.password || "");
  if (password.length < 8) return jsonResponse({ error: "password_short" }, 400);
  await env.AUTH_DB.prepare("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?").bind(await hashPassword(password), now, user.id).run();
  if (body.others === true) {
    const others = (await sessionsOf(env, user.id)).filter((s) => s.sid !== session.sid);
    await Promise.all(others.map((s) => endSession(env, s, user.id)));
  }
  return jsonResponse({ ok: true });
}

// A session of this account ends, and what was opened with it.
async function endSession(env, s, userId) {
  signInOver(env, s, userId);
  await env.AUTH_KV.delete("session:" + s.sid);
  await dropQrApprovals(env, s.sid);
  await dropIndex(env, userId, s.sid);
}

function renderPasswordCard(has) {
  return `
<div class="card">
  <div class="hd"><h2>${t("密码", "Password")}</h2>${has ? `<button type="button" class="outbad sm" id="pw-remove">${t("移除密码", "Remove")}</button>` : ""}</div>
  <div class="bd"><div id="pw-msg" class="alert hidden" style="margin-top:12px"></div>
    <form id="f-password" style="max-width:360px;padding-bottom:14px">
      ${has ? `<label for="pw-current">${t("现在的密码", "Current password")}</label><input id="pw-current" type="password" autocomplete="current-password" required>` : `<p class="sub" style="margin:12px 0 0">${t("这个账户没有密码。", "This account has no password.")}</p>`}
      <label for="pw-new">${t("新密码（至少 8 位）", "New password (8 characters or more)")}</label><input id="pw-new" type="password" autocomplete="new-password" minlength="8" required>
      <label style="display:flex;gap:8px;align-items:center;font-weight:400;font-size:13px;margin:12px 0"><input type="checkbox" id="pw-others" checked style="width:auto;height:auto"> ${t("同时退出其他设备", "Sign out everywhere else too")}</label>
      <button type="submit" class="sm">${has ? t("更改密码", "Change password") : t("设置密码", "Set a password")}</button>
    </form></div>
</div>`;
}

const PASSWORD_SCRIPT = `
  (function() {
    var $ = function(id) { return document.getElementById(id); }, form = $("f-password");
    if (!form) return;
    function say(m, ok) { $("pw-msg").textContent = m; $("pw-msg").className = "alert" + (ok ? " ok" : ""); }
    async function post(path, data) {
      var r = await fetch(path, { method: "POST", headers: { "content-type": "application/json", "x-csrf-token": csrfToken }, body: JSON.stringify(data) });
      var d = {}; try { d = await r.json(); } catch (e) {}
      if (r.ok) return true;
      if (!d.redirect) say(E(d.error, "操作失败", "That did not work"));
      return false;
    }
    form.onsubmit = async function(e) {
      e.preventDefault();
      if (await post("/account/password", { current: $("pw-current") ? $("pw-current").value : "", password: $("pw-new").value, others: $("pw-others").checked })) { form.reset(); say(L("密码已更改。", "The password is changed."), true); }
    };
    if ($("pw-remove")) $("pw-remove").onclick = async function() {
      if (confirm(L("移除密码？之后只能用其他方式登录。", "Remove the password? You sign in the other ways from then on.")) && await post("/account/password/remove", {})) location.reload();
    };
  })();
`;

// A user's own addresses: they may drop one (never the last, nor the
// primary one) and make a verified one primary; adding one waits for a way
// to send mail.
async function handleAccountEmail(request, env, path) {
  const session = await getSession(request, env);
  if (!session) return jsonResponse({ error: "unauthorized" }, 401);
  const body = await parseRequestParams(request);
  const supplied = request.headers.get("x-csrf-token") || body.csrf_token;
  if (!supplied || !session.sess.csrf_token || !timingSafeEqual(String(supplied), session.sess.csrf_token)) {
    return jsonResponse({ error: "invalid_csrf_token" }, 403);
  }
  const ruled = await strictGate(request, env, session);
  if (ruled) return ownCallStopped(request, env, session, ruled, "/account");
  const userId = session.user.id;
  const email = normEmail(body.email);
  const emails = await userEmails(env, userId);
  const row = emails.find((e) => e.email === email);
  if (!row) return jsonResponse({ error: "invalid_request" }, 404);
  const primary = normEmail(session.user.email);
  if (path === "/account/email/remove") {
    if (emails.length < 2) return jsonResponse({ error: "last_email" }, 409);
    if (email === primary) return jsonResponse({ error: "primary_email" }, 409);
    if (ruleNamesEmail(env, email)) return jsonResponse({ error: "email_in_rule" }, 409);
    await env.AUTH_DB.prepare("DELETE FROM user_emails WHERE user_id = ? AND email = ?").bind(userId, email).run();
    return jsonResponse({ ok: true });
  }
  if (!row.verified) return jsonResponse({ error: "email_not_verified" }, 409);
  if (email !== primary) {
    const taken = await env.AUTH_DB.prepare("SELECT id FROM users WHERE lower(email) = ? AND id != ?").bind(email, userId).first();
    if (taken) return jsonResponse({ error: "email_in_use" }, 409);
    await env.AUTH_DB.prepare("UPDATE users SET email = ?, updated_at = ? WHERE id = ?").bind(email, Math.floor(Date.now() / 1000), userId).run();
  }
  return jsonResponse({ ok: true });
}

async function handleLogout(request, env, url) {
  let body = {};
  try { body = (await parseRequestParams(request)) || {}; } catch (_) {}
  // {pending_id}: "another account" for a request that a sign-in made only
  // for it could not answer. That one ends, and the sign-in page comes back
  // for the same request; the browser's own session here, if any, stays.
  const pendingId = String(body.pending_id || "");
  const one = pendingId ? await getSession(request, env, pendingId) : null;
  if (one && one.sess.once) {
    if (!body.csrf_token || !timingSafeEqual(String(body.csrf_token), one.sess.csrf_token)) {
      return jsonResponse({ error: "invalid_csrf_token" }, 403);
    }
    return endOnce(env, one, url, Response.redirect(url.origin + "/authorize?once=1&pending=" + encodeURIComponent(pendingId), 302));
  }
  const cookies = parseCookies(request);
  const sid = cookies[COOKIE_SID];
  if (sid) {
    const sess = await env.AUTH_KV.get("session:" + sid, { type: "json" });
    if (sess) {
      const suppliedCsrf = request.headers.get("x-csrf-token") || body.csrf_token;
      if (suppliedCsrf && (!sess.csrf_token || !timingSafeEqual(suppliedCsrf, sess.csrf_token))) {
        return jsonResponse({ error: "invalid_csrf_token" }, 403);
      }
    }
    await env.AUTH_KV.delete("session:" + sid);
    await dropQrApprovals(env, sid);
    if (sess && sess.user_id) {
      signInOver(env, sess);
      await dropIndex(env, sess.user_id, sid);
    }
  }
  const accept = request.headers.get("accept") || "";
  if (accept.includes("application/json")) {
    return jsonResponse({ ok: true }, 200, { "set-cookie": clearCookie(COOKIE_SID, url) });
  }
  return new Response(null, {
    status: 302,
    headers: securityHeaders({ location: "/login", "set-cookie": clearCookie(COOKIE_SID, url) }),
  });
}

// ---- Sign-in by QR code ----
//
// Two ways, one row of `qr_logins` per request in both:
//
// "scan": the sign-in page shows a code; a phone that is signed in here opens
// it, sees who asks, and says yes. "fixed": a signed-in user keeps a code of
// their own (`qr_codes`, /account); a new device opens it and asks, and the
// request waits for that user on a device that is signed in.
//
// Either way:
// - Opening an address approves nothing. Claiming, approving and refusing
//   are POSTs from this site with the session's CSRF token.
// - The asking browser shows a number and whoever approves types it: a yes
//   goes to the browser in front of them, not to one that sent them a
//   picture of a code. Three wrong numbers end the request.
// - Only the browser that asked can collect the sign-in: it holds a secret
//   in a cookie, the row its hash. A request is good once, for minutes.
// - A fixed code whose owner turned `auto` on needs no yes: whoever holds its
//   picture is signed in, as with a password. That still takes a POST of the
//   page it opens (or of the sign-in page that scanned it), and the limits,
//   the human check in front of it and every app's own rules stay.
// - Every step is one conditional UPDATE. Those run on the database's
//   primary, so two nodes never both let a step happen, and
//   `meta.changes` says whether this one did. Waiting only reads, and reads
//   the copy of the node it lands on; nothing is written for a sign-in page
//   that is merely looked at.
// - The session says "qr:device" (a value no provider's id can have) as its
//   first step: an app that lists its ways of signing in takes it only when
//   "qr" is among them, it never counts as a second step, and it does not
//   answer a request that asks to sign in afresh (prompt=login).

const QR_AMR = "qr:device";
const COOKIE_QR = "fucf_auth_qr";
const QR_TTL = 180; // a code on the sign-in page
const QR_FIXED_TTL = 300; // a request made with a fixed code
const QR_STEP_TTL = 120; // at least this long is left after each step
const QR_KEPT = 3600; // how long a finished request is kept, for the limits
const QR_TRIES = 3;
const QR_PER_ADDRESS = 20; // requests from one address in 10 minutes
const QR_LIVE = 3000; // requests under way, all together
const QR_FIXED_WAITING = 3; // requests waiting on one fixed code
const QR_FIXED_HOURLY = 20; // requests made with one fixed code in an hour
const QR_REFUSED_FOR = 600; // an address refused on a fixed code waits this long
const QR_CODES = 10; // fixed codes one user may have
const QR_USES_KEPT = 20; // sign-ins remembered of each fixed code
const QR_CODE_DAYS = [0, 1, 7, 30, 90, 365]; // 0: until it is revoked
const QR_CODE_USES = [0, 1, 5, 20]; // 0: any number

const nowSec = () => Math.floor(Date.now() / 1000);
const changed = (r) => !!(r && r.meta && r.meta.changes);

// What the drawing and the reading of codes share.
const QR_TABLES = `const QR_BLOCKS = [ // check bytes per block, then [blocks, data bytes] by size
  [10, [1, 16]], [16, [1, 28]], [26, [1, 44]], [18, [2, 32]], [24, [2, 43]],
  [16, [4, 27]], [18, [4, 31]], [22, [2, 38], [2, 39]], [22, [3, 36], [2, 37]], [26, [4, 43], [1, 44]],
];
const QR_ALIGN = [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];
const QR_MASKS = [
  (r, c) => (r + c) % 2 === 0, (r) => r % 2 === 0, (_r, c) => c % 3 === 0, (r, c) => (r + c) % 3 === 0,
  (r, c) => ((r >> 1) + Math.floor(c / 3)) % 2 === 0, (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0, (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
];`;

// What draws a code, in the page that shows it: no other service ever sees
// what is in one, and the node is spared the work (choosing among the masks is
// a second of a small machine's time in this runtime). `qrMatrix(text)` is the
// QR symbol (byte mode, error correction M, versions 1 to 10, ISO/IEC 18004) as
// rows of 0 and 1; `mask` picks one of the eight, for tests, else the best.
// `qrSvg(text)` is its picture: always dark on white with its quiet border, in
// dark mode too (cameras do not all read a code turned light on dark).
export const QR_DRAW_SCRIPT = `
${QR_TABLES}
function qrMatrix(text, mask = -1) {
  const data = new TextEncoder().encode(text);
  let v = 1, blocks, room;
  for (; v <= QR_BLOCKS.length; v++) {
    blocks = QR_BLOCKS[v - 1];
    room = blocks.slice(1).reduce((n, [k, d]) => n + k * d, 0);
    if (data.length + (v < 10 ? 2 : 3) <= room) break;
  }
  if (v > QR_BLOCKS.length) throw new Error("too long for a QR code");

  // the data: mode, length, bytes, end mark, padding
  const bits = [];
  const add = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1); };
  add(4, 4);
  add(data.length, v < 10 ? 8 : 16);
  data.forEach((b) => add(b, 8));
  add(0, Math.min(4, room * 8 - bits.length));
  while (bits.length % 8) bits.push(0);
  const bytes = [];
  for (let i = 0; i < bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8).join(""), 2));
  for (let pad = 0xec; bytes.length < room; pad ^= 0xec ^ 0x11) bytes.push(pad);

  // Reed-Solomon over GF(256), polynomial 0x11d
  const exp = [], log = [];
  for (let i = 0, x = 1; i < 255; i++) { exp[i] = x; log[x] = i; x <<= 1; if (x & 256) x ^= 0x11d; }
  const mul = (a, b) => (a && b ? exp[(log[a] + log[b]) % 255] : 0);
  const nc = blocks[0];
  let gen = [1];
  for (let i = 0; i < nc; i++) {
    const next = gen.concat(0);
    gen.forEach((g, j) => { next[j + 1] ^= mul(g, exp[i]); });
    gen = next;
  }
  const parts = [], checks = [];
  let at = 0;
  for (const [k, d] of blocks.slice(1)) {
    for (let i = 0; i < k; i++) {
      const part = bytes.slice(at, at + d);
      at += d;
      const rem = part.concat(new Array(nc).fill(0));
      for (let j = 0; j < d; j++) {
        const f = rem[j];
        if (f) gen.forEach((g, n) => { rem[j + n] ^= mul(g, f); });
      }
      parts.push(part);
      checks.push(rem.slice(d));
    }
  }
  const stream = [];
  const longest = Math.max(...parts.map((p) => p.length));
  for (let i = 0; i < longest; i++) parts.forEach((p) => { if (i < p.length) stream.push(p[i]); });
  for (let i = 0; i < nc; i++) checks.forEach((c) => stream.push(c[i]));

  // the fixed patterns; null is still free
  const n = 17 + 4 * v;
  const m = Array.from({ length: n }, () => new Array(n).fill(null));
  const finder = (r0, c0) => {
    for (let r = -1; r <= 7; r++) for (let c = -1; c <= 7; c++) {
      if (r0 + r < 0 || r0 + r >= n || c0 + c < 0 || c0 + c >= n) continue;
      const ring = Math.max(Math.abs(r - 3), Math.abs(c - 3));
      m[r0 + r][c0 + c] = ring <= 1 || ring === 3 ? 1 : 0;
    }
  };
  finder(0, 0); finder(0, n - 7); finder(n - 7, 0);
  for (let i = 8; i < n - 8; i++) m[6][i] = m[i][6] = i % 2 ? 0 : 1;
  const al = QR_ALIGN[v - 1];
  al.forEach((r0) => al.forEach((c0) => {
    if ((r0 === 6 && (c0 === 6 || c0 === n - 7)) || (c0 === 6 && r0 === n - 7)) return; // a finder is there
    for (let r = -2; r <= 2; r++) for (let c = -2; c <= 2; c++) m[r0 + r][c0 + c] = Math.max(Math.abs(r), Math.abs(c)) === 1 ? 0 : 1;
  }));
  const info = (x) => {
    // error correction M is 00, so the five bits are the mask alone
    let f = x << 10;
    for (let i = 14; i >= 10; i--) if ((f >> i) & 1) f ^= 0x537 << (i - 10);
    f = ((x << 10) | f) ^ 0x5412;
    for (let i = 0; i < 15; i++) {
      const b = (f >> i) & 1;
      if (i < 6) m[i][8] = b; else if (i < 8) m[i + 1][8] = b; else m[n - 15 + i][8] = b;
      if (i < 8) m[8][n - 1 - i] = b; else if (i < 9) m[8][7] = b; else m[8][14 - i] = b;
    }
    m[n - 8][8] = 1;
  };
  info(0);
  if (v >= 7) {
    let f = v << 12;
    for (let i = 17; i >= 12; i--) if ((f >> i) & 1) f ^= 0x1f25 << (i - 12);
    f = (v << 12) | f;
    for (let i = 0; i < 18; i++) m[Math.floor(i / 3)][n - 11 + (i % 3)] = m[n - 11 + (i % 3)][Math.floor(i / 3)] = (f >> i) & 1;
  }

  // the data, two columns at a time from the right, up and down in turn
  const cells = [];
  for (let right = n - 1, up = true; right > 0; right -= 2, up = !up) {
    if (right === 6) right = 5;
    for (let i = 0; i < n; i++) for (const c of [right, right - 1]) {
      const r = up ? n - 1 - i : i;
      if (m[r][c] === null) cells.push([r, c]);
    }
  }
  const put = (x) => {
    cells.forEach(([r, c], i) => {
      const b = i >> 3 < stream.length ? (stream[i >> 3] >> (7 - (i & 7))) & 1 : 0;
      m[r][c] = b ^ (QR_MASKS[x](r, c) ? 1 : 0);
    });
    info(x);
  };
  const penalty = () => {
    let p = 0, dark = 0;
    for (const line of [(i, j) => m[i][j], (i, j) => m[j][i]]) {
      for (let i = 0; i < n; i++) {
        let s = "";
        for (let j = 0; j < n; j++) s += line(i, j);
        for (const run of s.match(/0{5,}|1{5,}/g) || []) p += run.length - 2;
        for (let j = s.indexOf("1011101"); j >= 0; j = s.indexOf("1011101", j + 1)) {
          if (s.slice(Math.max(0, j - 4), j).padStart(4, "0") === "0000" || s.slice(j + 7, j + 11).padEnd(4, "0") === "0000") p += 40;
        }
      }
    }
    for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) {
      dark += m[r][c];
      if (r && c && m[r][c] === m[r - 1][c] && m[r][c] === m[r][c - 1] && m[r][c] === m[r - 1][c - 1]) p += 3;
    }
    return p + Math.floor(Math.abs((dark * 20) / (n * n) - 10)) * 10;
  };
  if (mask < 0) {
    let best = Infinity;
    for (let x = 0; x < 8; x++) {
      put(x);
      const p = penalty();
      if (p < best) { best = p; mask = x; }
    }
  }
  put(mask);
  return m;
}

function qrSvg(text) {
  const m = qrMatrix(text);
  const size = m.length + 8;
  let d = "";
  m.forEach((row, r) => {
    for (let c = 0; c < row.length; c++) {
      if (!row[c]) continue;
      let w = 1;
      while (row[c + w]) w++;
      d += "M" + (c + 4) + " " + (r + 4) + "h" + w + "v1h-" + w + "z";
      c += w;
    }
  });
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + size + " " + size + '" width="' + size * 8 + '" height="' + size * 8 + '" shape-rendering="crispEdges" role="img" aria-label="QR"><path fill="#fff" d="M0 0h' + size + "v" + size + 'H0z"/><path fill="#000" d="' + d + '"/></svg>';
}
`;

// What a browser calls itself, in few words.
function uaName(ua) {
  const s = String(ua || "");
  const pick = (list) => (list.find(([re]) => re.test(s)) || [])[1] || "";
  const app = pick([[/MicroMessenger/i, "WeChat"], [/QQ\//, "QQ"], [/Edg(A|iOS)?\//, "Edge"], [/OPR\//, "Opera"], [/SamsungBrowser/, "Samsung Internet"],
    [/MiuiBrowser/, "Mi Browser"], [/Firefox|FxiOS/, "Firefox"], [/Chrome|CriOS/, "Chrome"], [/Safari/, "Safari"]]);
  const os = pick([[/iPhone/, "iPhone"], [/iPad/, "iPad"], [/Android/, "Android"], [/Windows/, "Windows"], [/Mac OS X/, "macOS"], [/CrOS/, "ChromeOS"], [/Linux/, "Linux"]]);
  return [app, os].filter(Boolean).join(" · ") || s.slice(0, 60) || "?";
}

// Whose requests are counted together: one IPv4 address, one IPv6 /64.
function addressKey(ip) {
  const s = String(ip || "").trim().toLowerCase();
  if (!s.includes(":")) return s;
  const [head, tail] = s.split("::");
  const a = head ? head.split(":") : [];
  const b = tail ? tail.split(":") : [];
  const all = s.includes("::") ? a.concat(new Array(Math.max(0, 8 - a.length - b.length)).fill("0"), b) : a;
  return all.slice(0, 4).map((x) => x.replace(/^0+(?=.)/, "")).join(":") + "::/64";
}

// As the edge sees the visitor. fucf says it in `request.cf` and takes the
// headers of these names off a request (a client can write anything there);
// on Cloudflare the headers are the edge's own.
function requestIp(request) {
  return String((request.cf && request.cf.clientIp) || request.headers.get("cf-connecting-ip") || "").slice(0, 64);
}

// An address as people read it. The fleet's own nodes go by name (fucf says
// which those are in FUCF_NODES): the device is that machine, or goes out
// through it. A loopback address is nobody's: who it was got lost on the way
// to the edge, so the page says that instead of an address that means nothing.
let nodesRead = { text: "", nodes: {} };
function nodeAt(env, ip) {
  const text = String((env && env.FUCF_NODES) || "");
  if (nodesRead.text !== text) {
    let nodes = {};
    try { nodes = JSON.parse(text) || {}; } catch (_) {}
    nodesRead = { text, nodes };
  }
  return Object.hasOwn(nodesRead.nodes, ip) ? String(nodesRead.nodes[ip]) : "";
}
const NOBODYS = ["127.0.0.0/8", "0.0.0.0/8", "::1/128", "::/128"];
const PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"];
// { kind: "node" | "none" | "private" | "public", ip, node }
function addressOf(env, text) {
  const ip = String(text || "").trim(), at = ruleIp(ip);
  const node = nodeAt(env, ip);
  if (node) return { kind: "node", ip, node };
  if (!at || NOBODYS.some((n) => ruleInNet(at, n))) return { kind: "none", ip: "", node: "" };
  return { kind: PRIVATE.some((n) => ruleInNet(at, n)) ? "private" : "public", ip, node: "" };
}
// [Chinese, English]
function addressText(env, ip) {
  const a = addressOf(env, ip);
  if (a.kind === "node") return [`fucf 节点 ${a.node}（${a.ip}）`, `fucf node ${a.node} (${a.ip})`];
  if (a.kind === "none") return ["地址未知", "address not known"];
  if (a.kind === "private") return [`${a.ip}（内网地址）`, `${a.ip} (private network)`];
  return [a.ip, a.ip];
}
function addressHtml(env, ip) {
  const [zh, en] = addressText(env, ip);
  return zh === en ? escapeHtml(zh) : t(zh, en);
}

// Where a request came from, as the row keeps it for whoever approves.
function whereFrom(request) {
  const ip = requestIp(request);
  const country = String((request.cf && request.cf.country) || request.headers.get("cf-ipcountry") || "").toUpperCase();
  return { ua: (request.headers.get("user-agent") || "").slice(0, 200), ip, ip_key: addressKey(ip), country: /^[A-Z]{2}$/.test(country) && country !== "XX" ? country : "" };
}

// "Not here (yet)" is asked of the primary before it is believed: the other
// device may talk to another node.
async function qrRead(env, sql, ...args) {
  return (await env.AUTH_DB.prepare(sql).bind(...args).first()) || qrReadPrimary(env, sql, ...args);
}

// The same goes for a row that says no: the copy here may be behind.
async function qrReadPrimary(env, sql, ...args) {
  const db = typeof env.AUTH_DB.withSession === "function" ? env.AUTH_DB.withSession("first-primary") : env.AUTH_DB;
  return db.prepare(sql).bind(...args).first();
}

async function qrRow(env, id, read = qrRead) {
  if (typeof id !== "string" || !/^[A-Za-z0-9_-]{22}$/.test(id)) return null;
  return read(env, "SELECT * FROM qr_logins WHERE id = ?", id);
}

// Where a request stands: "expired" once its time is up, unless it ended before.
function qrState(row, now = nowSec()) {
  if (!row) return "expired";
  if (row.status !== "done" && row.status !== "refused" && Number(row.expires_at) <= now) return "expired";
  return row.status;
}

const qrNumber = () => String(10 + (crypto.getRandomValues(new Uint32Array(1))[0] % 90));

// The secret this browser holds for the requests it makes (one for all).
function qrBrowser(request) {
  const v = String(parseCookies(request)[COOKIE_QR] || "");
  return /^[A-Za-z0-9_-]{32}$/.test(v) ? v : "";
}
const qrBrowserHash = (secret) => sha256Hex("qr-browser:" + secret);
const qrSecretHash = (secret) => sha256Hex("qr-code:" + secret);
const qrApprover = (sid) => sha256Hex("qr-approver:" + sid);

// A new request, unless there are too many: null then. `f` has the columns
// that differ; `limits` further conditions, [sql, ...values] each, and
// `sure` ones only the primary can answer.
async function qrInsert(env, request, f, limits = [], sure = []) {
  const now = nowSec();
  const from = whereFrom(request);
  const row = Object.assign({
    id: randomToken(16), code_id: null, code_hash: null, user_id: null, number: null, return_to: "/account", once: 0, app_name: "",
    ua: from.ua, ip: from.ip, ip_key: from.ip_key, country: from.country, created_at: now,
  }, f);
  const all = [
    // (an address nobody knows is not one address)
    ...(row.ip_key ? [["(SELECT COUNT(*) FROM qr_logins WHERE ip_key = ? AND created_at > ?) < ?", row.ip_key, now - 600, QR_PER_ADDRESS]] : []),
    ["(SELECT COUNT(*) FROM qr_logins WHERE expires_at > ?) < ?", now, QR_LIVE],
    ...limits,
  ];
  const every = (list) => [list.map((l) => l[0]).join(" AND "), list.flatMap((l) => l.slice(1))];
  const [here, hereArgs] = every(all), [cond, args] = every([...all, ...sure]);
  // asked here first: a flood is turned away without a trip to the primary
  if (!(await env.AUTH_DB.prepare("SELECT 1 AS ok WHERE " + here).bind(...hereArgs).first())) return null;
  const cols = Object.keys(row);
  const [, ins] = await env.AUTH_DB.batch([
    env.AUTH_DB.prepare("DELETE FROM qr_logins WHERE expires_at < ?").bind(now - QR_KEPT),
    env.AUTH_DB.prepare(`INSERT INTO qr_logins (${cols.join(", ")}) SELECT ${cols.map(() => "?").join(", ")} WHERE ${cond}`).bind(...Object.values(row), ...args),
  ]);
  return changed(ins) ? row : null;
}

// Whether the request a sign-in is for (pendingFor) takes one by QR code: an
// error code, or "".
function qrRefusedFor(p) {
  if (!p) return "";
  if (p.pending.relogin) return "qr_not_fresh";
  return methodIn(clientPolicy(p.client).loginMethods, "qr") ? "" : "login_method_not_allowed";
}

// POST /login/qr/begin {return_to, once}: a code for the sign-in page.
async function handleQrBegin(request, env, url) {
  const body = await parseRequestParams(request);
  const returnTo = safeReturnTo(body.return_to, "/account");
  if (returnTo.length > 2048) return jsonResponse({ error: "invalid_request" }, 400); // it is kept
  const { once, error } = await onceFor(env, body.once, returnTo);
  if (error) return error;
  const waiting = await pendingFor(env, pendingOf(returnTo));
  const no = qrRefusedFor(waiting);
  if (no) return jsonResponse({ error: no }, 400);
  const secret = qrBrowser(request) || randomToken(24);
  const row = await qrInsert(env, request, {
    kind: "scan", status: "waiting", browser_hash: await qrBrowserHash(secret), return_to: returnTo, once: once ? 1 : 0,
    app_name: waiting ? String(waiting.client.name || "").slice(0, 80) : "", expires_at: nowSec() + QR_TTL,
  });
  if (!row) return jsonResponse({ error: "qr_busy" }, 429);
  return jsonResponse(
    { id: row.id, address: `${url.origin}/qr/${row.id}`, expires_in: QR_TTL },
    200,
    { "set-cookie": makeCookie(COOKIE_QR, secret, STATE_TTL, url) }
  );
}

// The request `id` when this browser made it.
async function qrMine(request, env, id, read = qrRead) {
  const secret = qrBrowser(request);
  if (!secret) return null;
  const row = await qrRow(env, id, read);
  return row && timingSafeEqual(row.browser_hash, await qrBrowserHash(secret)) ? row : null;
}

// POST /login/qr/poll {id}: how the request of this browser stands. Reads only.
async function handleQrPoll(request, env) {
  const body = await parseRequestParams(request);
  const row = await qrMine(request, env, body.id);
  const status = qrState(row);
  const out = { status };
  if (status === "scanned") out.number = row.number;
  if (row && status !== "expired") out.expires_in = Math.max(0, Number(row.expires_at) - nowSec());
  return jsonResponse(out);
}

// POST /login/qr/finish {id}: the browser that asked collects its sign-in.
async function handleQrFinish(request, env, url) {
  const body = await parseRequestParams(request);
  let row = await qrMine(request, env, body.id);
  if (row && row.status !== "approved") row = await qrMine(request, env, body.id, qrReadPrimary);
  if (!row || qrState(row) !== "approved") return jsonResponse({ error: "qr_gone" }, 409);
  const { once, error } = await onceFor(env, Number(row.once) === 1, row.return_to);
  if (error) return error;
  const no = qrRefusedFor(await pendingFor(env, pendingOf(row.return_to)));
  if (no) return jsonResponse({ error: no }, 400);
  // (said yes to before the account's sign-ins were all ended)
  if (endedFor(env, row.user_id, row.created_at)) return jsonResponse({ error: "qr_gone" }, 409);
  if (!(await fullUser(env, row.user_id))) return jsonResponse({ error: "qr_gone" }, 409);
  // (`created_at` is when this very picture was made: renewing sets it anew)
  const code = row.code_id ? await qrRead(env, "SELECT name, created_at FROM qr_codes WHERE id = ? AND secret_hash = ?", row.code_id, row.code_hash) : null;
  if (row.code_id && !code) return jsonResponse({ error: "qr_gone" }, 409);
  const now = nowSec();
  const mark = randomToken(12);
  // once, and with a fixed code only while that code (this very secret of
  // it) still holds and has a use left; its use is counted in the same step
  const [done] = await env.AUTH_DB.batch([
    env.AUTH_DB.prepare(`UPDATE qr_logins SET status = 'done', finish = ?
      WHERE id = ? AND status = 'approved' AND browser_hash = ? AND expires_at > ?
        AND (code_id IS NULL OR EXISTS (SELECT 1 FROM qr_codes c WHERE c.id = qr_logins.code_id AND c.secret_hash = qr_logins.code_hash
          AND (c.expires_at = 0 OR c.expires_at > ?) AND (c.max_uses = 0 OR c.uses < c.max_uses)))`)
      .bind(mark, row.id, row.browser_hash, now, now),
    env.AUTH_DB.prepare(`UPDATE qr_codes SET uses = uses + 1, last_used_at = ?, last_ua = ?, last_ip = ?
      WHERE id = (SELECT code_id FROM qr_logins WHERE id = ? AND finish = ?)`)
      .bind(now, row.ua, row.ip, row.id, mark),
    // what its owner sees of it later; the last ones of each code are kept, and
    // none of a code that is gone (an older version revokes without them)
    ...(row.code_id ? [
      env.AUTH_DB.prepare(`INSERT INTO qr_uses (id, code_id, user_id, auto, once, app_name, ua, ip, country, created_at)
        SELECT id, code_id, user_id, approver IS NULL, once, app_name, ua, ip, country, ? FROM qr_logins WHERE id = ? AND finish = ?`)
        .bind(now, row.id, mark),
      env.AUTH_DB.prepare(`DELETE FROM qr_uses WHERE (code_id = ? AND id NOT IN (SELECT id FROM qr_uses WHERE code_id = ? ORDER BY created_at DESC, id LIMIT ?))
        OR (user_id = ? AND code_id NOT IN (SELECT id FROM qr_codes))`)
        .bind(row.code_id, row.code_id, QR_USES_KEPT, row.user_id),
    ] : []),
  ]);
  if (!changed(done)) return jsonResponse({ error: "qr_gone" }, 409);
  const via = code ? "code:" + String(code.name || "") : "qr";
  const opened = code ? { id: row.code_id, made: Number(code.created_at) } : null;
  return jsonResponse(
    { ok: true, redirect: safeReturnTo(row.return_to, "/account") },
    200,
    { "set-cookie": await signIn(env, request, url, row.user_id, [QR_AMR], once, row.return_to, via, opened, !code ? "phone" : row.approver ? "code" : "auto") }
  );
}

// GET /qr/<id>: who asks, for the signed-in person who scanned the code or
// whose fixed code was used. Looking changes nothing.
async function handleQrPage(request, env, url, id) {
  const session = await getSession(request, env);
  if (!session) return Response.redirect(url.origin + "/login?return_to=" + encodeURIComponent("/qr/" + id), 302);
  const row = await qrRow(env, id);
  const mine = row && (row.user_id === session.user.id || (row.kind === "scan" && !row.user_id));
  const state = mine ? qrState(row) : "expired";
  const code = mine && row.code_id ? await qrRead(env, "SELECT name FROM qr_codes WHERE id = ?", row.code_id) : null;
  return htmlResponse(renderQrPage({
    env, row: mine ? row : null, state, user: session.user, codeName: code ? code.name : "", csrfToken: session.sess.csrf_token || "",
    away: mine && row.country && whereFrom(request).country && row.country !== whereFrom(request).country,
  }), mine ? 200 : 404);
}

// POST /qr/claim {id}: this account is the one that scanned the code. The
// waiting page then shows its number. Nobody is signed in by it.
async function handleQrClaim(request, env, url) {
  const gate = await sessionForPost(request, env, url);
  if (gate.error) return gate.error;
  const { session, body } = gate;
  const row = await qrRow(env, body.id);
  if (!row) return jsonResponse({ error: "qr_gone" }, 409);
  const now = nowSec();
  if (row.kind === "scan" && row.status === "waiting") {
    const r = await env.AUTH_DB.prepare(`UPDATE qr_logins SET status = 'scanned', user_id = ?, number = ?, expires_at = max(expires_at, ?)
      WHERE id = ? AND kind = 'scan' AND status = 'waiting' AND expires_at > ?`)
      .bind(session.user.id, qrNumber(), now + QR_STEP_TTL, row.id, now).run();
    if (changed(r)) return jsonResponse({ ok: true });
  }
  const latest = await qrRow(env, row.id, qrReadPrimary);
  if (latest && latest.user_id === session.user.id && qrState(latest) === "scanned") return jsonResponse({ ok: true });
  return jsonResponse({ error: "qr_gone" }, 409);
}

// POST /qr/approve {id, number}: the yes, with the number the asking browser shows.
async function handleQrApprove(request, env, url) {
  const gate = await sessionForPost(request, env, url);
  if (gate.error) return gate.error;
  const { session, body } = gate;
  const ruled = await strictGate(request, env, session);
  if (ruled) return ownCallStopped(request, env, session, ruled, "/account");
  // (a session that a fixed code opened ends with the code; one it let in would not)
  const unproved = session.sess.code ? await proofFirst(env, session, "/account", SESSION_TTL) : null;
  if (unproved) return unproved;
  const row = await qrRow(env, body.id);
  if (!row) return jsonResponse({ error: "qr_gone" }, 409);
  const number = String(body.number || "").trim();
  if (!/^\d{2}$/.test(number)) return jsonResponse({ error: "qr_wrong_number" }, 400);
  const now = nowSec();
  const live = "id = ? AND user_id = ? AND status = 'scanned' AND expires_at > ?";
  const yes = await env.AUTH_DB.prepare(`UPDATE qr_logins SET status = 'approved', approver = ?, expires_at = max(expires_at, ?) WHERE ${live} AND number = ?`)
    .bind(await qrApprover(session.sid), now + QR_STEP_TTL, row.id, session.user.id, now, number).run();
  if (changed(yes)) return jsonResponse({ ok: true });
  const no = await env.AUTH_DB.prepare(`UPDATE qr_logins SET tries = tries + 1, status = CASE WHEN tries + 1 >= ? THEN 'refused' ELSE status END WHERE ${live} AND number != ?`)
    .bind(QR_TRIES, row.id, session.user.id, now, number).run();
  if (!changed(no)) return jsonResponse({ error: "qr_gone" }, 409);
  const after = await qrRow(env, row.id);
  return jsonResponse({ error: after && after.status === "scanned" ? "qr_wrong_number" : "qr_too_many_tries" }, 401);
}

// POST /qr/refuse {id}
async function handleQrRefuse(request, env, url) {
  const gate = await sessionForPost(request, env, url);
  if (gate.error) return gate.error;
  const { session, body } = gate;
  const row = await qrRow(env, body.id);
  if (!row) return jsonResponse({ error: "qr_gone" }, 409);
  const r = await env.AUTH_DB.prepare(`UPDATE qr_logins SET status = 'refused', user_id = ?
    WHERE id = ? AND (user_id = ? OR (user_id IS NULL AND kind = 'scan')) AND status IN ('waiting', 'scanned', 'approved')`)
    .bind(session.user.id, row.id, session.user.id).run();
  return changed(r) ? jsonResponse({ ok: true }) : jsonResponse({ error: "qr_gone" }, 409);
}

// A session ends: what it approved and nobody collected yet ends with it.
// (`tries` full: ended, not refused, so the device may ask again at once.)
async function dropQrApprovals(env, sid) {
  const who = await qrApprover(sid);
  try {
    const some = await qrReadPrimary(env, "SELECT 1 AS some FROM qr_logins WHERE approver = ? AND status = 'approved' LIMIT 1", who);
    if (some) await env.AUTH_DB.prepare("UPDATE qr_logins SET status = 'refused', tries = ? WHERE approver = ? AND status = 'approved'").bind(QR_TRIES, who).run();
  } catch (_) {
    // the primary is out of reach: signing out goes on, and nothing can be collected there either
  }
}

// ---- Fixed codes ----
//
// The address in one is /qr/k#<id>.<secret>. What follows `#` stays in the
// browser: the page posts it, so no request log ever holds it. Only the
// secret's hash is kept, so the picture is shown once; "renew" makes another
// and the old one is dead at once.

async function qrCodesOf(env, userId) {
  // (every column there is: `auto` may not have reached the copy here yet)
  const res = await env.AUTH_DB.prepare("SELECT * FROM qr_codes WHERE user_id = ? ORDER BY created_at, id")
    .bind(userId).all().catch(() => null); // no table here yet: see ensureSchema
  return ((res && res.results) || []).map((c) => Object.assign({}, c, { secret_hash: undefined, auto: Number(c.auto) === 1 }));
}

// The latest sign-ins made with each of the user's codes.
async function qrUsesOf(env, userId) {
  const res = await env.AUTH_DB.prepare("SELECT * FROM qr_uses WHERE user_id = ? AND code_id IN (SELECT id FROM qr_codes) ORDER BY created_at DESC, id LIMIT ?")
    .bind(userId, QR_CODES * QR_USES_KEPT).all().catch(() => null);
  return (res && res.results) || [];
}

function qrCodeLive(c, now = nowSec()) {
  return (!Number(c.expires_at) || Number(c.expires_at) > now) && (!Number(c.max_uses) || Number(c.uses) < Number(c.max_uses));
}

// The requests waiting for this user's word on their fixed codes.
async function qrWaiting(env, userId) {
  const res = await env.AUTH_DB.prepare(`SELECT l.id, l.ua, l.ip, l.country, l.created_at, c.name FROM qr_logins l JOIN qr_codes c ON c.id = l.code_id
    WHERE l.user_id = ? AND l.kind = 'fixed' AND l.status = 'scanned' AND l.expires_at > ? ORDER BY l.created_at DESC LIMIT 20`)
    .bind(userId, nowSec()).all().catch(() => null);
  return ((res && res.results) || []).map((r) => ({ id: r.id, from: uaName(r.ua), ip: r.ip, place: addressText(env, r.ip), country: r.country, at: r.created_at, code: r.name }));
}

// ---- Ending what a fixed code opened ----
//
// A session opened with one, and every token an app got from that session,
// says so: { id: the code, made: when that picture of it was made }. A row in
// `qr_ended` ends all of them whose picture was made before `made_before`, at
// once and wherever they are: also a sign-in that is being collected on
// another node just now, a "this site only" one that is on no list, and an
// app's next refresh. The entries of the sessions themselves are deleted
// besides, so that they stay gone under an older version of this script,
// which does not know the table.
//
// Not ended: what an app keeps of its own once it let somebody in; what such a
// session added to the account (passkeys, linked providers, other codes) and
// the devices it agreed to; sessions opened before the code was noted in them
// (`via` has its name alone); and tokens an older version handed on, which
// does not know to pass the note along.

const QR_ALL_PICTURES = 99999999999; // (seconds) later than any was made

const noTable = (e) => {
  if (/no such table/i.test(String((e && e.message) || e))) return null; // see ensureSchema
  throw e;
};

async function codeEnded(env, code) {
  if (!code || !code.id) return false;
  const row = await env.AUTH_DB.prepare("SELECT made_before FROM qr_ended WHERE code_id = ?").bind(String(code.id)).first().catch(noTable);
  return !!row && !(Number(code.made) >= Number(row.made_before));
}

// The list of a user's sessions (a "this site only" one is on none).
async function sessionEntries(env, userId) {
  const prefix = `sess_idx:${userId}:`;
  const names = [];
  for (let cursor; ;) {
    const page = await env.AUTH_KV.list(cursor ? { prefix, cursor } : { prefix });
    for (const k of (page && page.keys) || []) names.push(k.name);
    if (!page || page.list_complete !== false || !page.cursor) break;
    cursor = page.cursor;
  }
  return (await Promise.all(names.map((n) => env.AUTH_KV.get(n, { type: "json" })))).filter(Boolean);
}

// The same without those that ended with their code.
async function sessionsOf(env, userId) {
  const all = await sessionEntries(env, userId);
  const res = all.some((s) => s.code)
    ? await env.AUTH_DB.prepare("SELECT code_id, made_before FROM qr_ended WHERE user_id = ?").bind(userId).all().catch(noTable) : null;
  const ended = new Map(((res && res.results) || []).map((r) => [r.code_id, Number(r.made_before)]));
  return all.filter((s) => !(s.code && ended.has(s.code.id) && !(Number(s.code.made) >= ended.get(s.code.id))));
}

// Deletes the entries of the sessions opened with this code's pictures made
// before `before`; how many. They are over already (see above).
async function dropCodeSessions(env, sessions, userId, codeId, before) {
  const mine = sessions.filter((s) => s.code && s.code.id === codeId && !(Number(s.code.made) >= before));
  await Promise.all(mine.map(async (s) => {
    signInOver(env, s, userId);
    try {
      await env.AUTH_KV.delete("session:" + s.sid);
      await env.AUTH_KV.delete(`sess_idx:${userId}:${s.sid}`);
      await dropQrApprovals(env, s.sid);
    } catch (_) {
      // storage out of reach: the row in qr_ended holds
    }
  }));
  return mine.length;
}

// The requests under way with a code, called off (tries full: not refused).
// `only`: which of them.
const callOffCode = (db, id, userId, only = "") => db.prepare(`UPDATE qr_logins SET status = 'refused', tries = ? WHERE code_id = ? AND user_id = ? AND status IN ('scanned', 'approved') ${only}`).bind(QR_TRIES, id, userId);

// `before`: SQL for made_before. (Not taken from the code's row being there:
// it may be gone since this node last heard, and its sessions not.) The rows
// are kept for as long as a token from before can be used.
const endCode = (db, id, userId, before, now = nowSec()) => [
  db.prepare("DELETE FROM qr_ended WHERE ended_at < ?").bind(now - REFRESH_TTL - 86400),
  db.prepare(`INSERT INTO qr_ended (code_id, user_id, made_before, ended_at) VALUES (?1, ?2, ${before}, ?3)
    ON CONFLICT (code_id) DO UPDATE SET made_before = max(made_before, excluded.made_before), ended_at = excluded.ended_at`).bind(id, userId, now),
];

// what is ended is over by then: their entries are tidied up as far as that
// goes, and how many there were is only told (null: not known)
async function tidyCode(env, id, userId, before) {
  try {
    return await dropCodeSessions(env, await sessionEntries(env, userId), userId, id, before === null
      ? Number((await qrReadPrimary(env, "SELECT made_before FROM qr_ended WHERE code_id = ?", id)).made_before) : before);
  } catch (_) {
    return null;
  }
}

// A user's code stops working, for its owner or an administrator; with
// `ending`, what it opened ends too. How many sessions that were.
async function revokeCode(env, userId, id, ending) {
  const db = env.AUTH_DB;
  await db.batch([
    ...(ending ? endCode(db, id, userId, String(QR_ALL_PICTURES)) : []),
    db.prepare("DELETE FROM qr_codes WHERE id = ? AND user_id = ?").bind(id, userId),
    callOffCode(db, id, userId),
    db.prepare("DELETE FROM qr_uses WHERE code_id = ? AND user_id = ?").bind(id, userId),
  ]);
  return ending ? tidyCode(env, id, userId, QR_ALL_PICTURES) : 0;
}

// POST /account/qr/create {name, days, uses, auto}, /auto {id, on}, /renew
// {id}, /revoke {id}; /renew-all and /revoke-all {id} also end the sessions
// opened with the picture that stops working. (Addresses of their own: a node
// on an older version must not do the one half and leave out the other.)
async function handleQrCodes(request, env, url, action) {
  const gate = await sessionForPost(request, env, url);
  if (gate.error) return gate.error;
  const { session, body } = gate;
  // (calling a code off never waits for a step)
  const ruled = action.startsWith("revoke") ? null : await strictGate(request, env, session);
  if (ruled) return ownCallStopped(request, env, session, ruled, "/account");
  const opens = action === "create" || action.startsWith("renew") || (action === "auto" && body.on === true);
  const unproved = opens ? await proofFirst(env, session) : null;
  if (unproved) return unproved;
  const userId = session.user.id;
  const now = nowSec();
  const db = env.AUTH_DB;
  const answer = (id, secret, name, auto, more = {}) => jsonResponse(Object.assign({ ok: true, id, name, auto, address: `${url.origin}/qr/k#${id}.${secret}` }, more));
  if (action === "create") {
    const name = String(body.name || "").trim().slice(0, 40);
    const days = Number(body.days || 0), uses = Number(body.uses || 0), auto = body.auto === true;
    if (!name || !QR_CODE_DAYS.includes(days) || !QR_CODE_USES.includes(uses)) return jsonResponse({ error: "invalid_request" }, 400);
    const id = randomToken(9), secret = randomToken(24);
    const r = await db.prepare(`INSERT INTO qr_codes (id, user_id, name, secret_hash, created_at, expires_at, max_uses${auto ? ", auto" : ""})
      SELECT ?, ?, ?, ?, ?, ?, ?${auto ? ", 1" : ""} WHERE (SELECT COUNT(*) FROM qr_codes WHERE user_id = ?) < ?`)
      .bind(id, userId, name, await qrSecretHash(secret), now, days ? now + days * 86400 : 0, uses, userId, QR_CODES).run();
    return changed(r) ? answer(id, secret, name, auto) : jsonResponse({ error: "qr_too_many_codes" }, 409);
  }
  const id = String(body.id || "");
  const code = (await qrCodesOf(env, userId)).find((c) => c.id === id);
  if (!code) return jsonResponse({ error: "qr_code_gone" }, 404);
  if (action === "auto") {
    if (typeof body.on !== "boolean") return jsonResponse({ error: "invalid_request" }, 400);
    const [r] = await db.batch([
      db.prepare("UPDATE qr_codes SET auto = ? WHERE id = ? AND user_id = ?").bind(body.on ? 1 : 0, id, userId),
      // off: one let in without a yes and not collected yet is not let in
      ...(body.on ? [] : [callOffCode(db, id, userId, "AND status = 'approved' AND approver IS NULL")]),
    ]);
    return changed(r) ? jsonResponse({ ok: true, auto: body.on }) : jsonResponse({ error: "qr_code_gone" }, 404);
  }
  const ending = action.endsWith("-all");
  if (action.startsWith("revoke")) return jsonResponse({ ok: true, ended: await revokeCode(env, userId, id, ending) });
  // renewed: another secret, the same limits counted from now
  const secret = randomToken(24);
  const life = Number(code.expires_at) ? Number(code.expires_at) - Number(code.created_at) : 0;
  const [r] = await db.batch([
    // (never the same moment twice: it tells one picture from the next)
    db.prepare("UPDATE qr_codes SET secret_hash = ?, created_at = max(created_at + 1, ?), expires_at = ?, uses = 0 WHERE id = ? AND user_id = ?")
      .bind(await qrSecretHash(secret), now, life ? now + life : 0, id, userId),
    callOffCode(db, id, userId),
    ...(ending ? endCode(db, id, userId, "coalesce((SELECT created_at FROM qr_codes WHERE id = ?1), 0)") : []),
  ]);
  if (!changed(r)) return jsonResponse({ error: "qr_code_gone" }, 404);
  return answer(id, secret, code.name, code.auto, { ended: ending ? await tidyCode(env, id, userId, null) : 0 });
}

// Whose account it will be, for whoever holds the code: enough to know one's own.
function maskedName(user) {
  const s = [...String((user && (user.username || user.name || user.email)) || "")];
  return s.length > 2 ? s[0] + "***" + s[s.length - 1] : (s[0] || "") + "***";
}

// The code a device holds, "<id>.<secret>": { code, hash }, or null when it is
// none or none any more. `sure`: a no is asked of the primary once more.
async function qrHeld(env, said, sure) {
  const m = /^([A-Za-z0-9_-]{12})\.([A-Za-z0-9_-]{32})$/.exec(String(said || ""));
  if (!m) return null;
  const hash = await qrSecretHash(m[2]);
  const holds = (c) => !!c && timingSafeEqual(hash, c.secret_hash) && qrCodeLive(c);
  const find = "SELECT * FROM qr_codes WHERE id = ?";
  let code = await env.AUTH_DB.prepare(find).bind(m[1]).first();
  if (sure && !holds(code)) code = await qrReadPrimary(env, find, m[1]);
  return holds(code) ? { code, hash } : null;
}

// POST /qr/k/look {code}: whose account a code is for and whether its owner is
// asked, for the page that opens it. Reads only, and only here: when it
// cannot say, the page says so in general words.
async function handleQrLook(request, env) {
  const body = await parseRequestParams(request);
  const held = await qrHeld(env, body.code, false);
  if (!held) return jsonResponse({ error: "qr_code_gone" }, 404);
  return jsonResponse({ account: maskedName(await fullUser(env, held.code.user_id)), auto: Number(held.code.auto) === 1 });
}

// POST /qr/k/ask {code, direct}: the device that opened a fixed code asks to be let in.
// POST /login/qr/scan {code, return_to, once}: the same from the sign-in page,
// which read the code with its camera, for what that page was opened for. (An
// address of its own: a node on an older version must not take the request and
// leave out the rest of it.)
//
// Its owner is asked, and until they agree nothing happens. A code whose owner
// chose so (`auto`) lets the device in without: the request is born approved,
// with no approver, and is collected like any other.
async function handleQrAsk(request, env, url, fromLogin) {
  const body = await parseRequestParams(request);
  const returnTo = fromLogin ? safeReturnTo(body.return_to, "/account") : "/account";
  if (returnTo.length > 2048) return jsonResponse({ error: "invalid_request" }, 400);
  const { once, error } = await onceFor(env, fromLogin && body.once, returnTo);
  if (error) return error;
  const waiting = await pendingFor(env, pendingOf(returnTo));
  const no = qrRefusedFor(waiting);
  if (no) return jsonResponse({ error: no }, 400);
  // one answer for a code that never was, was renewed, ran out or was revoked
  const held = await qrHeld(env, body.code, true);
  if (!held) return jsonResponse({ error: "qr_code_gone" }, 404);
  const { code, hash } = held;
  const auto = Number(code.auto) === 1;
  // the page a code opens says first that it signs in at once, and to whose
  // account; when it could not (`direct`: it did), it does so now
  if (auto && !fromLogin && body.direct !== true) {
    return jsonResponse({ error: "qr_signs_in", auto, account: maskedName(await fullUser(env, code.user_id)) }, 409);
  }
  const now = nowSec();
  const key = whereFrom(request).ip_key;
  // (a wrong number typed three times is a slip, not a no; limits count for
  // this very picture, so a renewed code starts afresh)
  if (await env.AUTH_DB.prepare("SELECT 1 AS no FROM qr_logins WHERE code_id = ? AND code_hash = ? AND ip_key = ? AND status = 'refused' AND tries < ? AND created_at > ? LIMIT 1").bind(code.id, hash, key, QR_TRIES, now - QR_REFUSED_FOR).first()) {
    return jsonResponse({ error: "qr_refused_lately" }, 429);
  }
  const secret = qrBrowser(request) || randomToken(24);
  const life = auto ? QR_STEP_TTL : QR_FIXED_TTL;
  const row = await qrInsert(env, request, {
    kind: "fixed", status: auto ? "approved" : "scanned", browser_hash: await qrBrowserHash(secret), user_id: code.user_id, number: auto ? null : qrNumber(),
    code_id: code.id, code_hash: hash, return_to: returnTo, once: once ? 1 : 0,
    app_name: waiting ? String(waiting.client.name || "").slice(0, 80) : "", expires_at: now + life,
  }, [
    ["(SELECT COUNT(*) FROM qr_logins WHERE code_id = ? AND code_hash = ? AND status = 'scanned' AND expires_at > ?) < ?", code.id, hash, now, QR_FIXED_WAITING],
    ["(SELECT COUNT(*) FROM qr_logins WHERE code_id = ? AND code_hash = ? AND created_at > ?) < ?", code.id, hash, now - 3600, QR_FIXED_HOURLY],
  ], auto ? [["EXISTS (SELECT 1 FROM qr_codes WHERE id = ? AND secret_hash = ? AND auto = 1)", code.id, hash]] : []);
  if (!row) {
    const still = auto && (await qrReadPrimary(env, "SELECT auto FROM qr_codes WHERE id = ? AND secret_hash = ?", code.id, hash));
    return auto && !(still && Number(still.auto) === 1) ? jsonResponse({ error: "qr_no_longer_auto" }, 409) : jsonResponse({ error: "qr_busy" }, 429);
  }
  return jsonResponse(
    { id: row.id, auto, ...(auto ? {} : { number: row.number }), account: maskedName(await fullUser(env, code.user_id)), expires_in: life },
    200,
    { "set-cookie": makeCookie(COOKIE_QR, secret, STATE_TTL, url) }
  );
}

// ---- Reading a code ----
//
// What the sign-in page loads (/qr/scan.js) once somebody wants to scan a
// code there. Most browsers have no reader of their own for pages (Safari,
// Firefox, Chrome on Windows and Linux), so this one brings its own, for the
// codes drawn above: all of it runs in the page, and no picture leaves it.
// `qrDecode` is apart for the tests.
export const QR_READ_SCRIPT = `
const GF_EXP = [], GF_LOG = [];
for (let i = 0, x = 1; i < 255; i++) { GF_EXP[i] = x; GF_LOG[x] = i; x <<= 1; if (x & 256) x ^= 0x11d; }
const gfMul = (a, b) => (a && b ? GF_EXP[(GF_LOG[a] + GF_LOG[b]) % 255] : 0);
const gfDiv = (a, b) => (a ? GF_EXP[(GF_LOG[a] + 255 - GF_LOG[b]) % 255] : 0);
const gfAt = (p, x) => { let y = 0; for (let i = p.length - 1; i >= 0; i--) y = gfMul(y, x) ^ p[i]; return y; };

// One block (data, then its nc check bytes) put right in place; false when it
// is too damaged. Reed-Solomon: Berlekamp-Massey, then each place tried.
function rsFix(block, nc) {
  const low = block.slice().reverse(); // lowest power first
  const synd = () => Array.from({ length: nc }, (_, i) => gfAt(low, GF_EXP[i]));
  const S = synd();
  if (!S.some(Boolean)) return true;
  let C = [1], B = [1], L = 0, gap = 1, b = 1;
  for (let k = 0; k < nc; k++) {
    let d = S[k];
    for (let i = 1; i <= L; i++) d ^= gfMul(C[i] || 0, S[k - i]);
    if (!d) { gap++; continue; }
    const f = gfDiv(d, b), T = C.slice();
    B.forEach((v, i) => { C[i + gap] = (C[i + gap] || 0) ^ gfMul(f, v); });
    for (let i = 0; i < C.length; i++) C[i] = C[i] || 0;
    if (2 * L <= k) { L = k + 1 - L; B = T; b = d; gap = 1; } else gap++;
  }
  if (2 * L > nc) return false;
  const omega = Array.from({ length: nc }, (_, i) => { let v = 0; for (let j = 0; j <= i; j++) v ^= gfMul(C[j] || 0, S[i - j]); return v; });
  const slope = C.slice(1).map((v, i) => (i % 2 ? 0 : v));
  let found = 0;
  for (let p = 0; p < low.length; p++) {
    const back = GF_EXP[(255 - p) % 255];
    if (gfAt(C, back)) continue;
    const under = gfAt(slope, back);
    if (!under) return false;
    low[p] ^= gfMul(GF_EXP[p % 255], gfDiv(gfAt(omega, back), under));
    found++;
  }
  if (found !== L || synd().some(Boolean)) return false;
  low.reverse().forEach((v, i) => { block[i] = v; });
  return true;
}

// The matrix that takes the four points src to dst (perspective).
function warp(src, dst) {
  const a = [];
  src.forEach(([x, y], i) => {
    const [u, v] = dst[i];
    a.push([x, y, 1, 0, 0, 0, -u * x, -u * y, u], [0, 0, 0, x, y, 1, -v * x, -v * y, v]);
  });
  for (let c = 0; c < 8; c++) {
    let p = c;
    for (let r = c + 1; r < 8; r++) if (Math.abs(a[r][c]) > Math.abs(a[p][c])) p = r;
    if (Math.abs(a[p][c]) < 1e-9) return null;
    [a[c], a[p]] = [a[p], a[c]];
    for (let r = 0; r < 8; r++) {
      if (r === c) continue;
      const f = a[r][c] / a[c][c];
      for (let k = c; k < 9; k++) a[r][k] -= f * a[c][k];
    }
  }
  const h = a.map((row, i) => row[8] / row[i]);
  return (x, y) => { const w = h[6] * x + h[7] * y + 1; return [(h[0] * x + h[1] * y + h[2]) / w, (h[3] * x + h[4] * y + h[5]) / w]; };
}

// What a picture (one brightness byte per pixel) shows: { text } of a code,
// { text: null } for a code that is not one of the kind drawn here (another
// error correction level, larger than version 10, or no plain bytes), or
// null when no code was read.
function qrDecode(gray, w, h) {
  let other = null;
  const least = Math.min(w, h);
  for (const half of [least >> 4, least >> 2]) {
    const got = qrDecodeWith(gray, w, h, Math.max(8, half));
    if (got && got.text !== null) return got;
    other = other || got;
  }
  return other;
}

function qrDecodeWith(gray, w, h, half) {
  // dark: darker than what is around it
  const sum = new Float64Array((w + 1) * (h + 1));
  for (let y = 0; y < h; y++) {
    let line = 0;
    for (let x = 0; x < w; x++) { line += gray[y * w + x]; sum[(y + 1) * (w + 1) + x + 1] = sum[y * (w + 1) + x + 1] + line; }
  }
  const bin = new Uint8Array(w * h);
  for (let y = 0; y < h; y++) {
    const y0 = Math.max(0, y - half) * (w + 1), y1 = Math.min(h, y + half + 1) * (w + 1), rows = (y1 - y0) / (w + 1);
    for (let x = 0; x < w; x++) {
      const x0 = Math.max(0, x - half), x1 = Math.min(w, x + half + 1);
      const mean = (sum[y1 + x1] - sum[y1 + x0] - sum[y0 + x1] + sum[y0 + x0]) / (rows * (x1 - x0));
      bin[y * w + x] = gray[y * w + x] < mean * 0.9 - 2 ? 1 : 0;
    }
  }
  const dark = (x, y) => { x = Math.floor(x); y = Math.floor(y); return x < 0 || y < 0 || x >= w || y >= h ? -1 : bin[y * w + x]; };

  // the three corner marks: dark, light, dark, light, dark as 1:1:3:1:1
  const like = (r) => {
    const m = (r[0] + r[1] + r[2] + r[3] + r[4]) / 7;
    return m >= 1 && [1, 1, 3, 1, 1].every((k, i) => Math.abs(r[i] - k * m) < (i === 2 ? 1.5 : 0.8) * m);
  };
  // along one axis through a dark point: [centre, whole length], or null
  const through = (x, y, dx, dy, most) => {
    const side = (s) => {
      const out = [0, 0, 0];
      let i = s > 0 ? 0 : 1, k = 0;
      for (const want of [1, 0, 1]) {
        while (dark(x + s * i * dx, y + s * i * dy) === want && out[k] <= most) { out[k]++; i++; }
        k++;
      }
      return out;
    };
    const f = side(1), b = side(-1);
    const r = [b[2], b[1], b[0] + f[0], f[1], f[2]];
    return like(r) ? [(f[0] - b[0]) / 2, r.reduce((p, q) => p + q)] : null;
  };
  const marks = [];
  for (let y = 0; y < h; y += h > 500 ? 2 : 1) {
    let r = [0, 0, 0, 0, 0], on = 0;
    for (let x = 0; x <= w; x++) {
      const d = x < w ? bin[y * w + x] : 1 - on;
      if (d === on) { r[4]++; continue; }
      // a run ended at x
      if (on && like(r)) {
        const cx = x - r[4] - r[3] - r[2] / 2;
        const v = through(Math.floor(cx), y, 0, 1, r[2] * 2);
        const cy = v ? y + v[0] : 0;
        const u = v && through(Math.floor(cx), Math.floor(cy), 1, 0, r[2] * 2);
        if (u && u[1] < v[1] * 2 && v[1] < u[1] * 2) {
          const at = [Math.floor(cx) + u[0], Math.floor(cy) === y ? cy : y + v[0], (u[1] + v[1]) / 14];
          // (a real picture has a few; one full of them is not worth the time)
          if (marks.length > 400) return null;
          const near = marks.find((k) => Math.abs(k[0] - at[0]) < k[2] * 2.5 && Math.abs(k[1] - at[1]) < k[2] * 2.5);
          if (near) { const n = near[3]++; for (let i = 0; i < 3; i++) near[i] = (near[i] * n + at[i]) / (n + 1); } else marks.push([...at, 1]);
        }
      }
      r = [r[1], r[2], r[3], r[4], 1];
      on = d;
    }
  }
  const best = marks.filter((k) => k[3] > 1).sort((p, q) => q[3] - p[3]).slice(0, 12);

  // three of them in a right angle, the likeliest first
  const away = (p, q) => Math.hypot(p[0] - q[0], p[1] - q[1]);
  const sets = [];
  for (let i = 0; i < best.length; i++) for (let j = i + 1; j < best.length; j++) for (let k = j + 1; k < best.length; k++) {
    let [a, b, c] = [best[i], best[j], best[k]];
    // a is the corner: the longest side is across from it
    const [ab, ac, bc] = [away(a, b), away(a, c), away(b, c)];
    if (ab > ac && ab > bc) [a, c] = [c, a]; else if (ac > bc) [a, b] = [b, a];
    if ((b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0]) < 0) [b, c] = [c, b];
    const p = away(a, b), q = away(a, c), long = away(b, c);
    const sizes = [a[2], b[2], c[2]];
    const spread = Math.max(...sizes) / Math.min(...sizes);
    const bent = Math.abs(p * p + q * q - long * long) / (2 * p * q), uneven = Math.max(p, q) / Math.min(p, q);
    if (spread > 1.9 || bent > 0.5 || uneven > 1.9 || Math.min(p, q) < a[2] * 10) continue;
    sets.push([bent + (uneven - 1) + (spread - 1), a, b, c]);
  }
  sets.sort((p, q) => p[0] - q[0]);
  let other = null;
  for (const [, a, b, c] of sets.slice(0, 6)) {
    const got = qrReadAt(dark, a, b, c);
    if (got && got.text !== null) return got;
    other = other || got;
  }
  return other;
}

// The code whose corner marks are at tl, tr and bl.
function qrReadAt(dark, tl, tr, bl) {
  // a module's size: a mark is 3.5 of them from its centre to its edge
  const edge = (p, dx, dy) => {
    const len = Math.hypot(dx, dy), sx = dx / len, sy = dy / len;
    let i = 0;
    for (const want of [1, 0, 1]) while (dark(p[0] + sx * i, p[1] + sy * i) === want && i < 400) i += 0.5;
    return i / 3.5;
  };
  const span = (p, q) => {
    const dx = q[0] - p[0], dy = q[1] - p[1];
    const m = (edge(p, dx, dy) + edge(p, -dx, -dy) + edge(q, dx, dy) + edge(q, -dx, -dy)) / 4;
    return Math.hypot(dx, dy) / m;
  };
  const guess = ((span(tl, tr) + span(tl, bl)) / 2 + 7 - 17) / 4;
  if (!(guess > 0.3 && guess < 41)) return null;
  const first = Math.round(guess), sign = guess < first ? -1 : 1;
  let other = null;
  for (const v of [first, first + sign, first - sign]) {
    if (v < 1 || v > 40) continue;
    const n = 17 + 4 * v, d = n - 7;
    const flat = (x, y) => [0, 1].map((k) => tl[k] + ((tr[k] - tl[k]) * (x - 3.5) + (bl[k] - tl[k]) * (y - 3.5)) / d);
    const corners = [[3.5, 3.5], [n - 3.5, 3.5], [3.5, n - 3.5]], seen = [tl, tr, bl];
    const maps = [];
    // the small mark near the fourth corner says how the picture is tilted
    if (v > 1) {
      const ux = [0, 1].map((k) => (tr[k] - tl[k]) / d), uy = [0, 1].map((k) => (bl[k] - tl[k]) / d);
      const mid = flat(n - 6.5, n - 6.5), size = Math.hypot(...ux), step = Math.max(1, size / 4);
      let top = 0, spots = [];
      for (const reach of [4, 9]) {
        const r = Math.min(reach, n / 4) * size;
        for (let oy = -r; oy <= r; oy += step) for (let ox = -r; ox <= r; ox += step) {
          const x = mid[0] + ox, y = mid[1] + oy;
          if (dark(x, y) !== 1) continue;
          let fit = 0;
          for (let i = -2; i <= 2; i++) for (let j = -2; j <= 2; j++) {
            const ring = Math.max(Math.abs(i), Math.abs(j));
            if (dark(x + ux[0] * i + uy[0] * j, y + ux[1] * i + uy[1] * j) === (ring === 1 ? 0 : 1)) fit++;
          }
          if (fit > top) { top = fit; spots = []; }
          if (fit === top) spots.push([x, y]);
        }
        if (top >= 24) break;
      }
      if (top >= 20) {
        // the spots of the best one: those next to the nearest to where it should be
        spots.sort((p, q) => Math.hypot(p[0] - mid[0], p[1] - mid[1]) - Math.hypot(q[0] - mid[0], q[1] - mid[1]));
        const near = spots.filter((p) => Math.hypot(p[0] - spots[0][0], p[1] - spots[0][1]) < size * 1.5);
        const at = [0, 1].map((k) => near.reduce((s, p) => s + p[k], 0) / near.length);
        maps.push(warp([...corners, [n - 6.5, n - 6.5]], [...seen, at]));
      }
    }
    maps.push(flat);
    for (const map of maps) {
      if (!map) continue;
      const got = qrReadGrid(dark, map, v, n);
      if (got && got.text !== null) return got;
      other = other || got;
    }
  }
  return other;
}

function qrReadGrid(dark, map, v, n) {
  const m = [];
  for (let r = 0; r < n; r++) {
    const row = [];
    for (let c = 0; c < n; c++) {
      let on = 0;
      for (const [dx, dy] of [[0, 0], [0.2, 0], [-0.2, 0], [0, 0.2], [0, -0.2]]) {
        const s = dark(...map(c + 0.5 + dx, r + 0.5 + dy));
        if (s < 0) return null;
        on += s;
      }
      row.push(on > 2 ? 1 : 0);
    }
    m.push(row);
  }
  // the dotted lines between the marks must be there
  let dots = 0;
  for (let i = 8; i < n - 8; i++) dots += (m[6][i] === (i % 2 ? 0 : 1)) + (m[i][6] === (i % 2 ? 0 : 1));
  const line = dots / (2 * (n - 16));
  if (line < 0.8) return null;
  // error correction level and mask, written twice
  let one = 0, two = 0;
  for (let i = 14; i >= 0; i--) {
    one = (one << 1) | (i < 6 ? m[i][8] : i < 8 ? m[i + 1][8] : m[n - 15 + i][8]);
    two = (two << 1) | (i < 8 ? m[8][n - 1 - i] : i < 9 ? m[8][7] : m[8][14 - i]);
  }
  let info = 0, off = 99;
  for (let x = 0; x < 32; x++) {
    let f = x << 10;
    for (let i = 14; i >= 10; i--) if ((f >> i) & 1) f ^= 0x537 << (i - 10);
    f = ((x << 10) | f) ^ 0x5412;
    for (const copy of [one, two]) {
      let bits = 0;
      for (let k = copy ^ f; k; k &= k - 1) bits++;
      if (bits < off) { off = bits; info = x; }
    }
  }
  if (off > 3) return null;
  if (info >> 3 || v > QR_BLOCKS.length) return line > 0.95 && off < 2 ? { text: null } : null;

  const al = QR_ALIGN[v - 1], mask = QR_MASKS[info & 7];
  const small = (r, c) => al.some((r0) => al.some((c0) => !((r0 === 6 && (c0 === 6 || c0 === n - 7)) || (c0 === 6 && r0 === n - 7)) && Math.abs(r - r0) < 3 && Math.abs(c - c0) < 3));
  const fixed = (r, c) => r === 6 || c === 6 || (r < 9 && (c < 9 || c >= n - 8)) || (r >= n - 8 && c < 9)
    || (v > 6 && ((r < 6 && c >= n - 11) || (c < 6 && r >= n - 11))) || small(r, c);
  const stream = [];
  let byte = 0, bits = 0;
  for (let right = n - 1, up = true; right > 0; right -= 2, up = !up) {
    if (right === 6) right = 5;
    for (let i = 0; i < n; i++) for (const c of [right, right - 1]) {
      const r = up ? n - 1 - i : i;
      if (fixed(r, c)) continue;
      byte = (byte << 1) | (m[r][c] ^ (mask(r, c) ? 1 : 0));
      if (++bits === 8) { stream.push(byte); byte = bits = 0; }
    }
  }
  const [nc, ...groups] = QR_BLOCKS[v - 1];
  const parts = groups.flatMap(([k, d]) => Array.from({ length: k }, () => ({ d, all: [] })));
  let at = 0;
  for (let i = 0; i < Math.max(...parts.map((p) => p.d)); i++) for (const p of parts) if (i < p.d) p.all.push(stream[at++]);
  for (let i = 0; i < nc; i++) for (const p of parts) p.all.push(stream[at++]);
  if (!parts.every((p) => rsFix(p.all, nc))) return null;
  const data = parts.flatMap((p) => p.all.slice(0, p.d));
  // the data: here always one run of bytes
  at = 0;
  const take = (k) => { let x = 0; while (k--) { x = (x << 1) | ((data[at >> 3] >> (7 - (at & 7))) & 1); at++; } return x; };
  if (take(4) !== 4) return { text: null };
  const len = take(v < 10 ? 8 : 16);
  if (len > data.length - 2) return { text: null };
  return { text: new TextDecoder().decode(Uint8Array.from({ length: len }, () => take(8))) };
}
`;
const QR_SCAN_SCRIPT = `(function() {
${QR_TABLES}
${QR_READ_SCRIPT}
// ---- the camera, and pictures ----
let qrNative; // the browser's own reader, where it has one
async function qrRead(canvas) {
  if (qrNative === undefined) {
    qrNative = null;
    try { if (window.BarcodeDetector && (await BarcodeDetector.getSupportedFormats()).includes("qr_code")) qrNative = new BarcodeDetector({ formats: ["qr_code"] }); } catch (e) {}
  }
  if (qrNative) {
    try { const found = (await qrNative.detect(canvas)).map((x) => x.rawValue); if (found.length) return found; } catch (e) { qrNative = null; }
  }
  const { data } = canvas.getContext("2d").getImageData(0, 0, canvas.width, canvas.height);
  const gray = new Uint8Array(canvas.width * canvas.height);
  for (let i = 0; i < gray.length; i++) gray[i] = (data[i * 4] * 77 + data[i * 4 + 1] * 150 + data[i * 4 + 2] * 29) >> 8;
  const one = qrDecode(gray, canvas.width, canvas.height);
  return one ? [one.text] : [];
}
// Part of a picture (x, y, w, h) on the canvas, no side longer than most.
function qrPut(canvas, from, x, y, w, h, most) {
  const k = Math.min(1, most / Math.max(w, h));
  canvas.width = Math.max(1, Math.round(w * k)); canvas.height = Math.max(1, Math.round(h * k));
  const c = canvas.getContext("2d", { willReadFrequently: true });
  c.fillStyle = "#fff"; c.fillRect(0, 0, canvas.width, canvas.height);
  c.drawImage(from, x, y, w, h, 0, 0, canvas.width, canvas.height);
}

// Shows the camera in video and calls found(list) with the text of each code
// seen (null: a code of another kind) until the function it returns is
// called, which turns the camera off. failed(why): "none" (this browser
// gives pages no camera), "denied", "missing" or "failed".
window.qrCamera = function(video, found, failed) {
  let off = false, stream = null, turn = 0;
  const canvas = document.createElement("canvas");
  const stop = () => { off = true; if (stream) stream.getTracks().forEach((k) => k.stop()); stream = null; video.srcObject = null; };
  const look = async () => {
    if (off) return;
    const w = video.videoWidth, h = video.videoHeight, side = Math.min(w, h);
    if (w && h && !document.hidden) {
      // the whole picture and its middle in turn: a small code needs the detail
      if (turn++ % 2) qrPut(canvas, video, (w - side) / 2, (h - side) / 2, side, side, 720); else qrPut(canvas, video, 0, 0, w, h, 720);
      const list = await qrRead(canvas).catch(() => []);
      if (off) return;
      if (list.length) found(list);
    }
    if (!off) setTimeout(look, 120);
  };
  (async () => {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) return failed("none");
    try {
      const s = await navigator.mediaDevices.getUserMedia({ audio: false, video: { facingMode: { ideal: "environment" }, width: { ideal: 1280 }, height: { ideal: 720 } } });
      if (off) return s.getTracks().forEach((k) => k.stop());
      stream = s;
      const track = s.getVideoTracks()[0];
      // seen as in a mirror, unless it is the camera at a phone's back
      video.style.transform = track.getSettings && track.getSettings().facingMode === "environment" ? "" : "scaleX(-1)";
      track.onended = () => { if (!off) { stop(); failed("failed"); } };
      video.srcObject = s;
      await video.play();
      look();
    } catch (e) {
      if (off) return;
      stop();
      failed(e && e.name === "NotAllowedError" ? "denied" : e && (e.name === "NotFoundError" || e.name === "OverconstrainedError") ? "missing" : "failed");
    }
  })();
  return stop;
};

// The codes in a picture somebody picked, as in found() above.
window.qrPicture = async function(file) {
  const img = new Image();
  const url = await new Promise((done, no) => { const r = new FileReader(); r.onload = () => done(r.result); r.onerror = no; r.readAsDataURL(file); });
  await new Promise((done, no) => { img.onload = done; img.onerror = no; img.src = url; });
  const canvas = document.createElement("canvas"), w = img.naturalWidth, h = img.naturalHeight;
  let kind = [];
  for (const most of [800, 1600, 480]) {
    qrPut(canvas, img, 0, 0, w, h, most);
    const list = await qrRead(canvas);
    if (list.some((x) => x !== null)) return list;
    if (list.length) kind = list;
  }
  return kind;
};
})();
`;

// ---- Its pages ----

const QR_SVG = '<svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="4" width="6" height="6" rx="1"/><rect x="14" y="4" width="6" height="6" rx="1"/><rect x="4" y="14" width="6" height="6" rx="1"/><path d="M14 14h2v2M20 14v2M14 20h2M20 20h-1"/></svg>';

const SCAN_SVG = '<svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3M4 12h16"/></svg>';

// In a page that waits: asks every two seconds how its request stands, for
// as long as it is looked at, and collects the sign-in once it is approved.
// `say(state, data)` paints it; `back` is where a request already collected goes.
// `soon`: it is approved already, so ask at once. The answer stops the wait.
const QR_WAIT_SCRIPT = `
  function qrWait(id, seconds, back, say, soon) {
    var over = false, ends = Date.now() + seconds * 1000, busyNow = false, timer = 0;
    async function ask(path) {
      var r = await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ id: id }) });
      return { ok: r.ok, code: r.status, d: await r.json() };
    }
    function end(state, d) { over = true; clearTimeout(timer); document.removeEventListener("visibilitychange", tick); say(state, d || {}); }
    async function tick() {
      clearTimeout(timer);
      if (over || busyNow) return;
      if (document.hidden) return;
      busyNow = true;
      try {
        var r = await ask("/login/qr/poll");
        if (over) return;
        if (r.ok) {
          if (r.d.expires_in !== undefined) ends = Date.now() + r.d.expires_in * 1000;
          if (r.d.status === "approved") {
            var f = await ask("/login/qr/finish");
            if (over) return;
            if (f.ok) { end("done"); location.replace(f.d.redirect || "/account"); return; }
            return end("error", f.d);
          }
          // collected before (this page came back, or another tab did it)
          if (r.d.status === "done") { end("done"); location.replace(back); return; }
          if (r.d.status !== "waiting" && r.d.status !== "scanned") return end(r.d.status);
          say(r.d.status, r.d);
        }
      } catch (e) {
      } finally { busyNow = false; }
      if (over) return;
      if (Date.now() > ends + 5000) return end("expired");
      timer = setTimeout(tick, 2000);
    }
    document.addEventListener("visibilitychange", tick);
    timer = setTimeout(tick, soon ? 0 : 1500);
    return function() { if (!over) { over = true; clearTimeout(timer); document.removeEventListener("visibilitychange", tick); } };
  }`;

// Country codes in the page as names, in the reader's language.
const QR_PLACE_SCRIPT = `
  function placeName(cc) {
    try { return new Intl.DisplayNames([document.documentElement.getAttribute("data-lang") === "en" ? "en" : "zh-CN"], { type: "region" }).of(cc) || cc; } catch (e) { return cc; }
  }`;

function renderQrPage({ env, row, state, user, codeName, csrfToken, away }) {
  const who = `<p class="sub">${t("你登录的是：", "You are signed in as ")}<b style="color:var(--strong);font-weight:500">${escapeHtml(user.email || user.username || user.id)}</b></p>`;
  if (state !== "waiting" && state !== "scanned") {
    const text = state === "approved" || state === "done"
      ? t("这个请求已经同意过了。", "This request was already approved.")
      : state === "refused" ? t("这个请求已经拒绝了。", "This request was refused.")
        : t("这个二维码已过期或已被用过。请在那台设备上换一张再扫。", "This code has expired or was used. Get a new one on the other device and scan again.");
    return renderShell("扫码登录 QR sign-in", `
<div class="login">
  <h1>${t("扫码登录", "QR sign-in")}</h1>
  <p class="sub">${text}</p>
  <a class="btn wide-btn" href="/account">${t("返回我的账户", "Back to my account")}</a>
</div>`);
  }
  const fixed = row.kind === "fixed", from = addressOf(env, row.ip);
  const line = (zh, en, html) => `<li>${t(zh, en)}<br><b style="font-weight:500;color:var(--strong);overflow-wrap:anywhere">${html}</b></li>`;
  const app = row.app_name ? `${escapeHtml(row.app_name)}${Number(row.once) === 1 ? " · " + t("仅授权本网站", "this site only") : ""}` : "fucloudflare";
  const body = `
<div class="login">
  <h1>${t("同意这台设备登录？", "Let this device sign in?")}</h1>
  ${who}
  <ul class="scopes">
    ${line("设备", "Device", escapeHtml(uaName(row.ua)))}
    ${line("位置", "Place", `${row.country ? `<span data-cc="${escapeHtml(row.country)}">${escapeHtml(row.country)}</span> · ` : ""}${from.node ? `fucf ${t("节点", "node")} ${escapeHtml(from.node)} · ` : ""}${from.ip ? `<span class="mono">${escapeHtml(from.ip)}</span>${from.kind === "private" ? t("（内网地址）", " (private network)") : ""}` : t("地址未知", "address not known")}`)}
    ${fixed ? line("用的授权码", "Your code", escapeHtml(codeName || "?")) : ""}
    ${!fixed || row.app_name ? line("登录到", "Signs in to", app) : ""}
    ${line("请求时间", "Asked", `<span data-ago="${Math.max(0, nowSec() - Number(row.created_at))}"></span>`)}
  </ul>
  ${from.kind === "node" ? `<p class="sub">${t(`这是 fucf 自己的节点：那台设备就是 ${from.node} 这台机器，或者正通过它上网。`, `This is one of fucf's own nodes: the device is the machine ${from.node} itself, or goes online through it.`)}</p>` : from.kind === "none" ? `<p class="sub">${t("没有拿到那台设备的地址，看不出它在哪里。请只凭眼前那台设备上的数字来判断。", "The address of that device is not known, so nothing here says where it is. Go only by the number on the device in front of you.")}</p>` : ""}
  ${away ? `<div class="alert">${t("那台设备和你现在的位置不在同一个国家或地区，请确认真的是你。", "That device is in another country than you are now. Make sure it is really yours.")}</div>` : ""}
  <div id="qr-msg" class="alert hidden" role="alert"></div>
  <form id="qr-yes">
    <label for="qr-number">${t("输入那台设备上显示的数字", "Type the number that device shows")}</label>
    <input id="qr-number" inputmode="numeric" autocomplete="off" pattern="[0-9]{2}" maxlength="2" required style="text-align:center;font:500 24px/1 var(--mono);height:52px;letter-spacing:.2em">
    <p class="sub" style="margin:8px 0 14px">${t("只有你正拿着或看着那台设备时才同意。别人发来的二维码、让你输入的数字，都不要同意。", "Agree only if that device is in front of you. Never agree to a code somebody sent you, or type a number somebody tells you.")}</p>
    <div class="actions">
      <button type="button" id="qr-no">${t("拒绝", "Refuse")}</button>
      <button type="submit" class="pri" id="qr-ok"${fixed ? "" : " disabled"}>${t("同意登录", "Let it sign in")}</button>
    </div>
  </form>
  <div id="qr-end" class="hidden"><p class="sub" id="qr-end-text"></p><a class="btn wide-btn" href="/account">${t("返回我的账户", "Back to my account")}</a></div>
</div>
<script>
// (once the shell's script, below, has set the language)
document.addEventListener("DOMContentLoaded", function() {
  var id = ${scriptJson(row.id)}, csrfToken = ${scriptJson(csrfToken)}, fixed = ${fixed ? "true" : "false"};
  var $ = function(x) { return document.getElementById(x); };
  ${ERROR_SCRIPT}
  ${QR_PLACE_SCRIPT}
  document.querySelectorAll("[data-cc]").forEach(function(e) { e.textContent = placeName(e.getAttribute("data-cc")); });
  document.querySelectorAll("[data-ago]").forEach(function(e) { var s = +e.getAttribute("data-ago"); e.textContent = s < 60 ? L(s + " 秒前", s + " seconds ago") : L(Math.floor(s / 60) + " 分钟前", Math.floor(s / 60) + " min ago"); });
  function say(text) { $("qr-msg").textContent = text; $("qr-msg").classList.remove("hidden"); }
  function end(text) { $("qr-yes").classList.add("hidden"); $("qr-msg").classList.add("hidden"); $("qr-end-text").textContent = text; $("qr-end").classList.remove("hidden"); }
  async function post(path, data) {
    try {
      var r = await fetch(path, { method: "POST", headers: { "content-type": "application/json", "x-csrf-token": csrfToken }, body: JSON.stringify(Object.assign({ id: id }, data)) });
      var d = {}; try { d = await r.json(); } catch (e) {}
      return { ok: r.ok, d: d };
    } catch (e) { return { ok: false, d: {} }; }
  }
  var last = ["qr_gone", "qr_too_many_tries"];
  function failed(r) { var text = E(r.d.error, "没有成功，请再试一次", "That did not work, try again"); if (last.indexOf(r.d.error) >= 0) end(text); else say(text); }
  var claimed = fixed;
  async function claim() { var r = await post("/qr/claim"); claimed = r.ok; return r; }
  if (!fixed) claim().then(function(r) { $("qr-ok").disabled = false; if (!r.ok) failed(r); });
  $("qr-yes").onsubmit = async function(e) {
    e.preventDefault();
    $("qr-ok").disabled = true;
    var r = claimed ? { ok: true } : await claim();
    if (r.ok) r = await post("/qr/approve", { number: $("qr-number").value });
    if (r.ok) return end(L("好了，那台设备会自己登录进去。以后可以在账户页的登录会话里撤销它。", "Done. That device signs in by itself. You can revoke it under Sessions on your account page."));
    $("qr-ok").disabled = false; $("qr-number").value = ""; $("qr-number").focus();
    failed(r);
  };
  $("qr-no").onclick = async function() {
    var r = await post("/qr/refuse");
    if (!r.ok) return failed(r);
    end(fixed ? L("已拒绝。如果不是你的设备，这张授权码可能被别人看到了，可以在账户页换新或停用。", "Refused. If it was not your device, somebody else may have seen this code: renew or revoke it on your account page.") : L("已拒绝，那台设备没有登录。", "Refused. That device was not signed in."));
  };
});
</script>`;
  return renderShell("扫码登录 QR sign-in", body);
}

// GET /qr/k: a new device opened somebody's fixed code.
function renderQrAskPage({ user }) {
  const body = `
<div class="login">
  <h1>${t("用授权码登录", "Sign in with this code")}</h1>
  <div id="k-ask">
    <p class="sub" id="k-asks">${t("按下面的按钮后，码的主人会在已登录的设备上看到这次请求，同意后这台设备就登录码主人的账户。", "Press the button and the code's owner sees the request on a device that is signed in. Once they agree, this device is signed in to their account.")}</p>
    <p class="sub hidden" id="k-auto"></p>
    ${user ? `<p class="sub">${t("这台设备现在登录的是", "This device is signed in as")} <b style="color:var(--strong);font-weight:500">${escapeHtml(user.email || user.username || user.id)}</b>${t("，登录后会换成码主人的账户。", "; it changes to the owner's account after this.")}</p>` : ""}
    <div id="k-err" class="alert hidden" role="alert"></div>
    <button type="button" id="k-go" class="pri wide-btn"><span id="k-label">${t("请求登录", "Ask to sign in")}</span></button>
  </div>
  <div id="k-wait" class="hidden" aria-live="polite">
    <p class="qr-number" id="k-number"></p>
    <p class="sub" id="k-how">${t("在已登录的设备上打开账户页", "On a device that is signed in, open the account page")} <span class="mono" id="k-where"></span>${t("，点开顶部的登录请求，输入上面的数字。这个页面不用关。", ", open the request at the top and type the number above. Keep this page open.")}</p>
    <p class="sub" id="k-who"></p>
  </div>
</div>
<script>
// (once the shell's script, below, has set the language)
document.addEventListener("DOMContentLoaded", function() {
  var $ = function(x) { return document.getElementById(x); };
  ${ERROR_SCRIPT}
  ${CHECK_SCRIPT}
  ${QR_WAIT_SCRIPT}
  $("k-where").textContent = location.host + "/account";
  // "#<id>.<secret>" of the code; "#w.<id>" once asked ("#a.<id>": and let in), so that a reload goes on
  var code = location.hash.slice(1), asked = /^[wa][.]/.test(code);
  function err(text) { $("k-err").textContent = text; $("k-err").classList.remove("hidden"); $("k-ask").classList.remove("hidden"); $("k-wait").classList.add("hidden"); $("k-go").disabled = false; }
  function wait(id, seconds, auto) {
    $("k-ask").classList.add("hidden"); $("k-wait").classList.remove("hidden");
    $("k-number").classList.toggle("hidden", !!auto); $("k-how").classList.toggle("hidden", !!auto);
    qrWait(id, seconds, "/account", function(state, d) {
      if (state === "scanned") { $("k-number").textContent = d.number; return; }
      if (state === "done") return;
      $("k-go").classList.toggle("hidden", asked);
      err(state === "refused" ? L("对方没有同意这次登录。", "The owner did not agree.") : state === "expired" ? L("等太久了，这次请求已过期。请重新扫一次码。", "This took too long and the request expired. Scan the code again.") : E(d.error, "登录没有成功，请再试一次。", "The sign-in did not work. Try again."));
    }, auto);
  }
  $("k-go").onclick = async function() {
    this.disabled = true; $("k-err").classList.add("hidden");
    var r, d = {};
    try { r = await checked("/qr/k/ask", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code: code, direct: direct }) }); d = CHECK(r) ? { error: "human_check_failed" } : await r.json(); } catch (e) {}
    if (d.error === "qr_signs_in") tell(d);
    if (!r || !r.ok) return err(E(d.error, "没有成功，请再试一次", "That did not work, try again"));
    history.replaceState(null, "", (d.auto ? "/qr/k#a." : "/qr/k#w.") + d.id);
    $("k-number").textContent = d.number || "";
    $("k-who").textContent = d.auto ? L("正在登录 " + d.account + " 的账户…", "Signing in to the account of " + d.account + "…")
      : L("同意后登录的是 " + d.account + " 的账户。", "Once agreed, this device is signed in to the account of " + d.account + ".");
    wait(d.id, d.expires_in, d.auto);
  };
  // whose code it is, and whether its owner is asked: said before anything is pressed
  if (code && !asked) fetch("/qr/k/look", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code: code }) }).then(function(r) { return r.ok ? r.json() : null; }).then(function(d) {
    if (d) tell(d);
  }).catch(function() {});
  var direct = false; // said that pressing signs in at once
  function tell(d) {
    $("k-auto").classList.remove("hidden");
    if (!d.auto) { $("k-auto").textContent = L("码的主人是 " + d.account + "。", "The code's owner is " + d.account + "."); return; }
    direct = true;
    $("k-asks").classList.add("hidden");
    $("k-auto").textContent = L("这张码不用主人确认，按下面的按钮就会登录 " + d.account + " 的账户。", "This code needs no yes from its owner: the button signs this device in to the account of " + d.account + ".");
    $("k-label").textContent = L("登录", "Sign in");
  }
  if (asked) wait(code.slice(2), ${QR_FIXED_TTL}, code[0] === "a");
  else if (!code) { $("k-go").classList.add("hidden"); err(L("这个地址不完整，请重新扫码。", "This address is incomplete. Scan the code again.")); }
  // another code opened in the same tab
  window.addEventListener("hashchange", function() { if (!/^#[wa][.]/.test(location.hash)) location.reload(); });
});
</script>`;
  return renderShell("用授权码登录 Sign in with a code", body);
}

// On the pages of a signed-in user who has fixed codes: the requests that
// wait for them, at the top, looked for while the page is open (less often
// in the background, where the tab's title says so). `on`: from the start;
// else once the page calls window.qrWatch, having made the first code.
function renderQrWaiting(waiting, on) {
  return `
<div id="qr-waiting" class="hidden" role="status"></div>
<script>
document.addEventListener("DOMContentLoaded", function() {
  var box = document.getElementById("qr-waiting"), title = document.title, timer = 0, on = ${on ? "true" : "false"};
  ${QR_PLACE_SCRIPT}
  function paint(list) {
    box.textContent = "";
    box.classList.toggle("hidden", !list.length);
    document.title = (list.length ? "(" + list.length + ") " : "") + title;
    list.forEach(function(w) {
      var card = document.createElement("div"); card.className = "alert qr-ask";
      var text = document.createElement("div"), b = document.createElement("b"), s = document.createElement("small"), a = document.createElement("a");
      b.textContent = L("有新设备想登录你的账户", "A new device wants to sign in to your account");
      s.textContent = [w.from, w.country ? placeName(w.country) : "", w.place ? L(w.place[0], w.place[1]) : w.ip, L("授权码：", "code: ") + w.code].filter(Boolean).join(" · ");
      a.className = "btn pri sm"; a.href = "/qr/" + encodeURIComponent(w.id); a.textContent = L("去处理", "Answer");
      text.append(b, s); card.append(text, a); box.append(card);
    });
  }
  async function look() {
    clearTimeout(timer);
    var stop = false;
    try {
      var r = await fetch("/account/qr/waiting", { headers: { accept: "application/json" } });
      if (r.status === 401) stop = true;
      if (r.ok) paint((await r.json()).waiting || []);
    } catch (e) {}
    if (!stop) timer = setTimeout(look, document.hidden ? 20000 : 4000);
  }
  document.addEventListener("visibilitychange", function() { if (on && !document.hidden) look(); });
  window.qrWatch = function() { if (!on) { on = true; look(); } };
  paint(${scriptJson(waiting)});
  if (on) timer = setTimeout(look, 4000);
});
</script>`;
}

function renderQrCodesCard(env, codes, sessions = [], uses = []) {
  const rows = codes.map((c) => {
    const live = qrCodeLive(c);
    const used = Number(c.uses) || 0, max = Number(c.max_uses) || 0;
    const open = sessions.filter((s) => s.code && s.code.id === c.id);
    // opened before sessions said which code: only its name is known
    const old = sessions.filter((s) => !s.code && s.via === "code:" + c.name);
    const data = { id: c.id, name: c.name, open: open.length, old: old.length, me: open.some((s) => s.current) };
    const log = uses.filter((u) => u.code_id === c.id).slice(0, 10).map((u) => `<li>${fmtDateTime(u.created_at)} · ${escapeHtml(uaName(u.ua))} · ${addressHtml(env, u.ip)}${u.country ? ` · <span data-cc="${escapeHtml(u.country)}">${escapeHtml(u.country)}</span>` : ""}${u.app_name ? ` · ${escapeHtml(u.app_name)}` : ""}${Number(u.once) === 1 ? ` · ${t("仅授权本网站", "this site only")}` : ""}${Number(u.auto) === 1 ? ` · ${t("免确认", "no yes asked")}` : ""}</li>`).join("");
    return `
    <div class="row" style="align-items:flex-start">
      <div style="min-width:0"><b>${escapeHtml(c.name)} ${live ? "" : `<span class="tag">${t("已失效", "No longer valid")}</span>`}${c.auto ? ` <span class="tag pri">${t("免确认", "No yes needed")}</span>` : ""}</b>
        <small>${t("创建于", "made")} ${fmtDate(c.created_at)} · ${Number(c.expires_at) ? t("到期", "until") + " " + fmtDate(c.expires_at) : t("长期有效", "no end date")} · ${max ? t(`已用 ${used}/${max} 次`, `${used} of ${max} uses`) : t(`用过 ${used} 次`, `${used} uses`)}</small>
        ${c.last_used_at ? `<small>${t("上次登录", "last sign-in")} ${fmtDate(c.last_used_at)} · ${escapeHtml(uaName(c.last_ua))} · ${addressHtml(env, c.last_ip)}</small>` : ""}
        <small>${open.length ? t(`现在有 ${open.length} 个会话是用它登录的`, `${open.length} open session${open.length === 1 ? "" : "s"} signed in with it`) : t("现在没有用它登录的会话", "no open session signed in with it")}</small>
        ${log ? `<details class="uses"><summary>${t("最近的登录", "Latest sign-ins")}</summary><ul>${log}</ul></details>` : ""}
        <label class="check"><input type="checkbox" data-qr="auto" data-code="${escapeHtml(JSON.stringify(data))}" autocomplete="off"${c.auto ? " checked" : ""}><span>${t("免确认，扫了直接登录", "Sign in at once, without my yes")}</span></label></div>
      <div style="display:flex;gap:6px;flex:none"><button type="button" class="sm" data-qr="renew" data-code="${escapeHtml(JSON.stringify(data))}">${t("换新", "Renew")}</button>
        <button type="button" class="outbad sm" data-qr="revoke" data-code="${escapeHtml(JSON.stringify(data))}">${t("停用", "Revoke")}</button></div>
    </div>`;
  }).join("") || `<p class="empty">${t("还没有授权码。", "No codes yet.")}</p>`;
  const dayText = { 0: ["长期有效", "No end date"], 1: ["1 天", "1 day"], 7: ["7 天", "7 days"], 30: ["30 天", "30 days"], 90: ["90 天", "90 days"], 365: ["1 年", "1 year"] };
  // an <option> holds only text, so each language has a list of its own
  const select = (id, values, text) => ["zh", "en"].map((l, i) => `<select id="${id}-${l}" data-l="${l}">${values.map((v) => `<option value="${v}">${text(v)[i]}</option>`).join("")}</select>`).join("");
  return `
<div class="card">
  <div class="hd"><div><h2>${t("授权二维码", "Sign-in codes")}</h2><small style="color:var(--sub)">${t("一张固定的二维码，可以保存或打印。新设备用相机扫它，就能请求登录你的账户。平时每次都要你在已登录的设备上输入数字同意，打开免确认的那张会直接登录。", "A fixed QR code to save or print. A new device scans it to ask to sign in to your account; each time you agree on a device that is signed in, by typing a number. One set to need no yes signs in at once.")}</small></div>
    <button type="button" id="qr-new" class="pri sm">${t("新建授权码", "New code")}</button></div>
  <div class="bd">
    <div id="qrc-msg" class="alert hidden" style="margin-top:12px" role="alert"></div>
    <form id="qr-form" class="hidden" style="padding:4px 0 16px">
      <label for="qr-name">${t("名称", "Name")}</label><input id="qr-name" maxlength="40" required>
      <label>${t("有效期", "Valid for")}</label>${select("qr-days", QR_CODE_DAYS, (v) => dayText[v])}
      <label>${t("最多登录几次", "Sign-ins at most")}</label>${select("qr-uses", QR_CODE_USES, (v) => (v ? [`${v} 次`, `${v}`] : ["不限", "No limit"]))}
      <label class="check"><input type="checkbox" id="qr-auto" autocomplete="off"><span>${t("免确认，扫了直接登录", "Sign in at once, without my yes")}</span></label>
      <p class="sub warn hidden" id="qr-auto-warn" style="margin:6px 0 0">${t(AUTO_WARN[0], AUTO_WARN[1])}</p>
      <div style="display:flex;gap:8px;margin-top:14px"><button type="submit" class="pri">${t("生成", "Make it")}</button><button type="button" id="qr-cancel">${t("取消", "Cancel")}</button></div>
    </form>
    <div id="qr-made" class="hidden" style="padding:12px 0 16px;text-align:center">
      <b id="qr-made-name" style="font-weight:500;color:var(--strong)"></b>
      <div class="qr-tile" id="qr-made-code"></div>
      <p class="sub" style="margin:0 0 12px">${t("现在就保存，关掉后不会再显示，只能换一张新的。", "Save it now: it is not shown again, only renewed.")}</p>
      <p class="sub warn hidden" id="qr-made-warn" style="margin:0 0 12px">${t(AUTO_WARN[0], AUTO_WARN[1])}</p>
      <div style="display:flex;gap:8px;justify-content:center"><button type="button" class="pri" id="qr-save">${t("保存图片", "Save the picture")}</button><button type="button" id="qr-done">${t("好了", "Done")}</button></div>
    </div>
    ${rows}
  </div>
</div>
<dialog id="qr-dlg"><form method="dialog"><h2 id="qr-dlg-title"></h2><div id="qr-dlg-text"></div>
  <label class="check hidden" id="qr-dlg-also"><input type="checkbox" id="qr-dlg-tick" autocomplete="off"><span id="qr-dlg-also-text"></span></label>
  <div id="qr-dlg-note"></div>
  <div class="actions"><button type="submit" value="">${t("取消", "Cancel")}</button><button type="submit" value="yes" id="qr-dlg-yes"></button></div></form></dialog>`;
}

// Said wherever a code is, or becomes, one that needs no yes.
const AUTO_WARN = ["拿到这张图的人，不管是谁，都能直接登录你的账户，和知道密码的效果一样。不要发给别人，也不要贴在别人看得到的地方。", "Anyone who has this picture can sign in to your account right away, just as with your password. Do not send it to anybody or leave it where others can see it."];

// The card's script (it shares csrfToken, E and L with the account page).
const QR_CODES_SCRIPT = `
  (function() {
    ${QR_DRAW_SCRIPT}
    ${QR_PLACE_SCRIPT}
    document.querySelectorAll(".uses [data-cc]").forEach(function(e) { e.textContent = placeName(e.getAttribute("data-cc")); });
    document.querySelectorAll("time[data-at]").forEach(function(e) { e.textContent = new Date(e.getAttribute("data-at") * 1000).toLocaleString(document.documentElement.getAttribute("data-lang") === "en" ? "en" : "zh-CN", { dateStyle: "medium", timeStyle: "short" }); });
    var $ = function(id) { return document.getElementById(id); };
    function say(text) { $("qrc-msg").textContent = text; $("qrc-msg").classList.toggle("hidden", !text); }
    function val(id) { return $(id + "-" + (document.documentElement.getAttribute("data-lang") === "en" ? "en" : "zh")).value; }
    async function post(path, data) {
      try {
        var r = await fetch(path, { method: "POST", headers: { "content-type": "application/json", "x-csrf-token": csrfToken }, body: JSON.stringify(data) });
        var d = {}; try { d = await r.json(); } catch (e) {}
        return { ok: r.ok, d: d };
      } catch (e) { return { ok: false, d: {} }; }
    }
    var made = null;
    function show(d) {
      made = d; say(d.wanted && !d.auto ? L("免确认没有打开，可以稍后在下面那张码上打开。", "It still asks for your yes. Turn that off on the code below in a moment.") : "");
      $("qr-made-warn").classList.toggle("hidden", !d.auto);
      $("qr-form").classList.add("hidden"); $("qr-new").classList.add("hidden");
      $("qr-made-name").textContent = d.name; $("qr-made-code").innerHTML = made.svg = qrSvg(d.address);
      $("qr-made").classList.remove("hidden"); $("qr-made").scrollIntoView({ block: "center" });
      window.qrWatch();
    }
    $("qr-new").onclick = function() { $("qr-form").classList.remove("hidden"); $("qr-name").focus(); };
    $("qr-auto").onchange = function() { $("qr-auto-warn").classList.toggle("hidden", !this.checked); };
    // asks in the page: null when called off, else whether the box was ticked
    function sure(title, texts, yes, also, notes, plain) {
      var dlg = $("qr-dlg"), fill = function(id, list) { $(id).textContent = ""; list.filter(Boolean).forEach(function(x) { var p = document.createElement("p"); p.textContent = x; $(id).append(p); }); };
      $("qr-dlg-title").textContent = title; fill("qr-dlg-text", texts);
      $("qr-dlg-yes").textContent = yes; $("qr-dlg-yes").className = "danger";
      $("qr-dlg-tick").checked = false; $("qr-dlg-also").classList.toggle("hidden", !also); $("qr-dlg-also-text").textContent = also || "";
      fill("qr-dlg-note", plain || []);
      $("qr-dlg-tick").onchange = function() { fill("qr-dlg-note", this.checked ? notes : plain); };
      dlg.returnValue = "";
      dlg.showModal();
      return new Promise(function(done) { dlg.onclose = function() { done(dlg.returnValue === "yes" ? { also: $("qr-dlg-tick").checked } : null); }; });
    }
    $("qr-cancel").onclick = function() { $("qr-form").classList.add("hidden"); };
    $("qr-done").onclick = function() { location.reload(); };
    $("qr-form").onsubmit = async function(e) {
      e.preventDefault();
      var b = this.querySelector("button[type=submit]"); b.disabled = true;
      var r = await post("/account/qr/create", { name: $("qr-name").value, days: +val("qr-days"), uses: +val("qr-uses"), auto: $("qr-auto").checked });
      b.disabled = false;
      if (r.ok) show(Object.assign({ wanted: $("qr-auto").checked }, r.d)); else say(E(r.d.error, "没有成功，请再试一次", "That did not work, try again"));
    };
    $("qr-save").onclick = function() {
      var img = new Image();
      img.onload = function() {
        var c = document.createElement("canvas"); c.width = c.height = Math.max(640, img.width);
        var x = c.getContext("2d"); x.imageSmoothingEnabled = false; x.drawImage(img, 0, 0, c.width, c.height);
        var a = document.createElement("a"); a.href = c.toDataURL("image/png"); a.download = "fucloudflare-" + made.name.replace(/[\\\\/:*?"<>|]+/g, "_") + ".png"; a.click();
      };
      img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(made.svg);
    };
    document.addEventListener("click", async function(e) {
      var b = e.target.closest && e.target.closest("[data-qr]");
      if (!b) return;
      var act = b.getAttribute("data-qr"), c = JSON.parse(b.getAttribute("data-code")), also = null, body = { id: c.id };
      if (act === "auto") {
        body.on = b.checked;
        b.checked = false; // on only once that is confirmed
        if (body.on && !(await sure(L("打开免确认？", "Sign in without your yes?"), [L(${scriptJson(AUTO_WARN[0])}, ${scriptJson(AUTO_WARN[1])}), L("已经保存或打印过的「" + c.name + "」也会变成这样。随时可以关掉或停用。", "This goes for every copy of \u201c" + c.name + "\u201d already saved or printed. You can turn it off or revoke it any time.")], L("打开", "Turn it on")))) return;
        b.checked = body.on;
      } else {
        also = await sure(act === "renew" ? L("给「" + c.name + "」换一张新的？", "A new picture for \u201c" + c.name + "\u201d?") : L("停用「" + c.name + "」？", "Revoke \u201c" + c.name + "\u201d?"),
          [act === "renew" ? L("旧的二维码马上失效。", "The old picture stops working at once.") : L("这张二维码马上失效，之后不能再用它登录。", "This code stops working at once.")],
          act === "renew" ? L("换新", "Renew") : L("停用", "Revoke"),
          L("同时退出用它登录的会话", "Also end the sessions signed in with it") + (c.open ? L("（现在 " + c.open + " 个）", " (" + c.open + " now)") : ""),
          [c.me ? L("你现在这个会话也是用它登录的，会一起退出，之后要重新登录。", "The session you are using is one of them: you will have to sign in again.") : "",
            L("用它授权给应用的令牌也会失效。应用里已经登录好的（比如管理面板、邮箱）不受影响，要到应用里退出。", "Tokens apps got through it end too. What an app keeps signed in by itself (the dashboard, the mail) stays: sign out there."),
            c.old ? L("另外有 " + c.old + " 个更早的会话只记了授权码的名字，分不清是不是这张，这次不会退出，可以在下面的登录会话里撤销。", c.old + " older session(s) noted only the code's name, so whether they are of this one is not known. They stay; revoke them under Sessions below.") : "",
            L("如果担心图被别人拿到过，再看看上面有没有你不认识的通行密钥、授权码和已连接的账户，这些不会跟着撤销。", "If somebody else may have had the picture, look for passkeys, codes and connected accounts you do not know: those are not undone.")],
          [L("不勾的话，已经登录的设备不受影响。", "Left unticked, devices already signed in stay so.")]);
        if (!also) return;
        if (also.also) act += "-all";
      }
      b.disabled = true;
      var r = await post("/account/qr/" + act, body);
      b.disabled = false;
      if (!r.ok) { if (act === "auto") b.checked = !b.checked; return say(E(r.d.error, "没有成功，请再试一次", "That did not work, try again")); }
      if (r.d.address) show(r.d); else location.reload();
    });
  })();
`;

// <admin-pages>
//
// Each tab is a page with an address of its own, and so is each user, app and
// provider; what a list is narrowed to and sorted by stands in the address
// too, so reload, back and a passed-on link show the same. The database does
// the narrowing: a page holds the rows it shows and no others. Nothing that
// is a secret (a hash, a session's id, an Authorization value) is written
// into a page. Every change still goes through POST /admin/api.

const ICON = (d) => `<svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
const ADMIN_TABS = [
  ["users", "/admin/users", "用户", "Users", ICON('<circle cx="12" cy="8.5" r="3.5"/><path d="M5 19.5c.8-3.4 3.6-5 7-5s6.2 1.6 7 5"/>')],
  ["apps", "/admin/apps", "应用", "Apps", ICON('<rect x="4" y="5" width="16" height="14" rx="2.5"/><path d="M4 9.5h16"/>')],
  ["providers", "/admin/providers", "第三方登录", "Sign-in providers", ICON('<path d="M10 7H7.5a5 5 0 0 0 0 10H10M14 7h2.5a5 5 0 0 1 0 10H14M8.5 12h7"/>')],
  ["qr-codes", "/admin/qr-codes", "授权二维码", "Sign-in codes", ICON('<rect x="4" y="4" width="6" height="6" rx="1"/><rect x="14" y="4" width="6" height="6" rx="1"/><rect x="4" y="14" width="6" height="6" rx="1"/><path d="M14 14h2v2M20 14v2M14 20h2M20 20h-1"/>')],
  ["registration", "/admin/registration", "注册", "Registration", ICON('<circle cx="10" cy="8.5" r="3.5"/><path d="M3.5 19.5c.7-3.4 3.3-5 6.5-5 1.3 0 2.5.3 3.5.8M18 14v6M15 17h6"/>')],
];
const ADMIN_PER = [10, 25, 50, 100];
const ADMIN_PER_DEFAULT = 25;

const ADMIN_CSS = `
main.admin{width:min(78rem,100%);display:grid;grid-template-columns:188px minmax(0,1fr);gap:0 32px;align-items:start;padding:32px 24px 64px}
.side{position:sticky;top:24px}
.side nav{display:grid;gap:2px}
.side a{display:flex;align-items:center;gap:10px;height:36px;padding:0 12px;border-radius:9px;color:var(--sub);font-weight:500;white-space:nowrap}
.side a:hover{background:var(--hover);color:var(--strong);text-decoration:none}
.side a[aria-current]{background:var(--tint);color:var(--strong)}
.side a[aria-current] svg{color:var(--clay-hover)}
.side svg{flex:none}
.side a:focus-visible,.tw a:focus-visible,.crumb:focus-visible,.pages a:focus-visible,select:focus-visible{outline:2px solid var(--clay-dark);outline-offset:2px}
.pane{min-width:0}
.pane>.head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px 16px;flex-wrap:wrap;margin-bottom:18px}
.pane>.head>:first-child,.pane>.head .who>div{min-width:0}
.pane>.head h1{overflow-wrap:anywhere;margin:0}
.pane>.head .sub{margin:4px 0 0}
.crumb{display:inline-block;margin-bottom:8px;font-size:13px}
.acts{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.filters{display:flex;flex-wrap:wrap;gap:8px;padding:14px 20px;border-bottom:1px solid var(--hairline)}
.filters .find{display:flex;gap:8px;flex:1 1 100%;min-width:0}
.filters input{flex:1;min-width:0;height:36px}
.filters select{width:auto;max-width:100%;height:36px;font-size:13.5px}
.filters select.set{border-color:var(--clay-dark);color:var(--strong)}
.filters .clear{align-self:center;font-size:13px;padding:0 4px}
.tw{container-type:inline-size}
.tw table{width:100%;border-collapse:collapse;font-size:13.5px}
.tw th{padding:10px 12px;text-align:left;font-weight:500;font-size:12.5px;color:var(--sub);border-bottom:1px solid var(--hairline);white-space:nowrap}
.tw th a{color:inherit}.tw th a:hover{color:var(--strong);text-decoration:none}
.tw th[aria-sort] a{color:var(--strong)}
.tw td{padding:11px 12px;border-bottom:1px solid var(--hairline);vertical-align:middle}
.tw tr>:first-child{padding-left:20px}.tw tr>:last-child{padding-right:20px}
.tw tbody tr[data-href]{cursor:pointer}
.tw tbody tr[data-href]:hover td{background:var(--hover)}
.tw td small{display:block;color:var(--sub);font-size:12.5px;overflow-wrap:anywhere}
.tw td .who{gap:10px;min-width:0}.tw td .who>span:last-child{min-width:0;overflow-wrap:anywhere}
.tw .avatar{width:32px;height:32px;font-size:14px}
.tw td a.name{color:var(--strong);font-weight:500}
.tags{display:flex;flex-wrap:wrap;gap:4px}.tags .tag{white-space:normal;overflow-wrap:anywhere}
.nil{color:var(--placeholder)}
.nw{white-space:nowrap}
.pages{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px 16px;padding:12px 20px;font-size:13px;color:var(--sub)}
.pages .per{display:flex;align-items:center;gap:8px;margin:0;font-weight:400;color:var(--sub)}
.pages .per select{width:auto;height:32px;font-size:13px}
.pages .nums{display:flex;flex-wrap:wrap;gap:4px}
.pages .nums>*{display:grid;place-items:center;min-width:32px;height:32px;padding:0 8px;border-radius:8px;color:var(--fg)}
.pages .nums a:hover{background:var(--hover);text-decoration:none}
.pages .nums [aria-current]{background:var(--tint);color:var(--strong);font-weight:500}
.pages .nums .off{color:var(--placeholder)}
.kv{display:grid;grid-template-columns:minmax(7rem,auto) minmax(0,1fr);gap:10px 20px;margin:0;padding:14px 0;font-size:13.5px}
.kv{align-items:baseline}.kv .sm{height:28px;padding:0 10px;font-size:12.5px}.kv dt{color:var(--sub)}.kv dd{margin:0;overflow-wrap:anywhere}
.card .hd small,.card .note{display:block;color:var(--sub);font-size:12.5px}
.card form.f{padding:4px 0 18px}
.card form.f h3,.card h3{margin:20px 0 2px;font-size:13.5px;font-weight:500;color:var(--strong)}
.card form.f .acts{margin-top:18px}
.card form.f .alert{margin:16px 0 0}
.card form.f .acts.line{flex-wrap:nowrap;margin:0}.line input{min-width:0;height:36px}
.row>:first-child{min-width:0}.row .acts{justify-content:flex-end;flex:none;max-width:100%}
textarea{width:100%;padding:9px 12px;border:1px solid var(--line);border-radius:.6rem;background:var(--control);color:var(--fg);font:13px/1.5 var(--mono)}
textarea:focus{outline:1px solid var(--clay-dark);outline-offset:2px;border-color:var(--clay-dark)}
.dim{opacity:.5}
.secret{display:flex;gap:8px;align-items:flex-start;margin:4px 0 12px}
.secret code{flex:1;min-width:0;padding:8px 10px;border:1px solid var(--line);border-radius:.6rem;background:var(--control);font:13px/1.5 var(--mono);word-break:break-all;-webkit-user-select:all;user-select:all}
.hint{color:var(--warn,#b7791f)!important}
.seg{width:200px;margin:0;flex:none}
@container (max-width:820px){
  .tw thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);visibility:hidden}
  .tw table,.tw tbody,.tw tr,.tw td{display:block}
  .tw tr{padding:12px 20px;border-bottom:1px solid var(--hairline)}
  .tw tbody tr[data-href]:hover{background:var(--hover)}
  .tw td,.tw tr>:first-child,.tw tr>:last-child{display:grid;grid-template-columns:7.5rem minmax(0,1fr);gap:12px;align-items:baseline;padding:3px 0;border:0}
  .tw td::before{content:attr(data-hz);color:var(--sub);font-size:12.5px}
  html[data-lang=en] .tw td::before{content:attr(data-he)}
  .tw tr>:first-child{display:block;padding-bottom:6px}.tw tr>:first-child::before{content:none}
}
@media (max-width:1000px){main.admin{grid-template-columns:172px minmax(0,1fr);gap:0 20px;padding:24px 16px 56px}.side svg{display:none}}
@media (max-width:640px),(max-width:820px) and (orientation:portrait){
  main.admin{display:block;padding:0 16px 56px}
  .side{position:static;margin:0 -16px 20px;border-bottom:1px solid var(--hairline)}
  .side nav{display:flex;gap:0;padding:0 8px;overflow-x:auto;scrollbar-width:none}
  .side nav::-webkit-scrollbar{display:none}
  .side a{flex:none;height:46px;padding:0 12px;border-radius:0;box-shadow:inset 0 -2px transparent}
  .side a:hover,.side a[aria-current]{background:none}
  .side a[aria-current]{box-shadow:inset 0 -2px var(--clay)}
  .side a:focus-visible{outline-offset:-3px}
  .filters select{flex:1 1 calc(50% - 4px);min-width:0}
  .filters input,.filters select,.pages .per select,.pane input,.pane textarea{font-size:16px}
}
@media (min-width:1110px){.filters .narrow{display:none}}
@media (max-width:520px){.filters,.pages{padding-left:16px;padding-right:16px}.card>.hd,.card>.bd{padding-left:16px;padding-right:16px}.card>.hd{flex-wrap:wrap}.tw tr{padding-left:16px;padding-right:16px}
  .pane .row{flex-wrap:wrap}.kv{grid-template-columns:1fr;gap:2px}.kv dd{margin-bottom:10px}}
`;

// Text for a place that takes no markup (an option, a placeholder, a label):
// Chinese in the page, put into the reader's language by the page's script.
const both = (zh, en) => `data-zh="${escapeHtml(zh)}" data-en="${escapeHtml(en)}"`;
const optionTag = (value, zh, en, now) => `<option value="${escapeHtml(value)}" ${both(zh, en)}${String(value) === String(now) ? " selected" : ""}>${escapeHtml(zh)}</option>`;
const day = (sec) => (Number(sec) ? `<time class="nw" data-day="${Number(sec)}">${fmtDate(sec)}</time>` : `<span class="nil">${t("没有", "none")}</span>`);
const minute = (sec) => (Number(sec) ? `<span class="nw">${fmtDateTime(sec)}</span>` : `<span class="nil">${t("没有", "none")}</span>`);
const copyButton = (text) => `<button type="button" class="ghost sm" data-copy="${escapeHtml(text)}">${t("复制", "Copy")}</button>`;
const nameOf = (u) => String(u.name || u.username || u.email || u.id || "");
const initial = (s) => escapeHtml(([...String(s).trim()][0] || "?").toUpperCase());
const waysText = { password: ["密码", "Password"], passkey: ["通行密钥", "Passkey"], qr: ["扫码", "QR code"], oauth: ["任何第三方登录", "Any provider"], totp: ["验证器应用", "Authenticator app"] };

// What an address asks of a list: `q`, one of the values given for each
// filter, the order, the page. Anything else in it counts as not given.
function listAsked(url, filters, sorts) {
  const p = url.searchParams, f = { q: (p.get("q") || "").replace(/[\x00-\x1f\x7f]/g, " ").trim().slice(0, 100) };
  for (const [k, ok] of Object.entries(filters)) {
    const v = p.get(k) || "";
    f[k] = (typeof ok === "function" ? ok(v) : ok.includes(v)) ? v : "";
  }
  f.sort = sorts.includes(p.get("sort")) ? p.get("sort") : sorts[0];
  f.per = ADMIN_PER.includes(Number(p.get("per"))) ? Number(p.get("per")) : ADMIN_PER_DEFAULT;
  f.page = Math.min(1e6, Math.max(1, Math.floor(Number(p.get("page"))) || 1));
  f.first = sorts[0];
  f.narrowed = !!f.q || Object.keys(filters).some((k) => f[k]);
  return f;
}

// The address of the same list with some of that changed (from its first page).
function listHref(base, f, change = {}) {
  const now = Object.assign({}, f, { page: 1 }, change);
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(now)) {
    if (["first", "narrowed"].includes(k) || !v || (k === "sort" && v === f.first) || (k === "per" && v === ADMIN_PER_DEFAULT) || (k === "page" && v === 1)) continue;
    p.set(k, String(v));
  }
  const s = p.toString();
  return base + (s ? "?" + s : "");
}

// A LIKE pattern for text anywhere in a value (used with ESCAPE '\').
const likeArg = (q) => "%" + q.replace(/[\\%_]/g, "\\$&") + "%";
const marks = (list) => list.map(() => "?").join(", ");
// Whether this copy of the database has what `sql` reads (a table or a column a
// newer version added may still be on its way here).
const has = (db, sql) => db.prepare(sql).first().then(() => true, () => false);
const rowsOf = async (statement) => ((await statement.all()) || {}).results || [];

// One page of `from` narrowed by `where`: how many there are, and its rows.
// (`f.page` past the end becomes the last one.)
async function listPage(db, f, { columns, from, where, args, order }) {
  const cond = where.length ? " WHERE " + where.map((w) => `(${w})`).join(" AND ") : "";
  const n = await db.prepare(`SELECT COUNT(*) AS n FROM ${from}${cond}`).bind(...args).first();
  const total = Number(n && n.n) || 0;
  f.page = Math.min(f.page, Math.max(1, Math.ceil(total / f.per)));
  const rows = total ? await rowsOf(db.prepare(`SELECT ${columns} FROM ${from}${cond} ORDER BY ${order} LIMIT ? OFFSET ?`)
    .bind(...args, f.per, (f.page - 1) * f.per)) : [];
  return { total, rows };
}

function filterBar(base, f, find, selects) {
  return `<form class="filters" data-filters role="search" action="${base}" method="get">
    <span class="find"><input type="search" name="q" value="${escapeHtml(f.q)}" maxlength="100" autocomplete="off" spellcheck="false" ${both(find[0], find[1])} placeholder="${escapeHtml(find[0])}"><button type="submit" class="sm" style="height:36px">${t("搜索", "Search")}</button></span>
    ${selects.map(([name, options, label, cls = ""]) => `<select name="${name}" ${both(label[0], label[1])} class="${cls}${name !== "sort" && f[name] ? " set" : ""}" autocomplete="off">${options.map((o) => optionTag(o[0], o[1], o[2], f[name])).join("")}</select>`).join("\n    ")}
    ${f.per !== ADMIN_PER_DEFAULT ? `<input type="hidden" name="per" value="${f.per}">` : ""}
    ${f.narrowed ? `<a class="clear" href="${listHref(base, { first: f.first, sort: f.sort, per: f.per })}">${t("清除筛选", "Clear")}</a>` : ""}
  </form>`;
}

// `cols`: [zh, en, the orders that sort by it upwards and downwards, the one a
// press on its head gives first].
function listTable(base, f, cols, rows, href) {
  const head = cols.map(([zh, en, rising, falling, first = rising]) => {
    if (!rising) return `<th scope="col">${t(zh, en)}</th>`;
    const up = f.sort === rising, on = up || f.sort === falling;
    return `<th scope="col"${on ? ` aria-sort="${up ? "ascending" : "descending"}"` : ""}><a href="${escapeHtml(listHref(base, f, { sort: !on ? first : up ? falling : rising }))}">${t(zh, en)}${on ? (up ? " ↑" : " ↓") : ""}</a></th>`;
  }).join("");
  const body = rows.map((r) => `<tr${href(r) ? ` data-href="${escapeHtml(href(r))}"` : ""}>${r.cells.map((c, i) => `<td data-hz="${escapeHtml(cols[i][0])}" data-he="${escapeHtml(cols[i][1])}"><div>${c}</div></td>`).join("")}</tr>`).join("");
  return `<div class="tw"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
}

function pager(base, f, total) {
  const last = Math.max(1, Math.ceil(total / f.per)), from = (f.page - 1) * f.per + 1, to = Math.min(total, f.page * f.per);
  const near = [...new Set([1, f.page - 1, f.page, f.page + 1, last])].filter((n) => n >= 1 && n <= last).sort((a, b) => a - b);
  const nums = [];
  near.forEach((n, i) => {
    if (i && n - near[i - 1] === 2) nums.push(n - 1);
    else if (i && n - near[i - 1] > 2) nums.push(0);
    nums.push(n);
  });
  const to_ = (n, text, zh, en) => (n >= 1 && n <= last && n !== f.page
    ? `<a href="${escapeHtml(listHref(base, f, { page: n }))}" ${both(zh, en)}>${text}</a>`
    : `<span class="off" aria-hidden="true">${text}</span>`);
  return `<div class="pages"><span role="status">${t(`第 ${from} 到 ${to} 个，共 ${total} 个`, `${from} to ${to} of ${total}`)}</span>
    <label class="per">${t("每页", "Per page")} <select data-per autocomplete="off">${ADMIN_PER.map((n) => `<option value="${escapeHtml(listHref(base, f, { per: n }))}"${n === f.per ? " selected" : ""}>${n}</option>`).join("")}</select></label>
    ${last > 1 ? `<nav class="nums" ${both("翻页", "Pages")}>${to_(f.page - 1, "‹", "上一页", "Previous page")}${nums.map((n) => (!n ? '<span class="off" aria-hidden="true">…</span>' : n === f.page ? `<span aria-current="page">${n}</span>` : to_(n, String(n), `第 ${n} 页`, `Page ${n}`))).join("")}${to_(f.page + 1, "›", "下一页", "Next page")}</nav>` : ""}</div>`;
}

const listCard = (base, f, total, bar, table, none) => `<div class="card">${bar}${total ? table + pager(base, f, total)
  : `<p class="empty" style="padding:28px 20px">${f.narrowed ? t("没有符合条件的，换个词或清除筛选试试。", "Nothing matches. Try another word or clear the filters.") : t(none[0], none[1])}</p>`}</div>`;

const adminHead = (zh, en, sub = "", acts = "") => `<div class="head"><div><h1>${t(zh, en)}</h1>${sub ? `<p class="sub">${sub}</p>` : ""}</div>${acts ? `<div class="acts">${acts}</div>` : ""}</div>`;
// to the page of the panel that has what is not set here (none: not fucf's own service)
const panelLink = (env, at, zh, en) => (validUrl(env.PANEL_ORIGIN, true) ? `<a class="btn sm" href="${escapeHtml(String(env.PANEL_ORIGIN).replace(/\/$/, "") + "/#/" + at)}">${t(zh, en)}</a>` : "");
// back to the list as it was left (its script fills in the rest of the address)
const crumb = (href, zh, en) => `<a class="crumb" data-list href="${href}">‹ ${t(zh, en)}</a>`;

// ---- Users ----

const USER_SORTS = ["new", "old", "name", "name-z", "email", "email-z", "seen", "seen-z"];
const USER_NAME = "coalesce(nullif(u.name, ''), nullif(u.username, ''), u.email, '') COLLATE NOCASE";
const USER_ORDER = {
  new: "u.created_at DESC", old: "u.created_at", name: USER_NAME, "name-z": USER_NAME + " DESC",
  email: "u.email IS NULL, u.email COLLATE NOCASE", "email-z": "u.email IS NULL, u.email COLLATE NOCASE DESC",
  seen: "s.at DESC", "seen-z": "s.at",
};
const USER_FILTERS = {
  role: ["admin", "user"], mfa: ["on", "off"], email: ["verified", "unverified", "none"], since: ["1", "7", "30", "90", "365"], seen: ["yes", "no"],
  way: (v) => ["password", "passkey", "oauth", "qr", "none"].includes(v) || /^oauth:[a-z0-9_-]{1,32}$/.test(v),
};
const VERIFIED_PRIMARY = "EXISTS (SELECT 1 FROM user_emails e WHERE e.user_id = u.id AND e.email = lower(trim(u.email)) AND e.verified = 1)";
const NO_EMAIL = "u.email IS NULL OR trim(u.email) = ''";

// When each user last signed in, of the sessions that are still open: read
// off the names and the ends of their entries. `userIds`: only of these.
async function lastSignIns(env, userIds = null) {
  const at = new Map();
  const walk = async (prefix) => {
    for (let cursor; ;) {
      const page = await env.AUTH_KV.list(cursor ? { prefix, cursor } : { prefix });
      for (const k of (page && page.keys) || []) {
        const id = String(k.name).split(":")[1], when = Number(k.expiration) ? Number(k.expiration) - SESSION_TTL : 0;
        if (id && !(at.get(id) >= when) && !endedFor(env, id, when)) at.set(id, when);
      }
      if (!page || page.list_complete !== false || !page.cursor) return;
      cursor = page.cursor;
    }
  };
  if (userIds) for (const id of userIds) await walk(`sess_idx:${id}:`);
  else await walk("sess_idx:");
  return at;
}

async function adminUsers(env, url) {
  const db = env.AUTH_DB, base = "/admin/users", now = nowSec();
  const f = listAsked(url, USER_FILTERS, USER_SORTS);
  const where = [], args = [];
  const and = (sql, ...values) => { where.push(sql); args.push(...values); };
  const mail = await has(db, "SELECT 1 FROM user_emails LIMIT 1"), codes = f.way !== "qr" && f.way !== "none" || await has(db, "SELECT 1 FROM qr_codes LIMIT 1");
  const VERIFIED = mail ? VERIFIED_PRIMARY : "0", like = likeArg(f.q);
  if (f.q) {
    and("u.id = ? OR u.name LIKE ? ESCAPE '\\' OR u.username LIKE ? ESCAPE '\\' OR u.email LIKE ? ESCAPE '\\'" + (mail ? " OR u.id IN (SELECT user_id FROM user_emails WHERE email LIKE ? ESCAPE '\\')" : ""), f.q, like, like, like, ...(mail ? [like] : []));
  }
  if (f.role) and(f.role === "admin" ? "u.role = 'admin'" : "u.role != 'admin'");
  if (f.mfa) and(f.mfa === "on" ? "u.totp_enabled = 1" : "u.totp_enabled IS NOT 1");
  if (f.email) and(f.email === "none" ? NO_EMAIL : f.email === "verified" ? VERIFIED : `NOT (${NO_EMAIL}) AND NOT ${VERIFIED}`);
  if (f.since) and("u.created_at >= ?", now - Number(f.since) * 86400);
  const PASSWORD = "coalesce(u.password_hash, '') != ''", PASSKEY = "u.id IN (SELECT user_id FROM passkeys)", LINKED = "u.id IN (SELECT user_id FROM federated_identities)", CODE = codes ? "u.id IN (SELECT user_id FROM qr_codes)" : "0";
  if (f.way === "password") and(PASSWORD);
  else if (f.way === "passkey") and(PASSKEY);
  else if (f.way === "oauth") and(LINKED);
  else if (f.way === "qr") and(CODE);
  else if (f.way === "none") and(`NOT (${PASSWORD}) AND NOT (${PASSKEY}) AND NOT (${LINKED}) AND NOT (${CODE})`);
  else if (f.way) and("u.id IN (SELECT user_id FROM federated_identities WHERE provider = ?)", f.way.slice(6));
  // only when it is asked for: every open session is looked at then. (Kept as
  // MATERIALIZED, it gets an index; joined as it is, 20000 users take 17 s.)
  const bySeen = f.seen || f.sort.startsWith("seen");
  const all = bySeen ? await lastSignIns(env) : null;
  if (f.seen) and(f.seen === "yes" ? "s.at IS NOT NULL" : "s.at IS NULL");
  const { total, rows } = await listPage(db, f, {
    columns: `u.id, u.name, u.username, u.email, u.role, u.created_at, u.totp_enabled, ${PASSWORD} AS has_password, ${VERIFIED} AS email_verified`,
    from: "users u" + (bySeen ? " LEFT JOIN (WITH o AS MATERIALIZED (SELECT key AS id, value AS at FROM json_each(?)) SELECT * FROM o) s ON s.id = u.id" : ""), where, args: bySeen ? [JSON.stringify(Object.fromEntries(all)), ...args] : args, order: USER_ORDER[f.sort] + ", u.id",
  });
  const ids = rows.map((u) => u.id);
  const withKeys = new Set(), linked = {}, matched = {};
  if (ids.length) {
    if (f.q && mail) for (const r of await rowsOf(db.prepare(`SELECT user_id, email FROM user_emails WHERE user_id IN (${marks(ids)}) AND email LIKE ? ESCAPE '\\'`).bind(...ids, like))) matched[r.user_id] = r.email;
    for (const r of await rowsOf(db.prepare(`SELECT DISTINCT user_id FROM passkeys WHERE user_id IN (${marks(ids)})`).bind(...ids))) withKeys.add(r.user_id);
    for (const r of await rowsOf(db.prepare(`SELECT DISTINCT user_id, provider FROM federated_identities WHERE user_id IN (${marks(ids)}) ORDER BY provider`).bind(...ids))) (linked[r.user_id] = linked[r.user_id] || []).push(r.provider);
  }
  const seen = all || await lastSignIns(env, ids);
  const providers = await providerNames(env);
  const nameP = (id) => providers[id] || id;
  if (f.way.startsWith("oauth:") && !providers[f.way.slice(6)]) providers[f.way.slice(6)] = f.way.slice(6);
  const table = listTable(base, f, [["用户", "User", "name", "name-z"], ["主要邮箱", "Primary address", "email", "email-z"], ["身份", "Role"], ["登录方式", "Ways to sign in"], ["两步验证", "Two-step"], ["最近登录", "Last sign-in", "seen-z", "seen", "seen"], ["注册时间", "Joined", "old", "new", "new"]],
    rows.map((u) => ({
      id: u.id,
      cells: [
        `<span class="who"><span class="avatar" aria-hidden="true">${initial(nameOf(u))}</span><span><a class="name" href="/admin/users/${encodeURIComponent(u.id)}">${escapeHtml(nameOf(u))}</a>${u.username && u.username !== nameOf(u) ? `<small>${escapeHtml(u.username)}</small>` : ""}</span></span>`,
        (u.email ? `<span style="overflow-wrap:anywhere">${escapeHtml(u.email)}</span>${u.email_verified ? "" : `<small>${t("未验证", "Not verified")}</small>`}` : `<span class="nil">${t("没有", "none")}</span>`)
          + (matched[u.id] && !normEmail(u.email).includes(f.q.toLowerCase()) ? `<small>${t("另有", "also")} ${escapeHtml(matched[u.id])}</small>` : ""),
        u.role === "admin" ? `<span class="tag pri">${t("管理员", "Admin")}</span>` : `<span class="nw">${t("普通用户", "User")}</span>`,
        `<span class="tags">${[u.has_password ? t(...waysText.password) : "", withKeys.has(u.id) ? t(...waysText.passkey) : "", ...(linked[u.id] || []).map((p) => escapeHtml(nameP(p)))].filter(Boolean).map((x) => `<span class="tag">${x}</span>`).join("") || `<span class="nil">${t("没有", "none")}</span>`}</span>`,
        Number(u.totp_enabled) === 1 ? `<span class="tag ok">${t("已开", "On")}</span>` : `<span class="nil">${t("未开", "Off")}</span>`,
        seen.has(u.id) ? minute(seen.get(u.id)) : `<span class="nil">${t("没有会话", "no session")}</span>`,
        day(u.created_at),
      ],
    })), (r) => "/admin/users/" + encodeURIComponent(r.id));
  const bar = filterBar(base, f, ["搜索名字、用户名、邮箱或用户 ID", "Search names, user names, addresses or an id"], [
    ["role", [["", "所有身份", "Any role"], ["admin", "管理员", "Administrators"], ["user", "普通用户", "Regular users"]], ["身份", "Role"]],
    ["way", [["", "所有登录方式", "Any way to sign in"], ["password", "有密码", "Has a password"], ["passkey", "有通行密钥", "Has a passkey"], ["oauth", "绑定了第三方账户", "Has a linked account"],
      ...Object.entries(providers).map(([id, name]) => ["oauth:" + id, "绑定了 " + name, "Linked to " + name]), ["qr", "有授权二维码", "Has a sign-in code"], ["none", "没有任何登录方式", "Has no way to sign in"]], ["登录方式", "Ways to sign in"]],
    ["mfa", [["", "两步验证不限", "Two-step: any"], ["on", "已开两步验证", "Two-step on"], ["off", "未开两步验证", "Two-step off"]], ["两步验证", "Two-step verification"]],
    ["email", [["", "邮箱不限", "Address: any"], ["verified", "主要邮箱已验证", "Address verified"], ["unverified", "主要邮箱未验证", "Address not verified"], ["none", "没有邮箱", "No address"]], ["邮箱", "Address"]],
    ["seen", [["", "会话不限", "Sessions: any"], ["yes", "有登录会话", "Has a session"], ["no", "没有登录会话", "Has no session"]], ["登录会话", "Sessions"]],
    ["since", [["", "注册时间不限", "Joined: any time"], ["1", "1 天内注册", "Joined in 1 day"], ["7", "7 天内注册", "Joined in 7 days"], ["30", "30 天内注册", "Joined in 30 days"], ["90", "90 天内注册", "Joined in 90 days"], ["365", "1 年内注册", "Joined in a year"]], ["注册时间", "Joined"]],
    ["sort", [["new", "新注册的在前", "Newest first"], ["old", "早注册的在前", "Oldest first"], ["name", "名字正序", "Name, A to Z"], ["name-z", "名字倒序", "Name, Z to A"], ["email", "邮箱正序", "Address, A to Z"], ["email-z", "邮箱倒序", "Address, Z to A"], ["seen", "最近登录的在前", "Latest sign-in first"], ["seen-z", "没有登录会话的在前", "Without a session first"]], ["排序", "Order"], "narrow"],
  ]);
  return { title: "用户 Users", body: adminHead("用户", "Users") + listCard(base, f, total, bar, table, ["还没有用户。", "No users yet."]) };
}

// The names of the sign-in providers, switched off or not, by id.
async function providerNames(env) {
  const names = {};
  for (const p of await listConfiguredOAuthProviders(env)) names[p.id] = p.name;
  for (const p of await rowsOf(env.AUTH_DB.prepare("SELECT id, name FROM oauth_providers ORDER BY created_at"))) names[p.id] = p.name;
  return names;
}

async function adminUser(env, url, me, id) {
  const db = env.AUTH_DB;
  const u = await fullUser(env, id);
  if (!u) return null;
  const providers = Object.entries(await providerNames(env)).map(([pid, name]) => ({ id: pid, name }));
  const nameP = (pid) => (providers.find((p) => p.id === pid) || {}).name || pid;
  const emails = await userEmails(env, id), primary = normEmail(u.email);
  const passkeys = await rowsOf(db.prepare("SELECT name, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY created_at").bind(id));
  const identities = await getUserProviders(env, id);
  const sessions = (await sessionsOf(env, id)).filter((s) => !endedFor(env, id, s.created_at)).sort((a, b) => Number(b.created_at) - Number(a.created_at));
  const codes = await qrCodesOf(env, id);
  const mfa = Number(u.totp_enabled) === 1, admin = u.role === "admin", uid = escapeHtml(id);
  const emailRows = emails.map((e) => `
    <div class="row"><div><b><span class="mono">${escapeHtml(e.email)}</span>${emailTags(e, primary)}</b><small>${emailSources(e).map((x) => emailSourceText(x, providers)).join(" · ")}</small></div>
      <div class="acts"><button type="button" class="sm" data-act="email-verify" data-id="${uid}" data-email="${escapeHtml(e.email)}" data-v="${e.verified ? 0 : 1}">${e.verified ? t("标为未验证", "Mark not verified") : t("标为已验证", "Mark verified")}</button>
        <button type="button" class="outbad sm" data-act="email-remove" data-id="${uid}" data-email="${escapeHtml(e.email)}">${t("删除", "Remove")}</button></div></div>`).join("") || `<p class="empty">${t("没有邮箱。", "No addresses.")}</p>`;
  const wayRows = [
    `<div class="row"><div><b>${t(...waysText.password)}</b></div>${u.password_hash ? `<span class="tag ok">${t("已设置", "Set")}</span>` : `<span class="nil">${t("没有", "none")}</span>`}</div>`,
    ...passkeys.map((k) => `<div class="row"><div><b>${escapeHtml(k.name)} <span class="tag">${t(...waysText.passkey)}</span></b><small>${t("添加于", "added")} ${day(k.created_at)}${Number(k.last_used_at) ? ` · ${t("上次使用", "last used")} ${day(k.last_used_at)}` : ""}</small></div></div>`),
    ...identities.map((i) => `<div class="row"><div><b>${escapeHtml(nameP(i.provider))} <span class="tag">${t("第三方账户", "Linked account")}</span></b><small>${[i.username, i.email && i.email !== i.username ? i.email : "", i.username ? "" : i.provider_user_id].filter(Boolean).map(escapeHtml).join(" · ")} · ${t("绑定于", "linked")} ${day(i.created_at)}</small></div></div>`),
  ].join("");
  const sessionRows = sessions.map((s) => `<div class="row"><div><b>${escapeHtml(uaName(s.ua))}</b><small>${addressHtml(env, s.ip)} · ${minute(s.created_at)}${s.via ? ` · ${s.via === "qr" ? t("扫码登录", "by QR code") : t(`用授权码“${String(s.via).slice(5)}”`, `with the code \u201c${String(s.via).slice(5)}\u201d`)}` : ""}</small></div></div>`).join("")
    || `<p class="empty">${t("没有登录会话。", "No open sessions.")}</p>`;
  const body = `${crumb("/admin/users", "用户", "Users")}
<div class="head"><div class="who"><span class="avatar" aria-hidden="true">${initial(nameOf(u))}</span><div><h1>${escapeHtml(nameOf(u))}</h1>
  <p class="sub"><span class="tag${admin ? " pri" : ""}">${admin ? t("管理员", "Admin") : t("普通用户", "User")}</span>${id === me.id ? ` <span class="tag">${t("你", "You")}</span>` : ""}</p></div></div>
  <div class="acts"><button type="button" class="sm" data-act="role" data-id="${uid}" data-role="${admin ? "user" : "admin"}">${admin ? t("设为普通用户", "Make regular user") : t("设为管理员", "Make admin")}</button></div></div>
<div class="card"><div class="hd"><h2>${t("资料", "Profile")}</h2></div><div class="bd"><dl class="kv">
  <dt>${t("用户名", "User name")}</dt><dd>${escapeHtml(u.username || "") || `<span class="nil">${t("没有", "none")}</span>`}</dd>
  <dt>${t("用户 ID", "User id")}</dt><dd><span class="mono">${uid}</span> ${copyButton(id)}</dd>
  <dt>${t("注册时间", "Joined")}</dt><dd>${minute(u.created_at)}</dd></dl></div></div>
<div class="card"><div class="hd"><div><h2>${t("邮箱", "Addresses")}</h2><small>${t("应用看到的是主要邮箱。应用白名单只认已验证的邮箱。", "Apps are told the primary address. An app's list matches verified ones only.")}</small></div></div>
  <div class="bd">${emailRows}<form class="f" data-form="email-add" data-id="${uid}"><label for="em-new">${t("添加邮箱（会标为已验证，请先确认它属于这个用户）", "Add an address (it is marked verified: make sure it is this user's)")}</label>
    <div class="acts line"><input id="em-new" type="email" required maxlength="254" autocomplete="off"><button type="submit">${t("添加", "Add")}</button></div><div class="alert hidden" role="alert"></div></form></div></div>
<div class="card"><div class="hd"><h2>${t("登录方式", "Ways to sign in")}</h2></div><div class="bd">${wayRows}</div></div>
<div class="card"><div class="hd"><div><h2>${t("两步验证", "Two-step verification")} ${mfa ? `<span class="tag ok">${t("已开", "On")}</span>` : `<span class="tag">${t("未开", "Off")}</span>`}</h2>
  <small>${!mfa ? t("这个用户还没有设置验证器应用。", "This user has no authenticator app set up.") : Number(u.mfa_always) === 1 ? t("用户选了每次登录都验证。", "The user asked for it on every sign-in.") : t("应用要求时才验证。", "Asked when an app wants it.")}</small></div>
  ${mfa ? `<button type="button" class="outbad sm" data-act="user-reset-mfa" data-id="${uid}">${t("重置两步验证", "Reset two-step")}</button>` : ""}</div></div>
<div class="card"><div class="hd"><h2>${t("登录会话", "Sessions")} <span class="tag">${sessions.length}</span></h2></div>${panelLink(env, "access/people", "在面板里管理", "Manage in the panel")}</div><div class="bd">${sessionRows}</div></div>
<div class="card"><div class="hd"><div><h2>${t("授权二维码", "Sign-in codes")} <span class="tag">${codes.length}</span></h2></div>${codes.length ? `<a class="btn sm" href="/admin/qr-codes?user=${encodeURIComponent(id)}">${t("查看", "View")}</a>` : ""}</div></div>`;
  return { title: nameOf(u), body };
}

// ---- Apps ----

const APP_SORTS = ["old", "new", "name", "name-z"];
const APP_ORDER = { new: "c.created_at DESC", old: "c.created_at", name: "c.name COLLATE NOCASE", "name-z": "c.name COLLATE NOCASE DESC" };
const APP_FILTERS = { kind: ["secret", "public"], who: ["all", "list"], mfa: MFA_POLICIES, consent: CONSENT_MODES };
const mfaText = { off: ["用户自选", "User's choice"], if_present: ["有则验证", "If set up"], required: ["强制", "Required"] };

async function adminApps(env, url) {
  const db = env.AUTH_DB, base = "/admin/apps";
  if (url.searchParams.get("add")) return adminAppNew();
  const f = listAsked(url, APP_FILTERS, APP_SORTS);
  const where = [], args = [];
  if (f.q) { where.push("c.client_id = ? OR c.name LIKE ? ESCAPE '\\' OR c.redirect_uris LIKE ? ESCAPE '\\'"); args.push(f.q, likeArg(f.q), likeArg(f.q)); }
  if (f.kind) where.push(`coalesce(c.client_secret_hash, '') ${f.kind === "secret" ? "!=" : "="} ''`);
  if (f.who) where.push(`coalesce(c.allow_all, 1) ${f.who === "all" ? "=" : "!="} 1`);
  if (f.mfa) { where.push("coalesce(c.mfa_policy, 'off') = ?"); args.push(f.mfa); }
  if (f.consent) where.push(f.consent === "skip" ? "c.trusted = 1" : `c.trusted != 1 AND coalesce(c.consent_mode, 'ask') ${f.consent === "always" ? "=" : "!="} 'always'`);
  const { total, rows } = await listPage(db, f, {
    columns: "c.client_id, c.name, c.created_at, c.trusted, c.consent_mode, c.allow_all, c.allow_list, c.allow_url, c.mfa_policy, coalesce(c.client_secret_hash, '') != '' AS secret",
    from: "oauth_clients c", where, args, order: APP_ORDER[f.sort] + ", c.client_id",
  });
  const admins = rows.some((c) => !clientPolicy(c).allowAll) ? await adminsWithEmails(env) : [];
  const table = listTable(base, f, [["应用", "App", "name", "name-z"], ["类型", "Kind"], ["谁可以用", "Who may use it"], ["两步验证", "Second step"], ["授权确认", "Consent screen"], ["添加时间", "Added", "old", "new", "new"]],
    rows.map((c) => {
      const p = clientPolicy(c);
      return { id: c.client_id, cells: [
        `<span class="who"><span><a class="name" href="/admin/apps/${encodeURIComponent(c.client_id)}">${escapeHtml(c.name)}</a>${c.client_id === BUILTIN_CLIENT ? ` <span class="tag">${t("内置", "Built-in")}</span>` : ""}<small class="mono">${escapeHtml(c.client_id)}</small></span></span>`,
        `<span class="nw">${c.secret ? t("机密客户端", "Confidential") : t("公开客户端", "Public")}</span>`,
        p.allowAll ? t("所有注册用户", "Everybody") : `${t(`白名单 ${p.allowList.length} 项${p.allowUrl ? " + 应用的名单" : ""}`, `${p.allowList.length} listed${p.allowUrl ? " + the app's list" : ""}`)}${adminsUnlisted(c, admins) ? `<small class="hint">${t("名单里没有管理员", "No administrator listed")}</small>` : ""}`,
        `<span class="nw">${t(...mfaText[p.mfa])}</span>`, consentTag(c), day(c.created_at),
      ] };
    }), (r) => "/admin/apps/" + encodeURIComponent(r.id));
  const bar = filterBar(base, f, ["搜索名称、客户端 ID 或回调地址", "Search names, client ids or redirect URIs"], [
    ["kind", [["", "所有类型", "Any kind"], ["secret", "机密客户端", "Confidential"], ["public", "公开客户端", "Public"]], ["类型", "Kind"]],
    ["who", [["", "谁可以用不限", "Open to: any"], ["all", "所有注册用户可用", "Open to everybody"], ["list", "只对名单开放", "Open to a list"]], ["谁可以用", "Who may use it"]],
    ["mfa", [["", "两步验证不限", "Second step: any"], ...MFA_POLICIES.map((m) => [m, "两步验证：" + mfaText[m][0], "Second step: " + mfaText[m][1]])], ["两步验证", "Second step"]],
    ["consent", [["", "授权确认不限", "Consent: any"], ["ask", "每次确认，可记住", "Asks, may be remembered"], ["always", "每次确认，不能记住", "Asks every time"], ["skip", "免确认", "No consent screen"]], ["授权确认", "Consent screen"]],
    ["sort", [["old", "早添加的在前", "Oldest first"], ["new", "新添加的在前", "Newest first"], ["name", "名称正序", "Name, A to Z"], ["name-z", "名称倒序", "Name, Z to A"]], ["排序", "Order"], "narrow"],
  ]);
  return { title: "应用 Apps", body: adminHead("应用", "Apps", t("通过这个登录服务登录的应用（OAuth 客户端）。", "What signs people in through this service (OAuth clients)."), `<a class="btn pri sm" href="/admin/apps?add=1">${t("添加应用", "Add an app")}</a>`) + listCard(base, f, total, bar, table, ["还没有应用。", "No apps yet."]) };
}

const checkBox = (id, label, extra = "") => `<label class="check"><input type="checkbox" id="${id}" autocomplete="off" ${extra}><span>${label}</span></label>`;
const radios = (name, options, now) => options.map(([v, zh, en]) => `<label class="check"><input type="radio" name="${name}" value="${v}" autocomplete="off"${v === now ? " checked" : ""}><span>${t(zh, en)}</span></label>`).join("");
const consentRadios = (name, now) => radios(name, [
  ["ask", "每次授权都问，用户可选“在这个浏览器上记住”（默认）", "Ask on every authorization; users may tick \u201cremember in this browser\u201d (default)"],
  ["always", "每次授权都问，不能记住", "Ask on every authorization, nothing to remember"],
  ["skip", "不问，直接通过（自家应用）", "Never ask (our own app)"],
], now);
const formEnd = (zh, en, back) => `<div class="alert hidden" role="alert"></div><div class="acts"><button type="submit" class="pri">${t(zh, en)}</button>${back ? `<a class="btn" data-list href="${back}">${t("取消", "Cancel")}</a>` : ""}</div>`;

function adminAppNew() {
  return { title: "添加应用 Add an app", body: `${crumb("/admin/apps", "应用", "Apps")}${adminHead("添加应用", "Add an app")}
<div class="card"><div class="bd"><form class="f" data-form="client-create" id="client-form">
  <label for="c-name">${t("名称", "Name")}</label><input id="c-name" required maxlength="80" autocomplete="off">
  <label for="c-uris">${t("回调地址（每行一个，最多 10 个，要 https；本机测试可用 http://localhost）", "Redirect URIs (one per line, at most 10, https; http://localhost for testing)")}</label>
  <textarea id="c-uris" rows="3" required placeholder="https://app.example.com/oauth/callback"></textarea>
  <label for="c-scopes">${t("权限范围", "Scopes")}</label><input id="c-scopes" value="openid profile email" autocomplete="off">
  ${checkBox("c-secret", t("机密客户端（服务器端应用，生成密钥）", "Confidential (server-side app: issue a secret)"), "checked")}
  <h3>${t("授权确认页", "Consent screen")}</h3>${consentRadios("c-consent", "ask")}
  ${formEnd("创建", "Create", "/admin/apps")}</form></div></div>` };
}

async function adminApp(env, url, id) {
  const db = env.AUTH_DB;
  const c = await db.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").bind(id).first();
  if (!c) return null;
  const p = clientPolicy(c), builtin = id === BUILTIN_CLIENT, fucf = FUCF_CLIENTS.includes(id), secret = !!c.client_secret_hash, cid = escapeHtml(id);
  const kept = await db.prepare("SELECT COUNT(*) AS n FROM consent_skips WHERE client_id = ? AND expires_at > ?").bind(id, nowSec()).first().catch(() => null);
  const n = Number(kept && kept.n) || 0;
  const unlisted = !p.allowAll && adminsUnlisted(c, await adminsWithEmails(env));
  const names = await providerNames(env);
  // (one an app names that is gone stays ticked: saving must not drop it unseen)
  const off = new Set((await rowsOf(db.prepare("SELECT id FROM oauth_providers WHERE enabled != 1"))).map((x) => x.id)), gone = new Set();
  for (const m of [...p.loginMethods, ...p.mfaMethods]) if (m.startsWith("oauth:") && !names[m.slice(6)]) { names[m.slice(6)] = m.slice(6); gone.add(m.slice(6)); }
  const provider = (pid) => ["oauth:" + pid, ...(gone.has(pid) ? [`${names[pid]}（已删除）`, `${names[pid]} (deleted)`] : off.has(pid) ? [`${names[pid]}（已停用）`, `${names[pid]} (disabled)`] : [names[pid], names[pid]])];
  const ways = (cls, list, on) => list.map(([m, zh, en]) => checkBox(`${cls}-${m.replace(":", "-")}`, t(zh, en), `class="${cls}-m" data-m="${escapeHtml(m)}"${on.includes(m) ? " checked" : ""}`)).join("");
  const body = `${crumb("/admin/apps", "应用", "Apps")}
<div class="head"><div><h1>${escapeHtml(c.name)}</h1><p class="sub">${builtin ? `<span class="tag">${t("内置", "Built-in")}</span> ` : ""}<span class="tag">${secret ? t("机密客户端", "Confidential") : t("公开客户端 + PKCE", "Public + PKCE")}</span>${consentTag(c)}</p></div>
  ${builtin ? "" : `<div class="acts"><button type="button" class="outbad sm" data-act="client-delete" data-id="${cid}">${t("删除应用", "Delete app")}</button></div>`}</div>
<div class="card"><div class="hd"><h2>${t("概况", "Details")}</h2>${secret && !fucf ? `<button type="button" class="sm" data-act="client-secret-reset" data-id="${cid}">${t("重新生成密钥", "New secret")}</button>` : ""}</div><div class="bd"><dl class="kv">
  <dt>Client ID</dt><dd><span class="mono">${cid}</span> ${copyButton(id)}</dd>
  <dt>${t("权限范围", "Scopes")}</dt><dd class="mono">${escapeHtml(c.scopes)}</dd>
  <dt>${t("添加时间", "Added")}</dt><dd>${minute(c.created_at)}</dd>
  <dt>${t("记住的授权", "Remembered approvals")}</dt><dd>${n ? `${t(`${n} 个浏览器`, `${n} browser${n === 1 ? "" : "s"}`)} <button type="button" class="sm" data-act="client-skips-clear" data-id="${cid}">${t(`清除记住的授权（${n}）`, `Clear remembered (${n})`)}</button>` : `<span class="nil">${t("没有", "none")}</span>`}</dd></dl></div></div>
<div class="card"><div class="hd"><div><h2>${t("回调地址", "Redirect URIs")}</h2><small>${fucf ? t("这是 fucf 自己的应用，面板或 Access 的登录要用到现有的地址：可以添加，不能去掉。", "This is one of fucf's own apps, and the panel's or Access's sign-in uses the addresses it has: more can be added, none taken away.") : t("要和应用自己用的回调地址一字不差。去掉的地址立即不能用来登录，已经登录的不受影响。", "Each must be exactly the address the app itself uses. One taken away stops working for sign-ins at once; who is signed in already stays so.")}</small></div></div>
  <div class="bd"><form class="f" data-form="client-update" data-id="${cid}" id="uris-form"><label for="uris-list">${t("每行一个，最多 10 个，要 https；本机测试可用 http://localhost", "One per line, at most 10, https; http://localhost for testing")}</label>
  <textarea id="uris-list" rows="4" required>${redirectsOf(c).map(escapeHtml).join("\n")}</textarea>${formEnd("保存回调地址", "Save redirect URIs")}</form></div></div>
<div class="card"><div class="hd"><h2>${t("访问与登录", "Access & sign-in")}</h2>${panelLink(env, "access/rules", "面板里的登录规则", "Sign-in rules in the panel")}</div><div class="bd"><form class="f" data-form="client-policy" data-id="${cid}" id="policy-form">
  <h3 style="margin-top:14px">${t("谁可以使用", "Who may use it")}</h3>
  ${checkBox("pol-all", t("所有注册用户", "Everybody with an account"), p.allowAll ? "checked" : "")}
  <div id="pol-lists"${p.allowAll ? ' class="dim"' : ""}>
    <label for="pol-list">${t("白名单（每行一个：用户名、用户 ID 或已验证的邮箱）", "Allowed (one per line: user name, user id or verified email address)")}</label>
    <textarea id="pol-list" rows="4">${p.allowList.map(escapeHtml).join("\n")}</textarea>
    <small class="note" style="margin-top:6px">${t("管理员不受白名单限制。", "Administrators are not limited by the list.")}</small>
    ${unlisted ? `<small class="note hint admin-hint">${t(ADMIN_HINT_ZH, ADMIN_HINT_EN)}</small>` : ""}
    <small class="note hint email-warn">${t("邮箱只匹配已验证的地址：注册时填写的邮箱没有验证过，不会匹配，应用自己的名单也一样。请写用户名或用户 ID，或在用户页里把邮箱标为已验证。", "An address matches only when it is verified: one given at sign-up is not, so it matches nothing, here or in the app's own list. Use user names or ids, or mark the address verified on the user's page.")}</small>
    <label for="pol-url">${t("应用提供的名单地址（可选，HTTPS，返回 JSON 数组或每行一个）", "The app's own list (optional, HTTPS: a JSON array, or one per line)")}</label>
    <input id="pol-url" type="url" value="${escapeHtml(p.allowUrl)}" placeholder="https://app.example.com/allowlist" autocomplete="off">
    <label for="pol-auth">${t("获取名单时带的 Authorization 头（可选）", "Authorization header for fetching it (optional)")} ${p.hasAllowUrlAuth ? `<span class="tag">${t("已设置", "Set")}</span>` : ""}</label>
    <input id="pol-auth" type="password" autocomplete="off" ${both("留空不修改，填 - 清除", "Empty keeps it, - clears it")} placeholder="留空不修改，填 - 清除">
  </div>
  <h3>${t("登录方式（都不勾表示全部可用）", "Ways to sign in (none ticked: all of them)")}</h3>
  ${ways("lm", [["password", "密码", "Password"], ["passkey", "通行密钥", "Passkey"], ["qr", "扫码（在已登录的设备上同意）", "QR code (agreed to on a device that is signed in)"], ["oauth", "任何第三方登录", "Any sign-in provider"], ...Object.keys(names).map(provider)], p.loginMethods)}
  <h3>${t("两步验证", "Second step")}</h3>
  ${radios("pol-mfa", [["off", "不要求（用户可在账户里设置每次都验证）", "Not asked (users may ask for it on every sign-in)"], ["if_present", "有则验证（设置了的用户要验证）", "If set up (users who have one are asked)"], ["required", "强制（没有的用户当场设置）", "Required (users without one set it up on the spot)"]], p.mfa)}
  ${checkBox("pol-pk-skip", t("通行密钥登录本身算作两步，免验证", "A passkey sign-in counts as both steps"), p.passkeySkips ? "checked" : "")}
  <h3>${t("可作为第二步的方式（都不勾表示全部）", "What counts as the second step (none ticked: all)")}</h3>
  ${ways("mm", [["totp", "验证器应用（含备用码）", "Authenticator app (and backup codes)"], ["passkey", "通行密钥", "Passkey"], ["password", "密码（用第三方或通行密钥登录时）", "Password (after a provider or passkey)"], ["oauth", "已绑定的第三方账户（用密码登录时）", "A linked provider account (after a password)"], ...p.mfaMethods.filter((m) => m.startsWith("oauth:")).map((m) => provider(m.slice(6)))], p.mfaMethods)}
  <h3>${t("授权确认页", "Consent screen")}</h3>
  ${consentRadios("pol-consent", p.consent)}
  <small class="note" style="margin-top:8px">${t("改成“不能记住”或“不问”时，各浏览器记住的授权一并清除。", "Changed away from the first choice, what browsers remembered for this app is cleared.")}${builtin ? " " + t("这是面板自己的应用，不跳过的话登录面板也会多一步确认。", "This is the panel's own app: unless skipped, signing in to the panel asks too.") : ""}</small>
  ${formEnd("保存访问与登录", "Save access & sign-in")}</form></div></div>`;
  return { title: c.name, body };
}

// ---- Sign-in providers ----

async function trustedProviders(env) {
  const rows = await rowsOf(env.AUTH_DB.prepare("SELECT key FROM settings WHERE key LIKE 'trust_email:%' AND value = '1'")).catch(() => []);
  return new Set(rows.map((r) => String(r.key).slice("trust_email:".length)));
}

// Those kept in the database and those set by variables, without their secrets.
async function adminProviderList(env) {
  const kept = await rowsOf(env.AUTH_DB.prepare("SELECT id, name, authorize_url, token_url, userinfo_url, client_id, scopes, enabled FROM oauth_providers ORDER BY created_at"));
  const ids = new Set(kept.map((p) => p.id));
  const fixed = (await listConfiguredOAuthProviders(env)).filter((p) => !ids.has(p.id))
    .map((p) => ({ id: p.id, name: p.name, authorize_url: p.authorize_url, token_url: p.token_url, userinfo_url: p.userinfo_url, client_id: p.client_id, scopes: p.scopes, enabled: 1, env: true }));
  return [...fixed, ...kept];
}

async function adminProviders(env, url) {
  const add = url.searchParams.get("add");
  if (add !== null) return adminProviderForm(url, Object.assign({ id: PROVIDER_PRESETS[add] ? add : "" }, PROVIDER_PRESETS[add] || {}), true);
  const list = await adminProviderList(env), trusted = await trustedProviders(env);
  const used = Object.fromEntries((await rowsOf(env.AUTH_DB.prepare("SELECT provider, COUNT(DISTINCT user_id) AS n FROM federated_identities GROUP BY provider"))).map((r) => [r.provider, Number(r.n)]));
  const f = listAsked(new URL("/admin/providers", url), {}, ["old"]);
  const table = listTable("/admin/providers", f, [["登录方", "Provider"], ["状态", "State"], ["它给的邮箱", "Its addresses"], ["绑定的用户", "Linked users"]], list.map((p) => ({ id: p.id, cells: [
    `<span class="who"><span><a class="name" href="/admin/providers/${encodeURIComponent(p.id)}">${escapeHtml(p.name)}</a>${p.env ? ` <span class="tag">${t("来自环境变量", "From environment")}</span>` : ""}<small class="mono">${escapeHtml(p.id)}</small></span></span>`,
    p.enabled ? `<span class="tag ok">${t("已启用", "Enabled")}</span>` : `<span class="tag">${t("已停用", "Disabled")}</span>`,
    trusted.has(p.id) ? `<span class="tag ok">${t("信任邮箱", "Email trusted")}</span>` : `<span class="nw">${t("对方说已验证才算", "Only if called verified")}</span>`,
    used[p.id] ? `<a href="/admin/users?way=${encodeURIComponent("oauth:" + p.id)}">${t(`${used[p.id]} 位`, String(used[p.id]))}</a>` : `<span class="nil">0</span>`,
  ] })), (r) => "/admin/providers/" + encodeURIComponent(r.id));
  const acts = Object.keys(PROVIDER_PRESETS).map((k) => `<a class="btn sm" href="/admin/providers?add=${k}">+ ${escapeHtml(PROVIDER_PRESETS[k].name)}</a>`).join("") + `<a class="btn sm" href="/admin/providers?add=">+ ${t("自定义", "Custom")}</a>`;
  return { title: "第三方登录 Sign-in providers", body: adminHead("第三方登录", "Sign-in providers", t("登录页上可以选的其他账户。", "The other accounts people can sign in with."), acts)
    + `<div class="card">${list.length ? table : `<p class="empty" style="padding:28px 20px">${t("还没有第三方登录。", "No sign-in providers yet.")}</p>`}</div>` };
}

function adminProviderForm(url, p, fresh) {
  const field = (id, label, value, extra) => `<label for="${id}">${label}</label><input id="${id}" value="${escapeHtml(value || "")}" autocomplete="off" ${extra}>`;
  const form = `<div class="card"><div class="bd"><form class="f" data-form="provider-save" id="provider-form"${fresh ? "" : ' data-editing="1"'}>
  ${field("p-id", t("标识（用于回调地址，之后不能改）", "Id (part of the callback URL, fixed later)"), p.id, `required pattern="[a-z0-9_\\-]{1,32}" maxlength="32"${fresh ? "" : " readonly"}`)}
  ${field("p-name", t("显示名称", "Display name"), p.name, 'required maxlength="60"')}
  ${field("p-auth", "Authorize URL", p.authorize_url, 'required type="url"')}
  ${field("p-token", "Token URL", p.token_url, 'required type="url"')}
  ${field("p-user", "Userinfo URL", p.userinfo_url, 'required type="url"')}
  ${field("p-cid", "Client ID", p.client_id, "required")}
  ${field("p-secret", `Client Secret${fresh ? "" : ` <span style="font-weight:400;color:var(--sub)">${t("（留空表示不修改）", "(leave empty to keep it)")}</span>`}`, "", `type="password"${fresh ? " required" : ""}`)}
  ${field("p-scopes", t("权限范围", "Scopes"), p.scopes, "")}
  <p class="sub" style="margin:14px 0 0;overflow-wrap:anywhere">${t("在对方平台登记的回调地址：", "Callback URL to register with the provider:")} <span class="mono" id="p-cb">${escapeHtml(`${url.origin}/login/oauth/${p.id || "<id>"}/callback`)}</span></p>
  ${formEnd(fresh ? "添加" : "保存", fresh ? "Add" : "Save", fresh ? "/admin/providers" : "")}</form></div></div>`;
  if (!fresh) return form;
  return { title: "添加第三方登录 Add a provider", body: crumb("/admin/providers", "第三方登录", "Sign-in providers") + adminHead(p.name ? `添加 ${p.name}` : "添加第三方登录", p.name ? `Add ${p.name}` : "Add a provider") + form };
}

async function adminProvider(env, url, id) {
  const p = (await adminProviderList(env)).find((x) => x.id === id);
  if (!p) return null;
  const pid = escapeHtml(id), trusted = (await trustedProviders(env)).has(id);
  const n = Number(((await env.AUTH_DB.prepare("SELECT COUNT(DISTINCT user_id) AS n FROM federated_identities WHERE provider = ?").bind(id).first()) || {}).n) || 0;
  const callback = `${url.origin}/login/oauth/${id}/callback`;
  const body = `${crumb("/admin/providers", "第三方登录", "Sign-in providers")}
<div class="head"><div><h1>${escapeHtml(p.name)}</h1><p class="sub">${p.env ? `<span class="tag">${t("来自环境变量", "From environment")}</span>` : p.enabled ? `<span class="tag ok">${t("已启用", "Enabled")}</span>` : `<span class="tag">${t("已停用", "Disabled")}</span>`}${trusted ? ` <span class="tag ok">${t("信任邮箱", "Email trusted")}</span>` : ""}</p></div>
  ${p.env ? "" : `<div class="acts"><button type="button" class="sm" data-act="provider-toggle" data-id="${pid}" data-on="${p.enabled ? 0 : 1}">${p.enabled ? t("停用", "Disable") : t("启用", "Enable")}</button><button type="button" class="outbad sm" data-act="provider-delete" data-id="${pid}" data-n="${n}">${t("删除", "Delete")}</button></div>`}</div>
<div class="card"><div class="bd"><dl class="kv">
  <dt>${t("标识", "Id")}</dt><dd class="mono">${pid}</dd>${p.env ? `<dt>Client ID</dt><dd class="mono">${escapeHtml(p.client_id)}</dd>` : ""}
  <dt>${t("回调地址", "Callback")}</dt><dd><span class="mono">${escapeHtml(callback)}</span> ${copyButton(callback)}</dd>
  <dt>${t("绑定的用户", "Linked users")}</dt><dd>${n ? `<a href="/admin/users?way=${encodeURIComponent("oauth:" + id)}">${t(`${n} 位`, String(n))}</a>` : `<span class="nil">0</span>`}</dd></dl></div></div>
<div class="card"><div class="hd"><div><h2>${t("它给的邮箱", "Its addresses")}</h2><small>${trusted ? t("现在把它给的邮箱都当作已验证。", "Every address it gives counts as verified now.") : t("现在只有它明说已验证的邮箱才算已验证。只对确实核实过邮箱的登录方打开信任。", "Only an address it calls verified counts now. Turn trust on only for a provider that does check them.")}</small></div>
  <button type="button" class="sm" data-act="provider-trust-email" data-id="${pid}" data-on="${trusted ? 0 : 1}">${trusted ? t("不再信任它的邮箱", "Stop trusting its email") : t("信任它的邮箱", "Trust its email")}</button></div></div>
${p.env ? "" : adminProviderForm(url, p, false)}`;
  return { title: p.name, body };
}

// ---- Fixed sign-in codes, everybody's ----

const CODE_SORTS = ["new", "old", "used", "used-z"];
const CODE_ORDER = { new: "c.created_at DESC", old: "c.created_at", used: "c.last_used_at DESC", "used-z": "c.last_used_at" };
const CODE_FILTERS = { auto: ["yes", "no"], state: ["live", "over"], user: (v) => /^[A-Za-z0-9_-]{1,64}$/.test(v) };

async function adminQrCodes(env, url) {
  const db = env.AUTH_DB, base = "/admin/qr-codes";
  const f = listAsked(url, CODE_FILTERS, CODE_SORTS);
  const where = [], args = [];
  if (f.q) { where.push("c.name LIKE ? ESCAPE '\\' OR u.name LIKE ? ESCAPE '\\' OR u.username LIKE ? ESCAPE '\\' OR u.email LIKE ? ESCAPE '\\'"); args.push(...new Array(4).fill(likeArg(f.q))); }
  const auto = await has(db, "SELECT auto FROM qr_codes LIMIT 1") ? "coalesce(c.auto, 0)" : "0";
  if (f.auto) where.push(`${auto} ${f.auto === "yes" ? "=" : "!="} 1`);
  if (f.state) { where.push(`${f.state === "live" ? "" : "NOT "}((c.expires_at = 0 OR c.expires_at > ?) AND (c.max_uses = 0 OR c.uses < c.max_uses))`); args.push(nowSec()); }
  if (f.user) { where.push("c.user_id = ?"); args.push(f.user); }
  const { total, rows } = await listPage(db, f, {
    columns: auto + " AS auto, c.id, c.name, c.user_id, c.created_at, c.expires_at, c.max_uses, c.uses, c.last_used_at, c.last_ua, u.name AS u_name, u.username, u.email",
    from: "qr_codes c LEFT JOIN users u ON u.id = c.user_id", where, args, order: CODE_ORDER[f.sort] + ", c.id",
  }).catch((e) => noTable(e) || { total: 0, rows: [] });
  const owner = (c) => nameOf({ name: c.u_name, username: c.username, email: c.email, id: c.user_id });
  const table = listTable(base, f, [["授权码", "Code"], ["主人", "Owner"], ["状态", "State"], ["已用", "Uses"], ["上次登录", "Last sign-in", "used-z", "used", "used"], ["创建时间", "Made", "old", "new", "new"], ["操作", "Actions"]], rows.map((c) => ({ id: "", cells: [
    `<b style="font-weight:500;color:var(--strong);overflow-wrap:anywhere">${escapeHtml(c.name)}</b>${Number(c.auto) === 1 ? ` <span class="tag pri">${t("免确认", "No yes needed")}</span>` : ""}`,
    `<a href="/admin/users/${encodeURIComponent(c.user_id)}" style="overflow-wrap:anywhere">${escapeHtml(owner(c))}</a>`,
    qrCodeLive(c) ? `<span class="tag ok">${t("有效", "Valid")}</span><small>${Number(c.expires_at) ? `${t("到期", "until")} ${day(c.expires_at)}` : t("长期有效", "no end date")}</small>` : `<span class="tag">${t("已失效", "No longer valid")}</span>`,
    `<span class="nw">${Number(c.uses) || 0}${Number(c.max_uses) ? " / " + Number(c.max_uses) : ""}</span>`,
    Number(c.last_used_at) ? `${minute(c.last_used_at)}<small>${escapeHtml(uaName(c.last_ua))}</small>` : `<span class="nil">${t("没有", "none")}</span>`,
    day(c.created_at),
    `<button type="button" class="outbad sm" data-act="qr-code-revoke" data-id="${escapeHtml(c.id)}" data-name="${escapeHtml(c.name)}" data-owner="${escapeHtml(owner(c))}">${t("停用", "Revoke")}</button>`,
  ] })), () => "");
  const one = f.user ? await db.prepare("SELECT id, name, username, email FROM users WHERE id = ?").bind(f.user).first() : null;
  const bar = filterBar(base, f, ["搜索授权码名称或主人", "Search codes or owners"], [
    ["state", [["", "所有状态", "Any state"], ["live", "有效", "Valid"], ["over", "已失效", "No longer valid"]], ["状态", "State"]],
    ["auto", [["", "确认方式不限", "Needs a yes: any"], ["yes", "免确认，扫了直接登录", "No yes needed"], ["no", "每次要主人确认", "Needs the owner's yes"]], ["确认方式", "Needs a yes"]],
    ...(f.user ? [["user", [["", "所有主人", "Any owner"], [f.user, one ? nameOf(one) : f.user, one ? nameOf(one) : f.user]], ["主人", "Owner"]]] : []),
    ["sort", [["new", "新创建的在前", "Newest first"], ["old", "早创建的在前", "Oldest first"], ["used", "最近用过的在前", "Latest used first"], ["used-z", "没用过的在前", "Never used first"]], ["排序", "Order"], "narrow"],
  ]);
  return { title: "授权二维码 Sign-in codes", body: adminHead("授权二维码", "Sign-in codes", `${t("所有用户的固定授权码。自己的在", "Everybody's fixed codes. Make and renew your own on")} <a href="/account">${t("我的账户", "your account page")}</a>${t("里新建和换新。", ".")}`) + listCard(base, f, total, bar, table, ["还没有人创建授权码。", "Nobody has made a code yet."]) };
}

async function adminRegistration(env) {
  const open = await registrationOpen(env);
  const choice = (value, on, zh, en) => `<button type="button" class="tab${on ? " on" : ""}" aria-pressed="${on}" data-act="registration" data-value="${value}">${t(zh, en)}</button>`;
  return { title: "注册 Registration", body: `${adminHead("注册", "Registration")}
<div class="card"><div class="hd"><div><h2>${t("新用户注册", "New accounts")}</h2><small>${t("关闭后，新用户无法注册，也无法通过第三方登录自动创建账户；已有用户不受影响。", "When closed, nobody new can sign up or be created through a sign-in provider; existing users are not affected.")}</small></div>
  <div class="tabs seg" role="group" ${both("新用户注册", "New accounts")}>${choice("open", open, "开放", "Open")}${choice("closed", !open, "关闭", "Closed")}</div></div></div>` };
}

function renderAdmin(tab, page, { csrfToken, origin, qrRequests }) {
  const nav = `<aside class="side"><nav ${both("管理", "Administration")}>${ADMIN_TABS.map(([k, href, zh, en, icon]) => `<a href="${href}"${k === tab ? ' aria-current="page"' : ""}>${icon}${t(zh, en)}</a>`).join("")}</nav></aside>`;
  return renderShell(`${page.title} · 管理 Admin`, `${nav}<div class="pane">
${qrRequests ? renderQrWaiting(qrRequests, true) : ""}
<div id="msg" class="alert hidden" role="status"></div>
${page.body}
</div>
<dialog id="dlg" aria-labelledby="dlg-title"><form method="dialog"><h2 id="dlg-title"></h2><div id="dlg-text"></div>
  <label class="check hidden" id="dlg-also"><input type="checkbox" id="dlg-tick" autocomplete="off"><span id="dlg-also-text"></span></label>
  <div class="actions"><button type="submit" value="" id="dlg-no">${t("取消", "Cancel")}</button><button type="submit" value="yes" id="dlg-yes"></button></div></form></dialog>
<script>
(function() {
  var csrfToken = ${scriptJson(csrfToken)}, origin = ${scriptJson(origin)};
  ${ERROR_SCRIPT}
  ${ADMIN_SCRIPT}
})();
</script>`, { cls: "admin", css: ADMIN_CSS, section: ["管理", "Administration"], navRight: `<a class="btn ghost sm" href="/account">${t("账户", "Account")}</a>` });
}

const ADMIN_SCRIPT = `
  var $ = function(id) { return document.getElementById(id); }, root = document.documentElement;
  var each = function(sel, fn) { Array.prototype.forEach.call(document.querySelectorAll(sel), fn); };
  function english() { return root.getAttribute("data-lang") === "en"; }
  // texts and times in the reader's language and zone
  function speak() {
    var en = english();
    each("[data-zh]", function(e) {
      var s = e.getAttribute(en ? "data-en" : "data-zh"), tag = e.tagName;
      if (tag === "OPTION") { e.textContent = s; return; }
      if (tag === "INPUT") e.placeholder = s;
      if (tag === "A") e.title = s;
      if (!e.labels || !e.labels.length) e.setAttribute("aria-label", s);
    });
    each("time[data-at],time[data-day]", function(e) {
      var at = e.getAttribute("data-at"), when = new Date((at || e.getAttribute("data-day")) * 1000);
      if (+when) e.textContent = at ? when.toLocaleString(en ? "en" : "zh-CN", { dateStyle: en ? "medium" : "short", timeStyle: "short" }) : when.toLocaleDateString(en ? "en" : "zh-CN", { dateStyle: en ? "medium" : "short" });
    });
  }
  speak();
  new MutationObserver(speak).observe(root, { attributes: true, attributeFilter: ["data-lang"] });
  var here = document.querySelector(".side a[aria-current]"), bar = here && here.parentNode;
  if (bar && bar.scrollWidth > bar.clientWidth) bar.scrollLeft = here.offsetLeft - (bar.clientWidth - here.offsetWidth) / 2;

  // what is said once the page is there again
  var notes = { get: function(k) { try { return sessionStorage.getItem(k); } catch (e) { return null; } }, set: function(k, v) { try { v === null ? sessionStorage.removeItem(k) : sessionStorage.setItem(k, v); } catch (e) {} } };
  function say(text, ok, form) {
    var box = (form && form.querySelector(".alert")) || $("msg");
    box.textContent = text; box.className = "alert" + (ok ? " ok" : "");
    if (box === $("msg")) window.scrollTo(0, 0); else box.scrollIntoView({ block: "nearest" });
  }
  var told = notes.get("adm:told");
  if (told) { notes.set("adm:told", null); $("msg").textContent = told; $("msg").className = "alert ok"; }
  function done(text, to) { notes.set("adm:told", text); if (to) location.href = to; else location.reload(); }

  // a list as it was left: remembered in this tab, for the way back to it
  function remember() { if (document.querySelector("[data-filters]")) notes.set("adm:" + location.pathname.replace(/^\\/admin\\/?$/, "/admin/users"), location.search); }
  remember();
  each("a[data-list]", function(a) { a.href = listOf(a.getAttribute("href")); });
  function listOf(path) { return path + (notes.get("adm:" + path) || ""); }

  async function call(data, form) {
    try {
      var r = await fetch("/admin/api", { method: "POST", headers: { "content-type": "application/json", "x-csrf-token": csrfToken }, body: JSON.stringify(data) });
      var d = {}; try { d = await r.json(); } catch (e) {}
      if (r.ok) return d;
      say(E(d.error, "操作失败", "That did not work"), false, form);
    } catch (e) { say(L("没有连上，请再试一次。", "Could not connect. Try again."), false, form); }
    return null;
  }

  // asks in the page: null when called off, else whether the box was ticked
  function sure(title, texts, yes, plain, also) {
    var dlg = $("dlg");
    $("dlg-title").textContent = title; $("dlg-text").textContent = "";
    texts.filter(Boolean).forEach(function(x) { var p = document.createElement("p"); p.textContent = x; $("dlg-text").append(p); });
    $("dlg-yes").textContent = yes; $("dlg-yes").className = plain ? "pri" : "danger"; $("dlg-no").classList.remove("hidden");
    $("dlg-tick").checked = false; $("dlg-also").classList.toggle("hidden", !also); $("dlg-also-text").textContent = also || "";
    dlg.returnValue = ""; dlg.oncancel = null; dlg.showModal(); $("dlg-no").focus();
    return new Promise(function(ok) { dlg.onclose = function() { ok(dlg.returnValue === "yes" ? { also: $("dlg-tick").checked } : null); }; });
  }
  function copy(text, b) {
    var well = function() { var was = b.innerHTML; b.textContent = L("已复制", "Copied"); b.disabled = true; setTimeout(function() { b.innerHTML = was; b.disabled = false; }, 1500); };
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(well, function() {});
    else { var ta = document.createElement("textarea"); ta.value = text; (b.closest("dialog") || document.body).appendChild(ta); ta.select(); try { document.execCommand("copy"); well(); } catch (e) {} ta.remove(); }
  }
  // A secret shown this once, each value with its own copy button. Only
  // "I have saved it" closes it, and goes on to the app's page.
  function showOnce(title, rows, to) {
    var dlg = $("dlg"), box = $("dlg-text");
    $("dlg-title").textContent = title; box.textContent = "";
    rows.forEach(function(r) {
      var lab = document.createElement("p"), line = document.createElement("div"), v = document.createElement("code"), c = document.createElement("button");
      lab.textContent = r[0]; line.className = "secret"; v.textContent = r[1]; c.type = "button"; c.className = "sm"; c.textContent = L("复制", "Copy");
      c.onclick = function() { copy(r[1], c); };
      line.append(v, c); box.append(lab, line);
    });
    var note = document.createElement("p"); box.append(note);
    note.textContent = L("密钥只显示这一次，关掉后就看不到了；丢了只能再生成一个新的。", "The secret is shown only now; once this is closed it can't be seen again, only replaced by a new one.");
    $("dlg-also").classList.add("hidden"); $("dlg-no").classList.add("hidden");
    $("dlg-yes").textContent = L("我已保存", "I have saved it"); $("dlg-yes").className = "pri";
    dlg.oncancel = function(e) { e.preventDefault(); };
    // (a browser may close it at the second Esc all the same: then it is opened again)
    dlg.returnValue = ""; dlg.onclose = function() { if (dlg.returnValue === "yes") { if (to) location.href = to; else location.reload(); } else dlg.showModal(); };
    dlg.showModal(); $("dlg-yes").focus();
  }

  window.addEventListener("pageshow", function(e) {
    // come back to with the browser's own button: the list that shows is the one to return to
    remember();
    if (e.persisted) each('[data-form] button[type="submit"]', function(b) { b.disabled = false; });
  });
  each("[data-filters]", function(f) {
    function go() {
      var p = new URLSearchParams();
      new FormData(f).forEach(function(v, k) { v = String(v).trim(); var s = f.elements[k]; if (v && !(k === "sort" && s.options && s.options[0].value === v)) p.set(k, v); });
      location.href = f.getAttribute("action") + (p.toString() ? "?" + p : "");
    }
    f.addEventListener("submit", function(e) { e.preventDefault(); go(); });
    f.addEventListener("change", function(e) { if (e.target.tagName === "SELECT") go(); });
    // come back to with the browser's own button: what it shows is what is listed
    window.addEventListener("pageshow", function(e) { if (e.persisted) { f.reset(); each("[data-per]", function(s) { Array.prototype.forEach.call(s.options, function(o) { o.selected = o.defaultSelected; }); }); } });
  });
  each("[data-per]", function(s) { s.addEventListener("change", function() { location.href = s.value; }); });

  function val(id) { return $(id).value.trim(); }
  function lines(id) { return $(id).value.split(/\\n+/).map(function(s) { return s.trim(); }).filter(Boolean); }
  function picked(name) { var r = document.querySelector('input[name="' + name + '"]:checked'); return r ? r.value : ""; }
  function ticked(cls) { return Array.prototype.map.call(document.querySelectorAll("." + cls + ":checked"), function(x) { return x.getAttribute("data-m"); }); }
  if ($("pol-all")) $("pol-all").onchange = function() { $("pol-lists").classList.toggle("dim", this.checked); };
  if ($("p-id")) $("p-id").oninput = function() { $("p-cb").textContent = origin + "/login/oauth/" + (this.value || "<id>") + "/callback"; };
  var saved = function() { return L("已保存", "Saved"); };
  var FORMS = {
    "email-add": [function() { return { email: val("em-new") }; }, function() { done(L("邮箱已添加", "Address added")); }],
    "client-create": [function() { return { name: val("c-name"), redirect_uris: $("c-uris").value.split(/\\s+/).filter(Boolean), scopes: val("c-scopes"), confidential: $("c-secret").checked, consent: picked("c-consent") || "always" }; },
      function(d) { var to = "/admin/apps/" + encodeURIComponent(d.client_id); if (d.client_secret) showOnce(L("应用已创建", "App created"), [["Client ID", d.client_id], ["Client Secret", d.client_secret]], to); else done(L("应用已创建", "App created"), to); }],
    "client-update": [function() { return { redirect_uris: $("uris-list").value.split(/\\s+/).filter(Boolean) }; }, function() { done(saved()); }],
    "client-policy": [function() { return { allow_all: $("pol-all").checked, allow_list: lines("pol-list"), allow_url: val("pol-url"), allow_url_auth: $("pol-auth").value,
      login_methods: ticked("lm-m"), mfa_policy: picked("pol-mfa") || "off", mfa_methods: ticked("mm-m"), passkey_skips_mfa: $("pol-pk-skip").checked, consent: picked("pol-consent") || "always" }; }, function() { done(saved()); }],
    "provider-save": [function(f) { return { editing: !!f.dataset.editing, id: val("p-id"), name: val("p-name"), authorize_url: val("p-auth"), token_url: val("p-token"), userinfo_url: val("p-user"), client_id: val("p-cid"), client_secret: $("p-secret").value, scopes: val("p-scopes") }; },
      function(d, sent) { done(saved(), "/admin/providers/" + encodeURIComponent(sent.id.toLowerCase())); }]
  };
  each("[data-form]", function(f) {
    f.addEventListener("submit", async function(e) {
      e.preventDefault();
      // once: a second press while it runs would make a second app
      var b = f.querySelector('button[type="submit"]'), kind = f.getAttribute("data-form"), how = FORMS[kind];
      if (b.disabled) return;
      b.disabled = true;
      var data = how[0](f); data.action = kind; if (f.dataset.id) data.id = f.dataset.id;
      var d = await call(data, f);
      // (stays off when it worked: the page is on its way out, and a second press would do it twice)
      if (d) how[1](d, data); else b.disabled = false;
    });
  });

  // each asks first where that is needed, and says what became of it
  var ACTS = {
    registration: function(b) { return { send: { value: b.getAttribute("data-value") }, told: b.getAttribute("data-value") === "open" ? L("注册已开放", "Registration is open") : L("注册已关闭", "Registration is closed") }; },
    role: function(b) {
      var admin = b.getAttribute("data-role") === "admin";
      return { ask: admin ? [L("把这个用户设为管理员？", "Make this user an administrator?"), [L("管理员能改这里的所有设置，也能管理其他用户。", "Administrators can change every setting here and manage other users.")], L("设为管理员", "Make admin"), true]
        : [L("取消这个用户的管理员身份？", "Remove this user's administrator role?"), [L("之后不能再打开管理页。", "They can no longer open these pages.")], L("取消管理员", "Remove the role")], send: { role: b.getAttribute("data-role") }, told: saved() };
    },
    "email-verify": function(b) { return { send: { email: b.getAttribute("data-email"), verified: b.getAttribute("data-v") === "1" }, told: saved() }; },
    "email-remove": function(b) { return { ask: [L("删除这个邮箱？", "Remove this address?"), [b.getAttribute("data-email"), L("如果它是主要邮箱，会换成这个用户的另一个邮箱。", "If it is the primary one, another of the user's addresses takes its place.")], L("删除", "Remove")], send: { email: b.getAttribute("data-email") }, told: L("邮箱已删除", "Address removed") }; },
    "user-reset-mfa": function() { return { ask: [L("关闭这个用户的两步验证？", "Turn off this user's two-step verification?"), [L("备用码也会失效。用户之后可以重新设置。", "The backup codes stop working too. The user can set it up again.")], L("重置", "Reset")], told: L("两步验证已重置", "Two-step verification reset") }; },
    "client-skips-clear": function() { return { ask: [L("清除这个应用在所有浏览器上记住的授权？", "Clear what every browser remembered for this app?"), [L("之后每个人登录它都会重新询问。", "Everyone is asked again next time.")], L("清除", "Clear")], told: L("已清除", "Cleared") }; },
    "client-secret-reset": function(b) { return { ask: [L("生成新的 Client Secret？", "Make a new client secret?"), [L("旧的会立即失效，用它的应用要换成新的。", "The old one stops working at once; the app must be given the new one.")], L("生成", "Make it")],
      then: function(d) { showOnce(L("新的 Client Secret", "New client secret"), [["Client ID", b.getAttribute("data-id")], ["Client Secret", d.client_secret]]); } }; },
    "client-delete": function() { return { ask: [L("删除这个应用？", "Delete this app?"), [L("使用它的登录会立即失效。", "Sign-ins through it stop working at once.")], L("删除", "Delete")], told: L("应用已删除", "App deleted"), to: listOf("/admin/apps") }; },
    "provider-toggle": function(b) { return { send: { enabled: b.getAttribute("data-on") === "1" }, told: saved() }; },
    "provider-trust-email": function(b) { var on = b.getAttribute("data-on") === "1"; return { ask: on && [L("信任它给的邮箱？", "Trust the addresses it gives?"), [L("只有这个登录方确实核实过用户的邮箱时才打开：打开后它给的邮箱会匹配应用白名单和 Access 的邮箱规则。", "Turn this on only if the provider really checks its users' addresses: the addresses it gives will then match app allowlists and Access email rules.")], L("信任", "Trust")], send: { trust: on }, told: saved() }; },
    "provider-delete": function(b) { var n = +b.getAttribute("data-n"); return { ask: [L("删除这个第三方登录？", "Delete this provider?"), [n ? L("绑定了它的 " + n + " 位用户会失去这种登录方式。", n + " linked user(s) lose this way of signing in.") : L("现在没有用户绑定它。", "Nobody is linked to it now.")], L("删除", "Delete")], told: L("已删除", "Deleted"), to: "/admin/providers" }; },
    "qr-code-revoke": function(b) { return { ask: [L("停用「" + b.getAttribute("data-name") + "」？", "Revoke \\u201c" + b.getAttribute("data-name") + "\\u201d?"), [L("这是 " + b.getAttribute("data-owner") + " 的授权码。二维码马上失效，之后不能再用它登录。", "This code is " + b.getAttribute("data-owner") + "'s. It stops working at once.")], L("停用", "Revoke"), false,
      L("同时退出用它登录的会话", "Also end the sessions signed in with it")], also: "sessions", told: L("授权码已停用", "Code revoked") }; }
  };
  document.addEventListener("click", async function(e) {
    var on = e.target.closest ? e.target : null, b = on && on.closest("[data-act],[data-copy]");
    if (!b) {
      // anywhere on a row opens it, unless text is being picked out
      var row = on && !on.closest("a,button,input,select,label") && on.closest("tr[data-href]");
      if (row && !String(window.getSelection())) { if (e.ctrlKey || e.metaKey) window.open(row.getAttribute("data-href"), "_blank", "noopener"); else location.href = row.getAttribute("data-href"); }
      return;
    }
    if (b.hasAttribute("data-copy")) return copy(b.getAttribute("data-copy"), b);
    var act = b.getAttribute("data-act"), how = ACTS[act](b), data = Object.assign({ action: act }, how.send);
    if (b.hasAttribute("data-id")) data.id = b.getAttribute("data-id");
    if (how.ask) { var yes = await sure.apply(null, how.ask); if (!yes) return; if (how.also) data[how.also] = yes.also; }
    b.disabled = true;
    var d = await call(data);
    b.disabled = false;
    if (d) { if (how.then) how.then(d); else done(how.told, how.to); }
  });
`;

async function handleAdminPage(request, env, url) {
  const session = await getSession(request, env);
  if (!session) return Response.redirect(url.origin + "/login?return_to=" + encodeURIComponent(url.pathname + url.search), 302);
  if (session.user.role !== "admin") return htmlResponse(renderShell("Admin", `<div class="login"><h1>${t("需要管理员权限", "Administrators only")}</h1><p class="sub">${t("你的账户不是管理员。", "Your account is not an administrator.")}</p><a class="btn" href="/account">${t("返回我的账户", "Back to my account")}</a></div>`), 403);
  const ruled = await strictGate(request, env, session);
  if (ruled) return ownPageStopped(request, env, url, session, ruled, url.pathname + url.search, true);
  const [, , tab = "users", ...rest] = url.pathname.replace(/\/$/, "").split("/");
  let id = "", page = null;
  try { id = decodeURIComponent(rest[0] || ""); } catch (_) { rest.push(""); }
  if (rest.length < 2) {
    if (tab === "users") page = id ? await adminUser(env, url, session.user, id) : await adminUsers(env, url);
    else if (tab === "apps") page = id ? await adminApp(env, url, id) : await adminApps(env, url);
    else if (tab === "providers") page = id ? await adminProvider(env, url, id) : await adminProviders(env, url);
    else if (tab === "qr-codes" && !id) page = await adminQrCodes(env, url);
    else if (tab === "registration" && !id) page = await adminRegistration(env);
  }
  const found = !!page;
  if (!page) page = { title: "没有这一页 Not found", body: adminHead("没有这一页", "There is no such page", t("它可能已经被删除了，从旁边的菜单再找找看。", "It may have been deleted. Try the menu.")) };
  return htmlResponse(renderAdmin(tab, page, {
    csrfToken: session.sess.csrf_token || "", origin: url.origin,
    qrRequests: (await qrCodesOf(env, session.user.id)).length ? await qrWaiting(env, session.user.id) : null,
  }), found ? 200 : 404);
}
// </admin-pages>

// ---- Main Router ----

export default {
  async fetch(request, env, _ctx) {
    // while there are sign-in rules, what they decide goes to the node's log
    const notes = [], ended = [];
    const res = await route(request, Object.assign({}, env, { ENDED_SIGN_INS: ended }, rulesOf(env) ? { RULE_NOTES: notes } : {}));
    if (!notes.length && !ended.length) return res;
    const headers = new Headers(res.headers);
    if (notes.length) headers.set("x-fucf-access-note", encodeURIComponent(JSON.stringify(notes.slice(0, 4))));
    if (ended.length) headers.set("x-fucf-access-ended", encodeURIComponent(JSON.stringify(ended.slice(0, 500))));
    return new Response(res.body, { status: res.status, headers });
  },
};

async function route(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();

  if (path === "/healthz" && method === "GET") {
    return jsonResponse({ ok: true, service: "auth.fucloudflare.com" });
  }

  await ensureSchema(env);
  const issuer = env.ISSUER || url.origin;

  const csrfProtectedPostPaths = new Set([
    "/authorize/consent",
    "/login/password",
    "/register",
    "/logout",
    "/login/passkey/begin",
    "/login/passkey/finish",
    "/register/passkey/begin",
    "/register/passkey/finish",
    "/account/passkey/delete",
    "/account/identity/unlink",
    "/account/session/revoke",
    "/account/consent-skip/revoke",
    "/account/email/remove",
    "/account/email/primary",
    "/login/qr/begin",
    "/login/qr/scan",
    "/login/qr/poll",
    "/login/qr/finish",
    "/qr/k/look",
    "/qr/k/ask",
  ]);
  if (method === "POST" && csrfProtectedPostPaths.has(path) && !verifySameOrigin(request, url)) {
    return jsonResponse({ error: "csrf_origin_mismatch" }, 403);
  }

  if (path === "/.well-known/openid-configuration" && method === "GET") {
    return jsonResponse({
      issuer,
      authorization_endpoint: issuer + "/authorize",
      token_endpoint: issuer + "/token",
      userinfo_endpoint: issuer + "/userinfo",
      revocation_endpoint: issuer + "/revoke",
      jwks_uri: issuer + "/.well-known/jwks.json",
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["ES256"],
      scopes_supported: ["openid", "profile", "email", "offline_access"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
      code_challenge_methods_supported: ["S256"],
      claims_supported: ["sub", "iss", "aud", "exp", "iat", "auth_time", "amr", "at_hash", "nonce", "email", "email_verified", "name", "preferred_username", "role", "picture", "providers"],
    });
  }

  if (path === "/.well-known/jwks.json" && method === "GET") {
    const key = await getSigningKey(env);
    return jsonResponse({ keys: [key.jwk] }, 200, { "cache-control": "public, max-age=300" });
  }

  if (path === "/authorize" && method === "GET") return handleAuthorize(request, env, url);
  if (path === "/authorize/consent" && method === "POST") return handleAuthorizeConsent(request, env, url);
  if (path === "/token" && method === "POST") return handleToken(request, env, url);
  if (path === "/revoke" && method === "POST") return handleRevoke(request, env);
  if (path === "/userinfo" && (method === "GET" || method === "POST")) return handleUserinfo(request, env);

  if (path === "/login" && method === "GET") {
    const providers = await listConfiguredOAuthProviders(env);
    const returnTo = url.searchParams.get("return_to") || "/account";
    const pendingId = url.searchParams.get("pending") || "";
    const waiting = await pendingFor(env, pendingId || pendingOf(returnTo));
    return htmlResponse(renderLoginPage({
      providers,
      returnTo,
      pendingId,
      appName: waiting ? waiting.client.name : "",
      canOnce: !!waiting,
      canQr: !(waiting && waiting.pending.relogin),
      once: url.searchParams.get("once") === "1",
      errorMsg: (url.searchParams.get("error") || "").slice(0, 64),
      canRegister: await registrationOpen(env),
      checks: env.SIGN_IN_CHECK === "on",
    }));
  }
  if (path === "/login/password" && method === "POST") return handlePasswordLogin(request, env, url);
  if (path === "/register" && method === "POST") return handleRegister(request, env, url);
  if (path === "/logout" && method === "POST") return handleLogout(request, env, url);
  if (path === "/logout") return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "POST" });

  if (path === "/login/passkey/begin" && method === "POST") return handlePasskeyLoginBegin(request, env, url);
  if (path === "/login/passkey/finish" && method === "POST") return handlePasskeyLoginFinish(request, env, url);
  if (path === "/register/passkey/begin" && method === "POST") return handlePasskeyRegisterBegin(request, env, url);
  if (path === "/register/passkey/finish" && method === "POST") return handlePasskeyRegisterFinish(request, env, url);

  if (path === "/login/qr/begin" && method === "POST") return handleQrBegin(request, env, url);
  if (path === "/login/qr/poll" && method === "POST") return handleQrPoll(request, env);
  if (path === "/login/qr/finish" && method === "POST") return handleQrFinish(request, env, url);
  if (path === "/qr/claim" && method === "POST") return handleQrClaim(request, env, url);
  if (path === "/qr/approve" && method === "POST") return handleQrApprove(request, env, url);
  if (path === "/qr/refuse" && method === "POST") return handleQrRefuse(request, env, url);
  if (path === "/login/qr/scan" && method === "POST") return handleQrAsk(request, env, url, true);
  if (path === "/qr/k/ask" && method === "POST") return handleQrAsk(request, env, url, false);
  if (path === "/qr/k/look" && method === "POST") return handleQrLook(request, env);
  if (path === "/qr/scan.js" && method === "GET") {
    return new Response(QR_SCAN_SCRIPT, { headers: securityHeaders({ "content-type": "text/javascript; charset=utf-8", "cache-control": "no-store" }) });
  }
  if (path === "/qr/k" && method === "GET") {
    const session = await getSession(request, env);
    return htmlResponse(renderQrAskPage({ user: session && session.user }));
  }
  const qrMatch = /^\/qr\/([A-Za-z0-9_-]{22})$/.exec(path);
  if (qrMatch && method === "GET") return handleQrPage(request, env, url, qrMatch[1]);
  const qrCodesMatch = /^\/account\/qr\/(create|auto|renew|revoke|renew-all|revoke-all)$/.exec(path);
  if (qrCodesMatch && method === "POST") return handleQrCodes(request, env, url, qrCodesMatch[1]);
  if (path === "/account/qr/waiting" && method === "GET") {
    const session = await getSession(request, env);
    if (!session) return jsonResponse({ error: "unauthorized" }, 401);
    return jsonResponse({ waiting: await qrWaiting(env, session.user.id) });
  }

  const oauthCbMatch = /^\/login\/oauth\/([a-zA-Z0-9_-]+)\/callback$/.exec(path);
  if (oauthCbMatch && method === "GET") {
    return handleExternalOAuthCallback(request, env, url, oauthCbMatch[1]);
  }
  const oauthStartMatch = /^\/login\/oauth\/([a-zA-Z0-9_-]+)$/.exec(path);
  if (oauthStartMatch && method === "GET") {
    return handleExternalOAuthStart(request, env, url, oauthStartMatch[1]);
  }

  if (path === "/mfa" && method === "GET") return handleMfaPage(request, env, url);
  if (path === "/mfa/verify" && method === "POST") return handleMfaVerify(request, env, url);
  if (path === "/mfa/passkey/begin" && method === "POST") return handleMfaPasskeyBegin(request, env, url);
  if (path === "/mfa/passkey/finish" && method === "POST") return handleMfaPasskeyFinish(request, env, url);
  if (path === "/account/totp/setup" && method === "POST") return handleTotpSetup(request, env, url);
  if (path === "/account/totp/confirm" && method === "POST") return handleTotpConfirm(request, env, url);
  if (path === "/account/totp/disable" && method === "POST") return handleTotpDisable(request, env, url);
  if (path === "/account/backup/regenerate" && method === "POST") return handleBackupRegenerate(request, env, url);
  if (path === "/account/mfa/always" && method === "POST") return handleMfaAlways(request, env, url);

  if ((path === "/" || path === "/account") && method === "GET") return handleAccountPage(request, env);
  if ((path === "/admin" || (path.startsWith("/admin/") && path !== "/admin/api")) && method === "GET") return handleAdminPage(request, env, url);
  if (path === "/admin/api" && method === "POST") return handleAdminApi(request, env, url);

  if (path === "/account/passkey/delete" && method === "POST") {
    const session = await getSession(request, env);
    if (!session) return jsonResponse({ error: "unauthorized" }, 401);
    const body = await parseRequestParams(request);
    const suppliedCsrf = request.headers.get("x-csrf-token") || body.csrf_token;
    if (!suppliedCsrf || !session.sess.csrf_token || !timingSafeEqual(String(suppliedCsrf), session.sess.csrf_token)) {
      return jsonResponse({ error: "invalid_csrf_token" }, 403);
    }
    const ruled = await strictGate(request, env, session);
    if (ruled) return ownCallStopped(request, env, session, ruled, "/account");
    await env.AUTH_DB.prepare("DELETE FROM passkeys WHERE id = ? AND user_id = ?")
      .bind(String(body.id || ""), session.user.id).run();
    return jsonResponse({ ok: true });
  }
  if (path === "/account/identity/link" && method === "POST") return handleIdentityLink(request, env, url);
  if ((path === "/account/password" || path === "/account/password/remove") && method === "POST") return handleAccountPassword(request, env, url, path.endsWith("/remove"));
  if (path === "/account/identity/unlink" && method === "POST") {
    const session = await getSession(request, env);
    if (!session) return jsonResponse({ error: "unauthorized" }, 401);
    const body = await parseRequestParams(request);
    const suppliedCsrf = request.headers.get("x-csrf-token") || body.csrf_token;
    if (!suppliedCsrf || !session.sess.csrf_token || !timingSafeEqual(String(suppliedCsrf), session.sess.csrf_token)) {
      return jsonResponse({ error: "invalid_csrf_token" }, 403);
    }
    const ruled = await strictGate(request, env, session);
    if (ruled) return ownCallStopped(request, env, session, ruled, "/account");
    const provider = String(body.provider || "");
    if ((await userEmails(env, session.user.id)).some((e) => emailSources(e).join(" ") === "oauth:" + provider && ruleNamesEmail(env, e.email))) {
      return jsonResponse({ error: "email_in_rule" }, 409);
    }
    await env.AUTH_DB.prepare("DELETE FROM federated_identities WHERE provider = ? AND user_id = ?")
      .bind(provider, session.user.id).run();
    if (provider) await dropProviderEmails(env, session.user.id, provider);
    return jsonResponse({ ok: true });
  }
  if ((path === "/account/email/remove" || path === "/account/email/primary") && method === "POST") {
    return handleAccountEmail(request, env, path);
  }
  // one remembered "don't ask again" of the user's own: gone, so that
  // browser is asked again (its cookie then matches nothing)
  if (path === "/account/consent-skip/revoke" && method === "POST") {
    const session = await getSession(request, env);
    if (!session) return jsonResponse({ error: "unauthorized" }, 401);
    const body = await parseRequestParams(request);
    const suppliedCsrf = request.headers.get("x-csrf-token") || body.csrf_token;
    if (!suppliedCsrf || !session.sess.csrf_token || !timingSafeEqual(String(suppliedCsrf), session.sess.csrf_token)) {
      return jsonResponse({ error: "invalid_csrf_token" }, 403);
    }
    const id = String(body.id || "");
    if (!id) return jsonResponse({ error: "invalid_request" }, 400);
    const r = await env.AUTH_DB.prepare("DELETE FROM consent_skips WHERE id = ? AND user_id = ?").bind(id, session.user.id).run();
    if (!(r && r.meta && r.meta.changes)) return jsonResponse({ error: "not_found" }, 404);
    return jsonResponse({ ok: true });
  }
  if (path === "/account/session/revoke" && method === "POST") {
    const session = await getSession(request, env);
    if (!session) return jsonResponse({ error: "unauthorized" }, 401);
    const body = await parseRequestParams(request);
    const suppliedCsrf = request.headers.get("x-csrf-token") || body.csrf_token;
    if (!suppliedCsrf || !session.sess.csrf_token || !timingSafeEqual(String(suppliedCsrf), session.sess.csrf_token)) {
      return jsonResponse({ error: "invalid_csrf_token" }, 403);
    }
    let targetSid = String(body.sid || "");
    if (!targetSid) return jsonResponse({ error: "invalid_request" }, 400);
    if (/^[0-9a-f]{32}$/.test(targetSid)) {
      for (const s of await sessionsOf(env, session.user.id)) if ((await sessionRef(s.sid)) === targetSid) targetSid = s.sid;
    }
    const targetSess = await env.AUTH_KV.get("session:" + targetSid, { type: "json" });
    if (!targetSess) return jsonResponse({ error: "session_not_found" }, 404);
    if (targetSess.user_id !== session.user.id) return jsonResponse({ error: "forbidden" }, 403);
    signInOver(env, targetSess);
    await env.AUTH_KV.delete("session:" + targetSid);
    await dropQrApprovals(env, targetSid);
    await dropIndex(env, session.user.id, targetSid);
    return jsonResponse({ ok: true });
  }

  return jsonResponse({ error: "not_found" }, 404);
}
