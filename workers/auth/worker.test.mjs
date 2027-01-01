import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import worker, { QR_DRAW_SCRIPT, QR_READ_SCRIPT } from "./worker.js";
import { readFile } from "node:fs/promises";
import { readQr } from "./read-qr.mjs";

// what the pages draw their codes with
const { qrMatrix, qrSvg } = new Function(QR_DRAW_SCRIPT + "; return { qrMatrix, qrSvg };")();

function makeKv() {
  const store = new Map();
  return {
    async get(key, opts) {
      const entry = store.get(String(key));
      if (!entry) return null;
      if (entry.exp && Date.now() / 1000 > entry.exp) {
        store.delete(String(key));
        return null;
      }
      const type = typeof opts === "string" ? opts : (opts && opts.type) || "text";
      if (type === "json") return JSON.parse(entry.val);
      return entry.val;
    },
    async put(key, val, opts = {}) {
      if (opts.expirationTtl !== undefined && opts.expirationTtl < 60) {
        throw new Error("KV expirationTtl must be >= 60");
      }
      const exp = opts.expirationTtl ? Date.now() / 1000 + opts.expirationTtl : null;
      store.set(String(key), { val: String(val), exp, metadata: opts.metadata || null });
    },
    async delete(key) {
      store.delete(String(key));
    },
    // as fucf lists: by name, at most 1000 at a time, each with when it ends
    async list({ prefix = "", limit = 1000, cursor = "" } = {}) {
      const now = Date.now() / 1000;
      const names = [...store.keys()].filter((k) => k.startsWith(prefix) && k > cursor && !(store.get(k).exp <= now && store.get(k).exp)).sort();
      const keys = names.slice(0, limit).map((k) => Object.assign({ name: k }, store.get(k).exp ? { expiration: Math.floor(store.get(k).exp) } : {}));
      return names.length > limit ? { keys, list_complete: false, cursor: keys.at(-1).name } : { keys, list_complete: true };
    },
  };
}

function makeD1() {
  const db = new DatabaseSync(":memory:");
  class Stmt {
    constructor(sql, params = []) {
      this.sql = sql;
      this.params = params;
    }
    bind(...vals) {
      for (const v of vals) {
        if (v === undefined) throw new TypeError("D1_TYPE_ERROR: undefined not supported");
      }
      return new Stmt(this.sql, vals);
    }
    async first(col) {
      const row = db.prepare(this.sql).get(...this.params);
      if (!row) return null;
      return col ? row[col] : Object.assign({}, row);
    }
    async run() {
      const upper = this.sql.trim().toUpperCase();
      if (upper.startsWith("SELECT") || upper.startsWith("PRAGMA")) {
        const results = db.prepare(this.sql).all(...this.params).map((r) => Object.assign({}, r));
        return { results, success: true, meta: {} };
      }
      if (!inBatch) writeTrips++;
      const info = db.prepare(this.sql).run(...this.params);
      return { results: [], success: true, meta: { changes: info.changes } };
    }
    async all() {
      return this.run();
    }
  }
  let execCalls = 0;
  // Each statement that writes is a trip to the database's primary on the
  // fleet; a batch is one trip, and one transaction.
  let writeTrips = 0;
  let inBatch = false;
  let batches = Promise.resolve();
  return {
    get execCalls() { return execCalls; },
    get writeTrips() { return writeTrips; },
    prepare(sql) {
      return new Stmt(sql);
    },
    // (one after the other, as the database's primary takes them)
    batch(stmts) {
      const turn = batches.then(() => this.together(stmts));
      batches = turn.catch(() => {});
      return turn;
    },
    async together(stmts) {
      writeTrips++;
      inBatch = true;
      db.exec("BEGIN");
      try {
        const out = [];
        for (const s of stmts) out.push(await s.run());
        db.exec("COMMIT");
        return out;
      } catch (e) {
        db.exec("ROLLBACK");
        throw e;
      } finally {
        inBatch = false;
      }
    },
    async exec(sql) {
      execCalls++;
      db.exec(sql);
      return { count: 1 };
    },
  };
}

function makeEnv(extra = {}) {
  return Object.assign(
    {
      AUTH_KV: makeKv(),
      AUTH_DB: makeD1(),
      LINUXDO_CLIENT_ID: "ld-client-123",
      LINUXDO_CLIENT_SECRET: "ld-secret-456",
      // these tests sign several people up; the default is tested on its own
      REGISTRATION: "open",
    },
    extra
  );
}

function extractCookie(res, name) {
  const sc = res.headers.get("set-cookie") || "";
  const m = new RegExp(name + "=([^;]+)").exec(sc);
  return m ? `${name}=${m[1]}` : "";
}

// The CSRF token the pages of this session carry.
async function csrfOfSession(env, cookie) {
  return (await env.AUTH_KV.get("session:" + decodeURIComponent(/fucf_auth_sid=([^;]+)/.exec(cookie)[1]), { type: "json" })).csrf_token;
}

async function sha256B64u(str) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Buffer.from(digest).toString("base64url");
}

function p1363ToDer(sig64) {
  const encodeInt = (bytes) => {
    let i = 0;
    while (i < bytes.length - 1 && bytes[i] === 0) i++;
    let s = bytes.subarray(i);
    if (s[0] & 0x80) s = Buffer.concat([Buffer.from([0]), s]);
    return Buffer.concat([Buffer.from([0x02, s.length]), s]);
  };
  const r = encodeInt(Buffer.from(sig64.subarray(0, 32)));
  const s = encodeInt(Buffer.from(sig64.subarray(32, 64)));
  return Buffer.concat([Buffer.from([0x30, r.length + s.length]), r, s]);
}

function encodeCborAttestation(authData) {
  // CBOR map { "fmt": "none", "attStmt": {}, "authData": bstr }
  const encStr = (s) => {
    const b = Buffer.from(s, "utf8");
    return Buffer.concat([Buffer.from([0x60 | b.length]), b]);
  };
  const lenHdr = (major, len) => {
    if (len < 24) return Buffer.from([(major << 5) | len]);
    if (len < 256) return Buffer.from([(major << 5) | 24, len]);
    return Buffer.from([(major << 5) | 25, len >> 8, len & 0xff]);
  };
  return Buffer.concat([
    Buffer.from([0xa3]),
    encStr("fmt"), encStr("none"),
    encStr("attStmt"), Buffer.from([0xa0]),
    encStr("authData"), lenHdr(2, authData.length), authData,
  ]);
}

function encodeCoseP256(x, y) {
  // CBOR map { 1: 2, 3: -7, -1: 1, -2: bstr(32), -3: bstr(32) }
  return Buffer.concat([
    Buffer.from([0xa5]),
    Buffer.from([0x01, 0x02]), // 1: 2 (EC2)
    Buffer.from([0x03, 0x26]), // 3: -7 (ES256)
    Buffer.from([0x20, 0x01]), // -1: 1 (P-256)
    Buffer.from([0x21, 0x58, 0x20]), Buffer.from(x), // -2: x
    Buffer.from([0x22, 0x58, 0x20]), Buffer.from(y), // -3: y
  ]);
}

test("OIDC discovery and JWKS endpoints", async () => {
  const env = makeEnv();
  const discRes = await worker.fetch(new Request("https://auth.fucloudflare.com/.well-known/openid-configuration"), env, {});
  assert.equal(discRes.status, 200);
  const disc = await discRes.json();
  assert.equal(disc.issuer, "https://auth.fucloudflare.com");
  assert.equal(disc.authorization_endpoint, "https://auth.fucloudflare.com/authorize");
  assert.equal(disc.token_endpoint, "https://auth.fucloudflare.com/token");
  assert.equal(disc.userinfo_endpoint, "https://auth.fucloudflare.com/userinfo");
  assert.deepEqual(disc.code_challenge_methods_supported, ["S256"]);

  const jwksRes = await worker.fetch(new Request("https://auth.fucloudflare.com/.well-known/jwks.json"), env, {});
  assert.equal(jwksRes.status, 200);
  const jwks = await jwksRes.json();
  assert.equal(jwks.keys.length, 1);
  assert.equal(jwks.keys[0].kty, "EC");
  assert.equal(jwks.keys[0].crv, "P-256");
  assert.equal(jwks.keys[0].alg, "ES256");
});

test("Register, password login, OAuth2 PKCE authorize -> token -> userinfo -> refresh -> revoke", async () => {
  const env = makeEnv();

  // Register
  const regRes = await worker.fetch(new Request("https://auth.fucloudflare.com/register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      email: "alice@example.com",
      username: "alice",
      name: "Alice",
      password: "super-secret-password",
    }),
  }), env, {});
  assert.equal(regRes.status, 201);
  const cookie = extractCookie(regRes, "fucf_auth_sid");
  assert.ok(cookie.startsWith("fucf_auth_sid="));

  // Duplicate register -> 409
  const dupRes = await worker.fetch(new Request("https://auth.fucloudflare.com/register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "alice@example.com", username: "alice2", password: "super-secret-password" }),
  }), env, {});
  assert.equal(dupRes.status, 409);

  // Wrong password -> 401
  const badPwRes = await worker.fetch(new Request("https://auth.fucloudflare.com/login/password", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ identifier: "alice", password: "wrong" }),
  }), env, {});
  assert.equal(badPwRes.status, 401);

  // Authorize with PKCE S256
  const codeVerifier = "verifier-random-string-1234567890-abcdef";
  const codeChallenge = await sha256B64u(codeVerifier);
  const authUrl = new URL("https://auth.fucloudflare.com/authorize");
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", "dashboard-fucloudflare");
  authUrl.searchParams.set("redirect_uri", "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback");
  authUrl.searchParams.set("scope", "openid profile email offline_access");
  authUrl.searchParams.set("state", "st-xyz");
  authUrl.searchParams.set("nonce", "nonce-123");
  authUrl.searchParams.set("code_challenge", codeChallenge);
  authUrl.searchParams.set("code_challenge_method", "S256");

  const authRes = await worker.fetch(new Request(authUrl.toString(), { headers: { cookie } }), env, {});
  assert.equal(authRes.status, 302);
  const redirLoc = new URL(authRes.headers.get("location"));
  assert.equal(redirLoc.origin, "https://dashboard.fucloudflare.com");
  assert.equal(redirLoc.searchParams.get("state"), "st-xyz");
  const code = redirLoc.searchParams.get("code");
  assert.ok(code);

  // Wrong PKCE verifier -> 400
  const badTokRes = await worker.fetch(new Request("https://auth.fucloudflare.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      client_id: "dashboard-fucloudflare",
      redirect_uri: "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback",
      code_verifier: "wrong-verifier",
    }).toString(),
  }), env, {});
  assert.equal(badTokRes.status, 400);

  // Note: code is single-use, so re-authorize for valid exchange
  const authRes2 = await worker.fetch(new Request(authUrl.toString(), { headers: { cookie } }), env, {});
  const code2 = new URL(authRes2.headers.get("location")).searchParams.get("code");

  const tokRes = await worker.fetch(new Request("https://auth.fucloudflare.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: code2,
      client_id: "dashboard-fucloudflare",
      redirect_uri: "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback",
      code_verifier: codeVerifier,
    }).toString(),
  }), env, {});
  assert.equal(tokRes.status, 200);
  const tokens = await tokRes.json();
  assert.ok(tokens.access_token);
  assert.ok(tokens.id_token);
  assert.ok(tokens.refresh_token);
  assert.equal(tokens.token_type, "Bearer");

  // Userinfo
  const uiRes = await worker.fetch(new Request("https://auth.fucloudflare.com/userinfo", {
    headers: { authorization: "Bearer " + tokens.access_token },
  }), env, {});
  assert.equal(uiRes.status, 200);
  const ui = await uiRes.json();
  assert.equal(ui.email, "alice@example.com");
  assert.equal(ui.preferred_username, "alice");

  // Refresh token
  const rtRes = await worker.fetch(new Request("https://auth.fucloudflare.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: tokens.refresh_token,
      client_id: "dashboard-fucloudflare",
    }).toString(),
  }), env, {});
  assert.equal(rtRes.status, 200);
  const rtTokens = await rtRes.json();
  assert.ok(rtTokens.access_token);
  assert.notEqual(rtTokens.refresh_token, tokens.refresh_token);

  // Revoke access token & verify userinfo returns 401
  const revRes = await worker.fetch(new Request("https://auth.fucloudflare.com/revoke", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ token: rtTokens.access_token }).toString(),
  }), env, {});
  assert.equal(revRes.status, 200);

  const uiRevoked = await worker.fetch(new Request("https://auth.fucloudflare.com/userinfo", {
    headers: { authorization: "Bearer " + rtTokens.access_token },
  }), env, {});
  assert.equal(uiRevoked.status, 401);
});

test("Passkey WebAuthn registration and assertion", async () => {
  const env = makeEnv();
  const regRes = await worker.fetch(new Request("https://auth.fucloudflare.com/register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "bob@example.com", username: "bob", password: "password1234" }),
  }), env, {});
  const cookie = extractCookie(regRes, "fucf_auth_sid");

  // Begin passkey registration
  const beginReg = await worker.fetch(new Request("https://auth.fucloudflare.com/register/passkey/begin", {
    method: "POST",
    headers: { cookie, "content-type": "application/json", "x-csrf-token": await csrfOfSession(env, cookie) },
    body: "{}",
  }), env, {});
  assert.equal(beginReg.status, 200);
  const regOpts = await beginReg.json();

  // Generate ECDSA P-256 keypair simulating authenticator
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const x = rawPub.subarray(1, 33);
  const y = rawPub.subarray(33, 65);
  const cose = encodeCoseP256(x, y);
  const credId = crypto.getRandomValues(new Uint8Array(16));
  const rpHash = Buffer.from(await crypto.subtle.digest("SHA-256", Buffer.from("auth.fucloudflare.com")));
  const flags = Buffer.from([0x41]); // UP + AT
  const signCount = Buffer.from([0, 0, 0, 1]);
  const aaguid = Buffer.alloc(16);
  const credIdLen = Buffer.from([0, credId.length]);
  const authData = Buffer.concat([rpHash, flags, signCount, aaguid, credIdLen, credId, cose]);
  const attestationObject = encodeCborAttestation(authData);

  const clientDataReg = Buffer.from(JSON.stringify({
    type: "webauthn.create",
    challenge: regOpts.publicKey.challenge,
    origin: "https://auth.fucloudflare.com",
  }));

  const finReg = await worker.fetch(new Request("https://auth.fucloudflare.com/register/passkey/finish", {
    method: "POST",
    headers: { cookie, "x-csrf-token": await csrfOfSession(env, cookie), "content-type": "application/json" },
    body: JSON.stringify({
      challenge_id: regOpts.challenge_id,
      name: "Test YubiKey",
      response: {
        clientDataJSON: clientDataReg.toString("base64url"),
        attestationObject: attestationObject.toString("base64url"),
      },
    }),
  }), env, {});
  assert.equal(finReg.status, 200);
  const finRegJson = await finReg.json();
  assert.equal(finRegJson.ok, true);

  // Begin passkey login
  const beginLogin = await worker.fetch(new Request("https://auth.fucloudflare.com/login/passkey/begin", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}",
  }), env, {});
  assert.equal(beginLogin.status, 200);
  const loginOpts = await beginLogin.json();

  const clientDataAuth = Buffer.from(JSON.stringify({
    type: "webauthn.get",
    challenge: loginOpts.publicKey.challenge,
    origin: "https://auth.fucloudflare.com",
  }));
  const authDataLogin = Buffer.concat([rpHash, Buffer.from([0x01]), Buffer.from([0, 0, 0, 2])]);
  const clientHash = Buffer.from(await crypto.subtle.digest("SHA-256", clientDataAuth));
  const signedBytes = Buffer.concat([authDataLogin, clientHash]);
  const sig64 = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, signedBytes));
  const sigDer = p1363ToDer(sig64);

  const finLogin = await worker.fetch(new Request("https://auth.fucloudflare.com/login/passkey/finish", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      challenge_id: loginOpts.challenge_id,
      rawId: Buffer.from(credId).toString("base64url"),
      response: {
        clientDataJSON: clientDataAuth.toString("base64url"),
        authenticatorData: authDataLogin.toString("base64url"),
        signature: sigDer.toString("base64url"),
      },
    }),
  }), env, {});
  assert.equal(finLogin.status, 200);
  const pkCookie = extractCookie(finLogin, "fucf_auth_sid");
  assert.ok(pkCookie.startsWith("fucf_auth_sid="));
  // the signature counter of this authenticator stays 0 (as synced passkeys do): sign-ins are counted anyway
  const account = await (await worker.fetch(new Request("https://auth.fucloudflare.com/account", { headers: { cookie: pkCookie } }), env, {})).text();
  assert.ok(account.includes("登录 1 次") && account.includes("1 sign-in,"), "the passkey's sign-ins are counted");
});

test("Linux.do Connect OAuth2 login and account page Kumo UI + CSP", async () => {
  const env = makeEnv();
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u === "https://connect.linux.do/oauth2/token") {
      return new Response(JSON.stringify({ access_token: "ld-access-tok" }), { status: 200 });
    }
    if (u === "https://connect.linux.do/api/user") {
      return new Response(JSON.stringify({
        id: 4242,
        username: "linuxdoer",
        name: "LinuxDo User",
        email: "ld@example.com",
        avatar_template: "/user_avatar/linux.do/linuxdoer/{size}/1.png",
      }), { status: 200 });
    }
    throw new Error("Unexpected fetch: " + u);
  };

  try {
    const startRes = await worker.fetch(new Request("https://auth.fucloudflare.com/login/oauth/linuxdo?return_to=%2Faccount"), env, {});
    assert.equal(startRes.status, 302);
    const loc = new URL(startRes.headers.get("location"));
    assert.equal(loc.origin, "https://connect.linux.do");
    const state = loc.searchParams.get("state");
    assert.ok(state);

    // finished in another browser (the starter's link sent to somebody): nothing happens
    const elsewhere = await worker.fetch(new Request(`https://auth.fucloudflare.com/login/oauth/linuxdo/callback?code=ldcode&state=${state}`), env, {});
    assert.equal(elsewhere.status, 302);
    const back = new URL(elsewhere.headers.get("location"));
    assert.equal(back.pathname, "/login", "back to the sign-in page, which says why");
    assert.equal(back.searchParams.get("error"), "oauth_no_cookie");
    assert.equal(back.searchParams.get("return_to"), "/account");
    assert.equal(extractCookie(elsewhere, "fucf_auth_sid"), "");
    const page = await (await worker.fetch(new Request(back.toString()), env, {})).text();
    assert.ok(page.includes("这次登录没接上"), "the sign-in page explains it");
    // another browser's binder: nothing either
    const other = await worker.fetch(new Request(`https://auth.fucloudflare.com/login/oauth/linuxdo/callback?code=ldcode&state=${state}`, { headers: { cookie: "fucf_auth_ext=" + "A".repeat(32) } }), env, {});
    assert.equal(new URL(other.headers.get("location")).searchParams.get("error"), "oauth_other_browser");
    assert.equal(extractCookie(other, "fucf_auth_sid"), "");
    const binder = extractCookie(startRes, "fucf_auth_ext");
    assert.ok(binder, "the browser that started it holds the binder");
    // the cookies as an edge hands on a browser's several Cookie fields (Firefox, HTTP/2):
    // joined with ", ", the binder last, after a clearance and another cookie
    const crumbs = ["fcf_clearance=1765000000.abcdef", "bad=%E0%A4%A", binder].join(", ");
    const cbRes = await worker.fetch(new Request(`https://auth.fucloudflare.com/login/oauth/linuxdo/callback?code=ldcode&state=${state}`, { headers: { cookie: crumbs } }), env, {});
    assert.equal(cbRes.status, 302);
    const cookie = extractCookie(cbRes, "fucf_auth_sid");
    assert.ok(cookie.startsWith("fucf_auth_sid="));

    const accRes = await worker.fetch(new Request("https://auth.fucloudflare.com/account", { headers: { cookie } }), env, {});
    assert.equal(accRes.status, 200);
    const csp = accRes.headers.get("content-security-policy") || "";
    assert.ok(csp.includes("frame-ancestors 'none'"));
    const html = await accRes.text();
    assert.ok(html.includes("LinuxDo User"));
    assert.ok(html.includes("data-mode"));
    assert.ok(html.includes("#d97757"), "the panel's clay accent");
    assert.ok(html.includes('data-l="zh"') && html.includes('data-l="en"'), "both languages");
    assert.ok(html.includes("通行密钥") && html.includes("Passkeys"));
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Consent flow, edge cases, confidential client Basic auth, account management & logout", async () => {
  const env = makeEnv();

  // Register user
  const regRes = await worker.fetch(new Request("https://auth.fucloudflare.com/register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "carol@example.com", username: "carol", password: "password1234" }),
  }), env, {});
  const cookie = extractCookie(regRes, "fucf_auth_sid");

  // Insert an untrusted confidential client
  const secretHashBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("top-secret"));
  const secretHash = Buffer.from(secretHashBuf).toString("hex");
  await env.AUTH_DB.prepare(
    "INSERT INTO oauth_clients (client_id, client_secret_hash, name, redirect_uris, scopes, require_pkce, trusted, created_at) VALUES (?, ?, ?, ?, ?, 1, 0, ?)"
  ).bind("app-untrusted", secretHash, "Untrusted App", JSON.stringify(["https://app.example.com/cb"]), "openid email", 1000).run();

  // Unknown client -> 400
  const unkRes = await worker.fetch(new Request("https://auth.fucloudflare.com/authorize?response_type=code&client_id=nope&redirect_uri=https://app.example.com/cb"), env, {});
  assert.equal(unkRes.status, 400);

  // Unregistered redirect_uri -> 400
  const badRedir = await worker.fetch(new Request("https://auth.fucloudflare.com/authorize?response_type=code&client_id=app-untrusted&redirect_uri=https://evil.example.com/cb"), env, {});
  assert.equal(badRedir.status, 400);

  // Missing PKCE -> 302 error=invalid_request
  const noPkce = await worker.fetch(new Request("https://auth.fucloudflare.com/authorize?response_type=code&client_id=app-untrusted&redirect_uri=https://app.example.com/cb&state=s1"), env, {});
  assert.equal(noPkce.status, 302);
  assert.equal(new URL(noPkce.headers.get("location")).searchParams.get("error"), "invalid_request");

  // prompt=none when logged out -> 302 error=login_required
  const codeVerifier = "carol-verifier-1234567890-abcdef";
  const codeChallenge = await sha256B64u(codeVerifier);
  const promptNone = await worker.fetch(new Request(`https://auth.fucloudflare.com/authorize?response_type=code&client_id=app-untrusted&redirect_uri=https://app.example.com/cb&code_challenge=${codeChallenge}&code_challenge_method=S256&prompt=none&state=s2`), env, {});
  assert.equal(promptNone.status, 302);
  assert.equal(new URL(promptNone.headers.get("location")).searchParams.get("error"), "login_required");

  // Logged-in untrusted client -> renders consent page
  const consentPageRes = await worker.fetch(new Request(`https://auth.fucloudflare.com/authorize?response_type=code&client_id=app-untrusted&redirect_uri=https://app.example.com/cb&code_challenge=${codeChallenge}&code_challenge_method=S256&state=s3`, {
    headers: { cookie },
  }), env, {});
  assert.equal(consentPageRes.status, 200);
  const consentHtml = await consentPageRes.text();
  assert.ok(consentHtml.includes("Authorize Untrusted App"));
  const m = /name="pending_id"\s+value="([^"]+)"/.exec(consentHtml);
  assert.ok(m);
  const pendingId = m[1];

  // Submit consent allow
  const allowRes = await worker.fetch(new Request("https://auth.fucloudflare.com/authorize/consent", {
    method: "POST",
    headers: { cookie, "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ pending_id: pendingId, decision: "allow", csrf_token: await csrfOfSession(env, cookie) }).toString(),
  }), env, {});
  assert.equal(allowRes.status, 302);
  const code = new URL(allowRes.headers.get("location")).searchParams.get("code");
  assert.ok(code);

  // Token exchange using Basic auth
  const basic = Buffer.from("app-untrusted:top-secret").toString("base64");
  const tokRes = await worker.fetch(new Request("https://auth.fucloudflare.com/token", {
    method: "POST",
    headers: {
      authorization: "Basic " + basic,
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: "https://app.example.com/cb",
      code_verifier: codeVerifier,
    }).toString(),
  }), env, {});
  assert.equal(tokRes.status, 200);

  // Replay code -> 400 invalid_grant
  const replayRes = await worker.fetch(new Request("https://auth.fucloudflare.com/token", {
    method: "POST",
    headers: {
      authorization: "Basic " + basic,
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: "https://app.example.com/cb",
      code_verifier: codeVerifier,
    }).toString(),
  }), env, {});
  assert.equal(replayRes.status, 400);

  // Login page check
  const loginRes = await worker.fetch(new Request("https://auth.fucloudflare.com/login"), env, {});
  assert.equal(loginRes.status, 200);
  const loginHtml = await loginRes.text();
  assert.ok(loginHtml.includes("Continue with Linux.do Connect"));

  // Logout clears session
  const logoutRes = await worker.fetch(new Request("https://auth.fucloudflare.com/logout", {
    method: "POST",
    headers: { cookie, accept: "application/json" },
  }), env, {});
  assert.equal(logoutRes.status, 200);
  const accAfterLogout = await worker.fetch(new Request("https://auth.fucloudflare.com/account", { headers: { cookie } }), env, {});
  assert.equal(accAfterLogout.status, 302);
});

test("Security & OAuth2 regressions: SSO pending return_to, open redirect, refresh client auth, scope escalation, schema exec once, identity conflict", async () => {
  const env = makeEnv();

  // 1. ensureSchema only runs db.exec once even across multiple requests
  await worker.fetch(new Request("https://auth.fucloudflare.com/.well-known/openid-configuration"), env, {});
  await worker.fetch(new Request("https://auth.fucloudflare.com/.well-known/jwks.json"), env, {});
  assert.equal(env.AUTH_DB.execCalls, 1);

  // 2. /authorize while logged out preserves pending_id in Linux.do OAuth button
  const codeVerifier = "sso-verifier-1234567890-abcdef";
  const codeChallenge = await sha256B64u(codeVerifier);
  const authUrl = new URL("https://auth.fucloudflare.com/authorize");
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", "dashboard-fucloudflare");
  authUrl.searchParams.set("redirect_uri", "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback");
  authUrl.searchParams.set("scope", "openid profile email");
  authUrl.searchParams.set("state", "sso-st");
  authUrl.searchParams.set("code_challenge", codeChallenge);
  authUrl.searchParams.set("code_challenge_method", "S256");

  const loginPromptRes = await worker.fetch(new Request(authUrl.toString()), env, {});
  assert.equal(loginPromptRes.status, 200);
  const loginPromptHtml = await loginPromptRes.text();
  const ldHrefMatch = /href="(\/login\/oauth\/linuxdo\?[^"]+)"/.exec(loginPromptHtml);
  assert.ok(ldHrefMatch, "Linux.do button should include return_to query param");
  const ldHref = ldHrefMatch[1].replace(/&amp;/g, "&");
  assert.ok(ldHref.includes("return_to=%2Fauthorize%3Fpending%3D"));

  // 3. Open redirect blocked on /register, /login/password, /login/oauth/:provider
  const regEvil = await worker.fetch(new Request("https://auth.fucloudflare.com/register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      email: "dave@example.com",
      username: "dave",
      password: "password1234",
      return_to: "//evil.com/phish",
    }),
  }), env, {});
  assert.equal(regEvil.status, 201);
  assert.equal((await regEvil.json()).redirect, "/account");
  const daveCookie = extractCookie(regEvil, "fucf_auth_sid");

  const loginEvil = await worker.fetch(new Request("https://auth.fucloudflare.com/login/password", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      identifier: "dave",
      password: "password1234",
      return_to: "https://evil.com",
    }),
  }), env, {});
  assert.equal(loginEvil.status, 200);
  assert.equal((await loginEvil.json()).redirect, "/account");

  // 4. Confidential client refresh_token requires client_secret
  const secretHash = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("sec-123"))).toString("hex");
  await env.AUTH_DB.prepare(
    "INSERT INTO oauth_clients (client_id, client_secret_hash, name, redirect_uris, scopes, require_pkce, trusted, created_at) VALUES (?, ?, ?, ?, ?, 1, 0, ?)"
  ).bind("conf-app", secretHash, "Conf App", JSON.stringify(["https://conf.example.com/cb"]), "openid profile", 1000).run();

  // Authorize with scope=openid (untrusted)
  const cAuth1 = await worker.fetch(new Request(
    `https://auth.fucloudflare.com/authorize?response_type=code&client_id=conf-app&redirect_uri=https://conf.example.com/cb&scope=openid&code_challenge=${codeChallenge}&code_challenge_method=S256&state=s1`,
    { headers: { cookie: daveCookie } }
  ), env, {});
  assert.equal(cAuth1.status, 200);
  const p1 = /name="pending_id"\s+value="([^"]+)"/.exec(await cAuth1.text())[1];
  const allow1 = await worker.fetch(new Request("https://auth.fucloudflare.com/authorize/consent", {
    method: "POST",
    headers: { cookie: daveCookie, "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ pending_id: p1, decision: "allow", csrf_token: await csrfOfSession(env, daveCookie) }).toString(),
  }), env, {});
  const code1 = new URL(allow1.headers.get("location")).searchParams.get("code");

  const tok1 = await worker.fetch(new Request("https://auth.fucloudflare.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: code1,
      client_id: "conf-app",
      client_secret: "sec-123",
      redirect_uri: "https://conf.example.com/cb",
      code_verifier: codeVerifier,
    }).toString(),
  }), env, {});
  assert.equal(tok1.status, 200);
  const rt1 = (await tok1.json()).refresh_token;

  // Refresh without secret -> 401 invalid_client
  const badRt = await worker.fetch(new Request("https://auth.fucloudflare.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: rt1,
      client_id: "conf-app",
    }).toString(),
  }), env, {});
  assert.equal(badRt.status, 401);

  // 5. Scope escalation requires fresh consent (and prompt=none returns consent_required)
  const escPromptNone = await worker.fetch(new Request(
    `https://auth.fucloudflare.com/authorize?response_type=code&client_id=conf-app&redirect_uri=https://conf.example.com/cb&scope=openid%20profile&code_challenge=${codeChallenge}&code_challenge_method=S256&prompt=none&state=esc`,
    { headers: { cookie: daveCookie } }
  ), env, {});
  assert.equal(escPromptNone.status, 302);
  assert.equal(new URL(escPromptNone.headers.get("location")).searchParams.get("error"), "consent_required");
});

test("Security audit fixes: IDOR session revoke, unverified OAuth email, duplicate passkey 409, backslash redirect, signCount rollback, CSRF & GET /logout 405, spent_tokens replay, PBKDF2 & no dynamic callback", async () => {
  const env = makeEnv();

  // Register Alice and Bob
  const aliceReg = await worker.fetch(new Request("https://auth.fucloudflare.com/register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "alice@example.com", username: "alice", password: "password1234" }),
  }), env, {});
  assert.equal(aliceReg.status, 201);
  const aliceCookie = extractCookie(aliceReg, "fucf_auth_sid");
  const aliceSid = decodeURIComponent(aliceCookie.split("=")[1]);

  const bobReg = await worker.fetch(new Request("https://auth.fucloudflare.com/register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "bob@example.com", username: "bob", password: "password1234" }),
  }), env, {});
  assert.equal(bobReg.status, 201);
  const bobCookie = extractCookie(bobReg, "fucf_auth_sid");
  const bobSid = decodeURIComponent(bobCookie.split("=")[1]);

  // 1. Password hash uses PBKDF2 in Node WebCrypto
  const aliceRow = await env.AUTH_DB.prepare("SELECT id, password_hash FROM users WHERE email = ?").bind("alice@example.com").first();
  assert.ok(aliceRow.password_hash.startsWith("pbkdf2$600000$"));

  // 2. Dynamic requestOrigin + "/callback" is NOT registered
  const dynCb = await worker.fetch(new Request(
    "https://auth.fucloudflare.com/authorize?response_type=code&client_id=dashboard-fucloudflare&redirect_uri=https://auth.fucloudflare.com/callback&code_challenge=abc&code_challenge_method=S256"
  ), env, {});
  assert.equal(dynCb.status, 400);

  // 3. IDOR in POST /account/session/revoke
  const idorRes = await worker.fetch(new Request("https://auth.fucloudflare.com/account/session/revoke", {
    method: "POST",
    headers: { cookie: aliceCookie, "content-type": "application/json", "x-csrf-token": await csrfOfSession(env, aliceCookie) },
    body: JSON.stringify({ sid: bobSid }),
  }), env, {});
  assert.equal(idorRes.status, 403);
  // Bob's session must still be active
  const bobAcc = await worker.fetch(new Request("https://auth.fucloudflare.com/account", { headers: { cookie: bobCookie } }), env, {});
  assert.equal(bobAcc.status, 200);

  // Non-existent session -> 404
  const missingSessRes = await worker.fetch(new Request("https://auth.fucloudflare.com/account/session/revoke", {
    method: "POST",
    headers: { cookie: aliceCookie, "content-type": "application/json", "x-csrf-token": await csrfOfSession(env, aliceCookie) },
    body: JSON.stringify({ sid: "non-existent-sid" }),
  }), env, {});
  assert.equal(missingSessRes.status, 404);

  // 4. Open redirect via backslash & control chars
  const bsLogin = await worker.fetch(new Request("https://auth.fucloudflare.com/login/password", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ identifier: "alice", password: "password1234", return_to: "/\\evil.com" }),
  }), env, {});
  assert.equal(bsLogin.status, 200);
  assert.equal((await bsLogin.json()).redirect, "/account");

  const ctrlLogin = await worker.fetch(new Request("https://auth.fucloudflare.com/login/password", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ identifier: "alice", password: "password1234", return_to: "/foo\x07bar" }),
  }), env, {});
  assert.equal(ctrlLogin.status, 200);
  assert.equal((await ctrlLogin.json()).redirect, "/account");

  // 5. GET /logout -> 405 & cross-origin POST CSRF -> 403
  const getLogout = await worker.fetch(new Request("https://auth.fucloudflare.com/logout", {
    method: "GET",
    headers: { cookie: aliceCookie },
  }), env, {});
  assert.equal(getLogout.status, 405);

  const csrfLogout = await worker.fetch(new Request("https://auth.fucloudflare.com/logout", {
    method: "POST",
    headers: { cookie: aliceCookie, origin: "https://evil.example" },
  }), env, {});
  assert.equal(csrfLogout.status, 403);

  const csrfNullOrigin = await worker.fetch(new Request("https://auth.fucloudflare.com/account/session/revoke", {
    method: "POST",
    headers: { cookie: aliceCookie, origin: "null", "content-type": "application/json" },
    body: JSON.stringify({ sid: aliceSid }),
  }), env, {});
  assert.equal(csrfNullOrigin.status, 403);

  const csrfBadToken = await worker.fetch(new Request("https://auth.fucloudflare.com/account/session/revoke", {
    method: "POST",
    headers: { cookie: aliceCookie, "x-csrf-token": "wrong-token", "content-type": "application/json" },
    body: JSON.stringify({ sid: aliceSid }),
  }), env, {});
  assert.equal(csrfBadToken.status, 403);

  // 6. Federated identity unverified email auto-link block + OAuth state spent_tokens replay
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u === "https://connect.linux.do/oauth2/token") {
      return new Response(JSON.stringify({ access_token: "ld-tok" }), { status: 200 });
    }
    if (u === "https://connect.linux.do/api/user") {
      return new Response(JSON.stringify({
        id: 99999,
        username: "attacker",
        name: "Attacker",
        email: "alice@example.com",
        // email_verified NOT true
      }), { status: 200 });
    }
    throw new Error("Unexpected fetch: " + u);
  };
  try {
    const stRes = await worker.fetch(new Request("https://auth.fucloudflare.com/login/oauth/linuxdo"), env, {});
    const st = new URL(stRes.headers.get("location")).searchParams.get("state");
    // Snapshot KV state to simulate concurrent replay before KV delete
    const savedState = await env.AUTH_KV.get("oauth_state:" + st);

    const binder = extractCookie(stRes, "fucf_auth_ext");
    const cb1 = await worker.fetch(new Request(`https://auth.fucloudflare.com/login/oauth/linuxdo/callback?code=c1&state=${st}`, { headers: { cookie: binder } }), env, {});
    assert.equal(cb1.status, 302);

    // Attacker must NOT be linked to Alice's user_id
    const fedRow = await env.AUTH_DB.prepare("SELECT user_id FROM federated_identities WHERE id = ?").bind("linuxdo:99999").first();
    assert.ok(fedRow);
    assert.notEqual(fedRow.user_id, aliceRow.id);

    // Restore KV state to simulate race condition; spent_tokens must still block replay
    await env.AUTH_KV.put("oauth_state:" + st, savedState, { expirationTtl: 600 });
    const cbReplay = await worker.fetch(new Request(`https://auth.fucloudflare.com/login/oauth/linuxdo/callback?code=c1&state=${st}`, { headers: { cookie: binder } }), env, {});
    assert.equal(cbReplay.status, 400);
  } finally {
    globalThis.fetch = origFetch;
  }

  // 7. Duplicate passkey registration -> 409 & signCount rollback -> 401
  const beginReg = await worker.fetch(new Request("https://auth.fucloudflare.com/register/passkey/begin", {
    method: "POST",
    headers: { cookie: aliceCookie, "x-csrf-token": await csrfOfSession(env, aliceCookie), "content-type": "application/json" },
    body: "{}",
  }), env, {});
  const regOpts = await beginReg.json();
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const cose = encodeCoseP256(rawPub.subarray(1, 33), rawPub.subarray(33, 65));
  const credId = crypto.getRandomValues(new Uint8Array(16));
  const rpHash = Buffer.from(await crypto.subtle.digest("SHA-256", Buffer.from("auth.fucloudflare.com")));
  const authData = Buffer.concat([rpHash, Buffer.from([0x41]), Buffer.from([0, 0, 0, 5]), Buffer.alloc(16), Buffer.from([0, credId.length]), credId, cose]);
  const attestationObject = encodeCborAttestation(authData);
  const clientDataReg = Buffer.from(JSON.stringify({
    type: "webauthn.create",
    challenge: regOpts.publicKey.challenge,
    origin: "https://auth.fucloudflare.com",
  }));

  const finReg = await worker.fetch(new Request("https://auth.fucloudflare.com/register/passkey/finish", {
    method: "POST",
    headers: { cookie: aliceCookie, "x-csrf-token": await csrfOfSession(env, aliceCookie), "content-type": "application/json" },
    body: JSON.stringify({
      challenge_id: regOpts.challenge_id,
      response: { clientDataJSON: clientDataReg.toString("base64url"), attestationObject: attestationObject.toString("base64url") },
    }),
  }), env, {});
  assert.equal(finReg.status, 200);

  // Bob attempts to register the same credential ID -> 409
  const bobBegin = await worker.fetch(new Request("https://auth.fucloudflare.com/register/passkey/begin", {
    method: "POST",
    headers: { cookie: bobCookie, "x-csrf-token": await csrfOfSession(env, bobCookie), "content-type": "application/json" },
    body: "{}",
  }), env, {});
  const bobOpts = await bobBegin.json();
  const bobClientData = Buffer.from(JSON.stringify({
    type: "webauthn.create",
    challenge: bobOpts.publicKey.challenge,
    origin: "https://auth.fucloudflare.com",
  }));
  const bobFin = await worker.fetch(new Request("https://auth.fucloudflare.com/register/passkey/finish", {
    method: "POST",
    headers: { cookie: bobCookie, "x-csrf-token": await csrfOfSession(env, bobCookie), "content-type": "application/json" },
    body: JSON.stringify({
      challenge_id: bobOpts.challenge_id,
      response: { clientDataJSON: bobClientData.toString("base64url"), attestationObject: attestationObject.toString("base64url") },
    }),
  }), env, {});
  assert.equal(bobFin.status, 409);

  // signCount rollback: stored=5, attempt signCount=0 and signCount=5 -> 401
  for (const badCount of [0, 5, 3]) {
    const bl = await worker.fetch(new Request("https://auth.fucloudflare.com/login/passkey/begin", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    }), env, {});
    const lo = await bl.json();
    const cd = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: lo.publicKey.challenge, origin: "https://auth.fucloudflare.com" }));
    const ad = Buffer.concat([rpHash, Buffer.from([0x01]), Buffer.from([0, 0, 0, badCount])]);
    const ch = Buffer.from(await crypto.subtle.digest("SHA-256", cd));
    const sig64 = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, Buffer.concat([ad, ch])));
    const fl = await worker.fetch(new Request("https://auth.fucloudflare.com/login/passkey/finish", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        challenge_id: lo.challenge_id,
        rawId: Buffer.from(credId).toString("base64url"),
        response: {
          clientDataJSON: cd.toString("base64url"),
          authenticatorData: ad.toString("base64url"),
          signature: p1363ToDer(sig64).toString("base64url"),
        },
      }),
    }), env, {});
    assert.equal(fl.status, 401);
  }

  // 8. pending_auth single-use replay on GET /authorize?pending=... (trusted client)
  const cc = await sha256B64u("pending-replay-verifier-1234567890");
  const unauthAuth = await worker.fetch(new Request(
    `https://auth.fucloudflare.com/authorize?response_type=code&client_id=dashboard-fucloudflare&redirect_uri=https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback&code_challenge=${cc}&code_challenge_method=S256&state=p1`
  ), env, {});
  assert.equal(unauthAuth.status, 200);
  const pHtml = await unauthAuth.text();
  const pMatch = /pending=([A-Za-z0-9_-]+)/.exec(pHtml);
  assert.ok(pMatch);
  const pId = pMatch[1];
  const savedPending = await env.AUTH_KV.get("pending_auth:" + pId);
  const resAuth1 = await worker.fetch(new Request(`https://auth.fucloudflare.com/authorize?pending=${pId}`, {
    headers: { cookie: aliceCookie },
  }), env, {});
  assert.equal(resAuth1.status, 302);
  await env.AUTH_KV.put("pending_auth:" + pId, savedPending, { expirationTtl: 600 });
  const resAuthReplay = await worker.fetch(new Request(`https://auth.fucloudflare.com/authorize?pending=${pId}`, {
    headers: { cookie: aliceCookie },
  }), env, {});
  assert.equal(resAuthReplay.status, 400);

  // 9. Referer / Sec-Fetch-Site CSRF & POST /logout csrf_token validation
  const csrfReferer = await worker.fetch(new Request("https://auth.fucloudflare.com/logout", {
    method: "POST",
    headers: { cookie: aliceCookie, referer: "https://evil.example/form" },
  }), env, {});
  assert.equal(csrfReferer.status, 403);

  const csrfSecFetch = await worker.fetch(new Request("https://auth.fucloudflare.com/logout", {
    method: "POST",
    headers: { cookie: aliceCookie, "sec-fetch-site": "cross-site" },
  }), env, {});
  assert.equal(csrfSecFetch.status, 403);

  const csrfLogoutToken = await worker.fetch(new Request("https://auth.fucloudflare.com/logout", {
    method: "POST",
    headers: { cookie: aliceCookie, "x-csrf-token": "wrong-logout-token" },
  }), env, {});
  assert.equal(csrfLogoutToken.status, 403);

  // 10. Boa runtime fallback (no crypto.subtle.deriveBits) -> hmac256$10000$
  const origDeriveBits = crypto.subtle.deriveBits;
  Object.defineProperty(crypto.subtle, "deriveBits", { value: undefined, configurable: true });
  try {
    const boaReg = await worker.fetch(new Request("https://auth.fucloudflare.com/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "boa@example.com", username: "boauser", password: "password1234" }),
    }), env, {});
    assert.equal(boaReg.status, 201);
    const boaRow = await env.AUTH_DB.prepare("SELECT password_hash FROM users WHERE email = ?").bind("boa@example.com").first();
    assert.ok(boaRow.password_hash.startsWith("hmac256$10000$"));
    const boaLogin = await worker.fetch(new Request("https://auth.fucloudflare.com/login/password", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ identifier: "boauser", password: "password1234" }),
    }), env, {});
    assert.equal(boaLogin.status, 200);
  } finally {
    Object.defineProperty(crypto.subtle, "deriveBits", { value: origDeriveBits, configurable: true });
  }
});

test("Admin: registration switch, roles, apps and providers are set on the auth site", async () => {
  const env = makeEnv({ LINUXDO_CLIENT_ID: "", LINUXDO_CLIENT_SECRET: "" });
  const base = "https://auth.fucloudflare.com";
  const reg = async (username) => {
    const r = await worker.fetch(new Request(base + "/register", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: `${username}@example.com`, username, password: "a long password here" }),
    }), env, {});
    return r;
  };
  const r1 = await reg("boss");
  assert.equal(r1.status, 201);
  const boss = extractCookie(r1, "fucf_auth_sid");
  const r2 = await reg("someone");
  const someone = extractCookie(r2, "fucf_auth_sid");

  // not an admin yet: the page says so, the API refuses
  const denied = await worker.fetch(new Request(base + "/admin", { headers: { cookie: boss } }), env, {});
  assert.equal(denied.status, 403);
  await env.AUTH_DB.prepare("UPDATE users SET role = 'admin' WHERE username = ?").bind("boss").run();

  const page = await worker.fetch(new Request(base + "/admin", { headers: { cookie: boss } }), env, {});
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.ok(html.includes("管理") && html.includes("Administration") && html.includes("someone"));
  const csrf = /var csrfToken = "([^"]+)"/.exec(html)[1];
  const acc = await (await worker.fetch(new Request(base + "/account", { headers: { cookie: boss } }), env, {})).text();
  assert.ok(acc.includes('href="/admin"'), "admins see the way to the admin page");

  const api = (cookie, data, token = csrf) => worker.fetch(new Request(base + "/admin/api", {
    method: "POST",
    headers: Object.assign({ "content-type": "application/json", origin: base, cookie }, token ? { "x-csrf-token": token } : {}),
    body: JSON.stringify(data),
  }), env, {});
  assert.equal((await api(someone, { action: "registration", value: "closed" })).status, 403, "only admins");
  assert.equal((await api(boss, { action: "registration", value: "closed" }, "")).status, 403, "the CSRF token is required");

  // close registration: no sign-up, no new users through a provider, the tab is gone
  assert.equal((await api(boss, { action: "registration", value: "closed" })).status, 200);
  const closed = await reg("latecomer");
  assert.equal(closed.status, 403);
  assert.equal((await closed.json()).error, "registration_closed");
  const login = await (await worker.fetch(new Request(base + "/login"), env, {})).text();
  assert.ok(login.includes('class="tabs hidden"'));
  const withError = await (await worker.fetch(new Request(base + "/login?error=registration_closed"), env, {})).text();
  assert.ok(withError.includes("注册已关闭"));
  assert.equal((await api(boss, { action: "registration", value: "open" })).status, 200);
  assert.equal((await reg("latecomer")).status, 201);

  // roles: the last admin stays
  const ids = Object.fromEntries(((await env.AUTH_DB.prepare("SELECT id, username FROM users").all()).results).map((u) => [u.username, u.id]));
  assert.equal((await api(boss, { action: "role", id: ids.boss, role: "user" })).status, 409);
  assert.equal((await api(boss, { action: "role", id: ids.someone, role: "admin" })).status, 200);
  assert.equal((await env.AUTH_DB.prepare("SELECT role FROM users WHERE id = ?").bind(ids.someone).first()).role, "admin");

  // apps: a confidential client gets its secret once, stored only as a hash
  const created = await api(boss, { action: "client-create", name: "Blog", redirect_uris: ["https://blog.example.com/cb"], scopes: "openid email", confidential: true });
  assert.equal(created.status, 200);
  const c = await created.json();
  assert.ok(c.client_id.startsWith("app_") && c.client_secret.startsWith("sec_"));
  const row = await env.AUTH_DB.prepare("SELECT client_secret_hash, require_pkce FROM oauth_clients WHERE client_id = ?").bind(c.client_id).first();
  assert.ok(row.client_secret_hash && row.client_secret_hash !== c.client_secret && row.require_pkce === 0);
  assert.equal((await api(boss, { action: "client-create", name: "Bad", redirect_uris: ["http://evil.example.com/cb"] })).status, 400, "plain http only for localhost");
  assert.equal((await api(boss, { action: "client-delete", id: "dashboard-fucloudflare" })).status, 403, "the dashboard's client stays");
  assert.equal((await api(boss, { action: "client-delete", id: c.client_id })).status, 200);

  // providers: saved, shown on the sign-in page, secret kept when editing, can be switched off
  const prov = { action: "provider-save", id: "linuxdo", name: "Linux.do Connect", authorize_url: "https://connect.linux.do/oauth2/authorize",
    token_url: "https://connect.linux.do/oauth2/token", userinfo_url: "https://connect.linux.do/api/user", client_id: "cid", client_secret: "csecret", scopes: "read" };
  assert.equal((await api(boss, prov)).status, 200);
  assert.ok((await (await worker.fetch(new Request(base + "/login"), env, {})).text()).includes("Continue with Linux.do Connect"));
  assert.equal((await api(boss, Object.assign({}, prov, { editing: true, client_secret: "", name: "Linux.do" }))).status, 200);
  assert.equal((await env.AUTH_DB.prepare("SELECT client_secret FROM oauth_providers WHERE id = 'linuxdo'").first()).client_secret, "csecret");
  assert.equal((await api(boss, { action: "provider-toggle", id: "linuxdo", enabled: false })).status, 200);
  assert.ok(!(await (await worker.fetch(new Request(base + "/login"), env, {})).text()).includes("Linux.do"));
});

test("A database from an older version gets the newer tables", async () => {
  const env = makeEnv();
  // what an earlier version left behind: no settings table
  await env.AUTH_DB.exec(`
    CREATE TABLE oauth_clients (client_id TEXT PRIMARY KEY, client_secret_hash TEXT, name TEXT NOT NULL, redirect_uris TEXT NOT NULL,
      scopes TEXT NOT NULL DEFAULT 'openid profile email', require_pkce INTEGER NOT NULL DEFAULT 1, trusted INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
    CREATE TABLE spent_tokens (jti TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
  `);
  const res = await worker.fetch(new Request("https://auth.fucloudflare.com/login"), env, {});
  assert.equal(res.status, 200);
  const t = await env.AUTH_DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='settings'").first();
  assert.ok(t, "the settings table was added");
});

test("A database from an older version gets the newer tables", async () => {
  const env = makeEnv();
  // what an earlier version left behind: no settings table
  await env.AUTH_DB.exec(`
    CREATE TABLE oauth_clients (client_id TEXT PRIMARY KEY, client_secret_hash TEXT, name TEXT NOT NULL, redirect_uris TEXT NOT NULL,
      scopes TEXT NOT NULL DEFAULT 'openid profile email', require_pkce INTEGER NOT NULL DEFAULT 1, trusted INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
    CREATE TABLE spent_tokens (jti TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
  `);
  const res = await worker.fetch(new Request("https://auth.fucloudflare.com/login"), env, {});
  assert.equal(res.status, 200);
  const t = await env.AUTH_DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='settings'").first();
  assert.ok(t, "the settings table was added");
});

test("Signing out with the account page's form works under the page's referrer policy", async () => {
  const env = makeEnv();
  const base = "https://auth.fucloudflare.com";
  const reg = await worker.fetch(new Request(base + "/register", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "out@example.com", username: "out", password: "a long password here" }),
  }), env, {});
  const cookie = extractCookie(reg, "fucf_auth_sid");
  const page = await worker.fetch(new Request(base + "/account", { headers: { cookie } }), env, {});
  assert.equal(page.headers.get("referrer-policy"), "same-origin");
  const csrf = /name="csrf_token" value="([^"]+)"/.exec(await page.text())[1];
  const post = (headers) => worker.fetch(new Request(base + "/logout", {
    method: "POST", redirect: "manual",
    headers: Object.assign({ "content-type": "application/x-www-form-urlencoded", cookie }, headers),
    body: "csrf_token=" + encodeURIComponent(csrf),
  }), env, {});
  // another site posting the form: refused
  assert.equal((await post({ origin: "null", "sec-fetch-site": "cross-site" })).status, 403);
  assert.equal((await post({ origin: "null" })).status, 403, "no browser vouching for it");
  // what a browser sends for our own form (older pages had a no-referrer policy)
  const out = await post({ origin: "null", "sec-fetch-site": "same-origin" });
  assert.equal(out.status, 302);
});

test("Registration: the first account may sign up, then nobody until an administrator opens it", async () => {
  const env = makeEnv({ REGISTRATION: undefined, LINUXDO_CLIENT_ID: "", LINUXDO_CLIENT_SECRET: "" });
  const base = "https://auth.fucloudflare.com";
  const reg = (username) => worker.fetch(new Request(base + "/register", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: `${username}@example.com`, username, password: "a long password here" }),
  }), env, {});
  const first = await reg("owner");
  assert.equal(first.status, 201, "the first account is made");
  // anybody else claiming an address (say, an administrator's) is refused
  const second = await reg("stranger");
  assert.equal(second.status, 403);
  assert.equal((await second.json()).error, "registration_closed");
  const page = await (await worker.fetch(new Request(base + "/login"), env, {})).text();
  assert.ok(page.includes('class="tabs hidden"'), "no sign-up tab");
  // an administrator opens it on /admin
  await env.AUTH_DB.prepare("INSERT INTO settings (key, value) VALUES ('registration', 'open')").run();
  assert.equal((await reg("invited")).status, 201);
  // and REGISTRATION=closed closes even the first
  const closedEnv = makeEnv({ REGISTRATION: "closed" });
  const r = await worker.fetch(new Request(base + "/register", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "a@example.com", username: "a", password: "a long password here" }),
  }), closedEnv, {});
  assert.equal(r.status, 403);
});

test("The trusted panel client sends codes only to this install's panel when it is known", async () => {
  const env = makeEnv({ PANEL_ORIGIN: "https://panel.example.com/" });
  await worker.fetch(new Request("https://auth.example.com/.well-known/openid-configuration"), env, {});
  const row = await env.AUTH_DB.prepare("SELECT redirect_uris FROM oauth_clients WHERE client_id = ?").bind("dashboard-fucloudflare").first();
  assert.deepEqual(JSON.parse(row.redirect_uris), ["https://panel.example.com/client/v4/auth/oauth/callback"]);
});

// ---- apps decide who may use them, how one signs in, and the second step ----

function b32decode(s) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, value = 0;
  const out = [];
  for (const ch of s.replace(/[\s=]/g, "").toUpperCase()) {
    value = (value << 5) | A.indexOf(ch);
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

async function totpFor(secret, step) {
  const { createHmac } = await import("node:crypto");
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const mac = createHmac("sha1", b32decode(secret)).update(msg).digest();
  const off = mac[19] & 15;
  return String((mac.readUInt32BE(off) & 0x7fffffff) % 1000000).padStart(6, "0");
}

function policyWorld(extra = {}) {
  const env = makeEnv(Object.assign({ LINUXDO_CLIENT_ID: "", LINUXDO_CLIENT_SECRET: "" }, extra));
  const base = "https://auth.fucloudflare.com";
  const call = (path, init = {}) => worker.fetch(new Request(base + path, init), env, {});
  const reg = async (username) => {
    const r = await call("/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: `${username}@example.com`, username, password: "a long password here" }) });
    assert.equal(r.status, 201);
    return extractCookie(r, "fucf_auth_sid");
  };
  const login = async (username) => {
    const r = await call("/login/password", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ identifier: username, password: "a long password here" }) });
    assert.equal(r.status, 200);
    return extractCookie(r, "fucf_auth_sid");
  };
  const csrfOf = async (cookie, page = "/account") => /var csrfToken = "([^"]+)"/.exec(await (await call(page, { headers: { cookie } })).text())[1];
  const post = async (cookie, path, data) => {
    const csrf = await csrfOf(cookie);
    return call(path, { method: "POST", headers: { "content-type": "application/json", origin: base, cookie, "x-csrf-token": csrf }, body: JSON.stringify(data) });
  };
  const authorize = async (cookie, extra = {}) => {
    const u = new URL(base + "/authorize");
    const params = Object.assign({
      response_type: "code", client_id: "dashboard-fucloudflare", redirect_uri: "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback",
      scope: "openid email offline_access", state: "s", code_challenge: await sha256B64u("verifier-verifier-verifier-verifier-1"), code_challenge_method: "S256",
    }, extra);
    for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
    return call(u.pathname + u.search, { headers: cookie ? { cookie } : {} });
  };
  const follow = (cookie, res) => call(new URL(res.headers.get("location"), base).pathname + new URL(res.headers.get("location"), base).search, { headers: { cookie } });
  const codeOf = (res) => res.status === 302 && new URL(res.headers.get("location")).origin === "https://dashboard.fucloudflare.com" ? new URL(res.headers.get("location")).searchParams.get("code") : null;
  return { env, base, call, reg, login, csrfOf, post, authorize, follow, codeOf };
}

test("Apps: everybody by default, a list kept here, the app's own list behind an Authorization header, and a list that applies to refreshes too", async () => {
  const w = policyWorld();
  const boss = await w.reg("boss");
  await w.env.AUTH_DB.prepare("UPDATE users SET role = 'admin' WHERE username = 'boss'").run();
  const alice = await w.reg("alice");
  const carol = await w.reg("carol");
  const adminCsrf = await w.csrfOf(boss, "/admin");
  const admin = (data) => w.call("/admin/api", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie: boss, "x-csrf-token": adminCsrf }, body: JSON.stringify(Object.assign({ id: "dashboard-fucloudflare" }, data)) });

  // the panel takes every registered user unless told otherwise
  assert.ok(w.codeOf(await w.authorize(carol)), "everybody with an account by default");
  const before = await w.authorize(alice);
  const tokRes = await w.call("/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({
    grant_type: "authorization_code", code: w.codeOf(before), client_id: "dashboard-fucloudflare",
    redirect_uri: "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback", code_verifier: "verifier-verifier-verifier-verifier-1" }).toString() });
  const tokens = await tokRes.json();
  assert.ok(tokens.refresh_token);

  // a list kept here
  assert.equal((await admin({ action: "client-policy", allow_all: false, allow_list: [] })).status, 400, "a list that lets nobody in is refused");
  const listed = await admin({ action: "client-policy", allow_all: false, allow_list: ["ALICE"] });
  assert.equal(listed.status, 200);
  assert.equal((await listed.json()).warning, "admins_not_listed", "told that no administrator is on it");
  for (const at of ["/admin/apps", "/admin/apps/dashboard-fucloudflare"]) assert.ok((await (await w.call(at, { headers: { cookie: boss } })).text()).includes("名单里没有管理员"), at);
  assert.ok(w.codeOf(await w.authorize(boss)), "administrators are not kept out by the list");
  assert.ok(w.codeOf(await w.authorize(alice)), "on the list (names match whatever their case)");
  const no = await w.authorize(carol);
  assert.equal(no.status, 403);
  assert.ok((await no.text()).includes("没有访问权限"));
  const silent = await w.authorize(carol, { prompt: "none" });
  assert.equal(new URL(silent.headers.get("location")).searchParams.get("error"), "access_denied");

  // the app's own list, fetched with its Authorization value; that value never shows
  const realFetch = globalThis.fetch;
  const seen = [];
  let serve = (req) => new Response(JSON.stringify({ users: ["carol"] }), { headers: { "content-type": "application/json" } });
  globalThis.fetch = async (input, init = {}) => {
    const req = new Request(input, init);
    seen.push([req.url, req.headers.get("authorization")]);
    return serve(req);
  };
  try {
    assert.equal((await admin({ action: "client-policy", allow_url: "http://lists.example/allow" })).status, 400, "HTTPS only");
    assert.equal((await admin({ action: "client-policy", allow_url: "https://lists.example/allow", allow_url_auth: "Bearer s3cret" })).status, 200);
    assert.ok(w.codeOf(await w.authorize(carol)), "on the app's list");
    assert.deepEqual(seen.at(-1), ["https://lists.example/allow", "Bearer s3cret"]);
    for (const at of ["/admin/apps", "/admin/apps/dashboard-fucloudflare"]) assert.ok(!(await (await w.call(at, { headers: { cookie: boss } })).text()).includes("s3cret"), at);
    const page = await (await w.call("/admin/apps/dashboard-fucloudflare", { headers: { cookie: boss } })).text();
    assert.match(page, /<label for="pol-auth">.*>已设置</);
    // what it serves is kept for a minute; a change of the settings drops it
    const calls = seen.length;
    assert.ok(w.codeOf(await w.authorize(carol)));
    assert.equal(seen.length, calls, "kept, not fetched again");
    serve = () => new Response("nope", { status: 500 });
    assert.equal((await admin({ action: "client-policy", allow_url_auth: "" })).status, 200, "empty keeps the value");
    assert.equal((await w.authorize(carol)).status, 403, "a list that cannot be read lets nobody in through it");
    assert.ok(w.codeOf(await w.authorize(alice)), "the list kept here still does");
    serve = () => new Response("someone\ncarol\n");
    await admin({ action: "client-policy", allow_url_auth: "-" });
    assert.ok(w.codeOf(await w.authorize(carol)), "one per line works too");
    assert.equal(seen.at(-1)[1], null, "- cleared the Authorization value");
  } finally {
    globalThis.fetch = realFetch;
  }

  // taken off the list: the refresh token stops working
  const withBoss = await admin({ action: "client-policy", allow_list: ["boss"], allow_url: "" });
  assert.equal((await withBoss.json()).warning, undefined, "an administrator is on it now");
  for (const at of ["/admin/apps", "/admin/apps/dashboard-fucloudflare"]) assert.ok(!(await (await w.call(at, { headers: { cookie: boss } })).text()).includes("名单里没有管理员"), at);
  const rt = await w.call("/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: "dashboard-fucloudflare" }).toString() });
  assert.equal(rt.status, 400);
  assert.equal((await rt.json()).error_description, "access_revoked");

  // and everybody again
  await admin({ action: "client-policy", allow_all: true });
  assert.ok(w.codeOf(await w.authorize(alice)));
});

test("Apps: which ways of signing in they take, and the second step off, if set up, required; codes, backup codes and the lock", async () => {
  const w = policyWorld();
  const boss = await w.reg("boss");
  await w.env.AUTH_DB.prepare("UPDATE users SET role = 'admin' WHERE username = 'boss'").run();
  const alice = await w.reg("alice");
  const carol = await w.reg("carol");
  const adminCsrf = await w.csrfOf(boss, "/admin");
  const admin = (data) => w.call("/admin/api", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie: boss, "x-csrf-token": adminCsrf }, body: JSON.stringify(Object.assign({ id: "dashboard-fucloudflare" }, data)) });

  // passkeys only: a password session is sent to sign in again, and the page offers only a passkey
  assert.equal((await admin({ action: "client-policy", login_methods: ["passkey"] })).status, 200);
  const relogin = await w.authorize(alice);
  assert.equal(relogin.status, 200);
  const html = await relogin.text();
  assert.ok(html.includes("这个应用要求用下面的方式登录") && html.includes('id="form-login" class="hidden"') && html.includes('id="btn-passkey"'));
  assert.equal(new URL((await w.authorize(alice, { prompt: "none" })).headers.get("location")).searchParams.get("error"), "login_required");
  assert.equal((await admin({ action: "client-policy", login_methods: ["sms"] })).status, 400);
  await admin({ action: "client-policy", login_methods: [] });

  // required: somebody with nothing sets an authenticator app up on the spot
  await admin({ action: "client-policy", mfa_policy: "required" });
  const toMfa = await w.authorize(alice);
  assert.equal(toMfa.status, 302);
  const mfaUrl = new URL(toMfa.headers.get("location"), w.base);
  assert.equal(mfaUrl.pathname, "/mfa");
  const pending = mfaUrl.searchParams.get("pending");
  assert.ok((await (await w.follow(alice, toMfa)).text()).includes("设置验证器应用"));
  assert.equal(new URL((await w.authorize(alice, { prompt: "none" })).headers.get("location")).searchParams.get("error"), "interaction_required");
  // the consent form cannot be used to step around it
  const consent = await w.post(alice, "/authorize/consent", { pending_id: pending, decision: "allow" });
  assert.equal(consent.status, 403);

  const setup = await (await w.post(alice, "/account/totp/setup", {})).json();
  assert.match(setup.secret, /^[A-Z2-7]{32}$/);
  assert.ok(setup.uri.startsWith("otpauth://totp/fucloudflare%3Aalice%40example.com?secret=" + setup.secret));
  const step = Math.floor(Date.now() / 1000 / 30);
  assert.equal((await w.post(alice, "/account/totp/confirm", { code: "000000", pending_id: pending })).status, 401);
  const confirmed = await (await w.post(alice, "/account/totp/confirm", { code: await totpFor(setup.secret, step), pending_id: pending })).json();
  assert.equal(confirmed.backup_codes.length, 10);
  assert.equal(confirmed.redirect, "/authorize?pending=" + pending);
  const done = await w.call(confirmed.redirect, { headers: { cookie: alice } });
  assert.ok(w.codeOf(done), "set up counts as this sign-in's second step");

  // a new sign-in asks for a code: each time step once, then backup codes once each
  const alice2 = await w.login("alice");
  const again = await w.authorize(alice2);
  const p2 = new URL(again.headers.get("location"), w.base).searchParams.get("pending");
  const page = await (await w.follow(alice2, again)).text();
  assert.ok(page.includes("验证器应用中的 6 位数字") && page.includes("用备用码") && !page.includes('id="f-pw"'), "no password after a password");
  const verify = (data) => w.post(alice2, "/mfa/verify", Object.assign({ pending_id: p2 }, data));
  assert.equal((await verify({ method: "password", password: "a long password here" })).status, 400, "the first step is no second one");
  assert.equal((await verify({ method: "totp", code: await totpFor(setup.secret, step) })).status, 401, "a step already used");
  const ok = await verify({ method: "totp", code: await totpFor(setup.secret, step + 1) });
  assert.equal(ok.status, 200);
  const amrCode = w.codeOf(await w.call((await ok.json()).redirect, { headers: { cookie: alice2 } }));
  const amrTok = await (await w.call("/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({
    grant_type: "authorization_code", code: amrCode, client_id: "dashboard-fucloudflare",
    redirect_uri: "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback", code_verifier: "verifier-verifier-verifier-verifier-1" }).toString() })).json();
  const claims = JSON.parse(Buffer.from(amrTok.id_token.split(".")[1], "base64url").toString());
  assert.deepEqual(claims.amr, ["pwd", "mfa", "otp"], "the app sees how the user signed in");

  const alice3 = await w.login("alice");
  const third = await w.authorize(alice3);
  const p3 = new URL(third.headers.get("location"), w.base).searchParams.get("pending");
  const verify3 = (data) => w.post(alice3, "/mfa/verify", Object.assign({ pending_id: p3 }, data));
  assert.equal((await verify3({ method: "backup", code: confirmed.backup_codes[0].toUpperCase() })).status, 200, "a backup code, whatever its case");
  const alice4 = await w.login("alice");
  const fourth = await w.authorize(alice4);
  const p4 = new URL(fourth.headers.get("location"), w.base).searchParams.get("pending");
  const verify4 = (data) => w.post(alice4, "/mfa/verify", Object.assign({ pending_id: p4 }, data));
  assert.equal((await verify4({ method: "backup", code: confirmed.backup_codes[0] })).status, 401, "each backup code once");
  for (let i = 0; i < 4; i++) assert.equal((await verify4({ method: "totp", code: "123456" })).status, 401);
  const locked = await verify4({ method: "totp", code: "654321" });
  assert.equal(locked.status, 429, "after five wrong tries it is locked for a while");
  assert.equal((await locked.json()).error, "mfa_locked");
  assert.equal((await verify4({ method: "backup", code: confirmed.backup_codes[1] })).status, 429, "backup codes too");
  await w.env.AUTH_DB.prepare("DELETE FROM attempts").run();

  // if set up: only those who have one are asked
  await admin({ action: "client-policy", mfa_policy: "if_present" });
  assert.ok(w.codeOf(await w.authorize(carol)), "carol has none: straight in");
  assert.equal(new URL((await w.authorize(await w.login("alice"))).headers.get("location"), w.base).pathname, "/mfa");

  // off: only who asked for it on every sign-in
  await admin({ action: "client-policy", mfa_policy: "off" });
  assert.ok(w.codeOf(await w.authorize(await w.login("alice"))));
  assert.equal((await w.post(carol, "/account/mfa/always", { on: true })).status, 409, "nothing to ask for yet");
  assert.equal((await w.post(alice, "/account/mfa/always", { on: true })).status, 200);
  assert.equal(new URL((await w.authorize(await w.login("alice"))).headers.get("location"), w.base).pathname, "/mfa");
  assert.ok(w.codeOf(await w.authorize(carol)));

  // a second step this app does not take does not count for it
  await admin({ action: "client-policy", mfa_policy: "required", mfa_methods: ["passkey"] });
  const passkeyOnly = await w.authorize(alice);
  assert.equal(new URL(passkeyOnly.headers.get("location"), w.base).pathname, "/mfa", "alice's code counts for apps that take codes, not this one");
  const pk = new URL(passkeyOnly.headers.get("location"), w.base).searchParams.get("pending");
  assert.equal((await w.post(alice, "/mfa/verify", { pending_id: pk, method: "totp", code: await totpFor(setup.secret, step + 1) })).status, 400);
  await admin({ action: "client-policy", mfa_policy: "off", mfa_methods: [] });

  // off again with a code (or a backup code); an admin can also reset it
  assert.equal((await w.post(alice, "/account/totp/disable", { code: "000000" })).status, 401);
  assert.equal((await w.post(alice, "/account/totp/disable", { code: confirmed.backup_codes[2] })).status, 200);
  const row = await w.env.AUTH_DB.prepare("SELECT totp_enabled, mfa_always, backup_codes FROM users WHERE username = 'alice'").first();
  assert.deepEqual([row.totp_enabled, row.mfa_always, row.backup_codes], [0, 0, "[]"]);
  assert.ok(w.codeOf(await w.authorize(await w.login("alice"))));
});

test("A passkey sign-in counts as both steps unless the app says otherwise; a password is then the second step", async () => {
  const w = policyWorld();
  const boss = await w.reg("boss");
  await w.env.AUTH_DB.prepare("UPDATE users SET role = 'admin' WHERE username = 'boss'").run();
  const adminCsrf = await w.csrfOf(boss, "/admin");
  const admin = (data) => w.call("/admin/api", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie: boss, "x-csrf-token": adminCsrf }, body: JSON.stringify(Object.assign({ id: "dashboard-fucloudflare" }, data)) });
  // a session opened with a passkey (how it was opened is what counts here)
  const uid = (await w.env.AUTH_DB.prepare("SELECT id FROM users WHERE username = 'boss'").first()).id;
  const sid = "pk-session-" + Date.now();
  const now = Math.floor(Date.now() / 1000);
  await w.env.AUTH_KV.put("session:" + sid, JSON.stringify({ sid, csrf_token: "pk-csrf", user_id: uid, amr: ["hwk", "pop"], created_at: now, expires_at: now + 3600 }));
  const cookie = "fucf_auth_sid=" + sid;

  await admin({ action: "client-policy", mfa_policy: "required" });
  assert.ok(w.codeOf(await w.authorize(cookie)), "a passkey is both steps");
  await admin({ action: "client-policy", passkey_skips_mfa: false, mfa_methods: ["password"] });
  const asked = await w.authorize(cookie);
  const pending = new URL(asked.headers.get("location"), w.base).searchParams.get("pending");
  assert.ok((await (await w.follow(cookie, asked)).text()).includes('id="f-pw"'), "the password is offered");
  const post = (data) => w.call("/mfa/verify", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie, "x-csrf-token": "pk-csrf" }, body: JSON.stringify(data) });
  assert.equal((await post({ pending_id: pending, method: "password", password: "wrong one" })).status, 401);
  assert.equal((await post({ pending_id: pending, method: "password", password: "a long password here" })).status, 200);
  assert.ok(w.codeOf(await w.authorize(cookie)), "passkey + password");
  // no CSRF token, no second step
  assert.equal((await w.call("/mfa/verify", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie }, body: JSON.stringify({ pending_id: pending, method: "password", password: "a long password here" }) })).status, 403);
});

test("Two sign-ins through a provider under way in one browser (two tabs, a second click) both finish", async () => {
  const env = makeEnv();
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u === "https://connect.linux.do/oauth2/token") return new Response(JSON.stringify({ access_token: "ld-tok" }), { status: 200 });
    if (u === "https://connect.linux.do/api/user") return new Response(JSON.stringify({ id: 77, username: "tabs", name: "Tabs" }), { status: 200 });
    throw new Error("Unexpected fetch: " + u);
  };
  try {
    const start = (cookie) => worker.fetch(new Request("https://auth.fucloudflare.com/login/oauth/linuxdo?return_to=%2Faccount", { headers: cookie ? { cookie } : {} }), env, {});
    const s1 = await start("");
    const c1 = extractCookie(s1, "fucf_auth_ext");
    const s2 = await start(c1);
    const c2 = extractCookie(s2, "fucf_auth_ext");
    assert.equal(c2.split("=")[1].split(".").length, 2, "the second start keeps the first one's binder");
    const st = (r) => new URL(r.headers.get("location")).searchParams.get("state");
    // the first tab comes back after the second one started
    const cb1 = await worker.fetch(new Request(`https://auth.fucloudflare.com/login/oauth/linuxdo/callback?code=a&state=${st(s1)}`, { headers: { cookie: c2 } }), env, {});
    assert.equal(cb1.status, 302);
    assert.ok(extractCookie(cb1, "fucf_auth_sid"), "signed in");
    const left = /fucf_auth_ext=([^;]*)/.exec(cb1.headers.get("set-cookie"))[1];
    assert.equal(left.split(".").length, 1, "only the finished sign-in's binder goes");
    const cb2 = await worker.fetch(new Request(`https://auth.fucloudflare.com/login/oauth/linuxdo/callback?code=b&state=${st(s2)}`, { headers: { cookie: "fucf_auth_ext=" + left } }), env, {});
    assert.equal(cb2.status, 302);
    assert.ok(extractCookie(cb2, "fucf_auth_sid"), "the second one too");
    assert.ok(/fucf_auth_ext=;/.test(cb2.headers.get("set-cookie")), "and then the cookie goes");
    // a browser keeps a few at most
    let c = "";
    for (let i = 0; i < 6; i++) c = extractCookie(await start(c), "fucf_auth_ext");
    assert.equal(c.split("=")[1].split(".").length, 4);
  } finally {
    globalThis.fetch = origFetch;
  }
});

// Linux.do answers with `profile` for whoever finishes its sign-in; `cookie`
// is the account linking it (or none: a sign-in through it).
async function viaLinuxdo(w, cookie, profile, link = true) {
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u === "https://connect.linux.do/oauth2/token") return new Response(JSON.stringify({ access_token: "ld-tok" }), { status: 200 });
    if (u === "https://connect.linux.do/api/user") return new Response(JSON.stringify(profile), { status: 200 });
    throw new Error("Unexpected fetch: " + u);
  };
  try {
    const start = cookie && link ? await w.post(cookie, "/account/identity/link", { provider: "linuxdo" }) : await w.call("/login/oauth/linuxdo?return_to=%2Faccount", { headers: cookie ? { cookie } : {} });
    const state = new URL(start.headers.get("location") || (await start.json()).redirect).searchParams.get("state");
    const binder = extractCookie(start, "fucf_auth_ext");
    const cb = await w.call(`/login/oauth/linuxdo/callback?code=c&state=${state}`, { headers: { cookie: [cookie, binder].filter(Boolean).join("; ") } });
    assert.equal(cb.status, 302);
    return extractCookie(cb, "fucf_auth_sid");
  } finally {
    globalThis.fetch = realFetch;
  }
}

async function claimsOf(w, cookie) {
  const code = w.codeOf(await w.authorize(cookie));
  assert.ok(code, "signed in to the panel");
  const tok = await (await w.call("/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({
    grant_type: "authorization_code", code, client_id: "dashboard-fucloudflare",
    redirect_uri: "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback", code_verifier: "verifier-verifier-verifier-verifier-1" }).toString() })).json();
  const id = JSON.parse(Buffer.from(tok.id_token.split(".")[1], "base64url").toString());
  const info = await (await w.call("/userinfo", { headers: { authorization: "Bearer " + tok.access_token } })).json();
  assert.equal(info.email, id.email);
  assert.equal(info.email_verified, id.email_verified);
  return id;
}

async function emailsOf(w, username) {
  const res = await w.env.AUTH_DB.prepare("SELECT e.email, e.verified, e.source FROM user_emails e JOIN users u ON u.id = e.user_id WHERE u.username = ? ORDER BY e.email").bind(username).all();
  return Object.fromEntries(res.results.map((r) => [r.email, [r.verified, r.source]]));
}

test("Addresses: a list matches a user name or a verified address, never one only given at sign-up; providers and administrators verify them; claims say which", async () => {
  const w = policyWorld({ LINUXDO_CLIENT_ID: "ld-client-123", LINUXDO_CLIENT_SECRET: "ld-secret-456" });
  const boss = await w.reg("boss");
  await w.env.AUTH_DB.prepare("UPDATE users SET role = 'admin' WHERE username = 'boss'").run();
  let alice = await w.reg("alice");
  let carol = await w.reg("carol");
  const dave = await w.reg("dave");
  const ids = Object.fromEntries(((await w.env.AUTH_DB.prepare("SELECT id, username FROM users").all()).results).map((u) => [u.username, u.id]));
  const adminCsrf = await w.csrfOf(boss, "/admin");
  const adminApi = (data, token = adminCsrf) => w.call("/admin/api", { method: "POST", headers: Object.assign({ "content-type": "application/json", origin: w.base, cookie: boss }, token ? { "x-csrf-token": token } : {}), body: JSON.stringify(data) });
  const policy = (list) => adminApi({ action: "client-policy", id: "dashboard-fucloudflare", allow_all: false, allow_list: list });

  // sign-up keeps the address, not verified; it does not get anybody onto a list, the user name does
  assert.deepEqual(await emailsOf(w, "alice"), { "alice@example.com": [0, "register"] });
  assert.equal((await policy(["alice@example.com", "Carol"])).status, 200);
  assert.equal((await w.authorize(alice)).status, 403, "an address nobody verified matches nothing");
  const carolClaims = await claimsOf(w, carol);
  assert.equal(carolClaims.email, "carol@example.com");
  assert.equal(carolClaims.email_verified, false, "claims do not call it verified");

  // a provider that says the address is verified: it counts
  alice = await viaLinuxdo(w, alice, { id: 501, username: "alice-ld", email: "Alice.Work@example.com", email_verified: true });
  assert.deepEqual(await emailsOf(w, "alice"), { "alice@example.com": [0, "register"], "alice.work@example.com": [1, "oauth:linuxdo"] });
  assert.equal((await w.authorize(alice)).status, 403, "still not by the sign-up address");
  assert.equal((await policy(["alice.work@example.com", "carol"])).status, 200);
  let claims = await claimsOf(w, alice);
  assert.equal(claims.email, "alice@example.com", "the primary address stays until the user picks another");
  assert.equal(claims.email_verified, false);

  // the account page lists them; a verified one can be made primary, an unverified one cannot
  const acc = await (await w.call("/account", { headers: { cookie: alice } })).text();
  assert.ok(acc.includes("alice.work@example.com") && acc.includes("Verified") && acc.includes("Not verified") && acc.includes("given at sign-up"));
  assert.ok(acc.includes("from Linux.do Connect"));
  assert.equal((await w.post(alice, "/account/email/primary", { email: "alice.work@example.com" })).status, 200);
  claims = await claimsOf(w, alice);
  assert.equal(claims.email, "alice.work@example.com");
  assert.equal(claims.email_verified, true);
  assert.equal((await (await w.post(alice, "/account/email/primary", { email: "alice@example.com" })).json()).error, "email_not_verified");
  assert.equal((await (await w.post(alice, "/account/email/remove", { email: "alice.work@example.com" })).json()).error, "primary_email");
  assert.equal((await w.post(alice, "/account/email/remove", { email: "alice@example.com" })).status, 200, "an address they do not want");
  assert.equal((await (await w.post(alice, "/account/email/remove", { email: "alice.work@example.com" })).json()).error, "last_email");
  assert.equal((await w.call("/account/email/remove", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie: alice }, body: JSON.stringify({ email: "alice.work@example.com" }) })).status, 403, "the CSRF token is required");
  assert.equal((await w.post(carol, "/account/email/remove", { email: "alice.work@example.com" })).status, 404, "only their own");
  // unlinking keeps the primary address
  assert.equal((await w.post(alice, "/account/identity/unlink", { provider: "linuxdo" })).status, 200);
  assert.deepEqual(await emailsOf(w, "alice"), { "alice.work@example.com": [1, "oauth:linuxdo"] });

  // a provider that does not say verified: kept, not verified; a later sign-in with another address replaces it
  carol = await viaLinuxdo(w, carol, { id: 502, username: "carol-ld", email: "carol.ld@example.com" });
  assert.deepEqual(await emailsOf(w, "carol"), { "carol.ld@example.com": [0, "oauth:linuxdo"], "carol@example.com": [0, "register"] });
  await viaLinuxdo(w, null, { id: 502, username: "carol-ld", email: "carol@example.com", email_verified: true });
  assert.deepEqual(await emailsOf(w, "carol"), { "carol@example.com": [1, "register oauth:linuxdo"] });
  assert.equal((await claimsOf(w, carol)).email_verified, true);
  // an administrator may trust a provider's addresses, off by default; then one it does not call verified counts
  assert.equal((await adminApi({ action: "provider-trust-email", id: "linuxdo", trust: true }, "")).status, 403, "the CSRF token is required");
  assert.equal((await adminApi({ action: "provider-trust-email", id: "Not An Id", trust: true })).status, 400);
  assert.equal((await adminApi({ action: "provider-trust-email", id: "linuxdo", trust: true })).status, 200);
  for (const at of ["/admin/providers", "/admin/providers/linuxdo"]) assert.ok((await (await w.call(at, { headers: { cookie: boss } })).text()).includes("Email trusted"), at);
  await viaLinuxdo(w, null, { id: 502, username: "carol-ld", email: "carol.trusted@example.com" });
  assert.equal((await emailsOf(w, "carol"))["carol.trusted@example.com"][0], 1, "trusted: verified");
  assert.equal((await adminApi({ action: "provider-trust-email", id: "linuxdo", trust: false })).status, 200);
  await viaLinuxdo(w, null, { id: 502, username: "carol-ld", email: "carol.untrusted@example.com" });
  assert.equal((await emailsOf(w, "carol"))["carol.untrusted@example.com"][0], 0, "no longer trusted: not verified");
  await viaLinuxdo(w, null, { id: 502, username: "carol-ld", email: "carol@example.com", email_verified: true });
  // unlinking drops what came only from the provider and keeps what sign-up gave too
  carol = await viaLinuxdo(w, carol, { id: 502, username: "carol-ld", email: "carol.other@example.com" });
  await w.post(carol, "/account/identity/unlink", { provider: "linuxdo" });
  assert.deepEqual(await emailsOf(w, "carol"), { "carol@example.com": [1, "register"] });

  // an administrator's mark makes an address count, and taking it away stops it
  assert.equal((await policy(["dave@example.com"])).status, 200);
  assert.equal((await w.authorize(dave)).status, 403);
  assert.equal((await adminApi({ action: "email-verify", id: ids.dave, email: "dave@example.com", verified: true }, "")).status, 403, "the CSRF token is required");
  assert.equal((await adminApi({ action: "email-verify", id: ids.dave, email: "Dave@Example.com", verified: true })).status, 200);
  assert.ok(w.codeOf(await w.authorize(dave)), "verified by an administrator");
  assert.equal((await adminApi({ action: "email-verify", id: ids.dave, email: "dave@example.com", verified: false })).status, 200);
  assert.equal((await w.authorize(dave)).status, 403);
  // adds one (verified), removes one; removing the primary one puts another in its place
  assert.equal((await adminApi({ action: "email-add", id: ids.dave, email: "not an address" })).status, 400);
  assert.equal((await adminApi({ action: "email-add", id: ids.dave, email: "dave.alt@example.com" })).status, 200);
  assert.deepEqual(await emailsOf(w, "dave"), { "dave.alt@example.com": [1, "admin"], "dave@example.com": [0, "register"] });
  assert.equal((await adminApi({ action: "email-remove", id: ids.dave, email: "dave@example.com" })).status, 200);
  assert.deepEqual(await emailsOf(w, "dave"), { "dave.alt@example.com": [1, "admin"] });
  assert.equal((await w.authorize(dave)).status, 403, "not on the list by the new address");
  assert.equal((await policy(["dave.alt@example.com"])).status, 200);
  const dc = await claimsOf(w, dave);
  assert.equal(dc.email, "dave.alt@example.com");
  assert.equal(dc.email_verified, true);

  // a user's page lists their addresses, an app's says what its list matches
  const page = await (await w.call("/admin/users/" + ids.dave, { headers: { cookie: boss } })).text();
  assert.ok(page.includes("dave.alt@example.com") && page.includes("added by an administrator") && page.includes("Mark not verified"));
  const appPage = await (await w.call("/admin/apps/dashboard-fucloudflare", { headers: { cookie: boss } })).text();
  assert.ok(appPage.includes("verified email address") && appPage.includes("matches nothing"));
  // a provider's verified address signs in to the one account that has it verified, never to one
  // that only gave it at sign-up (whoever typed it there would get the account)
  await w.reg("eve");
  const eveId = (await w.env.AUTH_DB.prepare("SELECT id FROM users WHERE username = 'eve'").first()).id;
  await w.env.AUTH_DB.prepare("UPDATE users SET email = 'victim@example.com' WHERE username = 'eve'").run();
  await w.env.AUTH_DB.prepare("UPDATE user_emails SET email = 'victim@example.com' WHERE email = 'eve@example.com'").run();
  await viaLinuxdo(w, null, { id: 701, username: "victim-ld", email: "victim@example.com", email_verified: true });
  const victim = await w.env.AUTH_DB.prepare("SELECT user_id FROM federated_identities WHERE id = 'linuxdo:701'").first();
  assert.notEqual(victim.user_id, eveId);
  assert.deepEqual(await emailsOf(w, "eve"), { "victim@example.com": [0, "register"] }, "the squatter's address stays unverified");
  const fresh = await w.env.AUTH_DB.prepare("SELECT email FROM users WHERE id = ?").bind(victim.user_id).first();
  assert.equal(fresh.email, null, "the address stays the other account's primary; the new account has it verified");
  await viaLinuxdo(w, null, { id: 702, username: "alice-2", email: "alice.work@example.com", email_verified: true });
  assert.equal((await w.env.AUTH_DB.prepare("SELECT user_id FROM federated_identities WHERE id = 'linuxdo:702'").first()).user_id, ids.alice, "a verified one links");

  // administrators match by a verified address too
  assert.equal((await (await policy(["boss@example.com"])).json()).warning, "admins_not_listed");
  await adminApi({ action: "email-verify", id: ids.boss, email: "boss@example.com", verified: true });
  assert.equal((await (await policy(["boss@example.com"])).json()).warning, undefined);
});

test("A database from before addresses were kept gets each user's address, not verified, once", async () => {
  const env = makeEnv();
  // all the tables an earlier version made, and its users
  await env.AUTH_DB.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT UNIQUE, username TEXT, name TEXT, picture TEXT, role TEXT NOT NULL DEFAULT 'user',
      password_hash TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
    CREATE TABLE oauth_clients (client_id TEXT PRIMARY KEY, client_secret_hash TEXT, name TEXT NOT NULL, redirect_uris TEXT NOT NULL,
      scopes TEXT NOT NULL DEFAULT 'openid profile email', require_pkce INTEGER NOT NULL DEFAULT 1, trusted INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
    CREATE TABLE passkeys (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL DEFAULT 'Passkey', public_key_b64 TEXT NOT NULL,
      alg INTEGER NOT NULL DEFAULT -7, sign_count INTEGER NOT NULL DEFAULT 0, transports TEXT, created_at INTEGER NOT NULL, last_used_at INTEGER);
    CREATE TABLE federated_identities (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, provider TEXT NOT NULL, provider_user_id TEXT NOT NULL, email TEXT,
      username TEXT, name TEXT, avatar_url TEXT, raw_json TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
    CREATE TABLE consents (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, client_id TEXT NOT NULL, scope TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
    CREATE TABLE tokens (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, client_id TEXT NOT NULL, token_type TEXT NOT NULL, scope TEXT NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE oauth_providers (id TEXT PRIMARY KEY, name TEXT NOT NULL, authorize_url TEXT NOT NULL, token_url TEXT NOT NULL, userinfo_url TEXT NOT NULL,
      client_id TEXT NOT NULL, client_secret TEXT NOT NULL, scopes TEXT NOT NULL DEFAULT 'read', enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL);
    CREATE TABLE spent_tokens (jti TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
    INSERT INTO users (id, email, username, name, role, created_at, updated_at) VALUES ('u-old', 'Old@Example.com', 'old', 'Old', 'user', 1700000000, 1700000000);
    INSERT INTO users (id, email, username, name, role, created_at, updated_at) VALUES ('u-none', NULL, 'nomail', 'No Mail', 'user', 1700000001, 1700000001);
  `);
  assert.equal((await worker.fetch(new Request("https://auth.fucloudflare.com/login"), env, {})).status, 200);
  const rows = async () => (await env.AUTH_DB.prepare("SELECT user_id, email, verified, source, created_at FROM user_emails ORDER BY user_id").all()).results;
  assert.deepEqual(await rows(), [{ user_id: "u-old", email: "old@example.com", verified: 0, source: "register", created_at: 1700000000 }]);
  const idx = await env.AUTH_DB.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'user_emails_email'").first();
  assert.ok(idx, "addresses are indexed");
  // the next start (another isolate, same database) changes nothing
  const db = env.AUTH_DB;
  const again = Object.assign({}, env, { AUTH_DB: { prepare: (sql) => db.prepare(sql), exec: (sql) => db.exec(sql) } });
  assert.equal((await worker.fetch(new Request("https://auth.fucloudflare.com/login"), again, {})).status, 200);
  assert.deepEqual(await rows(), [{ user_id: "u-old", email: "old@example.com", verified: 0, source: "register", created_at: 1700000000 }]);
});

test("return_to cannot break out of the login page's script", async () => {
  const env = makeEnv();
  const evil = "/account</script><script>alert(document.cookie)</script>";
  const res = await worker.fetch(new Request("https://auth.fucloudflare.com/login?return_to=" + encodeURIComponent(evil)), env, {});
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.ok(!html.includes("<script>alert("), "attacker markup reached the page");
  // every inline script still ends where the page meant it to
  const scripts = html.split("<script>").length - 1;
  const ends = html.split("</script>").length - 1;
  assert.equal(scripts, ends);
  for (const raw of ['/a"onload="x', "/a'b", "/a b", "/a b"]) {
    const r = await worker.fetch(new Request("https://auth.fucloudflare.com/login?return_to=" + encodeURIComponent(raw)), env, {});
    const page = await r.text();
    assert.ok(!page.includes('"onload="'), raw);
    assert.ok(!page.includes(" "), raw);
  }
});

test("Apps: an administrator turns the consent screen on and off for an existing app; turning it off clears earlier consents", async () => {
  const w = policyWorld();
  const boss = await w.reg("boss");
  await w.env.AUTH_DB.prepare("UPDATE users SET role = 'admin' WHERE username = 'boss'").run();
  const alice = await w.reg("alice");
  const adminCsrf = await w.csrfOf(boss, "/admin");
  const admin = (data) => w.call("/admin/api", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie: boss, "x-csrf-token": adminCsrf }, body: JSON.stringify(Object.assign({ id: "dashboard-fucloudflare" }, data)) });
  const trustedOf = async () => (await w.env.AUTH_DB.prepare("SELECT trusted FROM oauth_clients WHERE client_id = 'dashboard-fucloudflare'").first()).trusted;
  const consents = async () => (await w.env.AUTH_DB.prepare("SELECT COUNT(*) AS n FROM consents WHERE client_id = 'dashboard-fucloudflare'").first()).n;

  // the panel's own app starts without a consent screen, and the form shows that
  assert.equal(await trustedOf(), 1);
  assert.ok(w.codeOf(await w.authorize(alice)));
  const page = await (await w.call("/admin/apps/dashboard-fucloudflare", { headers: { cookie: boss } })).text();
  assert.ok(page.includes("每次授权都问") && page.includes("这是面板自己的应用"));
  assert.match(page, /name="pol-consent" value="skip" autocomplete="off" checked/);

  // other changes leave it as it is
  assert.equal((await admin({ action: "client-policy", allow_all: true })).status, 200);
  assert.equal(await trustedOf(), 1);

  // a user who said yes once, while it was still asked
  await w.env.AUTH_DB.prepare("INSERT INTO consents (id, user_id, client_id, scope, created_at, updated_at) SELECT u.id || ':dashboard-fucloudflare', u.id, 'dashboard-fucloudflare', 'openid email offline_access', 1, 1 FROM users u WHERE u.username = 'alice'").run();
  assert.equal(await consents(), 1);

  // off: the consent screen comes back, and the old yes no longer skips it
  const off = await admin({ action: "client-policy", trusted: false });
  assert.equal(off.status, 200);
  assert.equal((await off.json()).client.trusted, false);
  assert.equal(await trustedOf(), 0);
  assert.equal(await consents(), 0, "earlier consents are cleared");
  const asked = await w.authorize(alice);
  assert.equal(asked.status, 200);
  assert.ok((await asked.text()).includes("/authorize/consent"), "the consent screen is shown");
  assert.equal(w.codeOf(asked), null);
  const silent = await w.authorize(alice, { prompt: "none" });
  assert.equal(new URL(silent.headers.get("location")).searchParams.get("error"), "consent_required");

  // saving the form again with it still off keeps consents given since
  await w.env.AUTH_DB.prepare("INSERT INTO consents (id, user_id, client_id, scope, created_at, updated_at) SELECT u.id || ':dashboard-fucloudflare', u.id, 'dashboard-fucloudflare', 'openid email offline_access', 2, 2 FROM users u WHERE u.username = 'alice'").run();
  assert.equal((await admin({ action: "client-policy", trusted: false, allow_all: true })).status, 200);
  assert.equal(await consents(), 1, "only a change from on to off clears them");

  // on again: straight through, prompt=consent still asks
  assert.equal((await admin({ action: "client-policy", trusted: true })).status, 200);
  assert.equal(await trustedOf(), 1);
  await w.env.AUTH_DB.prepare("DELETE FROM consents").run();
  assert.ok(w.codeOf(await w.authorize(alice)));
  assert.equal((await w.authorize(alice, { prompt: "consent" })).status, 200);

  // only administrators may change it
  const aliceCsrf = await w.csrfOf(alice);
  const notAdmin = await w.call("/admin/api", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie: alice, "x-csrf-token": aliceCsrf }, body: JSON.stringify({ action: "client-policy", id: "dashboard-fucloudflare", trusted: false }) });
  assert.ok(notAdmin.status === 403 || notAdmin.status === 401, "status " + notAdmin.status);
  assert.equal(await trustedOf(), 1);
});

test("Consent screen: asked on every authorization by default; \"remember in this browser\" is a cookie the account page and the admin page can revoke; prompt values follow OpenID Connect", async () => {
  const w = policyWorld();
  const boss = await w.reg("boss");
  await w.env.AUTH_DB.prepare("UPDATE users SET role = 'admin' WHERE username = 'boss'").run();
  const alice = await w.reg("alice");
  const bob = await w.reg("bob");
  const adminCsrf = await w.csrfOf(boss, "/admin");
  const admin = (data) => w.call("/admin/api", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie: boss, "x-csrf-token": adminCsrf }, body: JSON.stringify(data) });

  // an app made from the admin page asks every time unless told otherwise
  const made = await admin({ action: "client-create", name: "Probe", redirect_uris: ["https://probe.example.com/cb"], scopes: "openid profile email", confidential: true });
  assert.equal(made.status, 200);
  const app = await made.json();
  assert.equal(app.client.consent, "ask");
  assert.equal(app.client.trusted, false);
  const at = (cookie, extra = {}) => w.authorize(cookie, Object.assign({ client_id: app.client_id, redirect_uri: "https://probe.example.com/cb", scope: "openid profile email" }, extra));
  // answers the consent page as `cookie`; the cookies it set come back too
  const answer = async (cookie, res, fields = {}) => {
    const html = await res.text();
    const pending = /name="pending_id"\s+value="([^"]+)"/.exec(html)[1];
    const csrf = /name="csrf_token"\s+value="([^"]*)"/.exec(html)[1];
    const r = await w.call("/authorize/consent", { method: "POST", headers: { cookie, origin: w.base, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(Object.assign({ pending_id: pending, csrf_token: csrf, decision: "allow" }, fields)).toString() });
    assert.equal(r.status, 302);
    return r;
  };
  const isPage = async (res) => res.status === 200 && (await res.clone().text()).includes("/authorize/consent");
  const codeIn = (res) => res.status === 302 && new URL(res.headers.get("location")).searchParams.get("code");

  // the page names the app, what it gets and where it goes back to, and offers to remember
  const first = await at(alice);
  const html = await first.clone().text();
  assert.ok(html.includes("授权 Probe") && html.includes("/authorize/consent"));
  assert.ok(html.includes("读取你的邮箱地址") && html.includes("读取你的名称"));
  assert.ok(html.includes("probe.example.com"), "the host it returns to");
  assert.ok(html.includes('name="remember"'));
  const plain = await answer(alice, first);
  assert.ok(new URL(plain.headers.get("location")).searchParams.get("code"));
  assert.ok(!(plain.headers.get("set-cookie") || "").includes("fucf_cs_"), "no tick, nothing remembered");
  // a yes does not skip the next one
  assert.ok(await isPage(await at(alice)), "asked again");
  // prompt=none cannot show it, so the app hears it needs a yes
  assert.equal(new URL((await at(alice, { prompt: "none" })).headers.get("location")).searchParams.get("error"), "consent_required");

  // ticked: a cookie for this browser, only sent to /authorize, HttpOnly, Secure, SameSite
  const ticked = await answer(alice, await at(alice), { remember: "1" });
  const set = ticked.headers.get("set-cookie");
  assert.match(set, /^fucf_cs_[0-9a-f]{16}=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+; Path=\/authorize; HttpOnly; SameSite=Lax; Max-Age=\d+; Secure/);
  const skip = set.split(";")[0];
  const aliceHere = alice + "; " + skip;
  assert.ok(codeIn(await at(aliceHere)), "this browser: straight through");
  assert.ok(codeIn(await at(aliceHere, { prompt: "none" })), "prompt=none goes through too");
  assert.ok(await isPage(await at(alice)), "another browser (no cookie): asked");
  assert.ok(await isPage(await at(aliceHere, { scope: "openid profile email offline_access" })), "more than was agreed to: asked");
  assert.ok(await isPage(await at(aliceHere, { prompt: "consent" })), "prompt=consent always asks");
  assert.ok(await isPage(await at(bob + "; " + skip)), "another user in that browser: asked");
  const [rid, rsecret] = decodeURIComponent(skip.split("=")[1]).split(".");
  assert.ok(await isPage(await at(alice + "; " + skip.split("=")[0] + "=" + encodeURIComponent(rid + "." + rsecret.slice(0, -2) + "xx"))), "a forged secret: asked");
  assert.equal((await w.env.AUTH_DB.prepare("SELECT COUNT(*) AS n FROM consent_skips WHERE secret_hash = ?").bind(rsecret).first()).n, 0, "only the hash is kept");

  // the account page lists it and alice can revoke it; bob cannot
  const acct = await (await w.call("/account", { headers: { cookie: alice } })).text();
  assert.ok(acct.includes("记住的授权") && acct.includes("Probe") && acct.includes(`data-id="${rid}"`));
  const bobTry = await w.post(bob, "/account/consent-skip/revoke", { id: rid });
  assert.equal(bobTry.status, 404);
  assert.ok(codeIn(await at(aliceHere)));
  assert.equal((await w.post(alice, "/account/consent-skip/revoke", { id: rid })).status, 200);
  assert.ok(await isPage(await at(aliceHere)), "revoked: that browser is asked again");

  // the admin page counts them per app and clears them all
  const again = (await answer(alice, await at(alice), { remember: "1" })).headers.get("set-cookie").split(";")[0];
  assert.ok(codeIn(await at(alice + "; " + again)));
  const page = await (await w.call("/admin/apps/" + app.client_id, { headers: { cookie: boss } })).text();
  assert.ok(page.includes('data-act="client-skips-clear"') && page.includes("清除记住的授权（1）"));
  assert.match(page, /name="pol-consent" value="ask" autocomplete="off" checked/);
  const cleared = await admin({ action: "client-skips-clear", id: app.client_id });
  assert.equal((await cleared.json()).cleared, 1);
  assert.ok(await isPage(await at(alice + "; " + again)));

  // "always": nothing to remember, and earlier ones go when it is set
  const again2 = (await answer(alice, await at(alice), { remember: "1" })).headers.get("set-cookie").split(";")[0];
  const strict = await admin({ action: "client-policy", id: app.client_id, consent: "always" });
  assert.equal((await strict.json()).client.consent, "always");
  assert.equal((await w.env.AUTH_DB.prepare("SELECT COUNT(*) AS n FROM consent_skips WHERE client_id = ?").bind(app.client_id).first()).n, 0);
  const strictPage = await at(alice + "; " + again2);
  assert.ok(await isPage(strictPage));
  assert.ok(!(await strictPage.text()).includes('name="remember"'), "no box to tick");
  const noCookie = await answer(alice, await at(alice), { remember: "1" });
  assert.ok(!(noCookie.headers.get("set-cookie") || "").includes("fucf_cs_"), "a tick sent anyway changes nothing");

  // "skip": a trusted app goes straight through
  assert.equal((await admin({ action: "client-policy", id: app.client_id, consent: "skip" })).status, 200);
  assert.equal((await w.env.AUTH_DB.prepare("SELECT trusted FROM oauth_clients WHERE client_id = ?").bind(app.client_id).first()).trusted, 1);
  assert.ok(codeIn(await at(alice, { scope: "openid profile email offline_access" })));
  assert.ok(await isPage(await at(alice, { prompt: "consent" })));
  assert.equal((await admin({ action: "client-policy", id: app.client_id, consent: "ask" })).status, 200);
  assert.ok(await isPage(await at(alice)));
  assert.equal((await admin({ action: "client-policy", id: app.client_id, consent: "sometimes" })).status, 400, "an unknown mode is refused");

  // prompt=none goes with nothing else
  const both = await at(alice, { prompt: "none login" });
  assert.equal(both.status, 302);
  assert.equal(new URL(both.headers.get("location")).searchParams.get("error"), "invalid_request");

  // prompt=login: the open session does not answer it, a sign-in made after it does
  const relog = await at(alice, { prompt: "login" });
  assert.equal(relog.status, 200);
  const relogHtml = await relog.text();
  assert.ok(!relogHtml.includes("/authorize/consent"), "the login page, not the consent page");
  const pending = /pending(?:=|%3D|\\u003[dD])([A-Za-z0-9_-]{20,})/.exec(relogHtml);
  assert.ok(pending, "the login page carries the request");
  const sameSession = await w.call("/authorize?pending=" + pending[1], { headers: { cookie: alice } });
  assert.ok(!(await sameSession.text()).includes("/authorize/consent"), "still the login page");
  const fresh = await w.login("alice");
  assert.ok(await isPage(await w.call("/authorize?pending=" + pending[1], { headers: { cookie: fresh } })), "signed in again: on to the consent screen");
});

test("Consent screen: a plain OAuth 2 request (no openid) lists everything it is given", async () => {
  const w = policyWorld();
  const alice = await w.reg("alice");
  await w.env.AUTH_DB.prepare("UPDATE oauth_clients SET trusted = 0 WHERE client_id = 'dashboard-fucloudflare'").run();
  const res = await w.authorize(alice, { scope: "read" });
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.ok(html.includes("读取你的邮箱地址") && html.includes("读取你的名称"));
  assert.ok(html.includes("dashboard.fucloudflare.com"));
});

// What a sign-in writes: every write is a trip to the storage's primary (and
// a wait for a second copy), which the person signing in sits through.
function countingKv(env) {
  const kv = env.AUTH_KV;
  const ops = [];
  const kind = (key) => String(key).split(":")[0];
  env.AUTH_KV = {
    get: (...a) => kv.get(...a),
    list: (...a) => kv.list(...a),
    put: (key, ...a) => { ops.push("put " + kind(key)); return kv.put(key, ...a); },
    delete: (key) => { ops.push("delete " + kind(key)); return kv.delete(key); },
  };
  return ops;
}

test("A sign-in to an app agreed to before writes the code and nothing else; the exchange is one write to the database", async () => {
  const w = policyWorld();
  const alice = await w.reg("alice");
  const exchange = (code, verifier = "verifier-verifier-verifier-verifier-1") => w.call("/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({
    grant_type: "authorization_code", code, client_id: "dashboard-fucloudflare",
    redirect_uri: "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback", code_verifier: verifier }).toString() });
  // (the signing key is made the first time it is asked for, once for the install)
  assert.equal((await w.call("/.well-known/jwks.json")).status, 200);
  const kvOps = countingKv(w.env);
  const kept = async () => (await w.env.AUTH_KV.list({ prefix: "pending_auth:" })).keys.length;
  const refreshRows = async () => (await w.env.AUTH_DB.prepare("SELECT COUNT(*) AS n FROM tokens").first()).n;

  // signed in, the app trusted: the code, and no request kept for a later step
  let trips = w.env.AUTH_DB.writeTrips;
  const code = w.codeOf(await w.authorize(alice));
  assert.ok(code);
  assert.deepEqual(kvOps.splice(0), ["put auth_code"]);
  assert.equal(w.env.AUTH_DB.writeTrips - trips, 0, "no write to the database on the way to the code");
  assert.equal(await kept(), 0);

  // the exchange: the code spent and the refresh token noted in one write, then the refresh token itself
  trips = w.env.AUTH_DB.writeTrips;
  const good = await exchange(code);
  assert.equal(good.status, 200);
  assert.ok((await good.json()).id_token);
  assert.equal(w.env.AUTH_DB.writeTrips - trips, 1);
  assert.deepEqual(kvOps.splice(0), ["put refresh"]);
  assert.equal(await refreshRows(), 1);

  // the same code again: said to be used (not unknown), and nothing is issued
  for (let i = 0; i < 2; i++) {
    const again = await exchange(code);
    assert.equal(again.status, 400);
    assert.deepEqual(await again.json(), { error: "invalid_grant", error_description: "code already used" });
  }
  assert.equal(await refreshRows(), 1);
  assert.deepEqual(kvOps.splice(0), []);

  // a code tried with the wrong verifier is spent by the try
  const second = w.codeOf(await w.authorize(alice));
  kvOps.splice(0);
  const wrong = await exchange(second, "not-the-verifier-not-the-verifier-0000");
  assert.equal(wrong.status, 400);
  assert.equal((await wrong.json()).error_description, "PKCE verification failed");
  const late = await exchange(second);
  assert.equal(late.status, 400);
  assert.equal((await late.json()).error_description, "code already used");
  assert.equal(await refreshRows(), 1);

  // a code nobody issued
  const unknown = await exchange("no-such-code");
  assert.equal((await unknown.json()).error_description, "invalid or expired code");

  // not signed in: the request is kept for the login page to come back to, and is good for one answer
  kvOps.splice(0);
  const page = await w.authorize("");
  assert.equal(page.status, 200);
  assert.deepEqual(kvOps.splice(0), ["put pending_auth"]);
  assert.equal(await kept(), 1);
  const pending = /\/authorize\?pending=([A-Za-z0-9_-]+)/.exec(await page.text())[1];
  const back = await w.call("/authorize?pending=" + pending, { headers: { cookie: alice } });
  assert.ok(w.codeOf(back), "the kept request answered after the sign-in");
  assert.equal(await kept(), 0);
  assert.equal((await w.call("/authorize?pending=" + pending, { headers: { cookie: alice } })).status, 400, "once");
});

test("A fresh isolate on a database that is up to date writes nothing to it", async () => {
  const w = policyWorld();
  await w.reg("alice");
  const db = w.env.AUTH_DB;
  // another isolate, same database: the schema is looked at again
  const fresh = Object.assign({}, w.env, { AUTH_DB: { prepare: (sql) => db.prepare(sql), exec: (sql) => db.exec(sql), batch: (stmts) => db.batch(stmts) } });
  const trips = db.writeTrips;
  assert.equal((await worker.fetch(new Request("https://auth.fucloudflare.com/login"), fresh, {})).status, 200);
  assert.equal(db.writeTrips - trips, 0);
  assert.equal(db.execCalls, 1, "the tables were made once");
  // an address that is missing is still filled in by the next fresh isolate
  await db.prepare("DELETE FROM user_emails").run();
  const next = Object.assign({}, w.env, { AUTH_DB: { prepare: (sql) => db.prepare(sql), exec: (sql) => db.exec(sql), batch: (stmts) => db.batch(stmts) } });
  assert.equal((await worker.fetch(new Request("https://auth.fucloudflare.com/login"), next, {})).status, 200);
  assert.deepEqual((await db.prepare("SELECT email FROM user_emails").all()).results, [{ email: "alice@example.com" }]);
});

test("OpenID Connect: an app made by fucf, signed in to the way Komari's generic provider does it; claims follow the scopes; ID tokens check against the JWKS; a new secret", async () => {
  const key = "k".repeat(64);
  const env = makeEnv({ FUCF_INTERNAL_KEY: key });
  const base = "https://auth.fucloudflare.com";
  const reg = await worker.fetch(new Request(base + "/register", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "kim@example.com", username: "kim", name: "Kim", password: "a long password here" }),
  }), env, {});
  assert.equal(reg.status, 201);
  const cookie = extractCookie(reg, "fucf_auth_sid");
  const internal = (data) => worker.fetch(new Request(base + "/admin/api", {
    method: "POST", headers: { "content-type": "application/json", "x-fucf-internal": key }, body: JSON.stringify(data),
  }), env, {});

  // discovery says what a generic client needs
  const disc = await (await worker.fetch(new Request(base + "/.well-known/openid-configuration"), env, {})).json();
  assert.deepEqual(disc.grant_types_supported, ["authorization_code", "refresh_token"]);
  assert.ok(disc.token_endpoint_auth_methods_supported.includes("client_secret_post"));
  assert.ok(disc.scopes_supported.includes("openid") && disc.claims_supported.includes("at_hash"));

  // fucf (its API, MCP) makes a confidential app: no PKCE needed, its secret answered once
  const callback = "https://tanzhen.example.com/api/oauth_callback";
  const made = await internal({ action: "client-create", name: "Komari", redirect_uris: [callback], scopes: "openid profile email", confidential: true });
  assert.equal(made.status, 200);
  const app = await made.json();
  assert.ok(app.client_id.startsWith("app_") && app.client_secret.startsWith("sec_"));
  assert.equal(app.client.name, "Komari");
  assert.deepEqual(app.client.redirect_uris, [callback]);

  // Komari: authorize with state, scope, redirect_uri, response_type=code (no PKCE, no nonce)
  const signIn = async (scope, nonce) => {
    const u = new URL(base + "/authorize");
    for (const [k, v] of Object.entries({ client_id: app.client_id, state: "st1", scope, redirect_uri: callback, response_type: "code" })) u.searchParams.set(k, v);
    if (nonce) u.searchParams.set("nonce", nonce);
    let res = await worker.fetch(new Request(u.toString(), { headers: { cookie } }), env, {});
    if (res.status === 200) {
      const pending = /name="pending_id"\s+value="([^"]+)"/.exec(await res.text())[1];
      res = await worker.fetch(new Request(base + "/authorize/consent", {
        method: "POST", headers: { cookie, "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ pending_id: pending, decision: "allow", csrf_token: await csrfOfSession(env, cookie) }).toString(),
      }), env, {});
    }
    assert.equal(res.status, 302);
    const back = new URL(res.headers.get("location"));
    assert.equal(back.origin + back.pathname, callback);
    assert.equal(back.searchParams.get("state"), "st1");
    return back.searchParams.get("code");
  };
  // Komari: the code for tokens, client_secret_post, Accept: application/json
  const exchange = (code, secret = app.client_secret) => worker.fetch(new Request(base + "/token", {
    method: "POST", headers: { accept: "application/json", "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: app.client_id, client_secret: secret, code, redirect_uri: callback, grant_type: "authorization_code" }).toString(),
  }), env, {});
  const userinfo = async (token) => worker.fetch(new Request(base + "/userinfo", { headers: { authorization: "Bearer " + token, accept: "application/json" } }), env, {});
  const claimsOf = (jwt) => JSON.parse(Buffer.from(jwt.split(".")[1], "base64url").toString());

  const tok = await exchange(await signIn("openid profile email", "n-1"));
  assert.equal(tok.status, 200);
  const tokens = await tok.json();
  const ui = await (await userinfo(tokens.access_token)).json();
  const kim = await env.AUTH_DB.prepare("SELECT id FROM users WHERE username = 'kim'").first();
  assert.equal(ui.sub, kim.id, "Komari's user_id_field: sub");
  assert.equal(ui.email, "kim@example.com");
  assert.equal(ui.name, "Kim");
  assert.equal(ui.preferred_username, "kim");

  // the ID token: ES256 under the JWKS key, with the standard claims and at_hash
  const jwks = await (await worker.fetch(new Request(base + "/.well-known/jwks.json"), env, {})).json();
  const [h, p, s] = tokens.id_token.split(".");
  const header = JSON.parse(Buffer.from(h, "base64url").toString());
  const jwk = jwks.keys.find((k) => k.kid === header.kid);
  assert.ok(jwk, "the kid is in the JWKS");
  const pub = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  assert.ok(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, Buffer.from(s, "base64url"), new TextEncoder().encode(h + "." + p)));
  const id = claimsOf(tokens.id_token);
  assert.equal(id.iss, base);
  assert.equal(id.aud, app.client_id);
  assert.equal(id.sub, kim.id);
  assert.equal(id.nonce, "n-1");
  assert.ok(id.exp > id.iat && id.iat <= Date.now() / 1000 + 1);
  const atHash = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(tokens.access_token))).subarray(0, 16).toString("base64url");
  assert.equal(id.at_hash, atHash);
  assert.equal(id.email, "kim@example.com");

  // claims follow the scopes
  const only = await (await exchange(await signIn("openid"))).json();
  assert.deepEqual(await (await userinfo(only.access_token)).json(), { sub: kim.id }, "openid alone: the subject only");
  const onlyId = claimsOf(only.id_token);
  assert.ok(!("email" in onlyId) && !("name" in onlyId) && !("nonce" in onlyId));
  const mail = await (await exchange(await signIn("openid email"))).json();
  const mailInfo = await (await userinfo(mail.access_token)).json();
  assert.equal(mailInfo.email, "kim@example.com");
  assert.ok("email_verified" in mailInfo && !("name" in mailInfo) && !("role" in mailInfo));
  // a plain OAuth 2 request (no openid) gets everything, as before
  const plain = await (await exchange(await signIn("read"))).json();
  const plainInfo = await (await userinfo(plain.access_token)).json();
  assert.equal(plainInfo.email, "kim@example.com");
  assert.equal(plainInfo.name, "Kim");
  // an ID token is not an access token
  assert.equal((await userinfo(only.id_token)).status, 401);

  // a new secret: the old one stops working, the new one works; fucf's own apps keep theirs
  const reset = await internal({ action: "client-secret-reset", id: app.client_id });
  assert.equal(reset.status, 200);
  const fresh = (await reset.json()).client_secret;
  assert.ok(fresh.startsWith("sec_") && fresh !== app.client_secret);
  assert.equal((await exchange(await signIn("openid"))).status, 401, "the old secret");
  assert.equal((await exchange(await signIn("openid"), fresh)).status, 200, "the new secret");
  assert.equal((await internal({ action: "client-secret-reset", id: "dashboard-fucloudflare" })).status, 403);
  assert.equal((await internal({ action: "client-secret-reset", id: "nope" })).status, 404);
  const pub2 = await (await internal({ action: "client-create", name: "SPA", redirect_uris: ["https://spa.example.com/cb"] })).json();
  assert.equal(pub2.client_secret, null);
  assert.equal((await internal({ action: "client-secret-reset", id: pub2.client_id })).status, 409, "a public app has no secret");
  // fucf's own calls reach the apps only, not the users
  assert.equal((await internal({ action: "role", id: kim.id, role: "admin" })).status, 400);

  // the admin page offers a new secret for the confidential app only
  await env.AUTH_DB.prepare("UPDATE users SET role = 'admin' WHERE id = ?").bind(kim.id).run();
  for (const [id, offered] of [[app.client_id, true], [pub2.client_id, false], ["dashboard-fucloudflare", false]]) {
    const page = await worker.fetch(new Request(base + "/admin/apps/" + id, { headers: { cookie } }), env, {});
    assert.equal(page.status, 200);
    assert.equal((await page.text()).includes(`data-act="client-secret-reset" data-id="${id}"`), offered, id);
  }
});

test("an app's redirect URIs can be changed: the old address is refused at once, waiting requests included; fucf's own apps only gain some", async () => {
  const key = "k".repeat(64);
  const env = makeEnv({ FUCF_INTERNAL_KEY: key, PANEL_ORIGIN: "https://panel.example.com" });
  const base = "https://auth.fucloudflare.com";
  const reg = await worker.fetch(new Request(base + "/register", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "kim@example.com", username: "kim", name: "Kim", password: "a long password here" }),
  }), env, {});
  const cookie = extractCookie(reg, "fucf_auth_sid");
  const internal = (data) => worker.fetch(new Request(base + "/admin/api", {
    method: "POST", headers: { "content-type": "application/json", "x-fucf-internal": key }, body: JSON.stringify(data),
  }), env, {});
  const oldUri = "https://pw.old.example/identity/connect/oidc-signin", newUri = "https://pw.new.example/identity/connect/oidc-signin";
  const app = await (await internal({ action: "client-create", name: "Vault", redirect_uris: [oldUri], confidential: true })).json();
  const authorize = (uri, jar = cookie) => worker.fetch(new Request(base + "/authorize?" + new URLSearchParams({
    client_id: app.client_id, state: "s", scope: "openid email", redirect_uri: uri, response_type: "code" }), { headers: { cookie: jar } }), env, {});
  const pendingOf = async (res) => /name="pending_id"\s+value="([^"]+)"/.exec(await res.text())[1];
  const consent = async (pending, decision = "allow") => worker.fetch(new Request(base + "/authorize/consent", {
    method: "POST", headers: { cookie, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ pending_id: pending, decision, csrf_token: await csrfOfSession(env, cookie) }).toString(),
  }), env, {});
  const token = (code, uri) => worker.fetch(new Request(base + "/token", {
    method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: app.client_id, client_secret: app.client_secret, code, redirect_uri: uri, grant_type: "authorization_code" }).toString(),
  }), env, {});

  assert.equal((await authorize(newUri)).status, 400, "not registered yet");
  const waiting = await pendingOf(await authorize(oldUri));
  const waitingToo = await pendingOf(await authorize(oldUri));
  const before = await env.AUTH_DB.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").bind(app.client_id).first();

  // what a new app is refused, a change is refused too, and nothing changes
  for (const uris of [undefined, [], "https://x.example/cb", ["http://x.example/cb"], ["javascript:alert(1)"], [newUri, "nonsense"], Array.from({ length: 11 }, (_, i) => "https://x.example/" + i)]) {
    const res = await internal({ action: "client-update", id: app.client_id, redirect_uris: uris });
    assert.deepEqual([res.status, (await res.json()).error], [400, "invalid_redirect_uri"], JSON.stringify(uris));
  }
  assert.equal((await internal({ action: "client-update", id: "nope", redirect_uris: [newUri] })).status, 404);
  assert.deepEqual(await env.AUTH_DB.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").bind(app.client_id).first(), before);

  const changed = await internal({ action: "client-update", id: app.client_id, redirect_uris: [newUri, newUri] });
  assert.equal(changed.status, 200);
  assert.deepEqual((await changed.json()).client.redirect_uris, [newUri], "given twice, kept once");
  assert.deepEqual(await env.AUTH_DB.prepare("SELECT * FROM oauth_clients WHERE client_id = ?").bind(app.client_id).first(),
    Object.assign({}, before, { redirect_uris: JSON.stringify([newUri]) }), "nothing else of the app changes");

  // the old address: refused, for the requests that were waiting as well
  assert.equal((await authorize(oldUri)).status, 400);
  assert.equal((await consent(waiting)).status, 400);
  assert.equal((await consent(waitingToo, "deny")).status, 400, "not even the no goes there");
  assert.equal((await worker.fetch(new Request(base + "/authorize?pending=" + waiting, { headers: { cookie } }), env, {})).status, 400);
  // the new one: a whole sign-in, with the same id and secret
  const res = await consent(await pendingOf(await authorize(newUri)));
  assert.equal(res.status, 302);
  const back = new URL(res.headers.get("location"));
  assert.equal(back.origin + back.pathname, newUri);
  assert.equal((await token(back.searchParams.get("code"), newUri)).status, 200);

  // fucf's own apps keep every address they have
  await env.AUTH_DB.prepare("INSERT INTO oauth_clients (client_id, client_secret_hash, name, redirect_uris, scopes, require_pkce, trusted, created_at) VALUES ('fucf-access', 'x', 'fucf Access', ?, 'openid', 0, 1, 1)")
    .bind(JSON.stringify([base + "/cdn-cgi/access/callback"])).run();
  for (const [id, own] of [["dashboard-fucloudflare", "https://panel.example.com/client/v4/auth/oauth/callback"], ["fucf-access", base + "/cdn-cgi/access/callback"]]) {
    const gone = await internal({ action: "client-update", id, redirect_uris: ["https://other.example/cb"] });
    assert.deepEqual([gone.status, (await gone.json()).error], [403, "redirect_uri_in_use"], id);
    const more = await internal({ action: "client-update", id, redirect_uris: ["https://other.example/cb", own] });
    assert.deepEqual([more.status, (await more.json()).client.redirect_uris], [200, ["https://other.example/cb", own]], id);
  }

  // the admin page: the addresses on each app's page, and only an administrator with the page's token may
  await env.AUTH_DB.prepare("UPDATE users SET role = 'admin' WHERE username = 'kim'").run();
  let page = "";
  for (const id of [app.client_id, "dashboard-fucloudflare", "fucf-access"]) {
    page = await (await worker.fetch(new Request(base + "/admin/apps/" + id, { headers: { cookie } }), env, {})).text();
    assert.ok(page.includes(`data-form="client-update" data-id="${id}"`), id);
    assert.equal(page.includes("面板或 Access 的登录要用到现有的地址"), id !== app.client_id, id);
  }
  const csrf = /csrfToken = "([^"]+)"/.exec(page)[1];
  const post = (headers) => worker.fetch(new Request(base + "/admin/api", {
    method: "POST", headers: Object.assign({ "content-type": "application/json", origin: base, cookie }, headers),
    body: JSON.stringify({ action: "client-update", id: app.client_id, redirect_uris: [oldUri, newUri] }) }), env, {});
  assert.equal((await post({})).status, 403, "no token of the page");
  assert.equal((await post({ "x-csrf-token": csrf })).status, 200);
  await env.AUTH_DB.prepare("UPDATE users SET role = 'user' WHERE username = 'kim'").run();
  assert.equal((await post({ "x-csrf-token": csrf })).status, 403, "not an administrator");
});

// ---- "This site only": a sign-in for one authorization request ----

// What an app's request, opened by `cookie` (nobody when empty), waits for.
async function waitingRequest(w, cookie = "", extra = {}) {
  const res = await w.authorize(cookie, extra);
  assert.equal(res.status, 200);
  const html = await res.text();
  const pending = /\/authorize\?pending=([A-Za-z0-9_-]{20,})/.exec(html)[1];
  return { html, pending, at: "/authorize?pending=" + pending };
}
const onceLogin = (w, username, returnTo, cookie = "") => w.call("/login/password", { method: "POST",
  headers: Object.assign({ "content-type": "application/json", origin: w.base }, cookie ? { cookie } : {}),
  body: JSON.stringify({ identifier: username, password: "a long password here", once: true, return_to: returnTo }) });
const sessionsIn = async (w) => (await w.env.AUTH_KV.list({ prefix: "session:" })).keys.length;

test("This site only: the sign-in answers one app's request, opens nothing else, and ends with the answer", async () => {
  const w = policyWorld();
  await w.reg("alice");
  const before = await sessionsIn(w);
  const req = await waitingRequest(w);
  assert.ok(req.html.includes('id="once"') && req.html.includes("仅授权本网站") && !/id="once"[^>]*checked/.test(req.html), "offered, not ticked");
  assert.ok(req.html.includes("fucloudflare Dashboard"), "says which app it is for");
  assert.ok(!(await (await w.call("/login")).text()).includes('id="once"'), "no app waits: nothing to offer");

  const res = await onceLogin(w, "alice", req.at);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).redirect, req.at);
  assert.equal(extractCookie(res, "fucf_auth_sid"), "", "no session of this service");
  const set = res.headers.get("set-cookie");
  assert.match(set, /^fucf_auth_once_[0-9a-f]{16}=[A-Za-z0-9_-]+; Path=\/; HttpOnly; SameSite=Lax; Max-Age=600; Secure$/);
  const once = set.split(";")[0];

  // it is nobody anywhere else, whatever cookie carries it
  for (const c of [once, "fucf_auth_sid=" + once.split("=")[1]]) {
    assert.equal((await w.call("/account", { headers: { cookie: c } })).status, 302, "not the account page");
    assert.ok((await (await w.authorize(c)).text()).includes('id="form-login"'), "not another request");
    for (const path of ["/register/passkey/begin", "/account/totp/disable", "/account/mfa/always"]) {
      assert.equal((await w.call(path, { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie: c }, body: JSON.stringify({ pending_id: req.pending }) })).status, 401, path);
    }
  }
  const uid = (await w.env.AUTH_DB.prepare("SELECT id FROM users WHERE username = 'alice'").first()).id;
  assert.equal((await w.env.AUTH_KV.list({ prefix: `sess_idx:${uid}:` })).keys.length, 1, "not listed as a session");

  // the answer: a code for the app, and the sign-in is over
  const done = await w.call(req.at, { headers: { cookie: once } });
  assert.ok(w.codeOf(done));
  assert.ok(done.headers.get("set-cookie").startsWith(once.split("=")[0] + "=; ") && done.headers.get("set-cookie").includes("Max-Age=0"));
  assert.equal(await sessionsIn(w), before, "its entry is gone");
  assert.ok((await (await w.authorize(once)).text()).includes('id="form-login"'), "the next app asks to sign in");

  // the code works like any other
  const tok = await w.call("/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({
    grant_type: "authorization_code", code: w.codeOf(done), client_id: "dashboard-fucloudflare",
    redirect_uri: "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback", code_verifier: "verifier-verifier-verifier-verifier-1" }).toString() });
  assert.equal(tok.status, 200);

  // asked for with no request to answer (or one that is gone): refused, never an ordinary sign-in
  for (const to of ["/account", req.at, "/authorize", "https://evil.example/authorize?pending=" + req.pending]) {
    const no = await onceLogin(w, "alice", to);
    assert.equal(no.status, 400, to);
    assert.equal((await no.json()).error, "request_expired");
    assert.equal(no.headers.get("set-cookie"), null);
  }
  assert.ok(!(await (await w.call("/login?once=1&return_to=" + encodeURIComponent(req.at))).text()).includes('id="once"'), "nor offered for a request that is gone");
  // not ticked: an ordinary sign-in, as before
  assert.ok(await w.login("alice"));
});

test("This site only: the consent screen says so and remembers nothing; allow and deny both end it; two requests at once keep apart", async () => {
  const w = policyWorld();
  await w.reg("alice");
  await w.env.AUTH_DB.prepare("UPDATE oauth_clients SET trusted = 0").run();
  const consent = (cookie, page, fields) => w.call("/authorize/consent", { method: "POST", headers: { cookie, origin: w.base, "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(Object.assign({ pending_id: /name="pending_id"\s+value="([^"]+)"/.exec(page)[1], csrf_token: /name="csrf_token"\s+value="([^"]*)"/.exec(page)[1] }, fields)).toString() });

  const a = await waitingRequest(w), b = await waitingRequest(w);
  const ca = (await onceLogin(w, "alice", a.at)).headers.get("set-cookie").split(";")[0];
  const cb = (await onceLogin(w, "alice", b.at, ca)).headers.get("set-cookie").split(";")[0];
  assert.notEqual(ca.split("=")[0], cb.split("=")[0]);
  assert.ok((await (await w.call(b.at, { headers: { cookie: ca } })).text()).includes('id="form-login"'), "the first one's sign-in does not answer the second");
  const both = ca + "; " + cb;
  const page = await (await w.call(a.at, { headers: { cookie: both } })).text();
  assert.ok(page.includes("/authorize/consent") && page.includes("不会保持 fucloudflare 登录") && !page.includes('name="remember"'));

  const yes = await consent(both, page, { decision: "allow", remember: "1" });
  assert.ok(w.codeOf(yes));
  assert.ok(!yes.headers.get("set-cookie").includes("fucf_cs_"), "a tick sent anyway changes nothing");
  assert.ok(yes.headers.get("set-cookie").startsWith(ca.split("=")[0] + "=;"));
  assert.equal(await w.env.AUTH_KV.get("session:" + ca.split("=")[1]), null);
  assert.ok(await w.env.AUTH_KV.get("session:" + cb.split("=")[1]), "the other one goes on");

  const no = await consent(both, await (await w.call(b.at, { headers: { cookie: both } })).text(), { decision: "deny" });
  assert.equal(new URL(no.headers.get("location")).searchParams.get("error"), "access_denied");
  assert.equal(await w.env.AUTH_KV.get("session:" + cb.split("=")[1]), null);
  assert.ok(no.headers.get("set-cookie").startsWith(cb.split("=")[0] + "=;"));
});

test("This site only: with prompt=login the session already open is neither used nor touched", async () => {
  const w = policyWorld();
  const alice = await w.reg("alice");
  await w.reg("bob");
  const req = await waitingRequest(w, alice, { prompt: "login" });
  const once = (await onceLogin(w, "bob", req.at, alice)).headers.get("set-cookie").split(";")[0];
  const done = await w.call(req.at, { headers: { cookie: alice + "; " + once } });
  const code = JSON.parse(await w.env.AUTH_KV.get("auth_code:" + w.codeOf(done)));
  assert.equal(code.user_id, (await w.env.AUTH_DB.prepare("SELECT id FROM users WHERE username = 'bob'").first()).id);
  assert.ok(!done.headers.get("set-cookie").includes("fucf_auth_sid"));
  assert.ok((await (await w.call("/account", { headers: { cookie: alice } })).text()).includes("alice@example.com"), "alice is still signed in");
});

test("This site only: the second step (a code, setting one up) and an app that does not let the account in", async () => {
  const w = policyWorld();
  await w.reg("alice");
  await w.env.AUTH_DB.prepare("UPDATE oauth_clients SET mfa_policy = 'required'").run();
  const req = await waitingRequest(w);
  const once = (await onceLogin(w, "alice", req.at)).headers.get("set-cookie").split(";")[0];
  const toMfa = await w.call(req.at, { headers: { cookie: once } });
  const mfa = await (await w.follow(once, toMfa)).text();
  assert.ok(mfa.includes("设置验证器应用"));
  const post = (cookie, csrf, path, data) => w.call(path, { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie, "x-csrf-token": csrf }, body: JSON.stringify(data) });
  const csrf = /var csrf = "([^"]+)"/.exec(mfa)[1];
  assert.equal((await post(once, csrf, "/account/totp/setup", {})).status, 401, "only for its own request");
  const setup = await (await post(once, csrf, "/account/totp/setup", { pending_id: req.pending })).json();
  const step = Math.floor(Date.now() / 1000 / 30);
  assert.equal((await post(once, csrf, "/account/totp/confirm", { code: await totpFor(setup.secret, step), pending_id: req.pending })).status, 200);
  assert.ok(w.codeOf(await w.call(req.at, { headers: { cookie: once } })));

  const req2 = await waitingRequest(w);
  const once2 = (await onceLogin(w, "alice", req2.at)).headers.get("set-cookie").split(";")[0];
  const mfa2 = await (await w.follow(once2, await w.call(req2.at, { headers: { cookie: once2 } }))).text();
  const ok = await post(once2, /var csrf = "([^"]+)"/.exec(mfa2)[1], "/mfa/verify", { pending_id: req2.pending, method: "totp", code: await totpFor(setup.secret, step + 1) });
  assert.equal(ok.status, 200);
  assert.ok(w.codeOf(await w.call(req2.at, { headers: { cookie: once2 } })));

  // not on the app's list: "another account" ends this sign-in and comes back to the same request, still ticked
  await w.env.AUTH_DB.prepare("UPDATE oauth_clients SET mfa_policy = 'off', allow_all = 0, allow_list = '[\"bob\"]'").run();
  await w.reg("bob");
  const req3 = await waitingRequest(w);
  const once3 = (await onceLogin(w, "alice", req3.at)).headers.get("set-cookie").split(";")[0];
  const denied = await w.call(req3.at, { headers: { cookie: once3 } });
  assert.equal(denied.status, 403);
  const html = await denied.text();
  const other = (csrf3) => w.call("/logout", { method: "POST", headers: { cookie: once3, origin: w.base, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ pending_id: /name="pending_id" value="([^"]+)"/.exec(html)[1], csrf_token: csrf3 }).toString() });
  assert.equal((await other("nope")).status, 403);
  const out = await other(/name="csrf_token" value="([^"]+)"/.exec(html)[1]);
  assert.equal(out.status, 302);
  assert.equal(await w.env.AUTH_KV.get("session:" + once3.split("=")[1]), null);
  assert.match(await (await w.follow("", out)).text(), /id="once"[^>]*checked/);
  const bob = (await onceLogin(w, "bob", req3.at)).headers.get("set-cookie").split(";")[0];
  assert.ok(w.codeOf(await w.call(req3.at, { headers: { cookie: bob } })));
});

test("This site only: through a provider it signs in for the request and links nothing to the account open here", async () => {
  const w = policyWorld({ LINUXDO_CLIENT_ID: "ld", LINUXDO_CLIENT_SECRET: "ld-secret" });
  const alice = await w.reg("alice");
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url) => new Response(JSON.stringify(String(url).includes("/oauth2/token") ? { access_token: "t" } : { id: 901, username: "lduser", name: "LD" }), { status: 200 });
  try {
    const req = await waitingRequest(w, alice, { prompt: "login" });
    assert.ok(req.html.includes("data-provider"));
    const start = await w.call("/login/oauth/linuxdo?once=1&return_to=" + encodeURIComponent(req.at), { headers: { cookie: alice } });
    const state = new URL(start.headers.get("location")).searchParams.get("state");
    // back without the binder: the sign-in page again, for the same request and still ticked
    const lost = await w.call(`/login/oauth/linuxdo/callback?code=c&state=${state}`, { headers: { cookie: alice } });
    const again = await (await w.follow(alice, lost)).text();
    assert.match(again, /id="once"[^>]*checked/);
    assert.ok(again.includes("fucloudflare Dashboard") && /href="\/login\/oauth\/linuxdo\?[^"]*once=1/.test(again));

    const cb = await w.call(`/login/oauth/linuxdo/callback?code=c&state=${state}`, { headers: { cookie: alice + "; " + extractCookie(start, "fucf_auth_ext") } });
    assert.equal(cb.status, 302);
    assert.equal(extractCookie(cb, "fucf_auth_sid"), "");
    const once = /fucf_auth_once_[0-9a-f]+=[^;]+/.exec(cb.headers.get("set-cookie"))[0];
    const fed = await w.env.AUTH_DB.prepare("SELECT user_id FROM federated_identities WHERE id = 'linuxdo:901'").first();
    const aliceId = (await w.env.AUTH_DB.prepare("SELECT id FROM users WHERE username = 'alice'").first()).id;
    assert.notEqual(fed.user_id, aliceId);
    const done = await w.call(req.at, { headers: { cookie: alice + "; " + once } });
    assert.equal(JSON.parse(await w.env.AUTH_KV.get("auth_code:" + w.codeOf(done))).user_id, fed.user_id);
    assert.equal((await w.call("/login/oauth/linuxdo?once=1&return_to=%2Faccount")).status, 400);

    // sign-ups closed and nobody here has that identity: back to the sign-in page for the
    // same request, still ticked, so that the next try is no ordinary sign-in either
    await w.env.AUTH_DB.prepare("DELETE FROM federated_identities").run();
    await w.env.AUTH_DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('registration', 'closed')").run();
    const req2 = await waitingRequest(w);
    const start2 = await w.call("/login/oauth/linuxdo?once=1&return_to=" + encodeURIComponent(req2.at));
    const back = await w.call(`/login/oauth/linuxdo/callback?code=c&state=${new URL(start2.headers.get("location")).searchParams.get("state")}`, { headers: { cookie: extractCookie(start2, "fucf_auth_ext") } });
    const page = await (await w.follow("", back)).text();
    assert.ok(page.includes("注册已关闭") && page.includes(req2.pending));
    assert.match(page, /id="once"[^>]*checked/);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("This site only: the newest sign-in for a request answers it, and none outlives its request", async () => {
  const w = policyWorld();
  await w.reg("alice");
  await w.reg("bob");
  await w.env.AUTH_DB.prepare("UPDATE oauth_clients SET mfa_policy = 'required'").run();
  const req = await waitingRequest(w);
  const jar = (res) => (res.headers.getSetCookie() || []).map((c) => c.split(";")[0]);
  const [once] = jar(await onceLogin(w, "alice", req.at));
  // back to the sign-in page, the box cleared, another account: that one answers
  const plain = await w.call("/login/password", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie: once },
    body: JSON.stringify({ identifier: "bob", password: "a long password here", return_to: req.at }) });
  const set = jar(plain);
  assert.equal(set[0], once.split("=")[0] + "=", "the earlier one's cookie goes");
  assert.ok(set[1].startsWith("fucf_auth_sid="));
  assert.equal(await w.env.AUTH_KV.get("session:" + once.split("=")[1]), null);
  const page = await (await w.call("/mfa?pending=" + req.pending, { headers: { cookie: once + "; " + set[1] } })).text();
  assert.ok(page.includes("bob@example.com") && !page.includes("alice@example.com"));

  // the request gone, a sign-in made for it can do nothing more
  const req2 = await waitingRequest(w);
  const [once2] = jar(await onceLogin(w, "alice", req2.at));
  const csrf = /var csrf = "([^"]+)"/.exec(await (await w.call("/mfa?pending=" + req2.pending, { headers: { cookie: once2 } })).text())[1];
  await w.env.AUTH_KV.delete("pending_auth:" + req2.pending);
  const setup = await w.call("/account/totp/setup", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie: once2, "x-csrf-token": csrf }, body: JSON.stringify({ pending_id: req2.pending }) });
  assert.equal(setup.status, 401);
});

// ---- Sign-in by QR code ----

test("QR codes are the ones another encoder makes, for every size used", async () => {
  // SHA-256 of the rows, from python-qrcode 8 for the same text and mask
  const text = (n) => Array.from({ length: n }, (_, i) => String.fromCharCode(33 + (i * 7) % 90)).join("");
  for (const [value, mask, size, want] of [
    [text(1), 1, 21, "54573e1cefb0e168409c19f0ad1269adc9a2106ac74af4a2854eb15e988f56db"],
    ["中文", 6, 21, "103d0a08059f44d9ab979165414aba921801012e6491a614d68539f34212be7f"],
    [text(27), 4, 29, "3f1894042140c4b73d6fb6bd4995f6d20cc7adbee59d813de00bd49b599687c7"],
    [text(107), 5, 45, "d1ea9b6cadbea2e2dbd0b30f29559de3b6b194f04b7a528c97d9950d508bc538"],
    [text(153), 2, 53, "2f7fa0df898f007cffd92b971cbed52f3b826ccd062cf22a87816bc19fe38f96"],
    [text(213), 7, 57, "3ca43cf6c31cbe80b88614078c8e6fb8a063840cac6401f58008eb7137e6191b"],
  ]) {
    const m = qrMatrix(value, mask);
    assert.equal(m.length, size);
    const got = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(m.map((r) => r.join("")).join("\n")));
    assert.equal(Buffer.from(got).toString("hex"), want, `${size} modules, mask ${mask}`);
  }
  assert.throws(() => qrMatrix("x".repeat(214)));
  for (const address of ["https://auth.fucloudflare.com/qr/AbCdEfGhIjKlMnOpQrStUv", "https://auth.fucloudflare.com/qr/k#abcdefghijkl.ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", "http://a.b/"]) {
    assert.equal(readQr(qrSvg(address)), address, "read back from the picture");
  }
});

// One browser on the sign-in page: it keeps its cookies and is somewhere.
function qrBrowserIn(w, { ip = "198.51.100.7", country = "JP", ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36", cookie = "" } = {}) {
  const jar = new Map(cookie ? [cookie.split("=")] : []);
  const b = {
    cookies: () => [...jar].map(([k, v]) => k + "=" + v).join("; "),
    async call(path, data, headers = {}) {
      const r = await w.call(path, Object.assign({ headers: Object.assign({ "cf-connecting-ip": ip, "cf-ipcountry": country, "user-agent": ua, cookie: b.cookies() }, data ? { "content-type": "application/json", origin: w.base } : {}, headers) },
        data ? { method: "POST", body: JSON.stringify(data) } : {}));
      for (const c of r.headers.getSetCookie()) {
        const [, k, v] = /^([^=]+)=([^;]*)/.exec(c);
        if (/Max-Age=0/.test(c)) jar.delete(k); else jar.set(k, v);
      }
      return r;
    },
    async begin(data = {}) { const r = await b.call("/login/qr/begin", Object.assign({ return_to: "/account" }, data)); return Object.assign({ http: r.status }, await r.json()); },
    async poll(id) { return (await b.call("/login/qr/poll", { id })).json(); },
    async finish(id) { const r = await b.call("/login/qr/finish", { id }); return Object.assign({ http: r.status }, await r.json()); },
  };
  return b;
}
// The signed-in phone: opens what the code says, claims it as the page does.
async function qrPhone(w, cookie, id, { claim = true } = {}) {
  const page = await w.call("/qr/" + id, { headers: { cookie, "cf-connecting-ip": "203.0.113.9", "cf-ipcountry": "US" } });
  const html = await page.text();
  const csrf = (/csrfToken = "([^"]+)"/.exec(html) || [])[1] || "";
  const post = async (path, data = {}, headers = {}) => {
    const r = await w.call(path, { method: "POST", headers: Object.assign({ "content-type": "application/json", origin: w.base, cookie, "x-csrf-token": csrf }, headers), body: JSON.stringify(Object.assign({ id }, data)) });
    return Object.assign({ http: r.status }, await r.json());
  };
  const claimed = claim && csrf ? await post("/qr/claim") : null;
  return { status: page.status, html, csrf, post, claimed };
}
const qrIds = (w) => w.env.AUTH_DB.prepare("SELECT * FROM qr_logins ORDER BY created_at").all().then((r) => r.results);

test("addresses: a fleet node goes by name, and one that is nobody's is not shown", async () => {
  const w = policyWorld();
  w.env.FUCF_NODES = JSON.stringify({ "192.0.2.80": "us5", "2001:db8:5::41f1": "us5", "192.0.2.81": "<b>x</b>" });
  const phone = await w.reg("alice");
  // what the approval page says, in both languages, for a device at `ip`
  const place = async (ip, country = "") => {
    const id = (await qrBrowserIn(w, { ip, country }).begin()).id;
    const { html } = await qrPhone(w, phone, id, { claim: false });
    const line = /位置<\/span>.*?<b[^>]*>(.*?)<\/b><\/li>/s.exec(html)[1];
    const text = (l) => line.replace(new RegExp(`<span data-l="${l === "zh" ? "en" : "zh"}">.*?</span>`, "g"), "").replace(/<[^>]+>/g, "");
    return { html, zh: text("zh"), en: text("en") };
  };
  for (const ip of ["192.0.2.80", "2001:db8:5::41f1"]) {
    const p = await place(ip, "US");
    assert.deepEqual([p.zh, p.en], [`US · fucf 节点 us5 · ${ip}`, `US · fucf node us5 · ${ip}`]);
    assert.ok(p.html.includes("那台设备就是 us5 这台机器，或者正通过它上网"));
  }
  assert.ok(!(await place("192.0.2.81")).html.includes("<b>x</b>"), "a name is text");
  for (const ip of ["127.0.0.1", "127.8.9.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::", ""]) {
    const p = await place(ip);
    assert.deepEqual([p.zh, p.en], ["地址未知", "address not known"], ip);
    assert.ok(!ip || !p.html.includes(ip + "<"), ip);
    assert.ok(p.html.includes("没有拿到那台设备的地址"));
  }
  for (const ip of ["10.1.2.3", "192.168.1.9", "172.17.0.1", "100.64.0.7", "fd00::9"]) assert.equal((await place(ip)).zh, `${ip}（内网地址）`);
  const plain = await place("198.51.100.7", "JP");
  assert.deepEqual([plain.zh, plain.en], ["JP · 198.51.100.7", "JP · 198.51.100.7"]);
  assert.ok(!plain.html.includes("没有拿到那台设备的地址") && !plain.html.includes("自己的节点"));

  // sessions, on the account page and the administrators'; rows kept from before included
  const uid = (await w.env.AUTH_DB.prepare("SELECT id FROM users WHERE username = 'alice' OR email LIKE 'alice%'").first()).id;
  const now = Math.floor(Date.now() / 1000);
  for (const [sid, ip] of [["old-loopback", "127.0.0.1"], ["at-a-node", "192.0.2.80"]]) await w.env.AUTH_KV.put(`sess_idx:${uid}:${sid}`, JSON.stringify({ sid, ua: "UA", ip, created_at: now }));
  await w.env.AUTH_DB.prepare("UPDATE users SET role = 'admin' WHERE id = ?").bind(uid).run();
  for (const path of ["/account", "/admin/users/" + uid]) {
    const html = await (await w.call(path, { headers: { cookie: phone } })).text();
    assert.ok(html.includes("fucf 节点 us5（192.0.2.80）") && html.includes("地址未知") && !html.includes("127.0.0.1"), path);
  }
  // a fixed code: who waits, who used it, the last one
  const code = { said: (await (await w.post(phone, "/account/qr/create", { name: "desk" })).json()).address.split("#")[1] };
  for (const [ip, zh, en] of [["127.0.0.1", "地址未知", "address not known"], ["192.0.2.80", "fucf 节点 us5（192.0.2.80）", "fucf node us5 (192.0.2.80)"]]) {
    const dev = qrBrowserIn(w, { ip });
    const asked = await (await dev.call("/qr/k/ask", { code: code.said })).json();
    const { waiting } = await (await w.call("/account/qr/waiting", { headers: { cookie: phone } })).json();
    assert.deepEqual(waiting.map((x) => x.place), [[zh, en]]);
    assert.equal((await (await qrPhone(w, phone, asked.id)).post("/qr/approve", { number: asked.number })).http, 200);
    assert.equal((await dev.finish(asked.id)).http, 200);
    const html = await (await w.call("/account", { headers: { cookie: phone } })).text();
    assert.ok(html.includes(` · ${"<span data-l=\"zh\">" + zh}</span>`) && !html.includes("127.0.0.1"));
  }
  // without the names (or with something that is no list of them) an address stays an address
  for (const text of [undefined, "", "nonsense", "null"]) {
    w.env.FUCF_NODES = text;
    assert.equal((await place("192.0.2.80")).zh, "192.0.2.80");
  }
});

test("QR sign-in: the phone sees who asks and types the number, and only the browser that asked is signed in, once", async () => {
  const w = policyWorld();
  const phone = await w.reg("alice");
  const bob = await w.reg("bob");
  const pc = qrBrowserIn(w);
  const loginPage = await (await pc.call("/login")).text();
  assert.ok(loginPage.includes('id="btn-qr"'));
  assert.equal((await qrIds(w)).length, 0, "opening the sign-in page writes nothing");

  const q = await pc.begin();
  assert.equal(q.http, 200);
  assert.equal(q.address, `${w.base}/qr/${q.id}`);
  assert.ok(loginPage.includes("function qrMatrix"), "the page draws the code itself");
  assert.ok(!JSON.stringify(q).includes(pc.cookies().split("=")[1]), "the browser's secret is only in its cookie");
  assert.deepEqual((await pc.poll(q.id)).status, "waiting");

  // nobody signed in on the phone: it signs in first and comes back
  const out = await w.call("/qr/" + q.id);
  assert.equal(out.headers.get("location"), w.base + "/login?return_to=" + encodeURIComponent("/qr/" + q.id));

  // looking approves nothing and claims nothing
  const look = await qrPhone(w, phone, q.id, { claim: false });
  assert.equal(look.status, 200);
  for (const s of ["Chrome · Windows", "198.51.100.7", 'data-cc="JP"', "alice@example.com", "不在同一个国家或地区"]) assert.ok(look.html.includes(s), s);
  assert.equal((await pc.poll(q.id)).status, "waiting");
  assert.equal((await pc.finish(q.id)).http, 409);

  const p = await qrPhone(w, phone, q.id);
  assert.equal(p.claimed.http, 200);
  const seen = await pc.poll(q.id);
  assert.equal(seen.status, "scanned");
  assert.match(seen.number, /^[1-9]\d$/);
  const again = await qrPhone(w, phone, q.id);
  assert.equal(again.claimed.http, 200, "the same phone may open it again");
  // (the whole answer, not a search for the digits: the number may be 20, which is in "http":200 too)
  assert.deepEqual(again.claimed, { http: 200, ok: true }, "the phone is not told the number");
  assert.ok(!again.html.includes(`>${seen.number}<`), "nor on its page");
  assert.equal((await qrPhone(w, bob, q.id)).status, 404, "somebody else's by now");

  // another browser that knows the id learns nothing and collects nothing
  const thief = qrBrowserIn(w);
  await thief.begin();
  assert.deepEqual(await thief.poll(q.id), { status: "expired" });

  // the yes needs the session, its token, this site, and the number
  const wrong = seen.number === "10" ? "11" : "10";
  assert.equal((await p.post("/qr/approve", { number: seen.number }, { "x-csrf-token": "nope" })).http, 403);
  assert.equal((await p.post("/qr/approve", { number: seen.number }, { origin: "https://evil.example" })).http, 403);
  assert.equal((await p.post("/qr/approve", { number: seen.number }, { cookie: "" })).http, 401);
  assert.equal((await p.post("/qr/approve", {})).error, "qr_wrong_number");
  assert.equal((await p.post("/qr/approve", { number: wrong })).error, "qr_wrong_number");
  assert.equal((await pc.finish(q.id)).http, 409, "not approved yet");
  assert.equal((await p.post("/qr/approve", { number: seen.number })).http, 200);
  assert.equal((await p.post("/qr/approve", { number: seen.number })).http, 409, "once");

  assert.equal((await thief.finish(q.id)).http, 409);
  assert.equal((await pc.poll(q.id)).status, "approved");
  const [one, two] = await Promise.all([pc.finish(q.id), pc.finish(q.id)]);
  assert.deepEqual([one.http, two.http].sort(), [200, 409], "collected once");
  assert.equal((one.http === 200 ? one : two).redirect, "/account");
  const page = await (await pc.call("/account")).text();
  assert.ok(page.includes("alice@example.com") && page.includes("扫码登录"), "signed in, and the session says how");
  assert.ok((await (await w.call("/account", { headers: { cookie: phone } })).text()).includes("alice@example.com"), "the phone stays signed in");
  const sid = /fucf_auth_sid=([^;]+)/.exec(pc.cookies())[1];
  const sess = JSON.parse(await w.env.AUTH_KV.get("session:" + sid));
  assert.deepEqual([sess.amr, sess.ip], [["qr:device"], "198.51.100.7"]);
});

test("QR sign-in: refusing, three wrong numbers, time running out, and the approving session ending all leave the browser out", async () => {
  const w = policyWorld();
  const phone = await w.reg("alice");
  const pc = qrBrowserIn(w);
  const upTo = async (yes) => {
    const q = await pc.begin();
    const p = await qrPhone(w, yes || phone, q.id);
    return { q, p, number: (await pc.poll(q.id)).number };
  };
  let { q, p, number } = await upTo();
  assert.equal((await p.post("/qr/refuse")).http, 200);
  assert.equal((await pc.poll(q.id)).status, "refused");
  assert.equal((await p.post("/qr/approve", { number })).http, 409);
  assert.ok((await qrPhone(w, phone, q.id)).html.includes("已经拒绝了"));

  ({ q, p, number } = await upTo());
  const wrong = number === "10" ? "11" : "10";
  assert.deepEqual([(await p.post("/qr/approve", { number: wrong })).error, (await p.post("/qr/approve", { number: wrong })).error, (await p.post("/qr/approve", { number: wrong })).error],
    ["qr_wrong_number", "qr_wrong_number", "qr_too_many_tries"]);
  assert.equal((await p.post("/qr/approve", { number })).http, 409);
  assert.equal((await pc.poll(q.id)).status, "refused");

  ({ q, p, number } = await upTo());
  await w.env.AUTH_DB.prepare("UPDATE qr_logins SET expires_at = ? WHERE id = ?").bind(Math.floor(Date.now() / 1000) - 1, q.id).run();
  assert.equal((await p.post("/qr/approve", { number })).http, 409);
  assert.equal((await pc.poll(q.id)).status, "expired");

  // approved, then that session signs out (or is revoked) before the browser collected it
  for (const end of ["/logout", "/account/session/revoke"]) {
    const other = await w.login("alice");
    ({ q, p, number } = await upTo(other));
    assert.equal((await p.post("/qr/approve", { number })).http, 200);
    if (end === "/logout") await w.post(other, end, {}); else await w.post(phone, end, { sid: other.split("=")[1] });
    assert.equal((await pc.finish(q.id)).http, 409, end);
  }
  assert.ok(!pc.cookies().includes("fucf_auth_sid"));

  // old requests go, and one address asks only so often
  await w.env.AUTH_DB.prepare("UPDATE qr_logins SET expires_at = 1, created_at = 1").run();
  for (let i = 0; i < 20; i++) assert.equal((await pc.begin()).http, 200);
  assert.equal((await qrIds(w)).length, 20, "what ended over an hour ago is gone");
  const trips = w.env.AUTH_DB.writeTrips;
  assert.deepEqual([(await pc.begin()).error, w.env.AUTH_DB.writeTrips - trips], ["qr_busy", 0], "refused here, without a write");
  const v6 = qrBrowserIn(w, { ip: "2001:db8:1:2:aaaa::1" });
  await v6.begin();
  const keys = new Set((await qrIds(w)).map((r) => r.ip_key));
  assert.ok(keys.has("2001:db8:1:2::/64"), [...keys].join());
});

test("QR sign-in for an app: it carries on with the request, \"this site only\" holds, and it skips no step the app or the user asks for", async () => {
  const w = policyWorld();
  const phone = await w.reg("alice");
  const signIn = async (pc, data) => {
    const q = await pc.begin(data);
    assert.equal(q.http, 200, JSON.stringify(q));
    const p = await qrPhone(w, phone, q.id);
    assert.equal((await p.post("/qr/approve", { number: (await pc.poll(q.id)).number })).http, 200);
    return { p, f: await pc.finish(q.id) };
  };
  let pc = qrBrowserIn(w);
  let req = await waitingRequest(w);
  assert.ok(req.html.includes('id="btn-qr"'));
  let r = await signIn(pc, { return_to: req.at });
  assert.ok(r.p.html.includes("fucloudflare Dashboard"), "the phone reads which app");
  assert.equal(r.f.redirect, req.at);
  assert.ok(w.codeOf(await pc.call(req.at)));

  // this site only: said on the phone, and no session of the service, even if the browser asks for one at the end
  pc = qrBrowserIn(w);
  req = await waitingRequest(w);
  r = await signIn(pc, { return_to: req.at, once: true });
  assert.ok(r.p.html.includes("仅授权本网站"));
  assert.ok(!pc.cookies().includes("fucf_auth_sid") && pc.cookies().includes("fucf_auth_once_"));
  assert.ok(w.codeOf(await pc.call(req.at)));
  assert.equal((await pc.begin({ return_to: "/account", once: true })).error, "request_expired");

  // the user's own "ask on every sign-in": a code comes after the scan
  const setup = await (await w.post(phone, "/account/totp/setup", {})).json();
  const step = Math.floor(Date.now() / 1000 / 30);
  await w.post(phone, "/account/totp/confirm", { code: await totpFor(setup.secret, step) });
  await w.post(phone, "/account/mfa/always", { on: true });
  pc = qrBrowserIn(w);
  req = await waitingRequest(w);
  await signIn(pc, { return_to: req.at });
  let to = await pc.call(req.at);
  assert.equal(new URL(to.headers.get("location")).pathname, "/mfa");
  // so does an app's own rule, whatever the user chose
  await w.post(phone, "/account/mfa/always", { on: false });
  assert.ok(w.codeOf(await pc.call(req.at)));
  await w.env.AUTH_DB.prepare("UPDATE oauth_clients SET mfa_policy = 'required'").run();
  to = await w.authorize(pc.cookies());
  assert.equal(new URL(to.headers.get("location")).pathname, "/mfa");
  await w.env.AUTH_DB.prepare("UPDATE oauth_clients SET mfa_policy = 'off'").run();

  // an app that lists its ways of signing in takes this one only when it is listed
  await w.env.AUTH_DB.prepare("UPDATE oauth_clients SET login_methods = '[\"passkey\",\"oauth\"]'").run();
  req = await waitingRequest(w);
  assert.ok(!req.html.includes('id="btn-qr"'));
  assert.equal((await qrBrowserIn(w).begin({ return_to: req.at })).error, "login_method_not_allowed");
  assert.ok((await (await w.authorize(pc.cookies())).text()).includes("这个应用要求用下面的方式登录"), "nor a session made with it");
  await w.env.AUTH_DB.prepare("UPDATE oauth_clients SET login_methods = '[\"qr\"]'").run();
  assert.ok((await waitingRequest(w)).html.includes('id="btn-qr"'));
  assert.ok(w.codeOf(await w.authorize(pc.cookies())));
  await w.env.AUTH_DB.prepare("UPDATE oauth_clients SET login_methods = '[]'").run();

  // prompt=login wants the person to show who they are again: no code, and
  // a session made with one elsewhere meanwhile does not answer it either
  req = await waitingRequest(w, pc.cookies(), { prompt: "login" });
  assert.ok(!req.html.includes('id="btn-qr"'));
  assert.ok(!(await (await w.call("/login?return_to=" + encodeURIComponent(req.at))).text()).includes('id="btn-qr"'));
  assert.equal((await pc.begin({ return_to: req.at })).error, "qr_not_fresh");
  await signIn(pc, {});
  assert.ok((await (await pc.call(req.at)).text()).includes('id="form-login"'));
  for (const c of [pc.cookies(), pc.cookies().replace(/fucf_auth_sid=[^;]+/, phone)]) {
    // (the consent form is no way around it either, nor for the session that was open)
    if (c.includes(phone)) req = await waitingRequest(w, phone, { prompt: "login" });
    assert.equal((await w.post(c, "/authorize/consent", { pending_id: req.pending, decision: "allow" })).status, 403);
  }
  assert.ok(w.codeOf(await w.call(req.at, { headers: { cookie: await w.login("alice") } })));

  // a request that was not for prompt=login when the code was made, gone by the end
  pc = qrBrowserIn(w);
  req = await waitingRequest(w);
  const q = await pc.begin({ return_to: req.at, once: true });
  const p = await qrPhone(w, phone, q.id);
  await p.post("/qr/approve", { number: (await pc.poll(q.id)).number });
  await w.env.AUTH_KV.delete("pending_auth:" + req.pending);
  assert.equal((await pc.finish(q.id)).error, "request_expired");
  assert.ok(!pc.cookies().includes("fucf_auth_sid"));
});

test("Fixed codes: a new device asks with one, its owner answers on a signed-in device; only a hash is kept, and a code can be limited, renewed and revoked", async () => {
  const w = policyWorld();
  const alice = await w.reg("alice");
  const bob = await w.reg("bob");
  const make = async (data) => { const r = await w.post(alice, "/account/qr/create", data); return Object.assign({ http: r.status }, await r.json()); };
  assert.ok(!(await (await w.call("/account", { headers: { cookie: alice } })).text()).includes("timer = 0, on = true"), "nothing looks for requests without a code");
  assert.equal((await make({ name: "" })).http, 400);
  assert.equal((await make({ name: "x", days: 5 })).http, 400);
  assert.equal((await w.call("/account/qr/create", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie: alice }, body: '{"name":"x"}' })).status, 403, "needs the page's token");
  const code = await make({ name: "书房 <b>", days: 30, uses: 0 });
  assert.equal(code.http, 200);
  const { address } = code;
  assert.match(address, /^https:\/\/auth\.fucloudflare\.com\/qr\/k#[A-Za-z0-9_-]{12}\.[A-Za-z0-9_-]{32}$/, "the secret is after #, which browsers do not send");
  const said = address.split("#")[1];
  const row = await w.env.AUTH_DB.prepare("SELECT * FROM qr_codes").first();
  assert.ok(!JSON.stringify(row).includes(said.split(".")[1]), "only a hash of it is kept");

  const tablet = qrBrowserIn(w, { ip: "192.0.2.44", country: "US", ua: "Mozilla/5.0 (Linux; Android 16; Pad) AppleWebKit/537.36 Chrome/140.0 Safari/537.36" });
  const open = await (await tablet.call("/qr/k")).text();
  assert.ok(open.includes("请求登录") && !open.includes("alice"), "the page names nobody");
  assert.equal((await qrIds(w)).length, 0, "opening it asks nothing");
  const ask = async (dev, c = said) => { const r = await dev.call("/qr/k/ask", { code: c }); return Object.assign({ http: r.status }, await r.json()); };
  for (const bad of ["", "x", said.slice(0, -1) + (said.endsWith("A") ? "B" : "A"), "AAAAAAAAAAAA." + said.split(".")[1]]) assert.equal((await ask(tablet, bad)).error, "qr_code_gone");
  const a = await ask(tablet);
  assert.equal(a.http, 200);
  assert.equal(a.account, "a***e", "enough for the owner to know it is theirs");
  assert.deepEqual([(await tablet.poll(a.id)).status, (await tablet.poll(a.id)).number], ["scanned", a.number]);
  assert.equal((await tablet.finish(a.id)).http, 409, "asking signs nobody in");

  // the owner's open pages hear of it; nobody else's
  const waiting = async (c) => (await (await w.call("/account/qr/waiting", { headers: { cookie: c } })).json()).waiting;
  const [mine] = await waiting(alice);
  assert.deepEqual([mine.id, mine.from, mine.ip, mine.country, mine.code], [a.id, "Chrome · Android", "192.0.2.44", "US", "书房 <b>"]);
  assert.ok(!JSON.stringify(mine).includes(`"${a.number}"`), "the number is for the owner to read off the device");
  assert.deepEqual(await waiting(bob), []);
  assert.equal((await w.call("/account/qr/waiting")).status, 401);
  const page = await (await w.call("/account", { headers: { cookie: alice } })).text();
  assert.ok(page.includes("timer = 0, on = true") && page.includes(a.id) && page.includes("书房 &lt;b&gt;") && !page.includes("书房 <b>"));

  // bob cannot answer for alice, not even with the number
  const pb = await qrPhone(w, bob, a.id);
  assert.equal(pb.status, 404);
  const bobPost = async (path, data) => (await w.post(bob, path, Object.assign({ id: a.id }, data))).status;
  assert.deepEqual([await bobPost("/qr/approve", { number: a.number }), await bobPost("/qr/refuse"), await bobPost("/qr/claim")], [409, 409, 409]);

  const p = await qrPhone(w, alice, a.id);
  assert.ok(p.html.includes("书房 &lt;b&gt;") && p.html.includes("Chrome · Android"));
  assert.equal((await p.post("/qr/approve", { number: a.number })).http, 200);
  assert.deepEqual((await tablet.finish(a.id)).redirect, "/account");
  assert.ok((await (await tablet.call("/account")).text()).includes("用授权码“书房 &lt;b&gt;”登录"));
  const used = await w.env.AUTH_DB.prepare("SELECT uses, last_ip FROM qr_codes").first();
  assert.deepEqual([used.uses, used.last_ip], [1, "192.0.2.44"]);
  assert.deepEqual(await waiting(alice), []);

  // renewed: the old picture is dead, and so is what it asked for, approved or not
  const b = await ask(tablet);
  await (await qrPhone(w, alice, b.id)).post("/qr/approve", { number: b.number });
  assert.equal((await w.post(bob, "/account/qr/renew", { id: code.id })).status, 404);
  const fresh = await (await w.post(alice, "/account/qr/renew", { id: code.id })).json();
  assert.equal((await tablet.finish(b.id)).http, 409);
  assert.equal((await ask(tablet)).error, "qr_code_gone");
  const said2 = fresh.address.split("#")[1];
  assert.equal(said2.split(".")[0], code.id);
  const laptop = tablet; // what ended with the old picture does not keep it from asking with the new one
  const c = await ask(laptop, said2);
  assert.equal(c.http, 200);
  await (await qrPhone(w, alice, c.id)).post("/qr/approve", { number: c.number });
  assert.equal((await w.post(bob, "/account/qr/revoke", { id: code.id })).status, 404);
  assert.equal((await w.post(alice, "/account/qr/revoke", { id: code.id })).status, 200);
  assert.equal((await laptop.finish(c.id)).http, 409, "revoked before it was collected");
  assert.equal((await ask(laptop, said2)).error, "qr_code_gone");

  // a number of uses, and an end
  const once = (await make({ name: "一次", uses: 1 })).address.split("#")[1];
  const devs = [qrBrowserIn(w, { ip: "192.0.2.50" }), qrBrowserIn(w, { ip: "192.0.2.51" })];
  const asks = [];
  for (const d of devs) { const x = await ask(d, once); await (await qrPhone(w, alice, x.id)).post("/qr/approve", { number: x.number }); asks.push(x); }
  const got = await Promise.all(devs.map((d, i) => d.finish(asks[i].id)));
  assert.deepEqual(got.map((x) => x.http).sort(), [200, 409], "one use is one sign-in, also at the same moment");
  assert.equal((await ask(devs[0], once)).error, "qr_code_gone");
  const short = (await make({ name: "一天", days: 1 })).address.split("#")[1];
  await w.env.AUTH_DB.prepare("UPDATE qr_codes SET expires_at = 5 WHERE name = '一天'").run();
  assert.equal((await ask(devs[0], short)).error, "qr_code_gone");
  for (let i = 0; i < 8; i++) assert.equal((await make({ name: "n" + i })).http, 200);
  assert.equal((await make({ name: "one more" })).error, "qr_too_many_codes");
});

test("Fixed codes: a stranger with a photo of one cannot flood its owner", async () => {
  const w = policyWorld();
  const alice = await w.reg("alice");
  const said = (await (await w.post(alice, "/account/qr/create", { name: "门口" })).json()).address.split("#")[1];
  let n = 0;
  const ask = async (ip = `192.0.2.${++n}`) => { const d = qrBrowserIn(w, { ip }); const r = await d.call("/qr/k/ask", { code: said }); return Object.assign({ http: r.status, d, ip }, await r.json()); };
  const refuse = async (x) => (await qrPhone(w, alice, x.id)).post("/qr/refuse");
  const first = [await ask(), await ask(), await ask()];
  assert.deepEqual(first.map((x) => x.http), [200, 200, 200]);
  assert.equal((await ask()).error, "qr_busy", "three at most wait at a time");
  assert.equal((await (await w.call("/account/qr/waiting", { headers: { cookie: alice } })).json()).waiting.length, 3);
  assert.equal((await refuse(first[0])).http, 200);
  assert.equal((await first[0].d.poll(first[0].id)).status, "refused");
  assert.equal((await ask(first[0].ip)).error, "qr_refused_lately");
  const next = await ask();
  assert.equal(next.http, 200, "somebody else may ask");
  // three wrong numbers end a request too, but may be a slip: that device may ask again
  const slip = await qrPhone(w, alice, first[1].id);
  for (let i = 0; i < 3; i++) await slip.post("/qr/approve", { number: first[1].number === "10" ? "11" : "10" });
  assert.equal((await first[1].d.poll(first[1].id)).status, "refused");
  assert.equal((await ask(first[1].ip)).http, 200);
  await w.env.AUTH_DB.prepare("UPDATE qr_logins SET expires_at = created_at - 1").run();
  for (let i = 5; i < 20; i++) { const x = await ask(); assert.equal(x.http, 200, String(i)); await refuse(x); }
  assert.equal((await ask()).error, "qr_busy", "twenty an hour");
});

test("QR sign-in: a node whose copy of the database is behind asks the primary before it says a code is unknown; waiting writes nothing", async () => {
  const w = policyWorld();
  const phone = await w.reg("alice");
  const pc = qrBrowserIn(w);
  const q = await pc.begin();
  const real = w.env.AUTH_DB;
  let behind = true, asked = 0;
  const none = { bind() { return { async first() { return null; } }; } };
  w.env.AUTH_DB = Object.assign(Object.create(real), {
    prepare: (sql) => (behind && /SELECT \* FROM qr_logins/.test(sql) ? none : real.prepare(sql)),
    batch: (x) => real.batch(x), exec: (x) => real.exec(x),
    withSession(how) { assert.equal(how, "first-primary"); asked++; return { prepare: (sql) => real.prepare(sql) }; },
  });
  assert.equal((await qrPhone(w, phone, q.id)).claimed.http, 200);
  assert.ok(asked > 0);
  behind = false;
  // a copy that still says "scanned" when the yes is in, and does not know the
  // yes of a session that signs out
  const number = (await pc.poll(q.id)).number;
  const p = await qrPhone(w, phone, q.id, { claim: false });
  const old = await real.prepare("SELECT * FROM qr_logins WHERE id = ?").bind(q.id).first();
  assert.equal((await p.post("/qr/approve", { number })).http, 200);
  const frozen = { bind() { return { async first() { return old; } }; } };
  const now = w.env.AUTH_DB.prepare;
  w.env.AUTH_DB.prepare = (sql) => (/SELECT \* FROM qr_logins/.test(sql) ? frozen : /SELECT 1 AS some/.test(sql) ? none : real.prepare(sql));
  const other = qrBrowserIn(w);
  const q2 = await other.begin();
  const bye = await w.login("alice");
  w.env.AUTH_DB.prepare = now;
  const p2 = await qrPhone(w, bye, q2.id);
  await p2.post("/qr/approve", { number: (await other.poll(q2.id)).number });
  w.env.AUTH_DB.prepare = (sql) => (/SELECT \* FROM qr_logins/.test(sql) ? frozen : /SELECT 1 AS some/.test(sql) ? none : real.prepare(sql));
  assert.equal((await pc.finish(q.id)).http, 200, "approved, whatever the copy here says");
  await w.post(bye, "/logout", {});
  w.env.AUTH_DB.prepare = now;
  assert.equal((await other.finish(q2.id)).http, 409, "the session that said yes signed out elsewhere");

  const pc2 = qrBrowserIn(w);
  const q3 = await pc2.begin();
  await qrPhone(w, phone, q3.id);
  const trips = real.writeTrips;
  asked = 0;
  for (let i = 0; i < 5; i++) assert.equal((await pc2.poll(q3.id)).status, "scanned");
  assert.deepEqual([real.writeTrips - trips, asked], [0, 0], "waiting reads the copy here and nothing else");
});

test("QR sign-in: who asks is what the edge saw, and nothing large is kept", async () => {
  const w = policyWorld();
  const begin = async (data, cf, headers = {}) => {
    const req = new Request(w.base + "/login/qr/begin", { method: "POST", headers: Object.assign({ "content-type": "application/json", origin: w.base }, headers), body: JSON.stringify(data) });
    if (cf) Object.defineProperty(req, "cf", { value: cf });
    return worker.fetch(req, w.env, {});
  };
  const last = async () => (await qrIds(w)).at(-1);
  await begin({}, { clientIp: "2001:db8::7", country: "JP" }, { "cf-connecting-ip": "9.9.9.9", "cf-ipcountry": "US", "x-forwarded-for": "8.8.8.8" });
  let r = await last();
  assert.deepEqual([r.ip, r.ip_key, r.country], ["2001:db8::7", "2001:db8:0:0::/64", "JP"]);
  await w.env.AUTH_DB.prepare("DELETE FROM qr_logins").run();
  // nobody knows the address: said so, and not counted as one address
  for (let i = 0; i < 25; i++) assert.equal((await begin({}, { clientIp: null, country: "" }, { "x-forwarded-for": "8.8.8.8" })).status, 200);
  r = await last();
  assert.deepEqual([r.ip, r.ip_key, r.country], ["", "", ""]);
  const trips = w.env.AUTH_DB.writeTrips;
  assert.equal((await begin({ return_to: "/" + "x".repeat(3000) })).status, 400);
  assert.equal(w.env.AUTH_DB.writeTrips, trips);
});

test("The human check before a sign-in: the page says so when it is on, and sends the request again once it is passed", async () => {
  const w = policyWorld();
  const page = async (on) => { w.env.SIGN_IN_CHECK = on; return (await w.call("/login")).text(); };
  const HINT = "登录前会先做一次人机验证";
  assert.ok((await page("on")).includes(HINT));
  const html = await page(undefined);
  assert.ok(!html.includes(HINT));
  const src = html.slice(html.indexOf("var CHECK="), html.indexOf("function busy("));
  // what the page runs, against an edge that asks; `inPage`: the edge's script is there already
  const run = async (inPage, passes) => {
    const asked = [], challenge = { success: false, challenge: { t: "x" } };
    const answer = (body, head) => ({ ok: !head, headers: { get: (n) => (head || {})[n] || null }, clone() { return this; }, json: async () => body });
    let passed = false, loaded = 0;
    const fcf = { solve: async (c) => { assert.equal(c, challenge); return (passed = passes); } };
    const window = inPage ? { fcf } : {};
    const document = { createElement: () => ({}), head: { appendChild(s) { loaded++; assert.match(s.src, /^\/cdn-cgi\/challenge-platform\/fcf\.js/); window.fcf = fcf; s.onload(); } } };
    const fetch = async (path) => { asked.push(path); return passed ? answer({ done: 1 }) : answer(challenge, { "fcf-mitigated": "challenge" }); };
    const { checked, CHECK } = new Function("window", "document", "fetch", src + "; return { checked, CHECK };")(window, document, fetch);
    const r = await checked("/login/password", {});
    return { times: asked.length, stopped: CHECK(r), loaded };
  };
  assert.deepEqual(await run(false, true), { times: 2, stopped: false, loaded: 1 });
  assert.deepEqual(await run(false, false), { times: 1, stopped: true, loaded: 1 });
  // the script wraps fetch and has settled it: whatever comes out is the answer
  assert.deepEqual(await run(true, true), { times: 1, stopped: true, loaded: 0 });
});

// ---- Codes that need no yes, scanning on the sign-in page, ending sessions ----

const said = (address) => address.split("#")[1];
async function fixedCode(w, cookie, data) {
  const r = await w.post(cookie, "/account/qr/create", data);
  const d = await r.json();
  assert.equal(r.status, 200, JSON.stringify(d));
  return Object.assign(d, { said: said(d.address) });
}
const jsonCall = async (dev, path, data) => { const r = await dev.call(path, data); return Object.assign({ http: r.status }, await r.json()); };
const whoIs = async (w, cookie) => { const r = await w.call("/account", { headers: { cookie } }); return r.status === 200 ? r.text() : null; };

test("A fixed code that needs no yes signs a device in by its press alone; without the option, and for codes from before, the owner is asked as ever", async () => {
  const w = policyWorld();
  const alice = await w.reg("alice"), bob = await w.reg("bob");
  const asks = await fixedCode(w, alice, { name: "门口" });
  const code = await fixedCode(w, alice, { name: "电视", auto: true, uses: 5 });
  assert.deepEqual([asks.auto, code.auto], [false, true]);
  for (const auto of ["yes", 1, "true"]) assert.equal((await fixedCode(w, bob, { name: "x", auto })).auto, false, "only a plain true turns it on");

  const tv = qrBrowserIn(w, { ip: "192.0.2.9", country: "DE" });
  // opening the page, and what it asks by itself, signs nobody in and writes nothing
  const trips = w.env.AUTH_DB.writeTrips;
  assert.equal((await tv.call("/qr/k")).status, 200);
  assert.deepEqual(await jsonCall(tv, "/qr/k/look", { code: code.said }), { http: 200, account: "a***e", auto: true });
  assert.deepEqual(await jsonCall(tv, "/qr/k/look", { code: asks.said }), { http: 200, account: "a***e", auto: false });
  assert.equal((await jsonCall(tv, "/qr/k/look", { code: code.said.slice(0, -1) + (code.said.endsWith("A") ? "B" : "A") })).error, "qr_code_gone");
  assert.equal(tv.cookies(), "");
  assert.equal(w.env.AUTH_DB.writeTrips, trips);
  for (const path of ["/qr/k/ask", "/qr/k/look", "/login/qr/scan"]) {
    assert.equal((await w.call(path + "?code=" + code.said)).status, 404, "nothing on a GET: " + path);
    assert.equal((await tv.call(path, { code: code.said }, { origin: "https://evil.example" })).status, 403, "nor from another site: " + path);
  }

  // a page that could not say beforehand what the press does says it now
  const first = await jsonCall(tv, "/qr/k/ask", { code: code.said });
  assert.deepEqual(first, { http: 409, error: "qr_signs_in", auto: true, account: "a***e" });
  assert.equal((await qrIds(w)).length, 0);
  const a = await jsonCall(tv, "/qr/k/ask", { code: code.said, direct: true });
  assert.deepEqual([a.http, a.auto, a.number, a.account], [200, true, undefined, "a***e"]);
  assert.equal((await qrBrowserIn(w).finish(a.id)).http, 409, "only the browser that asked collects it");
  assert.equal((await tv.poll(a.id)).status, "approved");
  assert.equal((await tv.finish(a.id)).redirect, "/account");
  assert.equal((await tv.finish(a.id)).http, 409, "once");
  assert.ok((await whoIs(w, tv.cookies())).includes("alice@example.com"));
  const page = await whoIs(w, alice);
  assert.ok(page.includes("用授权码“电视”登录") && page.includes("现在有 1 个会话是用它登录的"));
  assert.ok(/<li>[^]*192\.0\.2\.9[^]*DE[^]*免确认/.test(page), "the owner sees who came in without asking");
  assert.ok(!(await whoIs(w, bob)).includes("192.0.2.9"));

  // the other code still waits for its owner
  const b = await jsonCall(tv, "/qr/k/ask", { code: asks.said });
  assert.deepEqual([b.auto, /^\d\d$/.test(b.number)], [false, true]);
  assert.equal((await tv.finish(b.id)).http, 409);
  assert.equal((await tv.poll(b.id)).status, "scanned");

  // turned on and off by its owner alone; off calls off what nobody collected yet
  assert.equal((await w.post(bob, "/account/qr/auto", { id: asks.id, on: true })).status, 404);
  assert.equal((await w.post(alice, "/account/qr/auto", { id: asks.id, on: "true" })).status, 400);
  assert.equal((await w.call("/account/qr/auto", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie: alice }, body: JSON.stringify({ id: asks.id, on: true }) })).status, 403, "no token");
  assert.equal((await w.post(alice, "/account/qr/auto", { id: asks.id, on: true })).status, 200);
  assert.equal((await tv.poll(b.id)).status, "scanned", "what waited before still waits");
  const pad = qrBrowserIn(w, { ip: "192.0.2.10" });
  const c = await jsonCall(pad, "/qr/k/ask", { code: asks.said, direct: true });
  assert.equal(c.auto, true);
  await (await qrPhone(w, alice, b.id)).post("/qr/approve", { number: b.number });
  assert.equal((await w.post(alice, "/account/qr/auto", { id: asks.id, on: false })).status, 200);
  assert.equal((await pad.finish(c.id)).http, 409, "not let in after the option went off");
  assert.equal((await tv.finish(b.id)).http, 200, "the one its owner agreed to is");
  assert.equal((await jsonCall(pad, "/qr/k/ask", { code: asks.said })).auto, false);

  // the primary has the last word: a copy here that is behind lets nobody in
  const real = w.env.AUTH_DB, stale = await real.prepare("SELECT * FROM qr_codes WHERE id = ?").bind(asks.id).first();
  w.env.AUTH_DB = Object.assign(Object.create(null), {
    prepare: (sql) => (/^SELECT \* FROM qr_codes WHERE id/.test(sql) ? { bind: () => ({ first: async () => Object.assign({}, stale, { auto: 1 }) }) } : real.prepare(sql)),
    batch: (x) => real.batch(x), exec: (x) => real.exec(x),
  });
  assert.equal((await jsonCall(qrBrowserIn(w, { ip: "192.0.2.11" }), "/qr/k/ask", { code: asks.said, direct: true })).error, "qr_no_longer_auto");
  w.env.AUTH_DB = real;

  // and one that has not heard of a code yet lets its device in all the same
  w.env.AUTH_DB = Object.assign(Object.create(null), {
    prepare: (sql) => (/^SELECT .*FROM qr_codes/.test(sql) ? { bind: () => ({ first: async () => null, all: async () => ({ results: [] }) }) } : real.prepare(sql)),
    batch: (x) => real.batch(x), exec: (x) => real.exec(x), withSession: () => real,
  });
  const quick = qrBrowserIn(w, { ip: "192.0.2.14" });
  const soon = await jsonCall(quick, "/qr/k/ask", { code: code.said, direct: true });
  assert.deepEqual([soon.http, soon.auto, (await quick.finish(soon.id)).http], [200, true, 200]);
  w.env.AUTH_DB = real;

  // its limits hold: uses, end, and the number of requests an hour
  await w.env.AUTH_DB.prepare("UPDATE qr_codes SET uses = 4 WHERE id = ?").bind(code.id).run();
  const [d1, d2] = [qrBrowserIn(w, { ip: "192.0.2.12" }), qrBrowserIn(w, { ip: "192.0.2.13" })];
  const [r1, r2] = [await jsonCall(d1, "/qr/k/ask", { code: code.said, direct: true }), await jsonCall(d2, "/qr/k/ask", { code: code.said, direct: true })];
  assert.deepEqual([(await d1.finish(r1.id)).http, (await d2.finish(r2.id)).http], [200, 409], "the last use goes to one");
  assert.equal((await jsonCall(d2, "/qr/k/ask", { code: code.said })).error, "qr_code_gone");
  await w.env.AUTH_DB.prepare("UPDATE qr_codes SET uses = 0, max_uses = 0 WHERE id = ?").bind(code.id).run();
  let let_in = 0;
  for (let i = 0; i < 30; i++) if ((await jsonCall(qrBrowserIn(w, { ip: "192.0.2." + (100 + i) }), "/qr/k/ask", { code: code.said, direct: true })).http === 200) let_in++;
  assert.equal(let_in, 16, "twenty an hour, four of them above");
  await w.env.AUTH_DB.prepare("UPDATE qr_logins SET created_at = 1").run();
  await w.env.AUTH_DB.prepare("UPDATE qr_codes SET expires_at = 5 WHERE id = ?").bind(code.id).run();
  assert.equal((await jsonCall(d2, "/qr/k/ask", { code: code.said })).error, "qr_code_gone");
  // renewed, a code keeps the option
  assert.equal((await (await w.post(alice, "/account/qr/renew", { id: code.id })).json()).auto, true);
});

test("A fixed code scanned on the sign-in page carries on with the app's request, for that site only when asked, and skips none of the app's rules", async () => {
  const w = policyWorld();
  const alice = await w.reg("alice");
  const auto = await fixedCode(w, alice, { name: "随身", auto: true }), asks = await fixedCode(w, alice, { name: "门口" });

  // for this site only: the app gets its code, no session stays here
  let pc = qrBrowserIn(w), req = await waitingRequest(w);
  assert.ok(req.html.includes('id="btn-scan"'));
  let q = await jsonCall(pc, "/login/qr/scan", { code: auto.said, return_to: req.at, once: true });
  assert.equal(q.auto, true);
  assert.equal((await pc.finish(q.id)).redirect, req.at);
  assert.ok(!pc.cookies().includes("fucf_auth_sid") && pc.cookies().includes("fucf_auth_once_"));
  assert.ok(w.codeOf(await pc.call(req.at)));
  assert.ok(!pc.cookies().includes("fucf_auth_once_"));
  let page = await whoIs(w, alice);
  assert.ok(/<li>[^]*fucloudflare Dashboard[^]*仅授权本网站/.test(page), "its owner sees it all the same");
  assert.ok(page.includes("现在没有用它登录的会话"));
  assert.equal((await jsonCall(pc, "/login/qr/scan", { code: auto.said, return_to: "/account", once: true })).error, "request_expired", "never turned into an ordinary sign-in");

  // a code that asks: its owner reads for which app, and the yes goes there
  req = await waitingRequest(w);
  q = await jsonCall(pc, "/login/qr/scan", { code: asks.said, return_to: req.at, once: true });
  const p = await qrPhone(w, alice, q.id);
  assert.ok(p.html.includes("fucloudflare Dashboard") && p.html.includes("仅授权本网站") && p.html.includes("门口"));
  await p.post("/qr/approve", { number: q.number });
  assert.equal((await pc.finish(q.id)).redirect, req.at);
  assert.ok(w.codeOf(await pc.call(req.at)));

  // not ticked: an ordinary session; anything but a path of this site is /account
  for (const [to, want] of [["/account", "/account"], ["https://evil.example/x", "/account"], ["//evil.example", "/account"]]) {
    const dev = qrBrowserIn(w, { ip: "192.0.2." + want.length + to.length });
    q = await jsonCall(dev, "/login/qr/scan", { code: auto.said, return_to: to });
    assert.equal((await dev.finish(q.id)).redirect, want);
    assert.ok(dev.cookies().includes("fucf_auth_sid"));
    pc = dev;
  }
  assert.equal((await jsonCall(pc, "/login/qr/scan", { code: auto.said, return_to: "/" + "x".repeat(2100) })).http, 400);

  // the app's rules and the user's own second step
  const db = w.env.AUTH_DB;
  await db.prepare("UPDATE oauth_clients SET mfa_policy = 'required'").run();
  assert.equal(new URL((await w.authorize(pc.cookies())).headers.get("location")).pathname, "/mfa");
  await db.prepare("UPDATE oauth_clients SET mfa_policy = 'off', login_methods = '[\"passkey\"]'").run();
  req = await waitingRequest(w);
  assert.ok(!req.html.includes('id="btn-scan"'));
  assert.equal((await jsonCall(qrBrowserIn(w), "/login/qr/scan", { code: auto.said, return_to: req.at })).error, "login_method_not_allowed");
  await db.prepare("UPDATE oauth_clients SET login_methods = '[]'").run();
  req = await waitingRequest(w, "", { prompt: "login" });
  assert.ok(!req.html.includes('id="btn-scan"'));
  assert.equal((await jsonCall(qrBrowserIn(w), "/login/qr/scan", { code: auto.said, return_to: req.at })).error, "qr_not_fresh");
  // the rule set between the scan and its end
  req = await waitingRequest(w);
  const late = qrBrowserIn(w, { ip: "192.0.2.77" });
  q = await jsonCall(late, "/login/qr/scan", { code: auto.said, return_to: req.at });
  await db.prepare("UPDATE oauth_clients SET login_methods = '[\"passkey\"]'").run();
  assert.equal((await late.finish(q.id)).error, "login_method_not_allowed");
});

test("Revoking or renewing a code can end what was signed in with it, everywhere, and nothing else", async () => {
  const w = policyWorld();
  const alice = await w.reg("alice");
  const app = async (cookie, code) => {
    const form = (data) => w.call("/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(Object.assign({ client_id: "dashboard-fucloudflare" }, data)) });
    code = code || w.codeOf(await w.authorize(cookie));
    const trade = () => form({ grant_type: "authorization_code", code, code_verifier: "verifier-verifier-verifier-verifier-1", redirect_uri: "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback" });
    const refresh = (t) => form({ grant_type: "refresh_token", refresh_token: t });
    const info = (t) => w.call("/userinfo", { headers: { authorization: "Bearer " + t } });
    return { trade, refresh, info };
  };
  let n = 20;
  const enter = async (c, path = "/qr/k/ask", data = {}) => {
    const dev = qrBrowserIn(w, { ip: "192.0.2." + ++n });
    const q = await jsonCall(dev, path, Object.assign({ code: c.said, direct: true }, data));
    assert.equal(q.http, 200, JSON.stringify(q));
    return Object.assign(dev, { q });
  };
  const into = async (c, ...more) => { const dev = await enter(c, ...more); assert.equal((await dev.finish(dev.q.id)).http, 200); return dev; };
  const one = await fixedCode(w, alice, { name: "一号", auto: true }), two = await fixedCode(w, alice, { name: "二号", auto: true });

  const [a, b, other] = [await into(one), await into(one), await into(two)];
  // an app that came in through a, its tokens, and one refresh already
  const t = await (await (await app(a.cookies())).trade()).json();
  const app1 = await app(a.cookies());
  const t2 = await (await app1.refresh(t.refresh_token)).json();
  assert.equal((await app1.info(t2.access_token)).status, 200);
  const untraded = await app(a.cookies());
  const keep = await app(other.cookies()), kept = await (await keep.trade()).json();
  // one that is collected only after the code went, and a "this site only" one not answered yet
  const slow = await enter(one);
  const req = await waitingRequest(w);
  const once = await into(one, "/login/qr/scan", { return_to: req.at, once: true });
  // a session a let in by agreeing to it is not of the code; one from before the change says only a name
  const legacy = "sess_idx:" + (await w.env.AUTH_DB.prepare("SELECT id FROM users").first()).id + ":old";
  await w.env.AUTH_KV.put(legacy, JSON.stringify({ sid: "old", ua: "x", ip: "", created_at: 1, via: "code:一号" }));
  let page = await whoIs(w, alice);
  assert.ok(page.includes("现在有 2 个会话是用它登录的") && page.includes("现在有 1 个会话是用它登录的"));
  assert.ok(page.includes("&quot;open&quot;:2,&quot;old&quot;:1,&quot;me&quot;:false"));

  // without the box: the code goes, the sessions stay
  const three = await fixedCode(w, alice, { name: "三号", auto: true }), stays = await into(three);
  assert.deepEqual(await (await w.post(alice, "/account/qr/revoke", { id: three.id })).json(), { ok: true, ended: 0 });
  assert.ok(await whoIs(w, stays.cookies()));

  const gone = await w.post(alice, "/account/qr/revoke-all", { id: one.id });
  assert.deepEqual(await gone.json(), { ok: true, ended: 2 });
  assert.equal(JSON.parse(decodeURIComponent(gone.headers.get("x-fucf-access-ended"))).length, 2, "the sites behind Access that they opened end too");
  assert.equal((await slow.finish(slow.q.id)).http, 409);
  for (const dev of [a, b]) assert.equal(await whoIs(w, dev.cookies()), null);
  assert.ok((await (await once.call(req.at)).text()).includes('id="btn-qr"'), "the one for a single request is over too");
  assert.equal((await (await untraded.trade()).json()).error_description, "session ended");
  assert.equal((await (await app1.refresh(t2.refresh_token)).json()).error_description, "session ended");
  assert.equal((await app1.info(t2.access_token)).status, 401);
  // the rest goes on
  assert.ok(await whoIs(w, alice) && await whoIs(w, other.cookies()) && await whoIs(w, stays.cookies()));
  assert.equal((await keep.refresh(kept.refresh_token)).status, 200);
  page = await whoIs(w, alice);
  assert.ok(page.includes("用授权码“一号”登录"), "the old one is still listed, to be revoked by hand");
  assert.equal([...page.matchAll(/data-action="revoke-session"/g)].length, 4, "alice, the second code's, the third code's, the old one");

  // the entries are gone, and a session that slipped through (another node, storage behind) is over all the same
  const sid = b.cookies().match(/fucf_auth_sid=([^;]+)/)[1];
  assert.equal(await w.env.AUTH_KV.get("session:" + sid), null);
  const row = await w.env.AUTH_DB.prepare("SELECT * FROM qr_ended WHERE code_id = ?").bind(one.id).first();
  await w.env.AUTH_KV.put("session:" + sid, JSON.stringify({ sid, user_id: row.user_id, amr: ["qr:device"], csrf_token: "x", expires_at: 9e9, code: { id: one.id, made: Math.floor(Date.now() / 1000) + 50 } }));
  assert.equal(await whoIs(w, b.cookies()), null);

  // renewed with the box: what the old picture opened ends, what the new one opens does not, even within the same second
  const fresh = await (await w.post(alice, "/account/qr/renew-all", { id: two.id })).json();
  assert.equal(fresh.ended, 1);
  assert.equal(await whoIs(w, other.cookies()), null);
  const after = await into({ said: said(fresh.address) });
  assert.ok(await whoIs(w, after.cookies()));
  const again = await (await w.post(alice, "/account/qr/renew", { id: two.id })).json();
  const last = await into({ said: said(again.address) });
  assert.ok(await whoIs(w, after.cookies()) && await whoIs(w, last.cookies()), "renewed without it, both stay");
  assert.equal((await (await w.post(alice, "/account/qr/revoke-all", { id: two.id })).json()).ended, 2, "both pictures' sessions");
  // storage that fails after the code went is no failure: it is over all the same
  const five = await fixedCode(w, alice, { name: "五号", auto: true }), odd = await into(five);
  const list = w.env.AUTH_KV.list;
  let lists = 0;
  const post5 = async (path) => { const csrf = await w.csrfOf(alice); w.env.AUTH_KV.list = async () => { lists++; throw new Error("storage out of reach"); }; const r = await w.call(path, { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie: alice, "x-csrf-token": csrf }, body: JSON.stringify({ id: five.id }) }); w.env.AUTH_KV.list = list; return r.json(); };
  const five2 = await post5("/account/qr/renew-all");
  assert.ok(five2.address && five2.ended === null && lists === 1);
  assert.equal(await whoIs(w, odd.cookies()), null);
  const odd2 = await into({ said: said(five2.address) });
  assert.deepEqual(await post5("/account/qr/revoke-all"), { ok: true, ended: null });
  assert.equal(await whoIs(w, odd2.cookies()), null);
  // one's own session may be one of them
  const four = await fixedCode(w, alice, { name: "四号", auto: true }), self = await into(four);
  assert.ok((await whoIs(w, self.cookies())).includes("&quot;me&quot;:true"));
  assert.equal((await (await w.post(self.cookies(), "/account/qr/revoke-all", { id: four.id })).json()).ended, 1);
  assert.equal(await whoIs(w, self.cookies()), null);
});

test("Codes over a roll-out: a database from the version before gets what is new, its codes go on asking, and that version can use the database afterwards", async () => {
  const w = policyWorld();
  const alice = await w.reg("alice");
  const code = await fixedCode(w, alice, { name: "旧的" });
  const db = w.env.AUTH_DB;
  // as the version before left it
  await db.exec("DROP TABLE qr_uses; DROP TABLE qr_ended; ALTER TABLE qr_codes DROP COLUMN auto");
  // while nothing new is there yet: pages and sign-ins go on
  assert.ok((await whoIs(w, alice)).includes("旧的"));
  const dev = qrBrowserIn(w);
  assert.equal((await jsonCall(dev, "/qr/k/ask", { code: code.said })).auto, false);
  // the next start makes it
  const next = Object.create(db);
  for (const k of ["prepare", "batch", "exec"]) next[k] = (...a) => db[k](...a);
  w.env.AUTH_DB = next;
  await w.call("/login");
  assert.equal((await db.prepare("SELECT auto FROM qr_codes").first()).auto, 0);
  assert.equal((await db.prepare("SELECT COUNT(*) AS n FROM qr_ended").first()).n, 0);
  // what the version before writes: a code without the column named
  await db.prepare("INSERT INTO qr_codes (id, user_id, name, secret_hash, created_at, expires_at, max_uses) SELECT 'x', user_id, 'von', 'h', 1, 0, 0 FROM qr_codes LIMIT 1").run();
  assert.equal((await db.prepare("SELECT auto FROM qr_codes WHERE id = 'x'").first()).auto, 0);
});

test("The reader of the sign-in page reads the codes drawn here off a photo, and tells other codes from none", async () => {
  const src = QR_DRAW_SCRIPT + QR_READ_SCRIPT + "; return { qrMatrix, qrDecode, rsFix };";
  const { qrMatrix: draw, qrDecode, rsFix } = new Function(src)();
  let seed = 7;
  const rnd = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
  // a sheet with the code, turned and tilted in front of a camera
  const photo = (m, { w = 480, h = 360, fill = 0.6, roll = 0, tx = 0, ty = 0, noise = 0, dim = 0, dark = 30, light = 215 } = {}) => {
    const n = m.length + 8, f = 1.2 * h, size = fill * h, out = new Uint8Array(w * h);
    const turn = ([x, y, z]) => {
      [x, y] = [Math.cos(roll) * x - Math.sin(roll) * y, Math.sin(roll) * x + Math.cos(roll) * y];
      [y, z] = [Math.cos(tx) * y - Math.sin(tx) * z, Math.sin(tx) * y + Math.cos(tx) * z];
      return [Math.cos(ty) * x + Math.sin(ty) * z, y, -Math.sin(ty) * x + Math.cos(ty) * z];
    };
    const [U, V, N] = [[1, 0, 0], [0, 1, 0], [0, 0, 1]].map(turn);
    const dot = (p, q) => p[0] * q[0] + p[1] * q[1] + p[2] * q[2];
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
      let s = 0;
      for (const [ox, oy] of [[0.25, 0.25], [0.75, 0.25], [0.25, 0.75], [0.75, 0.75]]) {
        const ray = [x + ox - w / 2, y + oy - h / 2, f], t = (f * N[2]) / dot(ray, N), p = [ray[0] * t, ray[1] * t, ray[2] * t - f];
        const c = Math.floor((dot(p, U) / size + 0.5) * n), r = Math.floor((dot(p, V) / size + 0.5) * n);
        s += c < 0 || r < 0 || c >= n || r >= n ? 105 : m[r - 4] && m[r - 4][c - 4] ? dark : light;
      }
      out[y * w + x] = Math.max(0, Math.min(255, (s / 4) * (1 - (dim * x) / w) + (rnd() - 0.5) * noise));
    }
    return [out, w, h];
  };
  const address = "https://auth.fucloudflare.com/qr/k#abcdefghijkl.ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
  const read = (m, o) => { const got = qrDecode(...photo(m, o)); return got && got.text; };
  const m = draw(address);
  assert.equal(read(m), address);
  for (let i = 0; i < 40; i++) {
    const how = { roll: rnd() * 6.28, tx: (rnd() - 0.5) * 0.9, ty: (rnd() - 0.5) * 0.9, noise: rnd() * 50, dim: rnd() * 0.5, fill: 0.45 + rnd() * 0.2 };
    assert.equal(read(m, how), address, JSON.stringify(how));
  }
  assert.equal(read(m, { dark: 60, light: 100, noise: 6 }), address, "little contrast");
  for (const len of [20, 60, 100, 130, 170, 213]) assert.equal(read(draw("x".repeat(len)), { w: 700, h: 560, fill: 0.8, roll: 0.2, tx: 0.2 }), "x".repeat(len), len + " bytes");
  assert.equal(read(draw("中文 é")), "中文 é");
  // a sticker over part of it: what the error correction is for
  const torn = m.map((r) => r.slice());
  for (let r = 20; r < 26; r++) for (let c = 20; c < 26; c++) torn[r][c] = 1;
  assert.equal(read(torn), address);
  for (let r = 9; r < 28; r++) for (let c = 9; c < 28; c++) torn[r][c] = 1;
  assert.equal(read(torn), null, "too much of it is gone");
  // error correction level L in its two format fields: a code, but not one of ours
  const L = m.map((r) => r.slice()), n = m.length;
  const x = 8; let f = x << 10;
  for (let i = 14; i >= 10; i--) if ((f >> i) & 1) f ^= 0x537 << (i - 10);
  f = ((x << 10) | f) ^ 0x5412;
  for (let i = 0; i < 15; i++) {
    const b = (f >> i) & 1;
    if (i < 6) L[i][8] = b; else if (i < 8) L[i + 1][8] = b; else L[n - 15 + i][8] = b;
    if (i < 8) L[8][n - 1 - i] = b; else if (i < 9) L[8][7] = b; else L[8][14 - i] = b;
  }
  assert.deepEqual(qrDecode(...photo(L)), { text: null });
  assert.equal(qrDecode(new Uint8Array(300 * 200).fill(180), 300, 200), null);
  assert.equal(qrDecode(new Uint8Array(300 * 200).map(() => rnd() * 255), 300, 200), null);
  // up to half the check bytes' number of wrong bytes is put right, wherever they are
  for (let k = 0; k < 100; k++) {
    const block = new Array(70).fill(0), bad = Math.floor(rnd() * 14);
    for (let i = 0; i < bad; i++) block[Math.floor(rnd() * 70)] = 1 + Math.floor(rnd() * 255);
    assert.ok(rsFix(block, 26) && !block.some(Boolean));
  }
});

test("Every script of the sign-in service's pages is one a browser can read, and the scanner comes from this site", async () => {
  const w = policyWorld();
  const alice = await w.reg("alice");
  await fixedCode(w, alice, { name: `a"b<c>'\\ \u2028`, auto: true });
  const req = await waitingRequest(w);
  const pages = { login: await w.call("/login"), request: await w.call(req.at), account: await w.call("/account", { headers: { cookie: alice } }), code: await w.call("/qr/k") };
  for (const [name, r] of Object.entries(pages)) {
    assert.equal(r.headers.get("permissions-policy"), "camera=(self), microphone=(), geolocation=()");
    const scripts = [...(await r.text()).matchAll(/<script>([^]*?)<\/script>/g)].map((x) => x[1]);
    assert.ok(scripts.length > 1, name);
    for (const s of scripts) assert.doesNotThrow(() => new Function(s), name);
  }
  const js = await w.call("/qr/scan.js");
  assert.equal(js.headers.get("content-type"), "text/javascript; charset=utf-8");
  const text = await js.text();
  assert.doesNotThrow(() => new Function(text));
  const window = {};
  new Function("window", text)(window);
  assert.deepEqual(Object.keys(window), ["qrCamera", "qrPicture"]);
  assert.ok(!/https?:/.test(text), "it names no other host");
});

test("A session opened with a code that links a provider stays one of that code; one that signs in with a provider linked before is its own", async () => {
  const w = policyWorld({ LINUXDO_CLIENT_ID: "id", LINUXDO_CLIENT_SECRET: "secret" });
  const alice = await w.reg("alice");
  const code = await fixedCode(w, alice, { name: "电视", auto: true });
  const real = globalThis.fetch;
  globalThis.fetch = async (u) => new Response(JSON.stringify(String(u).includes("token") ? { access_token: "t" } : { id: 77, username: "alice_ld", name: "A" }), { headers: { "content-type": "application/json" } });
  try {
    const enter = async () => {
      const dev = qrBrowserIn(w);
      const q = await jsonCall(dev, "/qr/k/ask", { code: code.said, direct: true });
      assert.equal((await dev.finish(q.id)).http, 200);
      return dev;
    };
    const back = async (dev, to) => {
      assert.equal((await dev.call("/login/oauth/linuxdo/callback?code=c&state=" + new URL(to).searchParams.get("state"))).status, 302);
      return dev;
    };
    const through = async (dev) => back(dev, (await dev.call("/login/oauth/linuxdo?return_to=%2Faccount")).headers.get("location"));
    const links = await enter();
    const ask = async () => jsonCall(links, "/account/identity/link", { provider: "linuxdo", csrf_token: await csrfOfSession(w.env, links.cookies()) });
    const first = await ask();
    assert.equal(first.error, "proof_first", "a code shows nothing of whose hands it is in");
    const pending = new URL(first.redirect, w.base).searchParams.get("pending");
    assert.equal((await jsonCall(links, "/mfa/verify", { pending_id: pending, method: "password", password: "a long password here", csrf_token: await csrfOfSession(w.env, links.cookies()) })).http, 200);
    await back(links, (await ask()).redirect);
    const page = await whoIs(w, links.cookies());
    assert.ok(page.includes("&quot;me&quot;:true"), "still of the code");
    const own = await through(await enter());
    assert.ok((await whoIs(w, own.cookies())).includes("&quot;me&quot;:false"));
    await w.post(alice, "/account/qr/revoke-all", { id: code.id });
    assert.equal(await whoIs(w, links.cookies()), null);
    assert.ok(await whoIs(w, own.cookies()));
  } finally { globalThis.fetch = real; }
});

// ---- The administrators' pages: a page for each tab, user, app and provider ----

const ADMIN_PAGES = ["/admin", "/admin/", "/admin/users", "/admin/apps", "/admin/apps?add=1", "/admin/apps/dashboard-fucloudflare", "/admin/providers", "/admin/providers?add=github",
  "/admin/providers?add=", "/admin/qr-codes", "/admin/registration", "/admin/users/nobody", "/admin/nothing", "/admin/users/a/b", "/admin/users/%E0%A4%A"];

// A service with some thousand accounts, and beside it the same as plain objects.
async function crowd(n = 3000) {
  const w = policyWorld();
  const boss = await w.reg("boss");
  await w.env.AUTH_DB.prepare("UPDATE users SET role = 'admin' WHERE username = 'boss'").run();
  const bossId = (await w.env.AUTH_DB.prepare("SELECT id FROM users").first()).id;
  const now = Math.floor(Date.now() / 1000), db = w.env.AUTH_DB, all = [];
  let seed = 7;
  const dice = (k) => (seed = (seed * 48271) % 2147483647) % k;
  const put = [];
  for (let i = 0; i < n; i++) {
    const u = { id: "u" + String(i).padStart(5, "0"), name: dice(5) ? `${["Ann", "bob", "陈", "Eve", "zoe"][dice(5)]} ${i}` : null, username: `user_${i}`, email: dice(10) ? `p${i}@${["one", "two"][dice(2)]}.example` : null,
      role: dice(50) ? "user" : "admin", created_at: now - dice(400) * 86400 - 5, totp: dice(4) ? 0 : 1, password: !!dice(3), passkey: !dice(5), linked: [], extra: dice(20) ? "" : `other${i}@three.example`, verified: !dice(2), at: 0 };
    if (!dice(4)) u.linked.push("linuxdo");
    if (!dice(6)) u.linked.push("github");
    put.push(db.prepare("INSERT INTO users (id, email, username, name, role, password_hash, totp_secret, totp_enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .bind(u.id, u.email, u.username, u.name, u.role, u.password ? "HASH-" + i : null, u.totp ? "TOTPSECRET" + i : null, u.totp, u.created_at, now));
    if (u.email) put.push(db.prepare("INSERT INTO user_emails (user_id, email, verified, source, created_at) VALUES (?, ?, ?, 'register', ?)").bind(u.id, u.email, u.verified ? 1 : 0, now));
    if (u.extra) put.push(db.prepare("INSERT INTO user_emails (user_id, email, verified, source, created_at) VALUES (?, ?, 1, 'admin', ?)").bind(u.id, u.extra, now));
    if (u.passkey) put.push(db.prepare("INSERT INTO passkeys (id, user_id, public_key_b64, created_at) VALUES (?, ?, 'KEY', ?)").bind("pk" + i, u.id, now));
    for (const p of u.linked) put.push(db.prepare("INSERT INTO federated_identities (id, user_id, provider, provider_user_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)").bind(p + i, u.id, p, String(i), now, now));
    if (!dice(3)) for (const ago of [dice(600000), dice(600000)]) {
      const sid = `SID${i}x${ago}`;
      u.at = Math.max(u.at, now - ago);
      await w.env.AUTH_KV.put(`sess_idx:${u.id}:${sid}`, JSON.stringify({ sid, ua: "Mozilla/5.0 (Windows NT 10.0) Chrome/150", ip: "192.0.2.7", created_at: now - ago }), { expirationTtl: 7 * 86400 - ago });
    }
    all.push(u);
  }
  await db.batch(put);
  const get = (path, cookie = boss) => w.call(path, { headers: cookie ? { cookie } : {} });
  // the users a page lists, in order, and how many it says there are
  const listed = async (query) => {
    const r = await get("/admin/users" + query);
    assert.equal(r.status, 200, query);
    const html = await r.text();
    return { html, ids: [...html.matchAll(/<tr data-href="\/admin\/users\/([^"]+)"/g)].map((m) => m[1]), total: Number((/共 (\d+) 个/.exec(html) || [0, 0])[1]) };
  };
  return { ...w, boss, bossId, all, now, get, listed };
}

test("Administration: users are listed a page at a time, narrowed and sorted by the database; every filter agrees with a plain count over 3000 accounts", async () => {
  const w = await crowd(), { all, now } = w;
  const first = await w.listed("");
  assert.equal(first.ids.length, 25);
  assert.equal(first.total, 3001);
  assert.equal(first.ids[0], w.bossId, "the newest first");
  assert.ok(first.html.length < 90000, "a page holds its own rows only: " + first.html.length);
  assert.deepEqual((await w.listed("?page=2&per=10")).ids.length, 10);
  // every page once: nobody twice, nobody missing
  const seen = [];
  for (let p = 1; p <= 31; p++) seen.push(...(await w.listed(`?per=100&page=${p}`)).ids);
  assert.equal(new Set(seen).size, 3001);
  assert.equal(seen.length, 3001);
  assert.deepEqual((await w.listed("?per=100&page=999")).ids, (await w.listed("?per=100&page=31")).ids, "past the end: the last page");
  assert.equal((await w.listed("?per=100000&page=-3&sort=x&role=root&mfa=2")).ids.length, 25, "what it does not know counts as not given");

  const name = (u) => u.name || u.username;
  const rules = {
    "role=admin": (u) => u.role === "admin", "role=user": (u) => u.role === "user", "mfa=on": (u) => u.totp, "mfa=off": (u) => !u.totp,
    "email=none": (u) => !u.email, "email=verified": (u) => u.email && u.verified, "email=unverified": (u) => u.email && !u.verified,
    "way=password": (u) => u.password, "way=passkey": (u) => u.passkey, "way=oauth": (u) => u.linked.length, "way=oauth:github": (u) => u.linked.includes("github"),
    "way=none": (u) => !u.password && !u.passkey && !u.linked.length, "way=qr": () => false,
    "since=7": (u) => u.created_at >= now - 7 * 86400, "since=90": (u) => u.created_at >= now - 90 * 86400, "seen=yes": (u) => u.at, "seen=no": (u) => !u.at,
    "q=ANN": (u) => /ann/i.test(name(u)), "q=two.example": (u) => /two/.test(u.email), "q=three.example": (u) => u.extra, "q=user_12": (u) => u.username.startsWith("user_12"), "q=%25": () => false, "q=_": () => true, "q=u00042": (u) => u.id === "u00042",
    [`q=${encodeURIComponent("陈")}`]: (u) => name(u).startsWith("陈"),
  };
  const boss = { id: w.bossId, name: "boss", username: "boss", email: "boss@example.com", role: "admin", created_at: now, password: true, linked: [], verified: false, at: now };
  const people = [...all, boss];
  const keys = Object.keys(rules), pairs = [];
  for (let i = 0; i < keys.length; i++) pairs.push([keys[i]], [keys[i], keys[(i * 7 + 3) % keys.length]], [keys[i], keys[(i * 5 + 1) % keys.length], keys[(i * 11 + 8) % keys.length]]);
  for (const some of pairs) {
    if (new Set(some.map((k) => k.split("=")[0])).size < some.length) continue;
    const want = people.filter((u) => some.every((k) => rules[k](u) && !(k === "q=_" && u === boss)));
    const got = await w.listed("?" + some.join("&") + "&per=100");
    assert.equal(got.total, want.length, some.join(" + "));
    assert.equal(got.ids.length, Math.min(100, want.length), some.join(" + "));
    const ids = new Set(want.map((u) => u.id));
    assert.ok(got.ids.every((id) => ids.has(id)), some.join(" + "));
  }
  // the orders
  const by = async (sort) => (await w.listed(`?sort=${sort}&per=100`)).ids.map((id) => people.find((u) => u.id === id));
  const sorted = (list, key, down) => list.every((u, i) => !i || (down ? key(list[i - 1]) >= key(u) : key(list[i - 1]) <= key(u)));
  assert.ok(sorted(await by("old"), (u) => u.created_at) && sorted(await by("new"), (u) => u.created_at, true));
  assert.ok(sorted(await by("name"), (u) => name(u).toLowerCase()) && sorted(await by("name-z"), (u) => name(u).toLowerCase(), true));
  assert.ok(sorted(await by("email"), (u) => u.email) && sorted(await by("email-z"), (u) => u.email, true));
  assert.ok(sorted((await by("seen")).filter((u) => u !== boss), (u) => Math.round(u.at / 3), true));
  assert.ok((await by("seen-z")).every((u) => !u.at));
  // links keep what the list is narrowed to, and go back to its first page when that changes
  const some = await w.listed("?role=user&per=10&page=3&sort=name");
  assert.ok(some.html.includes('href="/admin/users?role=user&amp;per=10&amp;sort=name&amp;page=4"') || some.html.includes('href="/admin/users?role=user&amp;sort=name&amp;per=10&amp;page=4"'), "the next page");
  assert.ok(some.html.includes('value="/admin/users?role=user&amp;sort=name&amp;per=50"'), "another size of page");
  assert.ok(some.html.includes('<option value="user" data-zh="普通用户" data-en="Regular users" selected>'));
  assert.ok((await w.listed("?q=nobody-at-all")).html.includes("没有符合条件的"));
});

test("Administration: only administrators get any of its pages; no page holds a hash, a secret or a session's id; what people typed stays text", async () => {
  const w = await crowd(40);
  const evil = '"><script>alert(1)</script>';
  await w.env.AUTH_DB.prepare("UPDATE users SET name = ?, username = ?, email = ? WHERE id = 'u00001'").bind(evil, evil + "n", evil + "@x.example").run();
  await w.env.AUTH_DB.prepare("INSERT INTO federated_identities (id, user_id, provider, provider_user_id, username, email, created_at, updated_at) VALUES ('evil', 'u00001', 'gone', 'x', ?, ?, 1, 1)").bind(evil, evil).run();
  await w.env.AUTH_DB.prepare("INSERT INTO passkeys (id, user_id, name, public_key_b64, created_at) VALUES ('evil', 'u00001', ?, 'KEY', 1)").bind(evil).run();
  await w.env.AUTH_DB.prepare("INSERT INTO qr_codes (id, user_id, name, secret_hash, created_at, auto) VALUES ('evilcode', 'u00001', ?, 'CODEHASH', 1, 1)").bind(evil).run();
  await w.env.AUTH_KV.put("sess_idx:u00001:SIDevil", JSON.stringify({ sid: "SIDevil", ua: evil, ip: evil, via: "code:" + evil, created_at: 1 }), { expirationTtl: 3600 });
  await w.env.AUTH_DB.prepare("INSERT INTO oauth_providers (id, name, authorize_url, token_url, userinfo_url, client_id, client_secret, scopes, enabled, created_at) VALUES ('evil', ?, 'https://a.example/', 'https://a.example/', 'https://a.example/', ?, 'PROVIDERSECRET', ?, 1, 1)").bind(evil, evil, evil).run();
  const post = (cookie, token, data) => w.call("/admin/api", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie, "x-csrf-token": token }, body: JSON.stringify(data) });
  const token = await w.csrfOf(w.boss, "/admin");
  const app = await (await post(w.boss, token, { action: "client-create", name: evil, redirect_uris: ["https://a.example/cb"], confidential: true })).json();
  assert.equal((await post(w.boss, token, { action: "client-policy", id: app.client_id, allow_all: false, allow_list: [evil], allow_url: "https://a.example/list", allow_url_auth: "Bearer APPAUTH", login_methods: ["oauth:gone"], mfa_methods: ["oauth:gone"] })).status, 200);
  const hash = (await w.env.AUTH_DB.prepare("SELECT client_secret_hash AS h FROM oauth_clients WHERE client_id = ?").bind(app.client_id).first()).h;

  const pages = [...ADMIN_PAGES, "/admin/users/u00001", "/admin/users/" + w.bossId, "/admin/apps/" + app.client_id, "/admin/providers/evil", "/admin/qr-codes?user=u00001",
    ...["users", "apps", "qr-codes"].map((p) => `/admin/${p}?q=${encodeURIComponent(evil)}`), `/admin/users?way=oauth:evil`, `/admin/users?seen=yes&sort=seen`, `/admin/qr-codes?user=${encodeURIComponent(evil)}`];
  const alice = await w.reg("alice");
  const bossSid = w.boss.split("=")[1];
  for (const at of pages) {
    const out = await w.call(at);
    assert.equal(out.status, 302, at);
    const to = new URL(out.headers.get("location"));
    assert.equal(to.pathname, "/login");
    assert.equal(to.searchParams.get("return_to"), new URL(w.base + at).pathname + new URL(w.base + at).search, "signed in, one is back at " + at);
    const no = await w.get(at, alice);
    assert.equal(no.status, 403, at);
    assert.ok(!(await no.text()).includes("u0000"), at);
    const yes = await w.get(at), html = await yes.text();
    assert.equal(yes.status, /nobody|nothing|\/a\/b|%E0/.test(at) ? 404 : 200, at);
    assert.equal(yes.headers.get("cache-control"), "no-store");
    for (const secret of ["HASH-", "TOTPSECRET", "CODEHASH", "PROVIDERSECRET", "APPAUTH", "SID", hash, app.client_secret, bossSid, "public_key"]) assert.ok(!html.includes(secret), `${at} holds ${secret}`);
    assert.ok(!html.includes("<script>alert"), at + ": markup somebody typed");
    // the page's own script is a script
    for (const [, js] of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) new Function(js);
    assert.equal((html.match(/aria-current="page"/g) || []).length >= (at.includes("nothing") ? 0 : 1), true, at);
  }
  // an app's page keeps ways of signing in through a provider that is gone, for the next save
  const one = await (await w.get("/admin/apps/" + app.client_id)).text();
  assert.match(one, /class="lm-m" data-m="oauth:gone" checked/);
  assert.match(one, /class="mm-m" data-m="oauth:gone" checked/);
  assert.equal((await w.call("/admin/users", { method: "POST", headers: { cookie: w.boss, origin: w.base } })).status, 404, "the pages only show");
  assert.equal((await w.get("/admin/api")).status, 404);
});

test("Administration: apps and codes are narrowed like users; an administrator revokes anybody's code, with or without what it opened", async () => {
  const w = await crowd(30), db = w.env.AUTH_DB;
  const token = await w.csrfOf(w.boss, "/admin");
  const post = (data, cookie = w.boss, csrf = token) => w.call("/admin/api", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie, "x-csrf-token": csrf }, body: JSON.stringify(data) });
  for (let i = 0; i < 60; i++) await db.prepare("INSERT INTO oauth_clients (client_id, client_secret_hash, name, redirect_uris, created_at, trusted, consent_mode, allow_all, allow_list, mfa_policy) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
    .bind("app_" + i, i % 2 ? "x" : null, "App " + i, JSON.stringify([`https://a${i}.example/cb`]), 1000 + i, i % 5 ? 0 : 1, i % 3 ? "ask" : "always", i % 4 ? 1 : 0, '["bob"]', ["off", "if_present", "required"][i % 3]).run();
  const count = async (at) => Number((/共 (\d+) 个/.exec(await (await w.get(at)).text()) || [0, 0])[1]);
  const of = (fn) => Array.from({ length: 60 }, (_, i) => i).filter(fn).length;
  assert.equal(await count("/admin/apps"), 61);
  assert.equal(await count("/admin/apps?kind=secret"), 30);
  assert.equal(await count("/admin/apps?kind=public"), 31);
  assert.equal(await count("/admin/apps?who=list"), 15);
  assert.equal(await count("/admin/apps?mfa=required&who=all"), of((i) => i % 3 === 2 && i % 4));
  assert.equal(await count("/admin/apps?consent=skip"), 13);
  assert.equal(await count("/admin/apps?consent=always"), of((i) => i % 5 && i % 3 === 0));
  assert.equal(await count("/admin/apps?consent=ask"), of((i) => i % 5 && i % 3));
  assert.equal(await count("/admin/apps?q=a17.example"), 1);

  const now = Math.floor(Date.now() / 1000);
  const code = (id, user, more = {}) => { const c = Object.assign({ auto: 0, expires_at: 0, max_uses: 0, uses: 0 }, more); return db.prepare("INSERT INTO qr_codes (id, user_id, name, secret_hash, created_at, auto, expires_at, max_uses, uses) VALUES (?, ?, ?, 'h', ?, ?, ?, ?, ?)").bind(id, user, "code " + id, now - 100, c.auto, c.expires_at, c.max_uses, c.uses).run(); };
  await code("one", "u00003"); await code("two", "u00003", { auto: 1 }); await code("late", "u00004", { expires_at: now - 5 }); await code("spent", "u00004", { max_uses: 5, uses: 5 }); await code("left", "u00005", { max_uses: 5, uses: 4, expires_at: now + 500 });
  assert.equal(await count("/admin/qr-codes"), 5);
  assert.equal(await count("/admin/qr-codes?state=live"), 3);
  assert.equal(await count("/admin/qr-codes?state=over"), 2);
  assert.equal(await count("/admin/qr-codes?auto=yes"), 1);
  assert.equal(await count("/admin/qr-codes?user=u00003&auto=no"), 1);
  assert.equal(await count("/admin/qr-codes?q=user_4"), 2);
  assert.equal(await count("/admin/users?way=qr"), 3);
  // two sessions of its owner, one opened with the code
  for (const [sid, by] of [["s1", { id: "two", made: now - 100 }], ["s2", null]]) {
    await w.env.AUTH_KV.put("session:" + sid, JSON.stringify(Object.assign({ sid, user_id: "u00003", csrf_token: "c", expires_at: now + 1000 }, by ? { code: by } : {})), { expirationTtl: 1000 });
    await w.env.AUTH_KV.put("sess_idx:u00003:" + sid, JSON.stringify(Object.assign({ sid, created_at: now }, by ? { code: by } : {})), { expirationTtl: 1000 });
  }
  const alice = await w.reg("alice");
  assert.equal((await post({ action: "qr-code-revoke", id: "two", sessions: true }, alice, await w.csrfOf(alice))).status, 403, "administrators only");
  assert.equal((await post({ action: "qr-code-revoke", id: "two", sessions: true }, w.boss, "x")).status, 403, "the page's token is required");
  assert.deepEqual(await (await post({ action: "qr-code-revoke", id: "one" })).json(), { ok: true, ended: 0 });
  assert.equal((await w.get("/account", "fucf_auth_sid=s1")).status, 200, "left as they are unless asked");
  assert.deepEqual(await (await post({ action: "qr-code-revoke", id: "two", sessions: true })).json(), { ok: true, ended: 1 });
  assert.equal((await w.get("/account", "fucf_auth_sid=s1")).status, 302, "what it opened is over");
  assert.equal((await w.get("/account", "fucf_auth_sid=s2")).status, 200, "the owner's other session is not");
  assert.equal((await post({ action: "qr-code-revoke", id: "two" })).status, 404);
  assert.equal(await count("/admin/qr-codes"), 3);
  // fucf's own way in (its API) does not get this action
  const inside = await worker.fetch(new Request(w.base + "/admin/api", { method: "POST", headers: { "content-type": "application/json", "x-fucf-internal": "k".repeat(40) }, body: JSON.stringify({ action: "qr-code-revoke", id: "left" }) }), Object.assign({}, w.env, { FUCF_INTERNAL_KEY: "k".repeat(40) }), {});
  assert.equal(inside.status, 400);
});

test("Administration: a copy of the database that lacks a newer table or column still shows every page; an address found by a search is named", async () => {
  const w = await crowd(20), db = w.env.AUTH_DB;
  await db.prepare("INSERT INTO user_emails (user_id, email, verified, source, created_at) VALUES ('u00002', 'spare@four.example', 1, 'admin', 1)").run();
  const found = await w.listed("?q=SPARE");
  assert.deepEqual(found.ids, ["u00002"]);
  assert.ok(found.html.includes("spare@four.example"));
  await db.prepare("INSERT INTO oauth_providers (id, name, authorize_url, token_url, userinfo_url, client_id, client_secret, enabled, created_at) VALUES ('dim', 'Dim', 'https://a.example/', 'https://a.example/', 'https://a.example/', 'c', 's', 0, 1)").run();
  assert.ok((await (await w.get("/admin/apps/dashboard-fucloudflare")).text()).includes("Dim（已停用）"), "one that is switched off says so");
  await db.prepare("INSERT INTO qr_codes (id, user_id, name, secret_hash, created_at) VALUES ('c1', 'u00002', 'one', 'h', 1)").run();
  const all = ["/admin", "/admin/users?q=ann", "/admin/users?email=verified", "/admin/users?email=unverified", "/admin/users?way=qr", "/admin/users?way=none", "/admin/users/u00002", "/admin/qr-codes", "/admin/qr-codes?auto=yes", "/admin/qr-codes?auto=no", "/admin/apps"];
  for (const lost of ["ALTER TABLE qr_codes DROP COLUMN auto", "DROP TABLE user_emails", "DROP TABLE qr_codes"]) {
    await db.prepare(lost).run();
    for (const at of all) assert.equal((await w.get(at)).status, 200, lost + ": " + at);
    if (lost.endsWith("auto")) assert.ok((await (await w.get("/admin/qr-codes?auto=no")).text()).includes("one"));
  }
});

test("Administration: a request waiting for the administrator's yes shows on every one of its pages", async () => {
  const w = await crowd(3), db = w.env.AUTH_DB, now = Math.floor(Date.now() / 1000);
  assert.ok(!(await (await w.get("/admin/apps")).text()).includes('id="qr-waiting"'), "no codes, nothing to wait for");
  await db.prepare("INSERT INTO qr_codes (id, user_id, name, secret_hash, created_at) VALUES ('mine', ?, '床头', 'h', ?)").bind(w.bossId, now).run();
  await db.prepare("INSERT INTO qr_logins (id, kind, status, browser_hash, code_id, user_id, return_to, created_at, expires_at) VALUES ('waits', 'fixed', 'scanned', 'b', 'mine', ?, '/account', ?, ?)").bind(w.bossId, now, now + 200).run();
  for (const at of ADMIN_PAGES) assert.ok((await (await w.get(at)).text()).includes('paint([{"id":"waits"'), at);
});

test("Administration: the sign-in rules hold on every page, and the step they ask for leads back to the very page; what was ended is not listed", async () => {
  const w = await crowd(8), now = Math.floor(Date.now() / 1000);
  const rules = (list, more = {}) => { w.env.FUCF_ACCESS_RULES = JSON.stringify(Object.assign({ rules: list.map((r, i) => Object.assign({ id: "r" + i, apps: ["*"], who: ["everyone"], action: "require" }, r)), groups: [], ended: {}, enroll: {} }, more)); };
  w.env.PANEL_ORIGIN = "https://panel.example.com/";
  rules([{ apps: ["auth"], action: "block" }]);
  for (const at of ADMIN_PAGES) {
    const r = await w.get(at);
    assert.equal(r.status, 403, at);
    assert.ok(!(await r.text()).includes("u0000"), at);
  }
  await w.env.AUTH_DB.prepare("UPDATE users SET totp_enabled = 1, totp_secret = 'JBSWY3DPEHPK3PXP' WHERE id = ?").bind(w.bossId).run();
  rules([{ apps: ["auth"], methods: ["password"], steps: ["totp"] }]);
  for (const at of ["/admin/users?role=user&page=2", "/admin/apps/dashboard-fucloudflare"]) {
    const step = await w.get(at);
    assert.equal(step.status, 302, at);
    const to = new URL(step.headers.get("location"));
    assert.equal(to.pathname, "/mfa", at);
    assert.equal((await w.get("/authorize?pending=" + to.searchParams.get("pending"))).headers.get("location"), w.base + at, "back at the very page");
  }
  // everything an account had open was ended: nothing of it is listed any more
  const u = w.all.find((x) => x.at), page = async () => (await w.get("/admin/users/" + u.id)).text();
  const open = (html) => Number(/登录会话<.*?class="tag">(\d+)</.exec(html)[1]);
  rules([]);
  assert.ok(open(await page()) > 0 && (await w.listed("?seen=yes")).ids.includes(u.id));
  assert.ok((await page()).includes('href="https://panel.example.com/#/access/people"'));
  rules([], { ended: { [u.id]: now } });
  assert.equal(open(await page()), 0);
  assert.ok(!(await w.listed("?seen=yes")).ids.includes(u.id) && (await w.listed("?seen=no")).ids.includes(u.id));
  // a code revoked with what it opened: the sites behind Access that it opened are told
  await w.env.AUTH_DB.prepare("INSERT INTO qr_codes (id, user_id, name, secret_hash, created_at) VALUES ('c', 'u00002', 'c', 'h', 5)").run();
  await w.env.AUTH_KV.put("sess_idx:u00002:thatsession", JSON.stringify({ sid: "thatsession", created_at: now, code: { id: "c", made: 5 } }), { expirationTtl: 1000 });
  const r = await w.call("/admin/api", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie: w.boss, "x-csrf-token": await w.csrfOf(w.boss, "/admin") }, body: JSON.stringify({ action: "qr-code-revoke", id: "c", sessions: true }) });
  assert.equal((await r.json()).ended, 1);
  assert.equal(JSON.parse(decodeURIComponent(r.headers.get("x-fucf-access-ended")))[0][1], "u00002");
});

// ---- fucf's sign-in rules (FUCF_ACCESS_RULES) ----

test("Sign-in rules: the shared cases come out as written (the edge has the same, src/edge/access/rules/tests.rs)", async () => {
  const src = await readFile(new URL("./worker.js", import.meta.url), "utf8");
  const part = src.slice(src.indexOf("// ==== sign-in rules, the decision"), src.indexOf("// ==== end of the decision"));
  const decide = new Function(part + "; return decideRules;")();
  const { cases } = JSON.parse(await readFile(new URL("./rules-vectors.json", import.meta.url), "utf8"));
  assert.ok(cases.length > 30);
  for (const c of cases) {
    const facts = Object.assign({ uid: "u1", first: "", steps: {}, at: 0, role: "", emails: [], more: false, ip: "", country: "" }, c.facts);
    assert.deepEqual(decide({ rules: c.rules, groups: c.groups || [] }, facts, c.refs, 1000), Object.assign({ rule: "", missing: [], lacking: "" }, c.want), c.name);
  }
});

const PANEL = "client:dashboard-fucloudflare";
// A world with rules: `rule(...)` sets them, `uid` finds an account, `totp`
// gives one an authenticator app without going through the pages.
async function ruledWorld(extra = {}) {
  const w = policyWorld(Object.assign({ LINUXDO_CLIENT_ID: "ld", LINUXDO_CLIENT_SECRET: "ld-secret" }, extra));
  const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
  Object.assign(w, {
    set: (rules, more = {}) => { w.env.FUCF_ACCESS_RULES = JSON.stringify(Object.assign({ rules: rules.map((r, i) => Object.assign({ id: "r" + i, apps: ["*"], who: ["everyone"], action: "require" }, r)), groups: [], ended: {}, enroll: {} }, more)); },
    uid: async (name) => (await w.env.AUTH_DB.prepare("SELECT id FROM users WHERE username = ?").bind(name).first()).id,
    sessionOf: async (cookie) => JSON.parse(await w.env.AUTH_KV.get("session:" + cookie.split("=")[1])),
    patch: async (cookie, change) => { const k = "session:" + cookie.split("=")[1]; await w.env.AUTH_KV.put(k, JSON.stringify(Object.assign(JSON.parse(await w.env.AUTH_KV.get(k)), change))); },
    totp: async (name) => w.env.AUTH_DB.prepare("UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE username = ?").bind(secret, name).run(),
    // the next code nobody used (each is good once)
    code: async (name) => { await w.env.AUTH_KV.delete("totp_last:" + (await w.uid(name))); await w.env.AUTH_DB.prepare("DELETE FROM spent_tokens WHERE jti LIKE 'totp:%'").run(); return totpFor(secret, Math.floor(Date.now() / 1000 / 30)); },
    csrf: async (cookie) => (await w.sessionOf(cookie)).csrf_token,
    ask: async (cookie, path, data = {}) => {
      const r = await w.call(path, { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie, "x-csrf-token": await w.csrf(cookie) }, body: JSON.stringify(data) });
      return Object.assign({ http: r.status, res: r }, await r.json().catch(() => ({})));
    },
    // through the second step a page sent the visitor to; the answer after it
    pass: async (cookie, name, res) => {
      const at = new URL(res.headers ? res.headers.get("location") : res.redirect, w.base);
      assert.equal(at.pathname, "/mfa");
      const pending = at.searchParams.get("pending");
      const page = await (await w.call("/mfa?pending=" + pending, { headers: { cookie } })).text();
      assert.ok(page.includes('id="f-totp"'), "the page asks for the code");
      const r = await w.ask(cookie, "/mfa/verify", { pending_id: pending, method: "totp", code: await w.code(name) });
      assert.equal(r.http, 200, JSON.stringify(r));
      return w.call(r.redirect, { headers: { cookie } });
    },
    token: async (data) => { const r = await w.call("/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(Object.assign({ client_id: "dashboard-fucloudflare" }, data)).toString() }); return Object.assign({ http: r.status }, await r.json()); },
    trade: (code) => w.token({ grant_type: "authorization_code", code, redirect_uri: "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback", code_verifier: "verifier-verifier-verifier-verifier-1" }),
    info: async (t) => (await w.call("/userinfo", { headers: { authorization: "Bearer " + t } })).status,
    notes: (res) => JSON.parse(decodeURIComponent(res.headers.get("x-fucf-access-note") || "%5B%5D")),
  });
  return w;
}
const errorOf = (res) => new URL(res.headers.get("location")).searchParams.get("error");

test("Sign-in rules: this account, signed in with its password, passes the authenticator before the app; another way in and other accounts do not", async () => {
  const w = await ruledWorld();
  const alice = await w.reg("alice");
  const bob = await w.reg("bob");
  await w.totp("alice");
  assert.ok(w.codeOf(await w.authorize(alice)), "no rules: as ever");
  assert.equal((await w.authorize(alice)).headers.get("x-fucf-access-note"), null);

  w.set([{ apps: [PANEL], who: ["user:" + (await w.uid("alice"))], methods: ["password"], steps: ["totp"] }]);
  // the session was open before the rule was
  const sent = await w.authorize(alice);
  assert.equal(sent.status, 302);
  assert.deepEqual(w.notes(sent).map((n) => [n.what, n.app, n.first, n.rule]), [["step", PANEL, "password", "r0"]]);
  assert.equal(errorOf(await w.authorize(alice, { prompt: "none" })), "interaction_required");
  // the consent form does not get around it
  const pending = new URL(sent.headers.get("location"), w.base).searchParams.get("pending");
  assert.equal((await w.ask(alice, "/authorize/consent", { pending_id: pending, decision: "allow" })).http, 403);
  const in_ = await w.pass(alice, "alice", sent);
  assert.ok(w.codeOf(in_));
  assert.deepEqual(w.notes(in_).map((n) => [n.what, n.steps]), [["in", ["totp"]]]);
  assert.ok(w.codeOf(await w.authorize(alice)), "once for this sign-in");
  assert.ok(w.codeOf(await w.authorize(bob)), "bob is not meant");

  const again = await w.login("alice");
  assert.equal((await w.authorize(again)).status, 302, "the next sign-in is asked again");
  await w.patch(again, { amr: ["hwk", "pop"] });
  assert.ok(w.codeOf(await w.authorize(again)), "a passkey sign-in is not meant");
  await w.patch(again, { amr: [] });
  const lost = await w.authorize(again);
  assert.equal(lost.status, 200, "a session that does not say how it was opened signs in again");
  assert.ok((await lost.text()).includes("请重新登录一次"));
});

test("Sign-in rules: a code, a refresh token and an access token given out before a rule are asked again", async () => {
  const w = await ruledWorld();
  const alice = await w.reg("alice");
  await w.totp("alice");
  const rule = [{ apps: [PANEL], methods: ["password"], steps: ["totp"] }];
  const code = w.codeOf(await w.authorize(alice));
  const old = await w.trade(w.codeOf(await w.authorize(alice)));
  assert.equal(old.http, 200);
  assert.equal(await w.info(old.access_token), 200);

  w.set(rule);
  assert.deepEqual(await w.trade(code).then((r) => [r.http, r.error]), [400, "invalid_grant"]);
  assert.equal(await w.info(old.access_token), 401);
  assert.deepEqual(await w.token({ grant_type: "refresh_token", refresh_token: old.refresh_token }).then((r) => [r.http, r.error]), [400, "invalid_grant"]);

  const good = await w.trade(w.codeOf(await w.pass(alice, "alice", await w.authorize(alice))));
  assert.equal(good.http, 200);
  assert.equal(await w.info(good.access_token), 200);
  const claims = JSON.parse(Buffer.from(good.id_token.split(".")[1], "base64url").toString());
  assert.equal(claims.fucf.first, "password");
  assert.ok(claims.fucf.steps.totp > 0 && claims.fucf.at > 0 && claims.fucf.role === "user");
  const next = await w.token({ grant_type: "refresh_token", refresh_token: good.refresh_token });
  assert.equal(next.http, 200, "what was passed is carried on");
  // tightened: the refresh token of a sign-in without a passkey is no good any more
  w.set([{ apps: [PANEL], steps: ["totp", "passkey"], steps_all: true }]);
  assert.equal((await w.token({ grant_type: "refresh_token", refresh_token: next.refresh_token })).http, 400);
  // one from a version that kept nothing with it: not known, so no
  w.set([{ apps: [PANEL], methods: ["passkey"], action: "block" }]);
  const last = await w.trade(w.codeOf(await w.authorize(alice)));
  const keys = (await w.env.AUTH_KV.list({ prefix: "refresh:" })).keys;
  for (const { name } of keys) { const v = JSON.parse(await w.env.AUTH_KV.get(name)); delete v.sign; await w.env.AUTH_KV.put(name, JSON.stringify(v)); }
  assert.equal((await w.token({ grant_type: "refresh_token", refresh_token: last.refresh_token })).http, 400);
});

test("Sign-in rules: refused is refused everywhere, and the page says how to come in another way", async () => {
  const w = await ruledWorld();
  const alice = await w.reg("alice");
  w.set([{ apps: [PANEL], methods: ["password"], action: "block" }]);
  const no = await w.authorize(alice);
  assert.equal(no.status, 403);
  const html = await no.text();
  assert.ok(html.includes("登录规则没有放行") && html.includes("/login?return_to=%2Fauthorize%3Fpending%3D"));
  assert.equal(errorOf(await w.authorize(alice, { prompt: "none" })), "access_denied");
  assert.equal((await w.call("/account", { headers: { cookie: alice } })).status, 200, "the account page is another app");
  w.set([{ apps: ["auth"], action: "block" }]);
  assert.equal((await w.call("/account", { headers: { cookie: alice } })).status, 403);
  assert.ok(w.codeOf(await w.authorize(alice)));
  // rules that cannot be read let nobody in
  for (const bad of ["{", "[]", '{"rules":[{"id":"r"}],"groups":[]}']) {
    w.env.FUCF_ACCESS_RULES = bad;
    assert.equal((await w.authorize(alice)).status, 403, bad);
    assert.equal((await w.call("/account", { headers: { cookie: alice } })).status, 403, bad);
  }
});

test("Sign-in rules: a stolen password sets up no step and no other way in; with a passkey, or while an administrator allows it, one can", async () => {
  const w = await ruledWorld();
  let alice = await w.reg("alice");
  const uid = await w.uid("alice");
  await w.env.AUTH_DB.prepare("INSERT INTO user_emails (user_id, email, verified, source, created_at) VALUES (?, 'work@corp.example', 1, 'admin', 1)").bind(uid).run();
  const rule = [{ apps: [PANEL], who: ["user:" + uid], methods: ["password"], steps: ["totp"] }];
  w.set(rule);
  const stuck = await w.authorize(alice);
  assert.equal(stuck.status, 403);
  assert.ok((await stuck.text()).includes("开放设置时间"));
  const tries = async () => {
    const out = {};
    for (const [path, data] of [["/account/totp/setup", {}], ["/account/totp/confirm", { code: "123456" }], ["/register/passkey/begin", {}], ["/register/passkey/finish", { challenge_id: "x", response: {} }],
      ["/account/passkey/delete", { id: "x" }], ["/account/identity/unlink", { provider: "linuxdo" }], ["/account/email/primary", { email: "work@corp.example" }], ["/account/email/remove", { email: "work@corp.example" }],
      ["/account/qr/create", { name: "x", auto: true }], ["/account/mfa/always", { on: true }], ["/account/backup/regenerate", { code: "1" }], ["/account/totp/disable", { code: "1" }], ["/qr/approve", { id: "x", number: "11" }]]) {
      const r = await w.ask(alice, path, data);
      out[path] = r.http + " " + (r.error || "");
    }
    return out;
  };
  for (const [path, r] of Object.entries(await tries())) assert.equal(r, "403 rule_step_missing", path);
  // linking a provider: told so when it came to link, else a sign-in of its own
  assert.equal((await (await w.post(alice, "/account/identity/link", { provider: "linuxdo" })).json()).error, "rule_step_missing");
  const other = await w.reg("other");
  await viaLinuxdo(w, other, { id: 77, username: "ldother", name: "o", email: "o@linux.do" }).then((c) => assert.ok(c));
  const as = await viaLinuxdo(w, alice, { id: 77, username: "ldother", name: "o", email: "o@linux.do" }, false);
  assert.equal((await w.sessionOf(as)).user_id, await w.uid("other"), "it signed in as whose it is, and linked nothing to alice");
  assert.equal(await w.env.AUTH_KV.get("session:" + alice.split("=")[1]), null, "alice's session, whose cookie that took, is over");
  alice = await w.login("alice");

  // an administrator opens the time for it
  w.set(rule, { enroll: { [uid]: Math.floor(Date.now() / 1000) + 600 } });
  const now = await w.authorize(alice);
  assert.equal(new URL(now.headers.get("location"), w.base).pathname, "/mfa");
  const page = await (await w.follow(alice, now)).text();
  assert.ok(page.includes('id="btn-enroll"'));
  assert.equal((await w.ask(alice, "/account/qr/create", { name: "x" })).http, 403, "only for the step itself");
  const pending = new URL(now.headers.get("location"), w.base).searchParams.get("pending");
  const setup = await w.ask(alice, "/account/totp/setup");
  const done = await w.ask(alice, "/account/totp/confirm", { code: await totpFor(setup.secret, Math.floor(Date.now() / 1000 / 30)), pending_id: pending });
  assert.equal(done.http, 200);
  assert.ok(w.codeOf(await w.call(done.redirect, { headers: { cookie: alice } })));
  // whoever has the step is asked for it, open time or not
  const thief = await w.login("alice");
  assert.equal((await w.ask(thief, "/register/passkey/begin")).error, "rule_step_first");

  // signed in with a passkey (a rule for every way in), the authenticator may be set up without anybody's leave
  const carol = await w.reg("carol");
  w.set([{ apps: [PANEL], steps: ["totp"] }]);
  assert.equal((await w.ask(carol, "/account/totp/setup")).http, 403);
  await w.patch(carol, { amr: ["hwk", "pop"] });
  assert.equal((await w.ask(carol, "/account/totp/setup")).http, 200);
});

test("Sign-in rules: the pages of the service ask for the step themselves, and an administrator meets every rule before administering", async () => {
  const w = await ruledWorld();
  const boss = await w.reg("boss");
  await w.env.AUTH_DB.prepare("UPDATE users SET role = 'admin' WHERE username = 'boss'").run();
  await w.totp("boss");
  w.set([{ apps: ["client:some-app"], who: ["role:admin"], methods: ["password"], steps: ["totp"] }]);
  assert.equal((await w.call("/account", { headers: { cookie: boss } })).status, 200);
  assert.equal((await w.ask(boss, "/admin/api", { action: "registration", value: "open" })).error, "rule_step_first");
  const call = await w.ask(boss, "/account/qr/create", { name: "x" });
  assert.equal(call.error, "rule_step_first");
  const back = await w.pass(boss, "boss", call);
  assert.equal(back.headers.get("location"), w.base + "/account");
  assert.equal((await w.ask(boss, "/account/qr/create", { name: "x" })).http, 200);
  assert.equal((await w.ask(boss, "/admin/api", { action: "registration", value: "closed" })).http, 200);
  // /admin itself, for a new sign-in
  const boss2 = await w.login("boss");
  const admin = await w.call("/admin", { headers: { cookie: boss2 } });
  assert.equal((await w.pass(boss2, "boss", admin)).headers.get("location"), w.base + "/admin");
  assert.equal((await w.call("/admin", { headers: { cookie: boss2 } })).status, 200);
  // a step that counts for a minute is asked again after it, everywhere
  w.set([{ steps: ["totp"], step_max_age: 60 }]);
  assert.equal((await w.call("/account", { headers: { cookie: boss2 } })).status, 200);
  await w.patch(boss2, { steps: { totp: Math.floor(Date.now() / 1000) - 61 } });
  assert.equal((await w.call("/account", { headers: { cookie: boss2 } })).status, 302);
  // kept out of an app however one comes: that is no reason to keep them from their own account
  w.set([{ apps: ["client:some-app"], action: "block" }]);
  assert.equal((await w.ask(boss2, "/account/qr/create", { name: "y" })).http, 200);
});

test("Sign-in rules: which QR code it was, where from, and what an address rule holds on to", async () => {
  const w = await ruledWorld();
  const alice = await w.reg("alice");
  const pc = qrBrowserIn(w, { country: "JP" });
  const q = await pc.begin();
  const phone = await qrPhone(w, alice, q.id);
  assert.equal((await phone.post("/qr/approve", { number: (await pc.poll(q.id)).number })).http, 200);
  assert.equal((await pc.finish(q.id)).http, 200);
  const sid = pc.cookies().split("; ").find((c) => c.startsWith("fucf_auth_sid="));
  assert.equal((await w.sessionOf(sid)).qr, "phone");
  w.set([{ apps: [PANEL], methods: ["qr:auto"], action: "block" }]);
  assert.ok(w.codeOf(await w.authorize(sid)), "a code a phone said yes to is another kind");
  w.set([{ apps: [PANEL], methods: ["qr"], action: "block" }]);
  assert.equal((await w.authorize(sid)).status, 403);
  await w.patch(sid, { qr: undefined });
  w.set([{ apps: [PANEL], methods: ["qr:auto"], action: "block" }]);
  assert.equal((await w.authorize(sid)).status, 200, "one from before that was kept: sign in again");

  const from = (country, ip = "198.51.100.7") => (cookie) => worker.fetch(new Request(`${w.base}/authorize?response_type=code&client_id=dashboard-fucloudflare&redirect_uri=${encodeURIComponent("https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback")}&scope=openid&code_challenge=x&code_challenge_method=S256`,
    { headers: { cookie, "cf-ipcountry": country, "cf-connecting-ip": ip } }), w.env, {});
  w.set([{ apps: [PANEL], from: ["country:CN", "ip:203.0.113.0/24"], from_outside: true, action: "block" }]);
  assert.ok(w.codeOf(await from("CN")(alice)));
  assert.ok(w.codeOf(await from("US", "203.0.113.5")(alice)));
  assert.equal((await from("US")(alice)).status, 403);
  assert.equal((await from("")(alice)).status, 403, "no country known: no entry");

  // an address a rule names does not come off by the account's own hand
  const uid = await w.uid("alice");
  for (const e of ["old@corp.example", "free@else.example"]) await w.env.AUTH_DB.prepare("INSERT INTO user_emails (user_id, email, verified, source, created_at) VALUES (?, ?, 1, 'admin', 1)").bind(uid, e).run();
  w.set([{ apps: ["client:some-app"], who: ["domain:corp.example"], methods: ["passkey"], action: "block" }]);
  assert.equal((await w.ask(alice, "/account/email/remove", { email: "old@corp.example" })).error, "email_in_rule");
  assert.equal((await w.ask(alice, "/account/email/remove", { email: "free@else.example" })).http, 200);
});

test("Sign-in rules: ending everything an account has open ends its sessions, codes and tokens; a later sign-in is a new one", async () => {
  const w = await ruledWorld();
  const alice = await w.reg("alice");
  const bob = await w.reg("bob");
  const code = w.codeOf(await w.authorize(alice));
  const tok = await w.trade(w.codeOf(await w.authorize(alice)));
  const uid = await w.uid("alice");
  w.set([], { ended: { [uid]: Math.floor(Date.now() / 1000) } });
  assert.equal((await w.authorize(alice)).status, 200, "the sign-in page");
  assert.equal((await w.call("/account", { headers: { cookie: alice } })).status, 302);
  assert.equal((await w.trade(code)).http, 400);
  assert.equal(await w.info(tok.access_token), 401);
  assert.equal((await w.token({ grant_type: "refresh_token", refresh_token: tok.refresh_token })).http, 400);
  assert.ok(w.codeOf(await w.authorize(bob)));
  w.set([], { ended: { [uid]: Math.floor(Date.now() / 1000) - 1 } });
  assert.ok(w.codeOf(await w.authorize(await w.login("alice"))));
});

test("Sign-in rules: on the way to one Access application its own rule asks; a session for one request alone passes the step there too", async () => {
  const w = await ruledWorld();
  const alice = await w.reg("alice");
  await w.totp("alice");
  const cb = "https://auth.fucloudflare.com/cdn-cgi/access/callback";
  await w.env.AUTH_DB.prepare("INSERT INTO oauth_clients (client_id, client_secret_hash, name, redirect_uris, scopes, require_pkce, trusted, created_at) VALUES ('fucf-access', NULL, 'fucf Access', ?, 'openid', 0, 1, 1)").bind(JSON.stringify([cb])).run();
  w.set([{ apps: ["access:novnc"], methods: ["password"], steps: ["totp"] }]);
  const go = (app, cookie = alice) => w.authorize(cookie, Object.assign({ client_id: "fucf-access", redirect_uri: cb }, app ? { fucf_app: app } : {}));
  assert.equal(new URL((await go("chat")).headers.get("location")).pathname, "/cdn-cgi/access/callback");
  const asked = await go("novnc");
  assert.deepEqual(w.notes(asked).map((n) => [n.what, n.app]), [["step", "access:novnc"]]);
  const res = await w.pass(alice, "alice", asked);
  assert.equal(new URL(res.headers.get("location")).pathname, "/cdn-cgi/access/callback");
  assert.deepEqual(w.notes(res), [], "Access writes its own line of who came in");
  // "this site only"
  const wait = await w.authorize("", { client_id: "fucf-access", redirect_uri: cb, fucf_app: "novnc" });
  const at = /\/authorize\?pending=([A-Za-z0-9_-]{20,})/.exec(await wait.text())[0];
  const once = extractCookie(await onceLogin(w, "alice", at), "fucf_auth_once_" + (await (async () => { const { createHash } = await import("node:crypto"); return createHash("sha256").update("once:" + at.split("=")[1]).digest("hex").slice(0, 16); })()));
  const step = await w.call(at, { headers: { cookie: once } });
  assert.equal(new URL((await w.pass(once, "alice", step)).headers.get("location")).pathname, "/cdn-cgi/access/callback");
});

test("Sign-in rules: what fucf asks for its Access pages names kinds and never a secret", async () => {
  const key = "k".repeat(64);
  const w = await ruledWorld({ FUCF_INTERNAL_KEY: key });
  const alice = await w.reg("alice");
  await w.totp("alice");
  await fixedCode(w, alice, { name: "tv", auto: true });
  const internal = async (data) => (await w.call("/admin/api", { method: "POST", headers: { "content-type": "application/json", "x-fucf-internal": key }, body: JSON.stringify(data) })).json();
  const { people, providers } = await internal({ action: "rules-people" });
  assert.equal(people.length, 1);
  const p = people[0];
  assert.deepEqual([p.username, p.password, p.totp, p.passkeys, p.providers, p.qr_codes, p.qr_auto, p.emails], ["alice", true, true, 0, [], 1, 1, []]);
  assert.deepEqual(providers, [{ id: "linuxdo", name: providers[0].name }]);
  assert.ok(!/JBSWY3|pbkdf|\$/.test(JSON.stringify(people)));
  const c = await internal({ action: "rules-check", user_id: p.id, client_id: "dashboard-fucloudflare", first: "password", steps: [] });
  assert.deepEqual([c.method, c.listed, c.mfa], [true, true, false]);
  assert.equal((await internal({ action: "rules-check", user_id: p.id, client_id: "nope" })).client, false);
  const s = (await internal({ action: "person-sessions", user_id: p.id })).sessions;
  assert.equal(s.length, 1);
  assert.deepEqual([s[0].first, Object.keys(s[0]).includes("sid")], ["password", false]);
});

test("Sign-in rules: another place, or these pages shut, is no way to set a step up either", async () => {
  const w = await ruledWorld();
  const boss = await w.reg("boss"), alice = await w.reg("alice");
  await w.env.AUTH_DB.prepare("UPDATE users SET role = 'admin' WHERE username = 'boss'").run();
  const at = async (country, cookie, path, data = {}) => {
    const r = await worker.fetch(new Request(w.base + path, { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie, "x-csrf-token": await w.csrf(cookie), "cf-ipcountry": country, "cf-connecting-ip": "198.51.100.7" }, body: JSON.stringify(data) }), w.env, {});
    return r.status;
  };
  const ways = [["/account/totp/setup", {}], ["/register/passkey/begin", {}], ["/account/qr/create", { name: "x", days: 1, uses: 1, auto: true }]];
  const jp = { from: ["country:JP"], from_outside: true, action: "block" };
  const code = { methods: ["password"], steps: ["totp"] };
  // kept out from there by one rule, a step asked for by the next: from neither place
  w.set([jp, code]);
  for (const c of ["CN", "JP", ""]) for (const [path, data] of ways) assert.equal(await at(c, alice, path, data), 403, `${c} ${path}`);
  // let in from there without it: what is set up there would count here
  w.set([{ from: ["country:CN"], action: "allow" }, code]);
  for (const c of ["CN", "JP"]) for (const [path, data] of ways) assert.equal(await at(c, alice, path, data), 403, `${c} ${path}`);
  w.set([Object.assign({ from: ["country:JP"] }, code)]);
  for (const c of ["CN", "JP"]) for (const [path, data] of ways) assert.equal(await at(c, alice, path, data), 403, `${c} ${path}`);
  // a rule about a place alone does not stop who is where it lets them be
  w.set([jp]);
  assert.equal(await at("JP", alice, "/account/totp/setup"), 200);
  assert.equal(await at("CN", alice, "/account/totp/setup"), 403);

  // these pages shut: the administration with them; an app shut: not
  for (const apps of [["auth"], ["*"]]) {
    w.set([{ apps, action: "block" }]);
    assert.equal((await w.call("/admin", { headers: { cookie: boss } })).status, 403);
    assert.equal((await w.ask(boss, "/admin/api", { action: "registration", value: "open" })).http, 403);
    assert.equal((await w.ask(boss, "/account/totp/setup")).http, 403);
  }
  w.set([{ apps: [PANEL], action: "block" }]);
  assert.equal((await w.call("/admin", { headers: { cookie: boss } })).status, 200);
  assert.equal((await w.ask(boss, "/account/totp/setup")).http, 200);
});

test("Sign-in rules: addresses that could not be read are not known, and accounts that could not be listed are an error", async () => {
  const w = await ruledWorld();
  const alice = await w.reg("alice");
  w.set([{ apps: [PANEL], who: ["email:somebody@else.example"], action: "block" }]);
  assert.ok(w.codeOf(await w.authorize(alice)));
  const db = w.env.AUTH_DB, prepare = db.prepare.bind(db);
  let broken = /FROM user_emails WHERE user_id = \? AND verified/;
  db.prepare = (sql) => { if (broken.test(sql)) throw new Error("no answer"); return prepare(sql); };
  assert.equal((await w.authorize(alice)).status, 403);
  broken = /totp_enabled, created_at FROM users/;
  const key = w.env.FUCF_INTERNAL_KEY = "k".repeat(64);
  const r = await w.call("/admin/api", { method: "POST", headers: { "content-type": "application/json", "x-fucf-internal": key }, body: JSON.stringify({ action: "rules-people" }) }).catch(() => ({ status: 500 }));
  assert.ok(r.status >= 500, "not an empty list");
});

test("Signing out here, and every other way a session ends early, is told for the sites behind Access; one for a single request is not", async () => {
  const w = await ruledWorld();
  const told = (res) => JSON.parse(decodeURIComponent(res.headers.get("x-fucf-access-ended") || "%5B%5D"));
  const claimOf = async (res) => JSON.parse(Buffer.from((await w.trade(w.codeOf(res))).id_token.split(".")[1], "base64url").toString()).fucf;
  const signIn = (name, cookie = "") => w.call("/login/password", { method: "POST", headers: { "content-type": "application/json", origin: w.base, cookie }, body: JSON.stringify({ identifier: name, password: "a long password here" }) });
  const known = (cookie) => "s" + cookie.split("=")[1].slice(0, 14);
  const alice = await w.reg("alice"), uid = await w.uid("alice");
  await w.reg("bob");
  const c = await claimOf(await w.authorize(alice)), ends = (await w.sessionOf(alice)).expires_at;
  assert.deepEqual([c.sid, c.until], [known(alice), ends]);
  assert.ok(c.sid.length < alice.split("=")[1].length / 2, "nothing one could sign in with");

  // signed in again in the same browser: known by the same name, so that signing out ends both
  const again = await signIn("alice", alice), now = extractCookie(again, "fucf_auth_sid");
  assert.deepEqual(told(again), []);
  assert.notEqual(now, alice);
  assert.equal((await claimOf(await w.authorize(now))).sid, c.sid);
  assert.equal(await w.env.AUTH_KV.get("session:" + alice.split("=")[1]), null, "and the one it took over is no line of its own on the account page: revoking that would shut this one out");
  const out = await w.call("/logout", { method: "POST", headers: { cookie: now, origin: w.base } });
  assert.deepEqual(told(out).map((x) => x.slice(0, 2)), [[c.sid, uid]]);
  assert.ok(told(out)[0][2] >= ends);
  // the list's line that cannot be deleted does not keep it from being told
  const third = await w.login("alice"), del = w.env.AUTH_KV.delete.bind(w.env.AUTH_KV);
  w.env.AUTH_KV.delete = async (k) => { if (k.startsWith("sess_idx:")) throw new Error("no store"); return del(k); };
  assert.equal(told(await w.call("/logout", { method: "POST", headers: { cookie: third, origin: w.base } })).length, 1);
  w.env.AUTH_KV.delete = del;
  // one nobody knows says nothing (or anybody could fill the list)
  assert.deepEqual(told(await w.call("/logout", { method: "POST", headers: { cookie: "fucf_auth_sid=made-up-by-somebody-else", origin: w.base } })), []);
  // nor a sign-out refused
  const one = await w.login("alice"), two = await w.login("alice");
  assert.deepEqual(told(await w.call("/logout", { method: "POST", headers: { cookie: one, origin: w.base, "x-csrf-token": "wrong" } })), []);

  // revoked from another browser's account page
  assert.deepEqual(told((await w.ask(one, "/account/session/revoke", { sid: two.split("=")[1] })).res).map((x) => x.slice(0, 2)), [[known(two), uid]]);
  // another account takes the browser over
  assert.deepEqual(told(await signIn("bob", one)).map((x) => x.slice(0, 2)), [[known(one), uid]]);
  // (a QR code revoked with its sessions: in the test of that)

  // for one request alone: it ends as soon as that is answered, and ends nothing else
  const at = /\/authorize\?pending=([A-Za-z0-9_-]{20,})/.exec(await (await w.authorize("")).text())[0];
  const once = extractCookie(await onceLogin(w, "alice", at), "fucf_auth_once_" + createHash("sha256").update("once:" + at.split("=")[1]).digest("hex").slice(0, 16));
  const res = await w.call(at, { headers: { cookie: once } });
  assert.deepEqual(told(res), []);
  const alone = await claimOf(res);
  assert.equal(alone.until, 0, "a day, not the ten minutes of its session here");
});

test("Guessing: wrong passwords from one address, and for one account, are counted before they are looked at; the right one is not counted", async () => {
  const w = await ruledWorld();
  await w.reg("alice");
  const pw = "a long password here";
  const tryOne = (ip, identifier, password) => w.call("/login/password", { method: "POST", headers: { "content-type": "application/json", origin: w.base, "cf-connecting-ip": ip }, body: JSON.stringify({ identifier, password }) });
  for (let i = 0; i < 25; i++) assert.equal((await tryOne("198.51.100.1", "alice", pw)).status, 200, "signing in again and again is no guess");
  const many = await Promise.all(Array.from({ length: 30 }, (_, i) => tryOne("2001:db8:1:2::" + i.toString(16), i % 2 ? "alice" : "nobody", "wrong wrong " + i)));
  assert.deepEqual([many.filter((r) => r.status === 401).length, many.filter((r) => r.status === 429).length], [20, 10], "side by side, all are counted; an IPv6 /64 is one address");
  assert.equal((await many.at(-1).json()).error, "password_tries");
  assert.equal((await tryOne("2001:db8:1:2::ffff", "alice", pw)).status, 429);
  assert.equal((await tryOne("198.51.100.1", "alice", pw)).status, 200, "another address goes on");
  // over many addresses, one account
  const spread = await Promise.all(Array.from({ length: 110 }, (_, i) => tryOne("203.0.113." + i, "alice", "wrong " + i)));
  assert.ok(spread.filter((r) => r.status === 401).length <= 100);
  assert.equal((await tryOne("198.51.100.1", "alice", pw)).status, 429);
  await w.env.AUTH_DB.prepare("UPDATE attempts SET until = 1").run();
  assert.equal((await tryOne("198.51.100.1", "alice", pw)).status, 200, "a quarter of an hour later");
  assert.equal((await w.env.AUTH_DB.prepare("SELECT count(*) AS n FROM attempts WHERE until = 1").first()).n, 0, "nothing old is kept");
});

test("Guessing: codes sent side by side are counted one by one, and a right one counts once", async () => {
  const w = await ruledWorld();
  const alice = await w.reg("alice"), uid = await w.uid("alice");
  const setup = await w.ask(alice, "/account/totp/setup");
  const step = Math.floor(Date.now() / 1000 / 30);
  const on = await w.ask(alice, "/account/totp/confirm", { code: await totpFor(setup.secret, step) });
  assert.equal(on.res.status, 200);
  const off = (code) => w.ask(alice, "/account/totp/disable", { code }).then((r) => r.res.status);
  const all = await Promise.all(Array.from({ length: 40 }, () => off("000000")));
  assert.deepEqual([all.filter((s) => s === 401).length, all.filter((s) => s === 429).length], [5, 35]);
  await w.env.AUTH_DB.prepare("DELETE FROM attempts WHERE key = ?").bind("mfa:" + uid).run();
  await w.env.AUTH_KV.delete("totp_last:" + uid);
  const code = await totpFor(setup.secret, step + 1);
  const again = await Promise.all([1, 2, 3].map(() => w.ask(alice, "/account/backup/regenerate", { code }).then((r) => r.res.status)));
  assert.deepEqual(again.sort(), [200, 401, 401]);
});

test("An app's request with a parameter too long to keep is refused", async () => {
  const w = await ruledWorld();
  const at = new URL("/authorize?" + new URLSearchParams({ response_type: "code", client_id: "dashboard-fucloudflare", redirect_uri: "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback", code_challenge: "x".repeat(43), code_challenge_method: "S256", state: "s".repeat(5000) }), w.base);
  assert.equal((await w.call(at.pathname + at.search)).status, 400);
  at.searchParams.set("state", "s".repeat(3000));
  assert.equal((await w.call(at.pathname + at.search)).status, 200);
});

// ---- Ways in, and who may make one ----

// As if everything this session did was `seconds` ago.
async function ageSession(w, cookie, seconds) {
  const key = "session:" + decodeURIComponent(cookie.split("=")[1]);
  const sess = await w.env.AUTH_KV.get(key, { type: "json" });
  sess.created_at -= seconds;
  if (sess.proved) sess.proved -= seconds;
  for (const k of Object.keys(sess.steps || {})) sess.steps[k] -= seconds;
  await w.env.AUTH_KV.put(key, JSON.stringify(sess), { expirationTtl: 3600 });
}

test("Ways in: another one is made only soon after the person showed who they are; the page that asks goes back to where they were", async () => {
  const w = policyWorld({ LINUXDO_CLIENT_ID: "id", LINUXDO_CLIENT_SECRET: "secret" });
  const alice = await w.reg("alice");
  const tries = async () => Promise.all([["/register/passkey/begin", {}], ["/account/totp/setup", {}], ["/account/identity/link", { provider: "linuxdo" }], ["/account/qr/create", { name: "x", auto: true }], ["/account/password/remove", {}]]
    .map(async ([path, data]) => (await (await w.post(alice, path, data)).json())));
  assert.ok((await tries()).every((r) => r.error !== "proof_first"), "just signed in");
  await ageSession(w, alice, 3600);
  const asked = await tries();
  assert.deepEqual(asked.map((r) => r.error), Array(5).fill("proof_first"));
  const at = asked[0].redirect, pending = new URL(at, w.base).searchParams.get("pending");
  const page = await (await w.call(at, { headers: { cookie: alice } })).text();
  assert.ok(page.includes("Confirm it is you") && page.includes('id="f-pw"') && !page.includes('id="f-totp"'));
  assert.equal((await w.post(alice, "/mfa/verify", { pending_id: pending, method: "password", password: "wrong-password" })).status, 401);
  assert.equal((await tries())[0].error, "proof_first");
  assert.equal((await w.post(alice, "/mfa/verify", { pending_id: pending, method: "password", password: "a long password here" })).status, 200);
  assert.equal((await w.call("/authorize?pending=" + pending, { headers: { cookie: alice } })).headers.get("location"), w.base + "/account");
  assert.ok((await tries()).every((r) => r.error !== "proof_first"));
  // the same password again is no second step for an app that wants two
  const sess = await w.env.AUTH_KV.get("session:" + decodeURIComponent(alice.split("=")[1]), { type: "json" });
  assert.ok(!(sess.mfa_via || []).length && !sess.amr.includes("mfa"), JSON.stringify(sess));
  // what needs no new way in asks nothing, however old the session
  await ageSession(w, alice, 3600);
  assert.equal((await w.post(alice, "/account/passkey/delete", { id: "x" })).status, 200);
  assert.equal((await w.call("/account", { headers: { cookie: alice } })).status, 200);
});

test("Ways in: a password is changed with the one before, set after showing who one is, and removed only where there is another way in", async () => {
  const w = policyWorld({ LINUXDO_CLIENT_ID: "id", LINUXDO_CLIENT_SECRET: "secret" });
  const alice = await w.reg("alice"), elsewhere = await w.login("alice");
  const change = async (data, cookie = alice) => { const r = await w.post(cookie, "/account/password", data); return Object.assign({ http: r.status }, await r.json()); };
  assert.equal((await change({ current: "nope-nope", password: "another-password" })).http, 401);
  assert.equal((await change({ current: "a long password here", password: "short" })).error, "password_short");
  await ageSession(w, alice, 3600);
  assert.equal((await change({ current: "a long password here", password: "another-password", others: true })).http, 200);
  assert.equal((await w.call("/account", { headers: { cookie: alice } })).status, 200);
  assert.equal((await w.call("/account", { headers: { cookie: elsewhere } })).status, 302, "signed out elsewhere");
  const enter = async (password) => (await w.call("/login/password", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ identifier: "alice", password }) })).status;
  assert.deepEqual([await enter("a long password here"), await enter("another-password")], [401, 200]);
  const again = await w.reg("bob");
  assert.equal((await (await w.post(again, "/account/password/remove", {})).json()).error, "only_way_in");
  await w.env.AUTH_DB.prepare("INSERT INTO passkeys (id, user_id, public_key_b64, created_at) SELECT 'pk', id, 'KEY', 1 FROM users WHERE username = 'bob'").run();
  assert.equal((await w.post(again, "/account/password/remove", {})).status, 200);
  assert.ok((await (await w.call("/account", { headers: { cookie: again } })).text()).includes("This account has no password"));
});

test("User names: none that is an address or an id, none twice, whatever a provider calls somebody; a list means the first who had it", async () => {
  const w = policyWorld({ LINUXDO_CLIENT_ID: "id", LINUXDO_CLIENT_SECRET: "secret" });
  const reg = async (username, email) => w.call("/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username, email, password: "a long password here" }) });
  const boss = await w.reg("boss");
  for (const [name, mail] of [["boss@example.com", "e1@example.com"], ["123e4567-e89b-42d3-a456-426614174000", "e2@example.com"], ["a b", "e3@example.com"], ["x".repeat(41), "e4@example.com"], ["fine", "no-address"]]) assert.equal((await reg(name, mail)).status, 400, name);
  assert.equal((await reg("BOSS", "e5@example.com")).status, 409);
  assert.equal((await reg("小明_1", "e6@example.com")).status, 201);
  const two = await Promise.all([reg("twin", "t1@example.com"), reg("Twin", "t2@example.com")]);
  assert.deepEqual(two.map((r) => r.status).sort(), [201, 409], "of two at once one gets it");

  await viaLinuxdo(w, null, { id: 900, username: "boss", name: "not them" });
  const made = await w.env.AUTH_DB.prepare("SELECT u.username FROM users u JOIN federated_identities f ON f.user_id = u.id WHERE f.id = 'linuxdo:900'").first();
  assert.match(made.username, /^boss-[a-z0-9]+$/);
  await viaLinuxdo(w, null, { id: 901, username: "boss@example.com", name: "not them" });
  assert.ok(!(await w.env.AUTH_DB.prepare("SELECT u.username FROM users u JOIN federated_identities f ON f.user_id = u.id WHERE f.id = 'linuxdo:901'").first()).username.includes("@"));

  // accounts from before the rule keep their name and their way in, and are on no list by it
  const old = await w.reg("old");
  await w.env.AUTH_DB.prepare("UPDATE users SET username = 'chief@example.com' WHERE username = 'old'").run();
  assert.equal((await w.call("/login/password", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ identifier: "chief@example.com", password: "a long password here" }) })).status, 200);
  const late = await w.reg("late");
  await w.env.AUTH_DB.prepare("UPDATE users SET username = 'boss', created_at = created_at + 50 WHERE username = 'late'").run();
  await w.env.AUTH_DB.prepare("UPDATE oauth_clients SET allow_all = 0, allow_list = ? WHERE client_id = 'dashboard-fucloudflare'").bind(JSON.stringify(["chief@example.com", "Boss"])).run();
  assert.equal((await w.authorize(old)).status, 403);
  assert.equal((await w.authorize(late)).status, 403);
  assert.ok(w.codeOf(await w.authorize(boss)));
});

test("Tokens: a refresh token that comes back long after it was traded ends its sign-in; soon after, only itself; each says when the person signed in", async () => {
  const w = policyWorld();
  const alice = await w.reg("alice");
  await ageSession(w, alice, 5000);
  const form = async (data) => { const r = await w.call("/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(Object.assign({ client_id: "dashboard-fucloudflare" }, data)) }); return Object.assign({ http: r.status }, await r.json()); };
  const begin = async () => form({ grant_type: "authorization_code", code: w.codeOf(await w.authorize(alice)), code_verifier: "verifier-verifier-verifier-verifier-1", redirect_uri: "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback" });
  const refresh = (t) => form({ grant_type: "refresh_token", refresh_token: t.refresh_token });
  const said = (t) => JSON.parse(Buffer.from(t.id_token.split(".")[1], "base64url").toString()).auth_time;
  const now = Math.floor(Date.now() / 1000);
  const a = await begin(), other = await begin();
  assert.ok(Math.abs(now - 5000 - said(a)) < 30, String(said(a)));
  const b = await refresh(a);
  assert.equal(b.http, 200);
  assert.equal(said(b), said(a));
  assert.equal((await refresh(a)).http, 400);
  const c = await refresh(b);
  assert.equal(c.http, 200, "an answer that got lost ends nothing");
  await w.env.AUTH_DB.prepare("UPDATE spent_tokens SET expires_at = expires_at - 300 WHERE jti LIKE 'refresh:%'").run();
  assert.equal((await refresh(a)).http, 400);
  assert.equal((await refresh(c)).http, 400, "ended");
  assert.equal((await refresh(other)).http, 200, "another sign-in goes on");
});

test("max_age: a sign-in from longer ago does not answer", async () => {
  const w = policyWorld();
  const alice = await w.reg("alice");
  const ask = (more) => w.authorize(alice, more);
  await ageSession(w, alice, 100);
  assert.equal((await ask({ max_age: "3600" })).status, 302);
  const r = await ask({ max_age: "60" });
  assert.ok(r.status === 200 && (await r.text()).includes('id="form-login"'));
  assert.equal(new URL((await ask({ max_age: "60", prompt: "none" })).headers.get("location")).searchParams.get("error"), "login_required");
});
