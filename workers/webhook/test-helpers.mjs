// What the webhook Worker's tests share: a D1 on node:sqlite that notes the
// statements that write, and Access sessions signed the way the fleet signs
// them (ES256, the claims of crate::edge::access::keys::Session).
import { DatabaseSync } from "node:sqlite";

export function makeD1() {
  const db = new DatabaseSync(":memory:");
  const writes = [];
  class Stmt {
    constructor(sql, params = []) {
      this.sql = sql;
      this.params = params;
    }
    bind(...vals) {
      for (const v of vals) if (v === undefined) throw new TypeError("D1_TYPE_ERROR: undefined not supported");
      return new Stmt(this.sql, vals);
    }
    note() {
      if (!/^\s*select/i.test(this.sql)) writes.push(this.sql.replace(/\s+/g, " ").trim());
    }
    async first(col) {
      this.note();
      const row = db.prepare(this.sql).get(...this.params);
      if (!row) return null;
      return col ? row[col] : Object.assign({}, row);
    }
    async all() {
      this.note();
      return { results: db.prepare(this.sql).all(...this.params).map((r) => Object.assign({}, r)), success: true, meta: { changes: 0 } };
    }
    async run() {
      if (/^\s*select/i.test(this.sql)) return this.all();
      this.note();
      const info = db.prepare(this.sql).run(...this.params);
      return { success: true, meta: { changes: info.changes } };
    }
  }
  return {
    db,
    writes,
    prepare: (sql) => new Stmt(sql),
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

export const HOST = "hook.example.test";
export const ORIGIN = "https://" + HOST;
export const APP = "app-admin-1";

// the fleet's Access key, and a stranger's
const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
export const other = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
const publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
export const JWKS = JSON.stringify({ keys: [{ kty: "EC", crv: "P-256", alg: "ES256", use: "sig", kid: "k1", x: publicJwk.x, y: publicJwk.y }] });

export const b64u = (bytes) => Buffer.from(bytes).toString("base64url");

export async function session(claims = {}, opts = {}) {
  const now = Math.floor(Date.now() / 1000);
  const body = Object.assign({ iss: "https://team.example.test", aud: [APP], sub: "u-1", email: "me@example.test", name: "Me", app: APP, apps: { [APP]: now + 7200 }, host: HOST, iat: now, exp: now + 7200, typ: "app" }, claims);
  const head = b64u(JSON.stringify({ alg: opts.alg || "ES256", kid: opts.kid || "k1", typ: "JWT" })) + "." + b64u(JSON.stringify(body));
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, (opts.key || pair).privateKey, new TextEncoder().encode(head));
  return head + "." + b64u(new Uint8Array(sig));
}

