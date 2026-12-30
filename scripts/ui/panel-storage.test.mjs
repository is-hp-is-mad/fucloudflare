// The panel's pages for Workers, KV, D1, Hyperdrive, Workflows and Analytics Engine (the part of src/panel.html between
// "// <storage-pages>" and "// </storage-pages>"), run as it is on made-up answers of the API: every page and tab has an
// address of its own, nobody gets buttons they may not use, values are escaped, and an edit of one part of a Worker's
// settings sends that part alone. node --test scripts/ui/panel-storage.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
const between = (a, b) => { const i = html.indexOf(a), j = html.indexOf(b, i); assert.ok(i > 0 && j > i, `${a} … ${b} is in panel.html`); return html.slice(i, j); };
const parts = [
  between("const NAV_GROUPS = [", "const VIEWS = {"),
  between("// <nav-hash>", "// </nav-hash>"),
  between("// ------------------------------------------------------------- building ----", "// ------------------------------------------------- zone-scoped rule types ----"),
  between("// <kv-query>", "// </kv-query>"),
  between("// <storage-pages>", "// </storage-pages>"),
  between("const cp = (v, what)", "const recIdLine"),
];
const EVIL = '<img src=x onerror=alert(1)>"\'';
const NS = "0123456789abcdef0123456789abcdef", DB = "5f0c1f6e-0000-4000-8000-000000000001", HD = "aaaabbbbccccddddeeeeffff00001111";
const worker = (id, extra = {}) => ({ id, size: 2048, kv_bindings: {}, d1_bindings: {}, hyperdrive_bindings: {}, analytics_engine_bindings: {}, workflow_bindings: {}, crons: [], created_on: "2026-12-01T00:00:00Z", modified_on: "2026-12-02T00:00:00Z", ...extra });
const SHOP = { kv_bindings: { CACHE: NS, OLD: "f".repeat(32) }, d1_bindings: { DB }, hyperdrive_bindings: { PG: HD }, analytics_engine_bindings: { HITS: "hits" }, workflow_bindings: { ORDERS: "orders" }, crons: ["*/5 * * * *", "0 1 * * *"] };

// what the API answers, by "METHOD path"; a function gets the body. Everything asked is noted in `calls`
function panel({ role = "admin", hash = "#/workers", over = {} } = {}) {
  const calls = [], forms = [], went = [], said = [], own = { set: () => {} };
  const settings = { vars: { SITE: "https://example.com", API_TOKEN: "not-shown" }, secret_vars: ["API_TOKEN"], ...SHOP, send_email_bindings: { MAIL: { destination_address: "me@example.com" } }, cache_options: { enabled: true, cross_version_cache: false } };
  const answers = {
    "GET /workers/scripts": [worker("shop", SHOP), worker("plain")],
    "GET /workers/scripts/shop/settings": settings,
    "GET /workers/scripts/shop": "export default { fetch() { return new Response(\"</textarea>\") } }",
    "GET /workers/limits": { limits: { cpu_ms: 15000, scripts: 250, multiplier: 1, warm_isolates: 1, effective: { cpu_ms: 15000, admin_cpu_ms: 30000, snippet_cpu_ms: 100, scripts: 250, script_bytes: 1048576, d1_bytes: 5368709120, kv_bytes: 1073741824, warm_isolates: 1 } }, limited: role !== "admin", usage: { scripts: 2, crons: 2, kv: { namespaces: 1, keys: 3, bytes: 12 }, d1: { databases: 1, bytes: 8192 } } },
    "GET /workers/domains": [{ id: "d1", hostname: "shop.example.com", service: "shop", zone_name: "example.com", cert_status: "active", created_on: "2026-12-02T00:00:00Z" }],
    "GET /zones/z1/workers/routes": [{ id: "r1", pattern: "example.com/api/*", script: "shop" }, { id: "r2", pattern: "example.com/x", script: "plain" }],
    "GET /kv/namespaces": [{ id: NS, title: EVIL, created_on: "2026-12-01T00:00:00Z", primary: { node: "au", term: 1 } }],
    [`GET /kv/namespaces/${NS}/keys`]: { keys: [{ name: EVIL, expiration: 1900000000, metadata: { a: EVIL } }, { name: "b" }], list_complete: false, cursor: "b" },
    "GET /nodes": [{ name: "au", role: "peer" }, { name: "SGP", role: "peer" }, { name: "jp", role: "accelerate" }],
    "GET /d1/database": [{ id: DB, name: "auth", created_on: "2026-12-01T00:00:00Z", primary: { node: "au", term: 1 } }],
    [`POST /d1/database/${DB}/query`]: b => [/sqlite_schema/.test(b.sql) ? { results: [{ type: "table", name: 'odd"name', tbl_name: 'odd"name', sql: 'CREATE TABLE "odd""name" (id)' }, { type: "index", name: "i", tbl_name: 'odd"name', sql: "CREATE INDEX i" }] }
      : /count\(\*\)/.test(b.sql) ? { results: [{ n: 120 }] } : { columns: ["none", "note", "id"], results: [{ id: 1, none: null, note: EVIL }], meta: { duration: 1.5, changes: 0 } }],
    "GET /hyperdrive/configs": [{ id: HD, name: "shop-db", origin: { user: "app", host: "db.example.com", port: 5432, database: "shop" }, mtls: { sslmode: "require" }, origin_connection_limit: 5, modified_on: "2026-12-01T00:00:00Z" }],
    "GET /workflows": [{ name: "orders", script_name: "shop", class_name: "Orders", instances: { complete: 2 }, modified_on: "2026-12-01T00:00:00Z" }],
    "GET /workflows/orders/instances": [{ id: "run-1", status: "running", created_on: "2026-12-01T00:00:00Z", ended_on: null }],
    "GET /workflows/orders/instances/run-1": { id: "run-1", status: "running", params: { a: EVIL }, output: null, executions: 1, queued: "2026-12-01T00:00:00Z", steps: [{ name: "charge", type: "do", state: "complete", attempts: 1, output: { ok: 1 } }] },
    "GET /analytics_engine/status": { by_node: [{ node: "au", enabled: true, datasets: ["hits"], retention_days: 90, used_bytes: 1, max_bytes: 2, counters: { written: 5 } }, { node: "jp", enabled: false }], nodes: [{ name: "us2", ok: false, error: "timeout" }] },
    ...over,
  };
  answers[`GET /hyperdrive/configs/${HD}`] = { ...answers["GET /hyperdrive/configs"][0], pool: { size: 2, in_use: 1, idle: 1 } };
  const api = async (method, path, body) => {
    if (method !== "GET") own.set(Date.now());
    const key = method + " " + path.split("?")[0], a = answers[key];
    calls.push({ method, path, body });
    if (method !== "GET" && a === undefined) return {};
    if (a === undefined) throw Object.assign(new Error("no such thing: " + key), { status: 404 });
    if (a instanceof Error) throw a;
    return typeof a === "function" ? a(body) : a;
  };
  const box = { listeners: {} };
  const document = { addEventListener: (k, f) => (box.listeners[k] = f), getElementById: () => null, querySelectorAll: () => [] };
  const location = { hash };
  const make = new Function("document", "location", "localStorage", "api", "openForm", "toast", "go", "render", "confirmBox", "me", "own", `
    const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    const C = { zones: [{ id: "z1", name: "example.com", type: "full" }, { id: "z2", name: "shop.example.com", type: "full" }] }, F = {}, IC = new Proxy({}, { get: () => "" }), VIEWS = {}, A = {}, LMISS = {}, LANG = "zh";
    const WUI = { d1Db: "", d1Sql: "", d1Res: null, aeSql: "SHOW TABLES", aeRes: null, aeNode: "", code: null };
    let S, IE = null, OWN_WRITE = 0; own.set = t => (OWN_WRITE = t); const isObj = v => !!v && typeof v === "object" && !Array.isArray(v), apiText = t => t, run = f => f(), byId = (l, id) => (C[l] || []).find(x => x.id === id) || {};
    const fleetGet = p => api("GET", p), fleetMiss = n => n.filter(x => !x.ok).map(x => "missed " + x.name).join(), del = (p, w) => api("DELETE", p);
    ${parts.join("\n")}
    return { own: () => OWN_WRITE, TPAGE, bindTarget, A, C, F, WUI, KVP, D1P, NAV, NAV_GROUPS, parseHash, envName, renamed, open: async h => { location.hash = h; S = parseHash(); return VIEWS[S.view](); } };`);
  const p = make(document, location, { getItem: () => null }, api, (title, fields, values, onSave) => forms.push({ title, fields, values, save: onSave }), t => said.push(t), h => went.push(h), () => {}, async () => true, { role, id: "u1" }, own);
  return { ...p, calls, forms, went, said, location, box };
}
const page = v => (v.crumb || "") + v.title + (v.sub || "") + (v.acts || "") + v.body;
// every tag that is opened is closed again, in order
function balanced(h, what) {
  const open = [], free = /^(input|br|hr|img|path|circle|rect|ellipse|meta)$/;
  for (const m of h.matchAll(/<(\/?)([a-z][a-z0-9]*)\b(?:"[^"]*"|'[^']*'|[^>"'])*>/gi)) {
    const t = m[2].toLowerCase();
    if (free.test(t)) continue;
    if (!m[1]) open.push(t); else assert.equal(open.pop(), t, `${what}: </${t}>`);
  }
  assert.deepEqual(open, [], what);
}
const PAGES = ["#/workers", "#/workers/~domains", "#/workers/~crons", "#/workers/~usage", ...["", "/overview", "/code", "/domains", "/bindings", "/vars", "/triggers", "/settings"].map(t => "#/workers/shop" + t),
  "#/kv", `#/kv/${NS}`, `#/kv/${NS}/settings`, "#/d1", `#/d1/${DB}`, `#/d1/${DB}/tables/${encodeURIComponent('odd"name')}`, `#/d1/${DB}/query`, `#/d1/${DB}/settings`,
  "#/workflows", "#/workflows/orders", "#/workflows/orders/settings", "#/workflows/orders/instances/run-1"];
const ADMIN = ["#/hyperdrive", `#/hyperdrive/${HD}`, "#/analytics-engine", "#/analytics-engine/query"];

test("every page of an administrator, an editor and a viewer opens, whole and escaped", async () => {
  for (const role of ["admin", "editor", "viewer"]) {
    for (const h of [...PAGES, ...(role === "admin" ? ADMIN : [])]) {
      const p = panel({ role }), out = page(await p.open(h));
      balanced(out, `${role} ${h}`);
      assert.ok(!out.includes("<img"), `${role} ${h}: a value got into the page as markup`);
      assert.ok(!/undefined|\[object Object\]|NaN/.test(out), `${role} ${h}: ${(out.match(/.{40}(undefined|\[object Object\]|NaN).{20}/s) || [])[0]}`);
      for (const m of out.matchAll(/data-act="(\w+)"/g)) assert.ok(typeof p.A[m[1]] === "function", `${h}: the button ${m[1]} does something`);
    }
  }
});

test("a viewer gets no button that changes anything, and nothing is asked that a viewer may not", async () => {
  for (const h of PAGES) {
    const p = panel({ role: "viewer" }), out = page(await p.open(h));
    const acts = [...out.matchAll(/data-act="(\w+)"/g)].map(m => m[1]).filter(a => !["kvMore", "kvBack"].includes(a));
    assert.deepEqual(acts, [], h);
    assert.ok(p.calls.every(c => c.method === "GET" && !/hyperdrive|analytics_engine/.test(c.path) && c.path !== "/workers/scripts/shop"), h + " " + JSON.stringify(p.calls));
  }
  // the page of an editor asks nothing of what only administrators have
  const p = panel({ role: "editor" });
  await p.open("#/workers/shop/bindings");
  assert.ok(!p.calls.some(c => /hyperdrive|analytics_engine/.test(c.path)));
});

test("the old addresses still lead to their pages, and parts of an address are read back", () => {
  const p = panel();
  for (const [h, view] of [["#/workers", "workers"], ["#/kv", "kv"], ["#/d1", "d1"], ["#/hyperdrive", "hyperdrive"]]) { p.location.hash = h; assert.deepEqual(p.parseHash(), { view, path: [] }); }
  p.location.hash = "#/d1/x/tables/a%2Fb%20c"; assert.deepEqual(p.parseHash().path, ["x", "tables", "a/b c"]);
  p.location.hash = "#/kv/%E0%A4%A"; assert.deepEqual(p.parseHash().path, ["%E0%A4%A"]);
  p.location.hash = "#/nothing"; assert.equal(p.parseHash().view, "overview");
  // each page of the menu once
  assert.equal(new Set(p.NAV.map(n => n[0])).size, p.NAV.length);
});

test("what is not there says so and leads back, whatever its name", async () => {
  for (const h of ["#/workers/nope", "#/kv/nope", "#/d1/nope", "#/hyperdrive/nope", "#/workflows/nope", "#/workflows/orders/instances/nope", `#/d1/${DB}/tables/nope`]) {
    const out = page(await panel().open(h));
    assert.match(out, /找不到/, h); assert.match(out, /href="#\//, h); balanced(out, h);
  }
  const out = page(await panel().open("#/workers/" + encodeURIComponent(EVIL)));
  assert.ok(!out.includes("<img"));
});

test("a Worker's bindings: every kind, with a link to what it points at, and what is gone marked", async () => {
  const out = page(await panel().open("#/workers/shop/bindings"));
  for (const s of [`href="#/kv/${NS}"`, `href="#/d1/${DB}"`, `href="#/hyperdrive/${HD}"`, 'href="#/workflows/orders"', "hits", "me@example.com", "env.MAIL"]) assert.ok(out.includes(s), s);
  assert.match(out, /f{32}<\/span> <span class="tag warn">已不存在/);
});

test("adding, renaming and removing a binding sends that kind alone, with the others kept", async () => {
  const p = panel(), sent = () => p.calls.filter(c => c.method === "PATCH").at(-1);
  await p.open("#/workers/shop/bindings");
  await p.A.wBind({ name: "shop" });
  await p.forms.at(-1).save({ type: "d1", env: "SECOND", d1: DB });
  assert.deepEqual(sent().body, { d1_bindings: { DB, SECOND: DB } });
  await p.A.wBind({ name: "shop", kind: "kv", b: "CACHE" });
  await p.forms.at(-1).save({ env: "STORE", kv: NS });
  assert.deepEqual(Object.entries(sent().body.kv_bindings), [["STORE", NS], ["OLD", "f".repeat(32)]]);
  await p.A.wBind({ name: "shop" });
  await assert.rejects(p.forms.at(-1).save({ type: "kv", env: "MAIL", kv: NS }), /已经用掉/);
  await assert.rejects(p.forms.at(-1).save({ type: "kv", env: "1x", kv: NS }), /不能以数字开头/);
  await assert.rejects(p.forms.at(-1).save({ type: "ae", env: "X", ae: " " }), /数据集/);
  await p.forms.at(-1).save({ type: "email", env: "OUT", to: "", to_list: ["a@example.com"], from_list: [] });
  assert.deepEqual(sent().body.send_email_bindings.OUT, { allowed_destination_addresses: ["a@example.com"], allowed_sender_addresses: [] });
  await p.A.wUnbind({ name: "shop", kind: "kv", b: "OLD" });
  assert.deepEqual(sent().body, { kv_bindings: { CACHE: NS } });
});

test("a secret is never written into the page, and an empty value keeps the one it has", async () => {
  const p = panel(), sent = () => p.calls.filter(c => c.method === "PATCH").at(-1).body;
  assert.ok(!page(await p.open("#/workers/shop/vars")).includes("not-shown"));
  assert.ok(!page(await p.open("#/workers/shop")).includes("not-shown"));
  await p.A.wVar({ name: "shop", b: "API_TOKEN" });
  assert.ok(!JSON.stringify(p.forms.at(-1).values).includes("not-shown"));
  await p.forms.at(-1).save({ env: "API_KEY", type: "secret", value: "" });
  assert.deepEqual(sent(), { vars: { SITE: "https://example.com", API_KEY: "not-shown" }, secret_vars: ["API_KEY"] });
  await p.A.wVar({ name: "shop", b: "SITE" });
  await p.forms.at(-1).save({ env: "SITE", type: "secret", value: "" });
  assert.deepEqual(sent(), { vars: { SITE: "", API_TOKEN: "not-shown" }, secret_vars: ["API_TOKEN", "SITE"] });
  await p.A.wVarDel({ name: "shop", b: "API_TOKEN" });
  assert.deepEqual(sent(), { vars: { SITE: "https://example.com" }, secret_vars: [] });
});

test("cron triggers one at a time: added, changed in place, removed, and run as the one pressed", async () => {
  const p = panel(), sent = () => p.calls.filter(c => c.method !== "GET").at(-1);
  await p.open("#/workers/shop/triggers");
  p.A.wCron({ name: "shop" }); await p.forms.at(-1).save({ cron: " 0  0 * * * " });
  assert.deepEqual(sent().body, { crons: ["*/5 * * * *", "0 1 * * *", "0 0 * * *"] });
  p.A.wCron({ name: "shop", b: "*/5 * * * *" }); await p.forms.at(-1).save({ cron: "*/10 * * * *" });
  assert.deepEqual(sent().body, { crons: ["*/10 * * * *", "0 1 * * *"] });
  p.A.wCron({ name: "shop", b: "*/5 * * * *" }); await p.forms.at(-1).save({ cron: "0 1 * * *" });
  assert.deepEqual(sent().body, { crons: ["0 1 * * *"] }, "changed into one that is there: once");
  await p.A.wCronDel({ name: "shop", b: "0 1 * * *" });
  assert.deepEqual(sent().body, { crons: ["*/5 * * * *"] });
  await p.A.cronRun({ name: "shop", cron: "0 1 * * *" });
  assert.deepEqual([sent().path, sent().body], ["/workers/scripts/shop/scheduled", { cron: "0 1 * * *" }]);
});

test("a route goes to the closest zone its host name is in, or the one chosen", async () => {
  const p = panel(), sent = () => p.calls.filter(c => c.method === "POST" || c.method === "PUT").at(-1);
  await p.open("#/workers/shop/domains");
  p.A.wRouteEdit({ name: "shop" });
  const save = p.forms.at(-1).save;
  for (const [pattern, zone] of [["example.com/*", "z1"], ["*.example.com/*", "z1"], ["a.shop.example.com/x", "z2"], ["shop.example.com/*", "z2"]]) {
    await save({ pattern, zone: "" });
    assert.deepEqual([sent().path, sent().body], [`/zones/${zone}/workers/routes`, { pattern, script: "shop" }]);
  }
  assert.throws(() => save({ pattern: "notexample.com/*", zone: "" }), /不在这里/);
  p.A.wRouteEdit({ name: "shop", zone: "z1", id: "r1", pattern: "example.com/api/*" });
  assert.equal(p.forms.at(-1).values.pattern, "example.com/api/*");
  await p.forms.at(-1).save({ pattern: "example.com/v2/*" });
  assert.deepEqual([sent().method, sent().path], ["PUT", "/zones/z1/workers/routes/r1"]);
});

test("code typed and not saved is kept while other pages are open, and a newer version is pointed out", async () => {
  const p = panel();
  let out = page(await p.open("#/workers/shop/code"));
  assert.match(out, /&lt;\/textarea&gt;/, "code stays inside its box");
  const CODE = 'export default { fetch() { return new Response("</textarea>") } }';
  p.box.listeners.input({ target: { id: "wCode", dataset: { name: "shop" }, defaultValue: CODE, value: "// mine" } });
  await p.open("#/kv");
  out = page(await p.open("#/workers/shop/code"));
  assert.ok(out.includes("// mine") && out.includes("还没保存的改动"));
  p.box.listeners.input({ target: { id: "wCode", dataset: { name: "shop" }, defaultValue: "// mine", value: "// mine too" } });
  assert.equal(p.WUI.code.orig, CODE, "compared with the version the edit began from");
  assert.ok(!page(await p.open("#/workers/shop/code")).includes("新版本"));
  p.WUI.code.orig = "// an older one";
  assert.match(page(await p.open("#/workers/shop/code")), /新版本/);
  p.WUI.code.who = "somebody else";
  assert.ok(!page(await p.open("#/workers/shop/code")).includes("// mine"), "another account does not see it");
});

test("a search or page of one object is not kept for the next", async () => {
  const p = panel({ over: { "GET /workers/scripts/plain/settings": { vars: { A: "1" } } } });
  await p.open("#/workers/shop/vars"); p.F.wVars = "site"; p.TPAGE.wVars = 2;
  let out = page(await p.open("#/workers/shop/vars"));
  assert.ok(p.F.wVars === "site" && out.includes('data-filter="wVars"'), "the search box stays while it holds a search");
  await p.open("#/workers/plain/vars");
  assert.ok(!p.F.wVars && !p.TPAGE.wVars);
  await p.open(`#/kv/${NS}`); p.F.kvKeys = "x"; p.TPAGE.kvKeys = 3; p.A.kvMore({ cursor: "b" }); await p.open(`#/kv/${NS}`);
  assert.ok(!p.F.kvKeys && !p.TPAGE.kvKeys, "another batch from its first page");
});

test("what could not be read is not said to be deleted", async () => {
  const down = Object.assign(new Error("HTTP 503"), { status: 503 });
  for (const [h, path] of [["#/workers/shop", "GET /workers/scripts/shop/settings"], ["#/workflows/orders/instances/run-1", "GET /workflows/orders/instances/run-1"], [`#/kv/${NS}/settings`, "GET /workers/scripts"]])
    await assert.rejects(panel({ over: { [path]: down } }).open(h), /503/, h);
  const out = page(await panel({ over: { "GET /kv/namespaces": down } }).open("#/workers/shop/bindings"));
  assert.ok(out.includes(NS) && !out.includes("已不存在"));
});

test("a binding to something deleted: kept as the choice, and out of the way of a user's other changes", async () => {
  const OLD = "f".repeat(32), sent = p => p.calls.filter(c => c.method === "PATCH").at(-1).body;
  let p = panel();
  await p.A.wBind({ name: "shop", kind: "kv", b: "OLD" });
  assert.deepEqual(p.forms.at(-1).fields.find(f => f.k === "kv").options[0], [OLD, OLD + "（已不存在）"]);
  p = panel({ role: "editor" });
  await p.A.wUnbind({ name: "shop", kind: "kv", b: "CACHE" });
  assert.deepEqual(sent(p), { kv_bindings: {} }); assert.match(p.said.join(), /OLD/);
  p = panel({ role: "editor", over: { "GET /kv/namespaces": new Error("HTTP 503") } });
  await p.A.wUnbind({ name: "shop", kind: "kv", b: "CACHE" });
  assert.deepEqual(sent(p), { kv_bindings: { OLD } }, "nothing is dropped when the list could not be read");
});

test("KV keys are walked a batch at a time, from the start again for another prefix or namespace", async () => {
  const p = panel(), last = () => p.calls.filter(c => /\/keys\?/.test(c.path)).at(-1).path;
  let out = page(await p.open(`#/kv/${NS}`));
  assert.ok(out.includes('data-act="kvMore" data-cursor="b"') && !last().includes("cursor"));
  p.A.kvMore({ cursor: "b" }); await p.open(`#/kv/${NS}`);
  assert.match(last(), /cursor=b/);
  p.F.kvPrefix = "user:"; await p.open(`#/kv/${NS}`);
  assert.match(last(), /prefix=user%3A$/);
});

test("a table of D1: its name quoted, its pages counted, a NULL told from an empty text", async () => {
  const p = panel(), h = `#/d1/${DB}/tables/${encodeURIComponent('odd"name')}`;
  let out = page(await p.open(h));
  assert.ok(p.calls.some(c => c.body && c.body.sql === 'SELECT * FROM "odd""name" LIMIT 50 OFFSET 0'));
  assert.match(out, /第 1 \/ 3 页/); assert.match(out, /NULL/); assert.match(out, /CREATE INDEX/);
  assert.ok(out.indexOf(">none<") > 0 && out.indexOf(">none<") < out.indexOf(">note<") && out.indexOf(">note<") < out.indexOf(">id<"), "columns in the order of the table");
  assert.equal(p.own(), 0, "looking at a table is no change of this page's own");
  p.A.d1Page({ p: "3" }); await p.open(h);
  assert.ok(p.calls.some(c => c.body && /OFFSET 100$/.test(c.body.sql)));
});

test("a new primary is a full node; deleting something that has a page goes back to its list", async () => {
  const p = panel();
  await p.open(`#/kv/${NS}/settings`);
  p.A.kvPrimary({ id: NS, node: "au" });
  assert.deepEqual(p.forms.at(-1).fields[0].options, ["au", "sgp"]);
  await p.A.kvNsDel({ id: NS, title: "x" }); await p.A.d1Del({ id: DB, name: "x" }); await p.A.workerDel({ name: "shop" }); await p.A.wfDel({ name: "orders" }); await p.A.hdDel({ id: HD });
  assert.deepEqual(p.went, ["#/kv", "#/d1", "#/workers", "#/workflows", "#/hyperdrive"]);
});

test("limits: only what was changed is sent, and an emptied field changes nothing", async () => {
  const p = panel();
  await p.open("#/workers/~usage");
  p.A.wLimits();
  await p.forms.at(-1).save({ cpu_ms: 20000, scripts: 250, crons: null, warm_isolates: "1", multiplier: 1 });
  assert.deepEqual(p.calls.at(-1).body, { cpu_ms: 20000 });
});
