// The caching parts of the panel: a cache rule's form and back, why a request was not cached, the cache analysis and
// what a prefetch did. The marked parts of src/panel.html run here as they are:
//   node --test scripts/ui/panel-cache.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
const part = name => {
  const block = html.slice(html.indexOf(`// <${name}>`), html.indexOf(`// </${name}>`));
  assert.ok(block.length > 200, `the ${name} block is in panel.html`);
  return block;
};
// the entry of RULES for cache rules, as it stands there
const entry = html.slice(html.indexOf('\n  cache: { wide: true, path: "cache_rules"') + "\n  cache: ".length, html.indexOf('\n  cert: { path: "custom_certificates"')).replace(/,\s*$/, "");
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const isObj = v => v !== null && typeof v === "object" && !Array.isArray(v);
const table = (cols, rows, _acts, empty) => (rows.length ? rows.map(r => cols.map(c => c.fmt(r)).join("|")).join("\n") : empty);
const card = (title, _acts, body) => `# ${title}\n${body}`;
const fleetMiss = nodes => (nodes || []).filter(n => n.ok === false).map(n => `missing ${n.name}: ${n.error}`).join();
const p = new Function("esc", "isObj", "table", "card", "fleetMiss", "num", "bytes", "when", "later", "fleetGet",
  `${part("cache-rules")} ${part("cache-why")} ${part("cache-analysis")}
   const DESC = { k: "description" }, EXPR = { k: "expression" }, COMMON = [{ k: "priority" }, { k: "enabled" }];
   return { statusLines, statusTtls, CACHE_WHY, cacheWhy, cacheAnalysisHtml, prefetchHtml, rule: ${entry} };`)(
  esc, isObj, table, card, fleetMiss, String, n => n + " B", String, null, null);

test("times by status are written as lines and read back", () => {
  const list = [{ status_code: 404, value: 60 }, { status_code_range: { from: 500, to: 504 }, value: 5 }, { status_code: 410, value: -1 }];
  assert.equal(p.statusLines(list), "404 60\n500-504 5\n410 -1");
  assert.deepEqual(p.statusTtls(p.statusLines(list)), list);
  assert.equal(p.statusLines([{ status_code_range: { from: 300 }, value: 0 }]), "300-599 0", "an open end is shown as what it is");
  assert.deepEqual(p.statusTtls(" 404: 60 \n\n"), [{ status_code: 404, value: 60 }]);
  assert.deepEqual(p.statusTtls(""), []);
  for (const bad of ["404", "4o4 60", "404 1h", "40 60"]) assert.throws(() => p.statusTtls(bad), /看不懂/, bad);
});

test("a cache rule goes through its form unchanged", () => {
  const through = r => {
    const shown = p.rule.load(r), sent = {};
    for (const f of p.rule.fields) if (f.type !== "head") sent[f.k] = shown[f.k] ?? null;
    return p.rule.save(sent);
  };
  const fixed = through({ expression: "x", cache: true, edge_ttl: 60, status_code_ttl: [{ status_code: 404, value: 5 }], browser_ttl: 0, stale_if_error: 100 });
  assert.deepEqual([fixed.edge_ttl, fixed.bypass_by_default, fixed.status_code_ttl, fixed.browser_ttl, fixed.stale_if_error, fixed.stale_while_revalidate], [60, false, [{ status_code: 404, value: 5 }], 0, 100, null]);
  assert.ok(!("ttl_mode" in fixed) && !("status_lines" in fixed), "the form's own fields are not sent");
  const stated = through({ expression: "x", cache: true, bypass_by_default: true });
  assert.deepEqual([stated.edge_ttl, stated.bypass_by_default, stated.status_code_ttl], [null, true, []]);
  assert.equal(through({ expression: "x", cache: true }).bypass_by_default, false);
  // taking cookies off is asked for, never assumed
  assert.ok(!through({ expression: "x", cache: true }).strip_set_cookie);
  assert.equal(through({ expression: "x", cache: true, strip_set_cookie: true }).strip_set_cookie, true);
  // a time left over from another choice is not sent, and the choice needs one
  assert.equal(p.rule.save({ ttl_mode: "", edge_ttl: 60, status_lines: "" }).edge_ttl, null);
  assert.throws(() => p.rule.save({ ttl_mode: "fixed", edge_ttl: null, status_lines: "" }), /边缘 TTL/);
});

test("a rule that caches pages for everybody is asked about once more", () => {
  assert.match(p.rule.warn({ cache: true, expression: "" }), /登录后才看得到/);
  assert.equal(p.rule.warn({ cache: false, expression: "" }), "");
  assert.equal(p.rule.warn({ cache: true, expression: 'http.request.uri.path.extension eq "pdf"' }), "");
  assert.equal(p.rule.warn({ cache: true, expression: 'not http.cookie contains "session"' }), "");
});

test("every reason the server gives has its words", () => {
  const docs = readFileSync(new URL("../../docs/api.md", import.meta.url), "utf8");
  const rows = docs.slice(docs.indexOf("| `cache_reason` | Why |")).split("\n\n")[0].split("\n").slice(2);
  const codes = rows.flatMap(r => [...r.split("|")[1].matchAll(/`([a-z_]+)`/g)].map(m => m[1])).concat("miss");
  assert.ok(codes.length > 20);
  assert.deepEqual(codes.filter(c => !p.CACHE_WHY[c]), []);
  assert.deepEqual(Object.keys(p.CACHE_WHY).filter(c => !codes.includes(c)), [], "and none it does not give");
  assert.equal(p.cacheWhy("a_new_one"), "a_new_one");
});

test("the analysis shows the reasons, most common first, and the addresses", () => {
  const r = { since: "2026-01-01", requests: 200, hits: 50, by_reason: { private: 20, not_static: 130 }, more: false, nodes: [{ name: "eu", ok: false, error: "timeout" }],
    paths: [{ host: "a.test", path: "/<x>", reason: "not_static", count: 130, bytes: 9, avg_ms: 40, method: "POST" }] };
  const said = p.cacheAnalysisHtml({}, r);
  assert.match(said, /共 200 个请求，50 个由缓存直接给出（25\.0%）/);
  assert.ok(said.indexOf("不是静态文件") < said.indexOf("源站说只给本人"));
  assert.match(said, /missing eu: timeout/);
  assert.match(said, /POST a\.test\/&lt;x&gt;/);
  assert.match(p.cacheAnalysisHtml({}, { requests: 0, hits: 0, by_reason: {}, paths: [] }), /最近没有请求/);
  assert.match(p.cacheAnalysisHtml({}, { error: "<b>" }), /读不到缓存分析.*&lt;b&gt;/);
});

test("a prefetch says once what went the same on every node", () => {
  const said = p.prefetchHtml({ nodes: [{ name: "us", ok: false, error: "busy" }], files: [
    { url: "https://a.test/a.js", nodes: [{ node: "au", result: "stored", status: 200, bytes: 7 }, { node: "eu", result: "stored", status: 200, bytes: 7 }] },
    { url: "https://a.test/b", nodes: [{ node: "au", result: "not_cached", reason: "private", status: 200 }, { node: "eu", result: "failed", reason: "error", status: 502 }] },
    { url: "https://a.test/c", nodes: [] }] });
  const [a, b, c] = said.slice(said.indexOf("<span class=\"mono\">")).split("\n");
  assert.match(a, /已存好.*2 个节点/);
  assert.match(b, /没能缓存.*源站说只给本人.*au.*没取到.*出错，HTTP 502.*eu/);
  assert.match(c, /没有节点回答/);
  assert.match(said, /missing us: 正忙/);
});
