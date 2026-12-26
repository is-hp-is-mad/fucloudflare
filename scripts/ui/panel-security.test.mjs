// The security events in src/panel.html: why a request was held up, read in Chinese from the words src/edge/waf.rs,
// src/edge/botfight.rs and src/edge/botscore.rs write.
//   node --test scripts/ui/panel-security.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
const block = html.slice(html.indexOf("const SEC_MODES ="), html.indexOf("const WAF_PARTS = ["));
const words = lang => new Function("LANG", `${block}; return secWhy;`)(lang);

test("the reasons read in Chinese", () => {
  const zh = words("zh");
  assert.equal(
    zh("Bot fight mode medium: bot score 1 (no User-Agent -30, no Accept-Language -15, no Accept -10, an old or bare TLS handshake -10, HTTP/1.1 over TLS -5, no Accept-Encoding -5)"),
    "中等：机器人分 1 (没有 User-Agent -30，没有 Accept-Language -15，没有 Accept -10，老旧或过于简单的 TLS 握手 -10，HTTPS 上用 HTTP/1.1 -5，没有 Accept-Encoding -5)");
  assert.equal(zh("Security level medium: threat score 60 (attacker, datacenter)"), "中等：IP 威胁分 60（近期攻击、机房）");
  assert.equal(zh("Security level high: threat score 30"), "严格：IP 威胁分 30");
  assert.equal(zh("登录防护"), "登录防护", "a rule's own description stays");
  assert.equal(words("en")("Security level high: threat score 30"), "Security level high: threat score 30");
});

// every sentence the edge can write has its Chinese
test("nothing the edge says stays English", () => {
  const zh = words("zh"), rust = readFileSync(new URL("../../src/edge/botfight.rs", import.meta.url), "utf8");
  const explain = rust.slice(rust.indexOf("pub fn explain("), rust.indexOf("/// Chrome 90 and later sends"));
  const said = [...explain.matchAll(/=> "([^"]+)"\.into\(\)/g)].map(m => m[1]);
  assert.equal(said.length, 5);
  for (const s of said) assert.match(zh("Bot fight mode low: " + s), /^宽松：[^]*[一-鿿]/, s), assert.doesNotMatch(zh("Bot fight mode low: " + s), /\b(the|but|is|says)\b/, s);
});

test("the scraping limit says in Chinese who read how much, and why the limit is what it is", () => {
  const zh = words("zh");
  assert.equal(zh("Page scraping (program): 9 new pages and 12 on other nodes in 5 minutes, limit 8 (base 30, site at 2.0 times its usual peak, attacked lately, held back 1 times in a day): held back for 300 s"),
    "程序抓取页面：9 个新页面，其他节点上还有 12 个（5 分钟内），上限 8（基准 30，站点是平时高峰的 2.0 倍，最近攻击过，一天内已被限制 1 次），停 300 秒");
  assert.equal(zh("Page scraping (browser): held back for 42 s more, 17 requests stopped"), "浏览器抓取页面：还要停 42 秒，又拦下 17 个请求");
  // every piece src/edge/scrapelimit.rs puts together is in the first text above
  const rust = readFileSync(new URL("../../src/edge/scrapelimit.rs", import.meta.url), "utf8");
  const said = rust.slice(rust.indexOf("fn explain("), rust.indexOf("impl Waf {"));
  assert.equal([...said.matchAll(/push_str\(/g)].length, 6, "a new piece needs its Chinese in SEC_SCRAPED");
});

test("the nodes' limits: a table, and each held client once", () => {
  const part = html.slice(html.indexOf("const SCRAPE_CLASS ="), html.indexOf("// </scrape-limit>"));
  const esc = s => String(s).replace(/[&<>"]/g, c => `&#${c.charCodeAt(0)};`);
  const show = new Function("esc", "num", "card", "isObj", "fleetMiss", "table", `${part}; return scrapeLimitHtml;`)(esc, String, (t, a, b) => t + b,
    v => !!v && typeof v === "object" && !Array.isArray(v), () => "", (cols, rows) => rows.map(r => cols.map(c => c.fmt(r)).join("|")).join("\n"));
  const node = (name, more) => ({ node: name, limits: { program: 30, browser: 90, address: 360 }, pages: 3, usual_pages: 100, pressure: 1, learned: false, held: [], ...more });
  const out = show({ by_node: [node("au", { held: [{ class: "program", address: "203.0.113.9", seconds: 61 }] }),
    node("<b>", { learned: true, visitor_pages: 6, pressure: 2.5, held: [{ class: "program", address: "203.0.113.9", seconds: 200 }] })] });
  assert.match(out, /au\|30\|90\|360\|3\|100\|<div>访客还少/);
  assert.match(out, /多数访客读 6 页以内[^]*2\.5 倍/);
  assert.equal(out.split("203.0.113.9").length, 2);
  assert.match(out, /程序\|4 分钟/);
  assert.ok(!out.includes("<b>|"), "names are escaped");
  assert.match(show({ by_node: [node("au")] }), /现在没有谁被限制/);
  assert.match(show({ by_node: [node("au", { usual_pages: null })] }), /\|3\|还不清楚\|/);
  assert.match(show({ error: "x<y" }), /x&#60;y/);
});

test("the pentest guard: each host name says what it goes by, as src/edge/pentestguard.rs decides it", () => {
  const part = html.slice(html.indexOf("// <pentest-guard>"), html.indexOf("// </pentest-guard>"));
  const esc = s => String(s).replace(/[&<>"]/g, c => `&#${c.charCodeAt(0)};`);
  const lib = new Function("esc", "isObj", "roAttr", "table", `${part}; return { guardHosts, guardOn, guardTable };`)(esc,
    v => !!v && typeof v === "object" && !Array.isArray(v), () => "", (cols, rows) => rows.map(r => cols.map(c => c.fmt(r)).join("|")).join("\n"));
  const z = { settings: { pentest_guard: "on", pentest_guard_hosts: { "app.a.test": "off", "*.app.a.test": "on", "old.a.test": "off" } } };
  const records = [{ name: "A.test", proxied: true }, { name: "app.a.test", proxied: true }, { name: "app.a.test", proxied: true }, { name: "mx.a.test", proxied: false }, null];
  // one line a name; the single names and patterns that have a choice of their own are there without a record too
  assert.deepEqual(lib.guardHosts(z, records), ["*.app.a.test", "a.test", "app.a.test", "old.a.test"]);
  assert.deepEqual(["a.test", "app.a.test", "x.app.a.test", "y.x.app.a.test", "old.a.test"].map(h => lib.guardOn(z, h)), [true, false, true, true, false]);
  z.settings.pentest_guard = "off";
  assert.equal(lib.guardOn(z, "a.test"), false);
  // a zone of an older build has none of the settings
  assert.equal(lib.guardOn({ settings: {} }, "a.test"), true);
  const out = lib.guardTable(z, [{ name: "<b>.a.test", proxied: true }]);
  assert.ok(!out.includes("<b>.a.test") && /data-guard="app\.a\.test"[^\n]*value="off" selected/.test(out), out);
});
