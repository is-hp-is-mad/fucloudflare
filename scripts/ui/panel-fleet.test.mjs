// What the panel shows of the views every node keeps for itself (src/fleetview.rs), and when it asks the nodes for
// them. The parts of src/panel.html between "// <fleet-views>", "// <dns-stats>" and "// <origin-health>" and their
// closing marks run here as they are: node --test scripts/ui/panel-fleet.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
const part = name => {
  const block = html.slice(html.indexOf(`// <${name}>`), html.indexOf(`// </${name}>`));
  assert.ok(block.length > 200, `the ${name} block is in panel.html`);
  return block;
};
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const isObj = v => v !== null && typeof v === "object" && !Array.isArray(v);
const LMISS = { timeout: "超时", offline: "离线" };

// the helpers, with the page around them made up: the calls asked for, whether a quiet refresh is under way, the places on the page
function helpers() {
  const env = { calls: [], refreshing: false, places: new Map(), now: 1_000_000 };
  const api = async (method, path) => { env.calls.push(`${method} ${path}`); return { path, n: env.calls.length }; };
  const document = { querySelector: q => env.places.get(q) || null };
  const DateStub = { now: () => env.now };
  const made = new Function("api", "esc", "isObj", "LMISS", "document", "Date", "env", "setTimeout",
    `let refreshing = false; Object.defineProperty(env, "set", { value: v => { refreshing = v; } });
     ${part("fleet-views").replace(/^const LMISS = .*$/m, "")}; return { fleetGet, fleetMiss, later };`)(api, esc, isObj, LMISS, document, DateStub, env, (f, ms) => setTimeout(f, Math.min(ms || 0, 5)));
  return { env, ...made };
}

test("a page asks the nodes when it is opened, and a quiet refresh within a minute shows the last answer again", async () => {
  const { env, fleetGet } = helpers();
  const path = "/zones/z1/dns_analytics?fleet=1";
  assert.equal((await fleetGet(path)).n, 1);
  assert.equal((await fleetGet(path)).n, 2, "opened again by hand: asked again");
  env.set(true);
  env.now += 30_000;
  assert.equal((await fleetGet(path)).n, 2, "a quiet refresh: the answer it has");
  assert.equal((await fleetGet("/zones/z2/dns_analytics?fleet=1")).n, 3, "another zone is another question");
  env.now += 61_000;
  assert.equal((await fleetGet(path)).n, 4, "after a minute even a quiet refresh asks again");
  assert.equal(env.calls.length, 4);
});

test("the nodes that did not answer are named with why, and nothing is said when all did", () => {
  const { fleetMiss } = helpers();
  assert.equal(fleetMiss([{ name: "au", ok: true }, { name: "sgp", ok: true }]), "");
  assert.equal(fleetMiss(undefined), "");
  const said = fleetMiss([{ name: "au", ok: true }, { name: "eu", ok: false, error: "timeout" }, { name: "<jp>", ok: false, error: "new_reason" }]);
  assert.match(said, /这次没拿到/);
  assert.match(said, /eu（超时）、&lt;jp&gt;（new_reason）/);
});

test("a part asked of every node is put in its own place when the answer comes, even if the page is drawn later", async () => {
  const { env, later } = helpers();
  let answer;
  const first = later("dnsStats-z1", () => new Promise(done => { answer = done; }));
  const token = first.match(/data-later="(\d+)"/)[1];
  assert.match(first, /正在向各节点拉取/);
  answer("<b>12</b>");
  // the page reaches the screen a moment after the answer came
  await new Promise(r => setTimeout(r, 20));
  const place = { innerHTML: "" };
  env.places.set(`[data-later="${token}"]`, place);
  await new Promise(r => setTimeout(r, 30));
  assert.equal(place.innerHTML, "<b>12</b>");
  // drawn again: its new place shows the last answer at once, and takes the new one; the old place is left alone
  const second = later("dnsStats-z1", async () => "<b>13</b>");
  assert.match(second, /<b>12<\/b>/);
  const token2 = second.match(/data-later="(\d+)"/)[1];
  assert.notEqual(token2, token);
  const place2 = { innerHTML: "" };
  env.places.set(`[data-later="${token2}"]`, place2);
  await new Promise(r => setTimeout(r, 30));
  assert.deepEqual([place.innerHTML, place2.innerHTML], ["<b>12</b>", "<b>13</b>"]);
  // a failure says so in its place, and its own waiting text is shown meanwhile
  const failing = later("x", async () => { throw new Error("no <route>"); }, "<i>wait</i>");
  assert.match(failing, /<i>wait<\/i>/);
  const place3 = { innerHTML: "" };
  env.places.set(`[data-later="${failing.match(/data-later="(\d+)"/)[1]}"]`, place3);
  await new Promise(r => setTimeout(r, 30));
  assert.match(place3.innerHTML, /读不到各节点的数据.*no &lt;route&gt;/);
});

// the cards, with the page's own drawing helpers made simple
const card = (title, acts, body) => `<card title="${title}">${body}</card>`;
const table = (cols, rows, actions, empty) => (rows.length ? rows.map(r => `<row>${cols.map(c => `<cell>${c.fmt(r)}</cell>`).join("")}</row>`).join("") : `<empty>${empty}</empty>`);
const num = n => String(n);
const when = s => `at ${s}`;
const fleetMiss = nodes => ((nodes || []).some(n => n.ok === false) ? "<miss>" : "");

test("the DNS card shows the sum of the nodes, each node's share, and which did not answer", () => {
  const { dnsStatsHtml } = new Function("card", "table", "num", "when", "esc", "isObj", "fleetMiss", `${part("dns-stats")}; return { dnsStatsHtml };`)(card, table, num, when, esc, isObj, fleetMiss);
  const out = dnsStatsHtml({
    total: 12, by_type: { A: 9, AAAA: 3 }, by_rcode: { NOERROR: 10, NXDOMAIN: 2 },
    by_node: [{ node: "au", total: 5, since: "2026-01-01T00:00:00Z" }, { node: "sgp", total: 7, since: null }],
    nodes: [{ name: "au", ok: true }, { name: "sgp", ok: true }, { name: "eu", ok: false, error: "timeout" }],
  });
  assert.match(out, /查询统计 <span class="cnt">12<\/span>/);
  assert.match(out, /所有节点自启动以来/);
  assert.match(out, /<miss>/);
  assert.match(out, /各节点：.*au 5.*sgp 7/s);
  assert.match(out, /<cell><span class="tag blue">A<\/span><\/cell><cell>9<\/cell><cell>75\.0%<\/cell>/);
  assert.match(dnsStatsHtml({ total: 0, by_type: {}, by_rcode: {}, by_node: [], nodes: [{ name: "au", ok: true }] }), /还没有查询/);
  assert.match(dnsStatsHtml({ error: "no <way>" }), /读不到查询统计.*no &lt;way&gt;/);
});

test("the origin card says from which nodes an origin is down, and shows each node's own result", () => {
  const { originHealthHtml } = new Function("card", "table", "num", "when", "esc", "isObj", "fleetMiss", `${part("origin-health")}; return { originHealthHtml };`)(card, table, num, when, esc, isObj, fleetMiss);
  const z = { settings: { origin_check_path: "/health" } };
  const check = (node, healthy, failures, detail) => ({ node, healthy, failures, checked_at: "2026-01-01T00:00:00Z", detail });
  const out = originHealthHtml(z, {
    origins: [
      { name: "www.example.com", address: "192.0.2.1", healthy: false, down_on: ["sgp"], checks: [check("au", true, 0, "HTTP 200"), check("sgp", false, 4, "timed out")] },
      { name: "api.example.com", address: "192.0.2.2", healthy: true, down_on: [], checks: [check("au", true, 0, "HTTP 200"), check("sgp", true, 1, "HTTP 502")] },
      { name: "new.example.com", address: "192.0.2.3", healthy: true, down_on: [], checks: [{ node: "au", healthy: true, failures: 0, checked_at: "", detail: "" }] },
    ],
    nodes: [{ name: "au", ok: true }, { name: "sgp", ok: true }],
  });
  const rows = out.split("<row>").slice(1);
  assert.equal(rows.length, 3);
  assert.match(rows[0], /部分节点不可用.*sgp 连续失败/s);
  assert.match(rows[0], /<span class="tag ok" title="HTTP 200">au · HTTP 200<\/span><span class="tag bad" title="timed out">sgp · 超时<\/span>/);
  assert.match(rows[1], /有失败.*<span class="tag">sgp<\/span> <span>失败 1 次<\/span>/s);
  assert.match(rows[2], /等待检查/);
  assert.doesNotMatch(out, /<miss>/);
  // down from every node that checked it
  assert.match(originHealthHtml(z, { origins: [{ name: "a", address: "b", healthy: false, down_on: ["au"], checks: [check("au", false, 2, "HTTP 500")] }], nodes: [] }), /<span class="st bad">不可用<\/span>/);
  // nothing yet, and why
  assert.match(originHealthHtml(z, { origins: [], nodes: [{ name: "eu", ok: false, error: "offline" }] }), /<miss>.*还没有检查结果/s);
  assert.match(originHealthHtml({ settings: {} }, { origins: [], nodes: [] }), /没有开启健康检查/);
  assert.match(originHealthHtml(z, { error: "boom" }), /读不到检查结果/);
});
