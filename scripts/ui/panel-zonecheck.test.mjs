// What a zone's page says while its domain is not seen handed to the platform (src/zonecheck), and the look asked for
// by hand. The part of src/panel.html between "// <zone-check>" and "// </zone-check>" runs here as it is:
//   node --test scripts/ui/panel-zonecheck.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
const block = html.slice(html.indexOf("// <zone-check>"), html.indexOf("// </zone-check>"));
assert.ok(block.length > 1000, "the zone-check block is in panel.html");
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// the block with the page around it made up: who is signed in, the calls it makes, what it says
function panel(role = "admin") {
  const env = { calls: [], toasts: [], renders: 0, answer: null, el: { innerHTML: "" }, timers: [] };
  const api = async (...a) => { env.calls.push(a); if (env.answer instanceof Error) throw env.answer; return env.answer; };
  const made = new Function("me", "esc", "api", "toast", "render", "document", "btn", "card", "cp", "idv", "when", "zh", "setTimeout",
    `${block}; return { zoneWaits, stateTag, zoneCheckCard, zoneCheckNow, zoneCheckTop, ZCHK };`)(
    { role }, esc, api, (m, bad) => env.toasts.push(m), () => { env.renders++; }, { querySelector: () => env.el },
    (act, text, d, cls, extra = "") => `<button data-act="${act}" ${extra}>${text}</button>`, (t, a, b) => `<h3>${t}</h3>${a}${b}`,
    v => `<copy>${esc(v)}</copy>`, v => `<b>${esc(v)}</b>`, s => s, tab => `#/zone/z/${tab}`, f => env.timers.push(f));
  return { env, ...made };
}
const NS = ["ns1.fleet.net", "ns2.fleet.net", "ns3.fleet.net"];
const zone = (activation, more = {}) => ({ id: "z", name: "a.com", type: "full", status: "pending", ...more,
  activation: activation && { served: false, name_servers: NS, needed: 2, found: null, found_ours: [], ...activation } });

test("a zone that never had to wait shows nothing, and its state as before", () => {
  const { zoneCheckTop, stateTag, env } = panel();
  const z = zone(null, { status: "active" });
  assert.equal(zoneCheckTop(z, "overview") + zoneCheckTop(z, "dns"), "");
  assert.match(stateTag(z), /运行中/);
  assert.match(stateTag({ ...z, paused: true }), /已暂停/);
  // an older node's answer has no activation at all
  assert.equal(zoneCheckTop({ id: "z", type: "full", status: "active" }, "overview"), "");
  assert.equal(env.timers.length, 0);
});

test("a waiting zone says which name servers to set, that two are enough, and what is found now", () => {
  const { zoneCheckCard, stateTag } = panel();
  const z = zone({ found: ["ns1.fleet.net", "x<y>.net"], found_ours: ["ns1.fleet.net"] });
  const said = zoneCheckCard(z);
  for (const n of NS) assert.ok(said.includes(`<copy>${n}</copy>`));
  assert.match(said, /至少填其中 2 个就行/);
  assert.match(said, /已经有 1 个是本平台的，还要再加 1 个/);
  assert.ok(said.includes("x&lt;y&gt;.net") && !said.includes("<y>"), "names come from outside: escaped");
  assert.match(said, /data-act="zoneCheck"[^>]*>立即检查/);
  assert.match(said, /data-act="zoneCheckSkip"/);
  assert.match(stateTag(z), /等待验证/);
  assert.match(zoneCheckCard(zone({ name_servers: NS.slice(0, 2) })), /2 个都要填/);
});

test("who may do what: a viewer sees no buttons, only an administrator may skip", () => {
  assert.ok(!panel("viewer").zoneCheckCard(zone({})).includes("data-act"));
  const said = panel("editor").zoneCheckCard(zone({}));
  assert.ok(said.includes('data-act="zoneCheck"') && !said.includes("zoneCheckSkip"));
});

test("a domain that led here before is asked for the exact pair, a CNAME zone for its TXT record", () => {
  const { zoneCheckCard } = panel("editor");
  const said = zoneCheckCard(zone({ hold: "proof", exact_name_servers: ["ns1.fleet.net", "ns3.fleet.net"], found: ["ns1.fleet.net", "ns2.fleet.net"], found_ours: ["ns1.fleet.net", "ns2.fleet.net"] }));
  assert.match(said, /正好下面这 2 个/);
  assert.ok(said.includes("<copy>ns3.fleet.net</copy>") && !said.includes("<copy>ns2.fleet.net</copy>") && !said.includes("至少填"));
  assert.match(zoneCheckCard(zone({ hold: "admin" })), /需要管理员确认/);
  const plain = zoneCheckCard(zone({ exact_name_servers: ["ns1.fleet.net", "ns3.fleet.net"], found: ["ns1.fleet.net", "ns2.fleet.net"], found_ours: ["ns1.fleet.net"], yields_on: "2027-01-02T00:00:00Z" }));
  assert.match(plain, /请改成正好这 2 个/);
  assert.ok(!plain.includes("<copy>ns2.fleet.net</copy>") && !plain.includes("至少填") && !plain.includes("还差") && !plain.includes("就已经指向"));
  assert.match(plain, /2027-01-02T00:00:00Z 以后还没通过验证的话/);
  const cname = zoneCheckCard(zone({ name_servers: null, needed: null, txt_record: { name: "_fucf-verify.a.com", content: "fucf-verify=1" } }, { type: "partial" }));
  assert.ok(cname.includes("<b>_fucf-verify.a.com</b>") && cname.includes("<b>fucf-verify=1</b>"));
});

test("a zone whose domain left: an administrator's is said to be served still, a user's to have stopped", () => {
  const { zoneCheckCard, zoneWaits, stateTag } = panel();
  const served = zone({ served: true, away_since: "2026-12-20T00:00:00Z", found: ["ns.other.net"] }, { status: "active" });
  assert.equal(zoneWaits(served), false);
  assert.match(zoneCheckCard(served), /仍然照常服务/);
  assert.match(zoneCheckCard(served), /data-act="zoneCheckSkip"[^>]*>不再检查/);
  assert.match(zoneCheckCard(zone({ ...served.activation, stops_on: "2026-12-27T00:00:00Z" }, { status: "active" })), /2026-12-27T00:00:00Z 起这里会停止服务/);
  assert.match(stateTag(served), /NS 已改走/);
  const stopped = zone({ served: false, away_since: "2026-12-20T00:00:00Z", found: ["ns.other.net"] }, { status: "moved" });
  assert.equal(zoneWaits(stopped), true);
  assert.match(zoneCheckCard(stopped), /停止了服务/);
});

test("opening the page looks once by itself; a look that finds it verified says so and draws the page again", async () => {
  const { env, zoneCheckTop, zoneCheckNow, ZCHK } = panel();
  const z = zone({});
  assert.match(zoneCheckTop(z, "overview"), /data-zchk="z"/);
  assert.equal(env.timers.length, 1);
  env.answer = { status: "pending", activation: { ...z.activation, found: ["ns.other.net"] }, check: { name_servers: ["ns.other.net"], error: null, checked_on: "T" } };
  await env.timers[0]();
  assert.deepEqual(env.calls[0], ["PUT", "/zones/z/activation_check", {}]);
  assert.deepEqual([env.toasts.length, env.renders], [0, 0], "by itself: says nothing");
  assert.match(env.el.innerHTML, /ns\.other\.net/);
  zoneCheckTop(z, "overview");
  assert.equal(env.timers.length, 1, "not again within minutes");
  assert.match(zoneCheckTop(z, "dns"), /还没通过验证/);
  await zoneCheckNow(z);
  assert.match(env.toasts[0], /还没有改好/);
  env.answer = { status: "active", activation: { ...z.activation, served: true }, check: { error: null } };
  await zoneCheckNow(z);
  assert.match(env.toasts[1], /验证通过/);
  assert.equal(env.renders, 1);
  assert.ok(!ZCHK.z.busy);
});

test("a look that fails changes nothing and can be asked for again", async () => {
  const { env, zoneCheckNow, zoneCheckCard, ZCHK } = panel();
  const z = zone({ found: ["ns1.fleet.net"], found_ours: ["ns1.fleet.net"] });
  env.answer = new Error("too many checks: wait a few minutes");
  await assert.rejects(zoneCheckNow(z), /too many/);
  await zoneCheckNow(z, true);
  assert.ok(!ZCHK.z.busy && z.status === "pending");
  env.answer = { status: "pending", activation: z.activation, check: { error: "no name server of 'com' gave a usable answer", checked_on: "T" } };
  await zoneCheckNow(z);
  assert.match(env.toasts[0], /没查到结果/);
  assert.match(zoneCheckCard(z), /会自动再查/);
});
