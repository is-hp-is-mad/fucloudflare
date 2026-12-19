// Tables of the panel (table() in src/panel.html) on jsdom: a cell with a value that has no place to break is marked so
// that it wraps instead of widening the table, a long DNS record content is cut to two lines with a button for the rest,
// and "显示 ID" draws the records table again without loading anything. node --test scripts/ui/panel-table.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
let JSDOM = null;
try { ({ JSDOM } = await import("jsdom")); } catch {}
const skip = JSDOM ? false : "jsdom is not installed (npm i jsdom in scripts/ui)";

const between = (a, b) => { const i = html.indexOf(a), j = html.indexOf(b, i); assert.ok(i > 0 && j > i, `${a} … ${b} is in panel.html`); return html.slice(i, j); };
const building = between("// ------------------------------------------------------------- building ----", "// ------------------------------------------------- zone-scoped rule types ----");
const ddns = between("// <ddns>", "// </ddns>");
// the two actions as they are written in the panel's list of actions
const acts = between("  // nothing to load: the table is drawn again from the records the page already has", "  recApi: async d => {");

const LONG_VALUE = "v=DKIM1; k=rsa; p=" + "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA".repeat(9);
const RECS = [
  { id: "7e6d5c4b3a291807f6e5d4c3b2a19087", type: "A", name: "example.com", content: "192.0.2.1", comment: "站点" },
  { id: "0f3c2b1a9d8e7f6a5b4c3d2e1f0a9b8c", type: "TXT", name: "fucf._domainkey.example.com", content: LONG_VALUE, comment: "" },
];

function page() {
  const dom = new JSDOM('<!doctype html><body><div id="app"></div></body>', { runScripts: "outside-only", url: "http://panel.test/" });
  const w = dom.window;
  w.eval(`const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    let LANG = "zh", IE = null; const IC = {}, F = {}, calls = [];
    const ieClose = () => {}, applyFilters = () => calls.push("filters");
    const api = () => { calls.push("api"); return Promise.resolve([]); }, render = () => calls.push("render");
    ${building}
    ${ddns}
    const A = {
    ${acts}
    };
    const ids = () => localStorage.getItem("fucf_rec_ids") === "1";
    const draw = recs => {
      document.getElementById("app").innerHTML = card("记录", btn("recIds", ids() ? "隐藏 ID" : "显示 ID", {}, "sm idtog", 'aria-pressed="' + ids() + '"'), table([
        { label: "类型", fmt: r => esc(r.type) },
        { label: "名称", fmt: r => "<b>" + esc(r.name) + "</b>" + (ids() ? recIdLine(r) : "") },
        { label: "内容", fmt: recValue },
        { k: "comment", label: "备注" },
      ], recs, r => rowActs("recEdit", "recDel", { id: r.id }), "", "records"));
    };
    window.T = { table, lv, recValue, draw, A, calls, REC_OPEN };`);
  return { w, T: w.T, $: s => w.document.querySelector(s), $$: s => [...w.document.querySelectorAll(s)] };
}

test("a cell is marked when its text has a long run with no place to break, and only then", { skip }, () => {
  const { T } = page();
  assert.equal(T.lv("<span class=\"mono\">" + "a".repeat(40) + "</span>"), " lv");
  assert.equal(T.lv("a".repeat(39)), "");
  assert.equal(T.lv("v=spf1 include:_spf.example.com ip4:192.0.2.0/24 ip6:2001:db8::/32 ~all"), "", "words with spaces between them wrap as they are");
  assert.equal(T.lv("这是一段很长的中文说明，它没有空格，但是每个字后面都可以换行，所以不用管它，再写长一点也一样可以正常换行"), "", "Chinese breaks anywhere");
  assert.equal(T.lv(`<button data-copy="${"x".repeat(80)}" title="${"y".repeat(80)}">复制</button>`), "", "what a tag carries is not text");
  assert.equal(T.lv(12345), "", "a number is fine");
});

test("the table marks the long cell and leaves the others, the actions and a one-line column alone", { skip }, () => {
  const { T, w } = page();
  const long = "k".repeat(64);
  w.document.body.innerHTML = T.table([{ k: "a", label: "A" }, { k: "b", label: "B", cls: "num" }, { k: "c", label: "C", cls: "nw" }],
    [{ a: "short", b: long, c: long }], () => `<button title="${long}">x</button>`, "");
  const cells = [...w.document.querySelectorAll("tbody td")].map(td => td.className);
  assert.deepEqual(cells, ["", "num lv", "nw", "act"]);
});

test("a long record content: two lines and a button; a short one as it was", { skip }, () => {
  const { T, $, $$ } = page();
  T.draw(RECS);
  const [short, long] = $$("#records tbody tr").map(tr => tr.cells[2]);
  assert.equal(short.innerHTML, '<span class="mono">192.0.2.1</span>');
  assert.equal(short.className, "");
  assert.ok(long.classList.contains("lv"), "the long content's cell wraps");
  const value = long.querySelector("span.mono.clamp"), more = long.querySelector('button.lk.more[data-act="recMore"]');
  assert.equal(value.textContent, LONG_VALUE, "the whole value is in the page");
  assert.ok(!value.classList.contains("open"));
  assert.equal(more.textContent, "展开");
  assert.equal(more.getAttribute("aria-expanded"), "false");
  assert.equal(more.dataset.id, RECS[1].id);

  // the button shows all of it, in place; drawn again, it is still shown in full
  T.A.recMore({ id: RECS[1].id });
  assert.ok(value.classList.contains("open"));
  assert.deepEqual([more.textContent, more.getAttribute("aria-expanded")], ["收起", "true"]);
  T.draw(RECS);
  assert.ok($("#records span.clamp").classList.contains("open"), "kept when the table is drawn again");
  assert.equal($("#records button.more").textContent, "收起");
  T.A.recMore({ id: RECS[1].id });
  assert.ok(!$("#records span.clamp").classList.contains("open"));
  assert.equal($("#records button.more").textContent, "展开");
  assert.deepEqual([...T.calls], [], "nothing loaded, nothing redrawn");
});

test("显示 ID shows the IDs at once: no request, no page load", { skip }, () => {
  const { T, $, $$ } = page();
  T.draw(RECS);
  assert.equal($$("#records .rid").length, 0);
  T.A.recIds();
  assert.equal($$("#records .rid").length, 2, "the IDs are there when the click returns");
  assert.ok($("#records .rid").textContent.includes(RECS[0].id));
  assert.deepEqual([$("button.idtog").textContent, $("button.idtog").getAttribute("aria-pressed")], ["隐藏 ID", "true"]);
  assert.deepEqual([...T.calls], ["filters"], "the search box's filter is applied again; nothing is fetched and the page is not rendered");
  T.A.recIds();
  assert.equal($$("#records .rid").length, 0);
  assert.deepEqual([$("button.idtog").textContent, $("button.idtog").getAttribute("aria-pressed")], ["显示 ID", "false"]);
  assert.ok(!T.calls.includes("api") && !T.calls.includes("render"));
});
