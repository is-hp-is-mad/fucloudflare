// The forms (openForm in src/panel.html) on jsdom, in the side drawer and in the page: how it closes, and what it does after saving when it
// has been closed meanwhile or when another dialog has taken its place. node --test scripts/ui/panel-openform.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
let JSDOM = null;
try { ({ JSDOM } = await import("jsdom")); } catch {}
const skip = JSDOM ? false : "jsdom is not installed (npm i jsdom in scripts/ui)";

function page(body = '<div id="modal"></div>') {
  const dom = new JSDOM(`<!doctype html><body>${body}</body>`, { runScripts: "outside-only", url: "http://panel.test/" });
  const w = dom.window;
  const part = html.slice(html.indexOf("// <rule-builder>"), html.indexOf("// ------------------------------------------------------------- building ----"));
  w.eval(`const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    const IC = { close: "x" }, C = {}, toasts = [], renders = []; const toast = (m, bad) => toasts.push([m, !!bad]), render = () => renders.push(1);
    const api = async () => [];
    ${part}
    window.T = { openForm, toasts, renders, actFrom, ieOpen };`);
  const $ = s => w.document.querySelector(s);
  const submit = () => $("#modal form, .ie form").dispatchEvent(new w.Event("submit", { cancelable: true }));
  const escape = () => w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape" }));
  const later = () => new Promise(r => setTimeout(r, 5));
  // a save that waits until it is told how to end
  const pending = () => { let end; const p = new Promise((ok, no) => { end = { ok, no }; }); return { p, end }; };
  return { w, $, T: w.T, submit, escape, later, pending };
}
const other = '<div class="ov center"><div class="dialog" id="other">a secret shown once</div></div>';

test("closed with Escape while saving: a later dialog stays, and the save is still told", { skip }, async () => {
  const P = page(), s = P.pending();
  P.T.openForm("t", [{ k: "a", label: "A" }], {}, () => s.p);
  P.submit();
  P.escape();
  assert.equal(P.$("#modal").innerHTML, "");
  P.$("#modal").innerHTML = other;
  s.end.ok();
  await P.later();
  assert.ok(P.$("#other"), "the newer dialog is left alone");
  assert.deepEqual(JSON.parse(JSON.stringify(P.T.toasts)), [["已保存", false]]);
});

test("closed while saving and the save fails: the error is a toast", { skip }, async () => {
  const P = page(), s = P.pending();
  P.T.openForm("t", [{ k: "a", label: "A" }], {}, () => s.p);
  P.submit();
  P.escape();
  s.end.no(new Error("nope"));
  await P.later();
  assert.deepEqual(JSON.parse(JSON.stringify(P.T.toasts)), [["nope", true]]);
});

test("a form replaced by another dialog no longer closes on Escape what took its place", { skip }, async () => {
  const P = page();
  P.T.openForm("t", [{ k: "a", label: "A" }], {}, async () => {});
  P.$("#modal").innerHTML = other;
  P.escape();
  assert.ok(P.$("#other"));
});

test("a quiet form neither says saved nor redraws; an ordinary one does both", { skip }, async () => {
  const P = page();
  P.T.openForm("t", [{ k: "a", label: "A" }], {}, async () => {}, false, { quiet: true });
  P.submit();
  await P.later();
  assert.equal(P.$("#modal").innerHTML, "");
  assert.deepEqual([P.T.toasts.length, P.T.renders.length], [0, 0]);
  P.T.openForm("t", [{ k: "a", label: "A" }], {}, async () => {});
  P.submit();
  await P.later();
  assert.deepEqual([P.T.toasts.length, P.T.renders.length], [1, 1]);
});

test("a text box keeps a value's first newline", { skip }, async () => {
  const P = page(), saved = [];
  P.T.openForm("t", [{ k: "v", label: "V", type: "textarea" }], { v: "\nsecond line" }, async v => { saved.push(v.v); });
  assert.equal(P.$("textarea").value, "\nsecond line");
  P.submit();
  await P.later();
  assert.deepEqual(saved, ["\nsecond line"]);
});

// a page as the panel draws it: a header with a button, and a card with a table
const PAGE = `<div id="app"><div class="wrap"><header class="ph"><h1>DNS</h1><div class="acts"><button id="add">添加</button></div></header>
  <section class="card"><header class="ch"><h3>记录</h3><button id="cardBtn">设置</button></header><p id="p">x</p>
  <div class="tw"><table><tbody><tr id="r1"><td>a</td><td>b</td><td class="act"><button id="edit">编辑</button></td></tr><tr id="r2"><td colspan="3">c</td></tr></tbody></table></div></section>
  </div></div><div id="modal"></div>`;

test("a form opened from a table row opens under that row, in the page", { skip }, async () => {
  const P = page(PAGE);
  P.T.actFrom(P.$("#edit"));
  P.T.openForm("编辑记录", [{ k: "a", label: "A" }], { a: "1" }, async () => {});
  const row = P.$("#r1").nextElementSibling;
  assert.ok(row.classList.contains("ie-tr"), "a row of its own right after the edited one");
  assert.equal(row.cells[0].colSpan, 3);
  assert.ok(row.querySelector("section.ie form [name=a]"));
  assert.ok(P.$("#r1").classList.contains("ie-on"));
  assert.equal(P.$("#modal").innerHTML, "", "no drawer");
  assert.ok(P.T.ieOpen());
  P.escape();
  assert.equal(P.$("#r1").nextElementSibling.id, "r2", "Escape takes the row away");
  assert.ok(!P.$("#r1").classList.contains("ie-on"));
  assert.ok(!P.T.ieOpen());
});

test("from the page header it opens under it; from a card's header, inside the card", { skip }, async () => {
  const P = page(PAGE);
  P.T.actFrom(P.$("#add"));
  P.T.openForm("添加记录", [{ k: "a", label: "A" }], {}, async () => {});
  assert.ok(P.$(".ph").nextElementSibling.matches("section.ie.ie-card"));
  P.T.actFrom(P.$("#cardBtn"));
  P.T.openForm("设置", [{ k: "b", label: "B" }], {}, async () => {});
  assert.equal(P.w.document.querySelectorAll(".ie").length, 1, "one form at a time");
  assert.ok(P.$(".ch").nextElementSibling.matches("section.ie.ie-in"));
  // nothing pressed: under the page header
  P.T.actFrom(null);
  P.T.openForm("x", [{ k: "c", label: "C" }], {}, async () => {});
  assert.ok(P.$(".ph").nextElementSibling.matches("section.ie.ie-card"));
});

test("saved in the page: it goes away, says saved and redraws", { skip }, async () => {
  const P = page(PAGE), saved = [];
  P.T.actFrom(P.$("#edit"));
  P.T.openForm("t", [{ k: "a", label: "A" }], { a: "v" }, async v => { saved.push(v.a); });
  P.submit();
  await P.later();
  assert.deepEqual(saved, ["v"]);
  assert.equal(P.w.document.querySelectorAll(".ie, .ie-tr").length, 0);
  assert.deepEqual([P.T.toasts.length, P.T.renders.length], [1, 1]);
});

test("a failed save keeps the form open with the error in it", { skip }, async () => {
  const P = page(PAGE);
  P.T.actFrom(P.$("#add"));
  P.T.openForm("t", [{ k: "a", label: "A" }], {}, async () => { throw new Error("名称不能为空"); });
  P.submit();
  await P.later();
  assert.equal(P.$(".ie .ferr").textContent, "名称不能为空");
  assert.equal(P.T.toasts.length, 0);
});
