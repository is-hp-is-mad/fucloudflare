// The drawer form (openForm in src/panel.html) on jsdom: how it closes, and what it does after saving when it
// has been closed meanwhile or when another dialog has taken its place. node --test scripts/ui/panel-openform.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
let JSDOM = null;
try { ({ JSDOM } = await import("jsdom")); } catch {}
const skip = JSDOM ? false : "jsdom is not installed (npm i jsdom in scripts/ui)";

function page() {
  const dom = new JSDOM('<!doctype html><body><div id="modal"></div></body>', { runScripts: "outside-only", url: "http://panel.test/" });
  const w = dom.window;
  const part = html.slice(html.indexOf("// <rule-builder>"), html.indexOf("// ------------------------------------------------------------- building ----"));
  w.eval(`const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    const IC = { close: "x" }, C = {}, toasts = [], renders = []; const toast = (m, bad) => toasts.push([m, !!bad]), render = () => renders.push(1);
    const api = async () => [];
    ${part}
    window.T = { openForm, toasts, renders };`);
  const $ = s => w.document.querySelector(s);
  const submit = () => $("#modal form").dispatchEvent(new w.Event("submit", { cancelable: true }));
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
