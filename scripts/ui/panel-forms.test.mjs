// The forms of src/panel.html (in the page, or in the drawer on a page without the usual layout): how each kind of field is drawn and read back. The part between
// "// <form-fields>" and "// </form-fields>" runs here as it is: node --test scripts/ui/panel-forms.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
const block = html.slice(html.indexOf("// <form-fields>"), html.indexOf("// </form-fields>"));
assert.ok(block.length > 1000, "the form fields are in panel.html");
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const load = (me = {}, env = {}) => new Function("esc", "xbHtml", "me", "document", "A", "run",
  `${block}; return { REC_TYPES, fieldHtml, fieldsHtml, recTypes, recTypeSwitch };`)(esc, () => "", me, env.document, env.A, env.run);
const F = load();

test("a menu is drawn as a menu, with or without a note per option", () => {
  const plain = F.fieldHtml({ k: "type", label: "类型", type: "select", options: F.REC_TYPES }, undefined);
  assert.match(plain, /^<label class="f sg"><span class="fl">类型<\/span><select name="type">/);
  assert.doesNotMatch(plain, /<input/);
  for (const t of F.REC_TYPES) assert.ok(plain.includes(`<option value="${t}" `), t);
  const pairs = F.fieldHtml({ k: "scheme", label: "协议", type: "select", options: [["", "HTTP（默认）"], ["https", "HTTPS"]] }, "https");
  assert.match(pairs, /<select name="scheme"><option value="" >HTTP（默认）<\/option><option value="https" selected>HTTPS<\/option><\/select>/);
  const noted = F.fieldHtml({ k: "action", label: "动作", type: "select", options: [["block", "拦截", "回 403"], ["log", "仅记录", "只记一笔"]] }, "log");
  assert.match(noted, /<select name="action">.*<span class="fh"><small data-optdesc="action">只记一笔<\/small><\/span>/);
  assert.doesNotMatch(noted, /<input/);
});

test("text fields keep autofill and password managers out; password fields don't", () => {
  const name = F.fieldHtml({ k: "name", label: "名称" }, "");
  assert.match(name, /<input name="name" type="text"[^>]*autocomplete="off"[^>]*data-1p-ignore[^>]*data-lpignore="true"[^>]*data-bwignore="true"/);
  const list = F.fieldHtml({ k: "hosts", label: "主机名", type: "list" }, ["a"]);
  assert.match(list, /autocomplete="off" data-1p-ignore/);
  const pw = F.fieldHtml({ k: "pw", label: "密码", type: "password" }, "");
  assert.match(pw, /autocomplete="current-password">/);
  assert.doesNotMatch(pw, /data-1p-ignore/);
});

test("the record types offered are the types src/dns/wire.rs takes", () => {
  const rust = readFileSync(new URL("../../src/dns/wire.rs", import.meta.url), "utf8");
  const line = rust.split("\n").find(l => l.startsWith("pub const SUPPORTED_TYPES"));
  const theirs = [...line.matchAll(/"([A-Z]+)"/g)].map(m => m[1]);
  assert.deepEqual([...F.REC_TYPES].sort(), [...theirs].sort());
});

test("NODE (an origin inside the fleet) is offered to administrators on a new record only", () => {
  const values = o => o.map(x => (Array.isArray(x) ? x[0] : x));
  assert.ok(!values(load({ role: "member" }).recTypes()).includes("NODE"));
  const admin = load({ role: "admin" });
  assert.deepEqual(values(admin.recTypes()), [...admin.REC_TYPES, "NODE"]);
  assert.ok(!values(admin.recTypes("A", true)).includes("NODE"), "a saved record doesn't turn into NODE");
  assert.deepEqual(values(admin.recTypes("SPF", true)), [...admin.REC_TYPES, "SPF"], "a saved record keeps a type the menu doesn't list");
});

test("choosing NODE on a new record opens the internal origin form, and back, keeping the name", () => {
  const listeners = [], calls = [];
  const fields = { type: { value: "A", addEventListener: (_, f) => listeners.push(f) }, name: { value: "app" } };
  let onNode = false;
  const form = { querySelector: q => q === 'select[name="type"]' ? fields.type : q === '[name="name"]' ? fields.name : q === '[name="addr"]' ? (onNode ? {} : null) : null };
  const env = { document: { querySelector: () => form }, run: f => f(),
    A: { recNodeEdit: d => calls.push(["node", d]), recEdit: d => calls.push(["rec", d]) } };
  let closed = 0;
  load({ role: "admin" }, env).recTypeSwitch(() => closed++);
  fields.type.value = "TXT"; listeners[0]();
  assert.deepEqual(calls, [], "between ordinary types the form stays");
  fields.type.value = "NODE"; listeners[0]();
  assert.deepEqual(calls, [["node", { name: "app" }]]);
  onNode = true; fields.type.value = "AAAA"; listeners[0]();
  assert.deepEqual(calls[1], ["rec", { type: "AAAA", name: "app" }]);
  assert.equal(closed, 2);
});

test("every field is a label, a control and a line for notes, so a row of them lines up", () => {
  for (const f of [{ k: "a", label: "A" }, { k: "b", label: "B", type: "check", hint: "h" }, { k: "c", label: "C", type: "number" }]) {
    const h = F.fieldHtml(f, "");
    assert.match(h, /^<label class="f sg"><span class="fl">[ABC]<\/span>.*<span class="fh">(<small>h<\/small>)?<\/span><\/label>$/s, f.k);
  }
  assert.match(F.fieldHtml({ k: "t", label: "T", type: "textarea" }, ""), /^<label class="f sg full">/, "a text box takes the whole width");
  assert.match(F.fieldHtml({ k: "j", label: "J", type: "json" }, {}), /^<label class="f sg full">/);
});

test("a folded part opens by itself when one of its fields has a value", () => {
  const fields = [{ k: "name", label: "名称" }, { type: "head", label: "高级", fold: 1, hint: "少用" },
    { k: "port", label: "端口", type: "number", opt: 1 }, { k: "scheme", label: "协议", type: "select", options: [["", "默认"], ["https", "HTTPS"]] }];
  const shut = F.fieldsHtml(fields, { name: "a" });
  assert.match(shut, /^<div class="ie-grid"><label class="f sg">.*<\/div><details class="ie-fold"><summary>高级<small>少用<\/small><\/summary><div class="ie-grid">.*name="port".*name="scheme".*<\/div><\/details>$/s);
  assert.match(F.fieldsHtml(fields, { port: 8443 }), /<details class="ie-fold" open>/);
  assert.match(F.fieldsHtml(fields, { scheme: "https" }), /<details class="ie-fold" open>/);
  assert.doesNotMatch(F.fieldsHtml(fields, { scheme: "" }), /<details class="ie-fold" open>/, "the first choice of a menu is no value");
  // a plain heading after a fold goes back to the open part; a fold at the top leaves no empty grid
  const more = F.fieldsHtml([{ type: "head", label: "x", fold: 1 }, { k: "a", label: "A" }, { type: "head", label: "y" }, { k: "b", label: "B" }], {});
  assert.match(more, /^<details class="ie-fold"><summary>x<\/summary><div class="ie-grid">.*name="a".*<\/div><\/details><div class="ie-grid"><div class="ie-head"><span class="fl">y<\/span><\/div>.*name="b".*<\/div>$/s);
});
