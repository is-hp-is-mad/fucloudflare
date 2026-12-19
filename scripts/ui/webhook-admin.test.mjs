// The webhook Worker's management page (workers/webhook/src/admin.html and admin.js) on jsdom, talking to the
// Worker itself: settings are saved, a key is made and shown once, turned off and deleted, and what other people
// wrote (a key's name, a call's subject) is put on the page as text. node --test scripts/ui/webhook-admin.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import worker from "../../workers/webhook/worker.js";
import { makeD1, session, JWKS, ORIGIN } from "../../workers/webhook/test-helpers.mjs";

const src = (f) => readFileSync(new URL("../../workers/webhook/src/" + f, import.meta.url), "utf8");
let JSDOM = null;
try { ({ JSDOM } = await import("jsdom")); } catch {}
const skip = JSDOM ? false : "jsdom is not installed (npm i jsdom in scripts/ui)";

async function open() {
  const sent = [];
  const env = { HOOK_DB: makeD1(), SEND_EMAIL: { async send(m) { sent.push(m); } }, FROM: "alerts@example.test", ACCESS_JWKS: JWKS };
  const token = await session();
  const dom = new JSDOM(src("admin.html"), { runScripts: "outside-only", url: ORIGIN + "/admin" });
  const w = dom.window;
  const copied = [];
  Object.defineProperty(w.navigator, "clipboard", { value: { writeText: async (t) => { copied.push(t); } }, configurable: true });
  // the page's fetch, as a browser would send it through Access: the origin on a POST, the session's token from the edge
  w.fetch = async (path, opt = {}) => {
    const headers = { ...(opt.headers || {}), "cf-access-jwt-assertion": token };
    if (opt.method === "POST") headers.origin = ORIGIN;
    const r = await worker.fetch(new Request(ORIGIN + path, { method: opt.method || "GET", headers, body: opt.body }), env);
    return { ok: r.ok, status: r.status, json: () => r.json() };
  };
  w.eval(src("admin.js"));
  const $ = (id) => w.document.getElementById(id);
  const until = async (cond, what) => {
    for (let i = 0; i < 200; i++) {
      if (cond()) return;
      await new Promise((r) => setTimeout(r, 5));
    }
    assert.fail("never happened: " + what);
  };
  const submit = (form) => form.dispatchEvent(new w.Event("submit", { bubbles: true, cancelable: true }));
  const rows = (id) => [...$(id).tBodies[0].rows].map((r) => [...r.cells].map((c) => c.textContent));
  await until(() => $("who").textContent !== "", "the first load");
  return { env, sent, w, $, until, submit, rows, copied };
}

test("the page loads its state and says what is still missing", { skip }, async () => {
  const p = await open();
  assert.equal(p.$("who").textContent, "me@example.test");
  assert.deepEqual([...p.$("status").children].map((li) => [li.className, li.textContent]), [
    ["good", "发件地址 alerts@example.test"],
    ["good", "发信绑定已就绪"],
    ["bad", "还没有收件人"],
    ["bad", "还没有可用的密钥"],
  ]);
  assert.equal(p.$("endpoint").textContent, ORIGIN + "/send");
  assert.ok(p.$("example").textContent.includes("curl -X POST " + ORIGIN + "/send"));
  assert.equal(p.$("keys").hidden, true);
  assert.equal(p.$("keys-empty").hidden, false);
  assert.equal(p.$("log-empty").hidden, false);
  assert.equal(p.$("reveal").hidden, true);
  assert.match(p.$("build").textContent, /^版本 [0-9a-f]{64}$/);
});

test("settings are saved from the form, and a refused address is said next to the button", { skip }, async () => {
  const p = await open();
  p.$("set-recipients").value = "not-an-address";
  p.submit(p.$("settings-form"));
  await p.until(() => p.$("settings-result").textContent !== "", "the refusal");
  assert.equal(p.$("settings-result").textContent, "地址格式不对：not-an-address");
  assert.equal(p.$("settings-result").className, "result bad");
  p.$("set-recipients").value = "me@example.test\nops@example.test";
  p.$("set-sender").value = "提醒";
  p.$("set-total").value = "50";
  p.submit(p.$("settings-form"));
  await p.until(() => p.$("settings-result").textContent === "已保存", "the save");
  assert.equal(p.$("set-recipients").value, "me@example.test\nops@example.test");
  assert.equal(p.$("status").children[2].textContent, "收件人 2 个");
  assert.equal(p.$("sent-hour").textContent, "最近一小时已发 0 封，合计上限 50");
});

test("a key is made, shown once, used, turned off and deleted; names and subjects stay text", { skip }, async () => {
  const p = await open();
  p.$("set-recipients").value = "me@example.test, ops@example.test";
  p.submit(p.$("settings-form"));
  await p.until(() => p.$("settings-result").textContent === "已保存", "the save");

  p.$("new-key").click();
  const form = p.$("key-editor").querySelector("form");
  const [name, perHour] = form.querySelectorAll("input[type=text], input[type=number]");
  assert.equal(perHour.value, "30");
  const boxes = [...form.querySelectorAll("input[type=checkbox]")];
  assert.equal(boxes.length, 4, "all, one for each recipient, caller may choose");
  assert.equal(boxes[0].checked, true);
  // nothing picked: said on the page, nothing sent
  boxes[0].checked = false;
  boxes[0].dispatchEvent(new p.w.Event("change"));
  name.value = "x";
  p.submit(form);
  assert.equal(form.querySelector(".result").textContent, "请至少选一个收件人，或者选发给全部");
  boxes[2].checked = true;
  name.value = '<img src=x onerror="alert(1)">';
  perHour.value = "2";
  p.submit(form);
  await p.until(() => !p.$("reveal").hidden, "the new key");
  const key = p.$("reveal-key").textContent;
  assert.match(key, /^whk_[a-z0-9]{10}_[A-Za-z0-9_-]{43}$/);
  assert.equal(p.$("key-editor").children.length, 0, "the form is gone");
  p.$("copy-key").click();
  await p.until(() => p.copied.length === 1, "the copy");
  assert.equal(p.copied[0], key);
  let row = p.rows("keys")[0];
  assert.equal(row[0], '<img src=x onerror="alert(1)">');
  assert.equal(row[2], "0 / 2");
  assert.equal(row[3], "ops@example.test");
  assert.equal(row[5], "可用");
  assert.equal(p.w.document.querySelectorAll("img").length, 0, "a name is text, not markup");
  p.$("reveal-close").click();
  assert.equal(p.$("reveal").hidden, true);
  assert.equal(p.$("reveal-key").textContent, "");
  assert.ok(!p.w.document.documentElement.outerHTML.includes(key), "the key is nowhere on the page after that");

  const call = (title) => worker.fetch(new Request(ORIGIN + "/send", { method: "POST", headers: { authorization: "Bearer " + key, "content-type": "application/json" }, body: JSON.stringify({ title }) }), p.env);
  assert.equal((await call("<script>alert(2)</script>")).status, 200);
  assert.deepEqual(p.sent[0].to, ["ops@example.test"]);
  p.$("refresh").click();
  await p.until(() => p.rows("log").length === 1, "the log");
  const line = p.rows("log")[0];
  assert.equal(line[1], '<img src=x onerror="alert(1)">');
  assert.equal(line[2], "已发送");
  assert.equal(line[3], "<script>alert(2)</script>");
  assert.equal(p.$("log").querySelectorAll("script, img").length, 0);
  assert.equal(p.rows("keys")[0][2], "1 / 2");

  // change it: the form opens with what the key has
  const ops = () => [...p.$("keys").tBodies[0].rows[0].cells[6].querySelectorAll("button")];
  ops()[1].click();
  const edit = p.$("key-editor").querySelector("form");
  const fields = edit.querySelectorAll("input[type=text], input[type=number]");
  assert.equal(fields[0].value, '<img src=x onerror="alert(1)">');
  assert.equal(fields[1].value, "2");
  fields[0].value = "备份脚本";
  p.submit(edit);
  await p.until(() => p.rows("keys")[0][0] === "备份脚本", "the new name");
  assert.equal(p.$("reveal").hidden, true, "changing a key shows no key");

  ops()[0].click();
  await p.until(() => p.rows("keys")[0][5] === "已停用", "the key off");
  assert.equal((await call("x")).status, 401);
  assert.equal(ops()[0].textContent, "启用");

  // delete asks once more on the button itself
  ops()[2].click();
  assert.equal(ops()[2].textContent, "确认删除");
  assert.equal(p.rows("keys").length, 1);
  ops()[2].click();
  await p.until(() => p.rows("keys").length === 0, "the key gone");
  assert.equal(p.$("keys-empty").hidden, false);
});

test("the test button sends to every recipient and says so", { skip }, async () => {
  const p = await open();
  p.$("test-send").click();
  await p.until(() => p.$("test-result").textContent !== "", "the refusal");
  assert.equal(p.$("test-result").textContent, "还没有收件人");
  p.$("set-recipients").value = "me@example.test";
  p.submit(p.$("settings-form"));
  await p.until(() => p.$("settings-result").textContent === "已保存", "the save");
  p.$("test-send").click();
  await p.until(() => p.$("test-result").className === "result good", "the test mail");
  assert.equal(p.$("test-result").textContent, "已发给 1 个收件人，请查收");
  assert.deepEqual(p.sent[0].to, ["me@example.test"]);
  assert.equal(p.rows("log")[0][2], "测试已发送");
  assert.equal(p.$("test-send").disabled, false);
});
