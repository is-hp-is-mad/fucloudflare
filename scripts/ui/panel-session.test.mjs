// When does a 401 sign the panel out? The part of src/panel.html between
// "// <session-ends>" and "// </session-ends>", run with a stand-in for the
// browser: node --test scripts/ui/panel-session.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
const block = html.slice(html.indexOf("// <session-ends>"), html.indexOf("// </session-ends>"));
assert.ok(block.length > 100, "the session block is in panel.html");

// the block with its surroundings: the token in use, what localStorage keeps, no waiting
function panel({ token, kept, worked = true }) {
  const store = new Map(kept ? [["fucf_token", kept]] : []);
  const localStorage = { getItem: k => (store.has(k) ? store.get(k) : null) };
  const setTimeout = f => f();
  const make = new Function(
    "localStorage", "setTimeout", "AUTH_TEXT", "tokenWorked", "start",
    `let token = start; ${block}; return { sessionGone, token: () => token };`,
  );
  return make(localStorage, setTimeout, { 2015: "API 令牌不对" }, () => worked, token);
}

const answer = (status, code, headers = {}) =>
  new Response(JSON.stringify({ success: status < 400, errors: code ? [{ code, message: "x" }] : [], result: null }), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
const gone = (why, node) => answer(401, 10000, { "fucf-session": why, ...(node ? { "fucf-session-node": node } : {}) });

test("a 401 of one action inside a session does not sign out", async () => {
  for (const code of [2001, 2003, 2004]) {
    const p = panel({ token: "fucf_s_a", kept: "fucf_s_a" });
    assert.equal(await p.sessionGone(answer(401, code), "fucf_s_a", () => assert.fail("not asked again")), "");
  }
  const p = panel({ token: "fucf_s_a", kept: "fucf_s_a" });
  assert.equal(await p.sessionGone(answer(403, 2010), "fucf_s_a"), "");
  assert.equal(await p.sessionGone(answer(200), "fucf_s_a"), "");
});

test("a node that has not heard of the session yet: asked once more, the session stays", async () => {
  const p = panel({ token: "fucf_s_a", kept: "fucf_s_a" });
  let asked = 0;
  const r = await p.sessionGone(gone("unknown", "sgp"), "fucf_s_a", async () => (asked++, answer(200)));
  assert.equal(r, "retry");
  assert.equal(asked, 1);
  assert.equal(p.token(), "fucf_s_a");
});

test("another tab signed in since: its session is used, not thrown away", async () => {
  const p = panel({ token: "fucf_s_old", kept: "fucf_s_new" });
  assert.equal(await p.sessionGone(gone("unknown"), "fucf_s_old", () => assert.fail("not asked again")), "retry");
  assert.equal(p.token(), "fucf_s_new");
});

test("a session that is gone signs out, saying why and where", async () => {
  const p = panel({ token: "fucf_s_a", kept: "fucf_s_a" });
  const r = await p.sessionGone(gone("unknown", "jp"), "fucf_s_a", async () => gone("unknown", "jp"));
  assert.equal(r, "登录已失效，请重新登录。（节点 jp：这台节点上没有这个会话）");
  assert.equal(
    await panel({ token: "fucf_s_a", kept: "fucf_s_a" }).sessionGone(gone("expired", "my"), "fucf_s_a", null),
    "登录已失效，请重新登录。（节点 my：会话到期了）",
  );
  // an older node says nothing of why
  assert.equal(await panel({ token: "fucf_s_a", kept: "fucf_s_a" }).sessionGone(answer(401, 10000), "fucf_s_a", null), "登录已失效，请重新登录。");
});

test("a token that never worked is told as a wrong token", async () => {
  const p = panel({ token: "api-token", kept: "api-token", worked: false });
  assert.equal(await p.sessionGone(answer(401, 10000), "api-token", () => assert.fail("not asked again")), "API 令牌不对");
});

test("401s that come in together ask the API once, and each hears the answer", async () => {
  const p = panel({ token: "fucf_s_a", kept: "fucf_s_a" });
  let asked = 0;
  const again = async () => (asked++, answer(200));
  const all = await Promise.all([1, 2, 3].map(() => p.sessionGone(gone("unknown", "sgp"), "fucf_s_a", again)));
  assert.deepEqual(all, ["retry", "retry", "retry"]);
  assert.equal(asked, 1);
  // once that answer is in, a later 401 asks again
  assert.equal(await p.sessionGone(gone("unknown", "sgp"), "fucf_s_a", again), "retry");
  assert.equal(asked, 2);
});
