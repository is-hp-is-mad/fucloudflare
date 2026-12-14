// What a KV write from the panel asks for: the part of src/panel.html between "// <kv-query>" and
// "// </kv-query>", run as it is: node --test scripts/ui/panel-kv.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
const block = html.slice(html.indexOf("// <kv-query>"), html.indexOf("// </kv-query>"));
assert.ok(block.length > 100, "the KV query block is in panel.html");
const { kvQuery } = new Function(`${block}; return { kvQuery };`)();
const params = q => Object.fromEntries(new URLSearchParams(q.replace(/^\?/, "")));

test("editing a key without a TTL keeps the expiry it has", () => {
  assert.deepEqual(params(kvQuery({ ttl: null, metadata: {} }, 1900000000)), { expiration: "1900000000" });
});

test("a TTL typed in replaces the expiry, and the two are never sent together", () => {
  assert.deepEqual(params(kvQuery({ ttl: 120, metadata: {} }, 1900000000)), { expiration_ttl: "120" });
});

test("a key that never expires stays so; metadata goes along when there is some", () => {
  assert.equal(kvQuery({ ttl: null, metadata: {} }), "");
  assert.equal(kvQuery({ ttl: null, metadata: {} }, undefined), "");
  // an expiry already past is not sent back
  assert.equal(kvQuery({ ttl: null, metadata: {} }, 1000), "");
  assert.deepEqual(params(kvQuery({ ttl: null, metadata: { a: 1 } }, 1900000000)), { expiration: "1900000000", metadata: '{"a":1}' });
});
