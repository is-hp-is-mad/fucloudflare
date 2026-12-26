var g = this === globalThis, count = 0;
function hoisted() { return typeof this; }
undeclared = 5;
with ({ w: 1 }) { var fromWith = w; }
var octal = 010;
addEventListener("fetch", (event) => { event.respondWith(handle(event)); });
addEventListener("scheduled", (e) => {});
async function handle(event) {
  const r = {};
  const t = async (k, f) => { try { r[k] = await f(); } catch (e) { r[k] = String(e); } };
  await t("g", () => [g, hoisted(), undeclared, fromWith, octal, typeof ORIGIN, typeof KV.get]);
  await t("ev", () => [event.type, event instanceof FetchEvent, event instanceof ExtendableEvent, event instanceof Event, typeof event.waitUntil, typeof event.passThroughOnException, event.request.url, event.constructor.name]);
  await t("glob", () => [typeof globalThis.KV, "ORIGIN" in globalThis, Object.keys(globalThis).filter((k) => ["KV", "ORIGIN", "undeclared", "count"].includes(k)).sort()]);
  await t("kv", async () => { await KV.put("a", "1"); return KV.get("a"); });
  await t("wu", () => { event.waitUntil(Promise.resolve(1)); return "ok"; });
  await t("twice", () => { event.respondWith(new Response("x")); });
  await t("thisfn", () => (function () { return this === globalThis; })());
  await t("args", () => (function (a) { arguments[0] = 9; return a; })(1));
  await t("env", () => event.env === undefined);
  await t("dup", () => { function f(a, a) { return a; } return f(1, 2); });
  await t("del", () => { var o = Object.freeze({ a: 1 }); o.a = 2; return [o.a, delete o.a]; });
  return new Response(JSON.stringify(r));
}
