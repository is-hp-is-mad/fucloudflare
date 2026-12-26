// Makes names.json: what each `node:` module exports at Cloudflare, so that a
// script that imports any of it loads here too (entry.js fills in what is not
// made). In a directory with `npm i miniflare`: `node <this file>`.
import { createRequire } from "node:module";
import { builtinModules } from "node:module";
import fs from "node:fs";
const { Miniflare } = await import(createRequire(process.cwd() + "/x.js").resolve("miniflare"));
const out = {};
for (const n of [...new Set([...builtinModules.filter((n) => !n.startsWith("node:")), "test", "sqlite"])].sort()) {
  const mf = new Miniflare({ modules: [{ type: "ESModule", path: "a.mjs", contents: `import * as m from "node:${n}";
    const plain = (v, deep) => { if (v === null || ["string", "number", "boolean"].includes(typeof v)) return v; if (Array.isArray(v) && v.length < 200 && deep) return v.map((x) => plain(x, 0)).filter((x) => x !== undefined); if (v && typeof v === "object" && deep && [Object.prototype, null].includes(Object.getPrototypeOf(v))) return Object.fromEntries(Object.keys(v).map((k) => [k, plain(v[k], deep - 1)]).filter(([, x]) => x !== undefined)); };
    export default { fetch() { const o = {}; for (const k of Object.keys(m)) { if (k === "default") continue; const v = m[k]; o[k] = typeof v === "function" ? 0 : { v: plain(v, 2) }; } return Response.json(o); } };` }], compatibilityDate: "2026-08-01", compatibilityFlags: ["nodejs_compat"] });
  try { out[n] = await (await mf.dispatchFetch("http://a/")).json(); } catch { console.log("not there:", n); }
  await mf.dispose();
}
// (what tells of the machine it was made on)
for (const n of ["process", "console"]) for (const k in out[n]) if (out[n][k]) out[n][k] = {};
fs.writeFileSync(new URL("names.json", import.meta.url), "{\n" + Object.entries(out).map(([k, v]) => JSON.stringify(k) + ": " + JSON.stringify(v)).join(",\n") + "\n}\n");
