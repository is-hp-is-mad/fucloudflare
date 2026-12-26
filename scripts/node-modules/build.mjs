// Makes src/workers/js/node.js of entry.js beside this and of the npm packages
// named below. In a directory of its own: `npm i esbuild@0.25 buffer@6.0.3
// events@3.3.0 util@0.12.5 path-browserify@1.0.1 readable-stream@4.8.0
// string_decoder@1.4.0 assert@2.1.0 querystring-es3@0.2.1 url@0.11.4`, then
// `NODE_PATH=<it>/node_modules node scripts/node-modules/build.mjs`.
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
const at = process.env.NODE_PATH;
const { build } = createRequire(at + "/x.js")("esbuild");
const here = fileURLToPath(new URL(".", import.meta.url));
const out = await build({
  entryPoints: [here + "entry.js"], bundle: true, write: false, format: "iife", platform: "browser", target: "es2022", nodePaths: [at], minify: true, keepNames: true, legalComments: "none", metafile: true,
  inject: [here + "globals.js"], define: { "process.env.NODE_DEBUG": "undefined", "process.env.READABLE_STREAM": "undefined", "process.browser": "false" },
  loader: { ".json": "text" },
  // (the npm package `process` takes its turns with timers)
  plugins: [{ name: "process", setup(b) { b.onResolve({ filter: /^process\/?$/ }, () => ({ path: here + "process.js" })); } }],
  alias: { events: at + "/events", buffer: at + "/buffer", util: at + "/util", string_decoder: at + "/string_decoder", stream: at + "/readable-stream" },
});
const packages = [...new Set(Object.keys(out.metafile.inputs).map((f) => /node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(f)?.[1]).filter(Boolean))].sort();
const told = packages.map((p) => { const j = JSON.parse(fs.readFileSync(at + "/" + p + "/package.json", "utf8")); return p + "@" + j.version + " (" + (j.license || "MIT") + ")"; });
const head = "// Made by scripts/node-modules/build.mjs: do not edit. The `node:` modules of Workers. In it, besides\n// scripts/node-modules, are these npm packages, each under its own license:\n// " + told.join(", ").replace(/(.{100,130}?), /g, "$1,\n// ") + "\n";
fs.writeFileSync(here + "../../src/workers/js/node.js", head + "(function (I) {\nglobalThis.__fucfInternals = I;\n" + out.outputFiles[0].text + "delete globalThis.__fucfInternals;\n});\n");
console.log(told.length + " packages, " + out.outputFiles[0].text.length + " bytes");
