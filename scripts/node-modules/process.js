import events from "events/";
const I = globalThis.__fucfInternals;
const started = Date.now();
const process = Object.assign(new events(), {
  title: "worker", platform: "linux", arch: "x64", pid: 1, ppid: 0, argv: [], argv0: "", execArgv: [], execPath: "", exitCode: undefined, browser: undefined,
  version: "v22.15.0", versions: { node: "22.15.0" }, release: { name: "node" }, features: {}, config: {},
  nextTick: (f, ...a) => queueMicrotask(() => f(...a)),
  cwd: () => "/", chdir() {}, umask: () => 18, exit(code) { throw new Error("process.exit(" + (code === undefined ? "" : code) + ") was called in a Worker"); }, abort() { throw new Error("process.abort() was called in a Worker"); },
  uptime: () => (Date.now() - started) / 1000,
  hrtime: Object.assign((prev) => { const t = performance.now(); let s = Math.floor(t / 1000), n = Math.floor((t % 1000) * 1e6); if (prev) { s -= prev[0]; n -= prev[1]; if (n < 0) { s--; n += 1e9; } } return [s, n]; }, { bigint: () => BigInt(Math.floor(performance.now() * 1e6)) }),
  memoryUsage: Object.assign(() => ({ rss: 0, heapTotal: 0, heapUsed: 0, external: 0, arrayBuffers: 0 }), { rss: () => 0 }),
  emitWarning(w) { console.warn(w); },
  getBuiltinModule: (n) => I.moduleOf(String(n).startsWith("node:") ? n : "node:" + n) || undefined,
  stdout: { write(s) { console.log(String(s).replace(/\n$/, "")); return true; }, isTTY: false, fd: 1 }, stderr: { write(s) { console.error(String(s).replace(/\n$/, "")); return true; }, isTTY: false, fd: 2 }, stdin: { isTTY: false, fd: 0 },
});
// the variables and secrets of the Worker that are text, as on Cloudflare
let env = null;
Object.defineProperty(process, "env", { enumerable: true, configurable: true, get() { if (env === null) { env = {}; const b = I.bindings(); for (const k of Object.keys(b)) if (typeof b[k] === "string") env[k] = b[k]; } return env; }, set(v) { env = v; } });
export default process;
