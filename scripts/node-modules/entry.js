// The `node:` modules a Worker may import, as one file: src/workers/js/node.js
// is what scripts/node-modules/build.mjs makes of this. It is evaluated the
// first time a script imports one of them. Buffer, events, util, streams and
// the like are the npm packages browsers use for them; the rest is here.
import names from "./names.json";
import "./globals.js";
import * as buffer from "buffer/";
import events from "events/";
import util from "util/";
import path from "path-browserify";
import stream from "readable-stream";
import { StringDecoder } from "string_decoder/";
import assert from "assert/";
import url from "url/";
import punycode from "punycode/";
import { AsyncLocalStorage, AsyncResource, asyncHooks } from "./async.js";
import { net, tls, httpClient, httpsClient, httpClasses } from "./net.js";
import { crypto } from "./crypto.js";
import process from "./process.js";

const I = globalThis.__fucfInternals;
const { Buffer } = buffer;
const G = globalThis;

// ---- events ----
events.EventEmitterAsyncResource = class EventEmitterAsyncResource extends events { constructor(o) { super(); this.asyncResource = new AsyncResource((o && o.name) || "EventEmitterAsyncResource"); } emit(...a) { return this.asyncResource.runInAsyncScope(super.emit, this, ...a); } };
events.getEventListeners = (e, name) => (typeof e.listeners === "function" ? e.listeners(name) : []);
events.setMaxListeners = (n, ...es) => { for (const e of es) if (e && typeof e.setMaxListeners === "function") e.setMaxListeners(n); };
events.on = function on(emitter, name) {
  const got = [], waiting = []; let failed = null, done = false;
  const onName = (...args) => { const w = waiting.shift(); if (w) w.resolve({ value: args, done: false }); else got.push(args); };
  const onError = (e) => { const w = waiting.shift(); if (w) w.reject(e); else failed = e; };
  emitter.on(name, onName); if (name !== "error") emitter.on("error", onError);
  const stop = () => { done = true; emitter.removeListener(name, onName); emitter.removeListener("error", onError); for (const w of waiting) w.resolve({ value: undefined, done: true }); return Promise.resolve({ value: undefined, done: true }); };
  return { next() { if (got.length) return Promise.resolve({ value: got.shift(), done: false }); if (failed) { const e = failed; failed = null; return Promise.reject(e); } if (done) return Promise.resolve({ value: undefined, done: true }); return new Promise((resolve, reject) => waiting.push({ resolve, reject })); }, return: stop, throw(e) { stop(); return Promise.reject(e); }, [Symbol.asyncIterator]() { return this; } };
};

// ---- util ----
const types = { ...util.types };
types.isPromise = (v) => v instanceof Promise;
types.isProxy = () => false;
types.isCryptoKey = (v) => typeof CryptoKey === "function" && v instanceof CryptoKey;
Object.assign(util, {
  types,
  inspect: Object.assign((v, o) => I.inspect(v, o), { custom: Symbol.for("nodejs.util.inspect.custom"), defaultOptions: {}, styles: {}, colors: {} }),
  format: (f, ...a) => I.format([f, ...a]),
  formatWithOptions: (_, f, ...a) => I.format([f, ...a]),
  TextEncoder, TextDecoder,
  isDeepStrictEqual: (a, b) => { try { assert.deepStrictEqual(a, b); return true; } catch { return false; } },
  stripVTControlCharacters: (s) => String(s).replace(/[\u001B\u009B][[\]()#;?]*(?:(?:(?:;[-a-zA-Z\d/#&.:=?%@~_]+)*|[a-zA-Z\d]+(?:;[-a-zA-Z\d/#&.:=?%@~_]*)*)?\u0007|(?:\d{1,4}(?:;\d{0,4})*)?[\dA-PR-TZcf-nq-uy=><~])/g, ""),
  toUSVString: (s) => String(s).toWellFormed(),
  styleText: (_, s) => String(s),
  deprecate: (f) => f,
  debuglog: () => Object.assign(() => {}, { enabled: false }),
  aborted: (signal) => new Promise((r) => signal.addEventListener("abort", () => r(), { once: true })),
  MIMEType: undefined,
});
util.debug = util.debuglog;
util.promisify.custom = Symbol.for("nodejs.util.promisify.custom");
{
  const { promisify } = util;
  util.promisify = Object.assign((f) => { if (typeof f === "function" && typeof f[util.promisify.custom] === "function") return f[util.promisify.custom]; return promisify(f); }, { custom: Symbol.for("nodejs.util.promisify.custom") });
}

// ---- url ----
Object.assign(url, {
  URL, URLSearchParams,
  fileURLToPath: (u) => { const p = new URL(u); if (p.protocol !== "file:") throw new TypeError("The URL must be of scheme file"); return decodeURIComponent(p.pathname); },
  pathToFileURL: (p) => { const u = new URL("file:///"); u.pathname = path.resolve("/", String(p)).replace(/%/g, "%25").replace(/\?/g, "%3F").replace(/#/g, "%23"); return u; },
  urlToHttpOptions: (u) => ({ protocol: u.protocol, hostname: u.hostname, hash: u.hash, search: u.search, pathname: u.pathname, path: u.pathname + u.search, href: u.href, ...(u.port !== "" && { port: Number(u.port) }), ...((u.username || u.password) && { auth: decodeURIComponent(u.username) + ":" + decodeURIComponent(u.password) }) }),
  domainToASCII: (d) => { try { return new URL("http://" + d).hostname; } catch { return ""; } },
  domainToUnicode: (d) => String(d),
});

// ---- querystring ----
const plus = (s) => { s = String(s).replace(/\+/g, " "); try { return decodeURIComponent(s); } catch { return s; } };
const querystring = {
  escape: (s) => encodeURIComponent(typeof s === "string" ? s : typeof s === "object" ? String(s) : s + ""),
  unescape: (s) => { try { return decodeURIComponent(s); } catch { return String(s); } },
  parse(s, sep = "&", eq = "=", o) {
    const out = Object.create(null), decode = (o && o.decodeURIComponent) || null, max = o && typeof o.maxKeys === "number" ? o.maxKeys : 1000;
    if (typeof s !== "string" || s === "") return out;
    let parts = s.split(sep || "&"); if (max > 0) parts = parts.slice(0, max);
    for (const p of parts) {
      if (p === "") continue;
      const i = p.indexOf(eq || "="), d = (x) => (decode ? decode(x.replace(/\+/g, " ")) : plus(x));
      const k = d(i < 0 ? p : p.slice(0, i)), v = i < 0 ? "" : d(p.slice(i + (eq || "=").length));
      if (k in out) { if (Array.isArray(out[k])) out[k].push(v); else out[k] = [out[k], v]; } else out[k] = v;
    }
    return out;
  },
  stringify(q, sep = "&", eq = "=", o) {
    const e = (o && o.encodeURIComponent) || querystring.escape, one = (v) => (typeof v === "string" ? v : typeof v === "bigint" || typeof v === "boolean" || (typeof v === "number" && isFinite(v)) ? "" + v : "");
    if (q === null || typeof q !== "object") return "";
    return Object.keys(q).flatMap((k) => (Array.isArray(q[k]) ? q[k] : [q[k]]).map((v) => e(k) + (eq || "=") + e(one(v)))).join(sep || "&");
  },
};
querystring.decode = querystring.parse; querystring.encode = querystring.stringify;

// ---- buffer ----
const bufferModule = { ...buffer, Buffer, SlowBuffer: buffer.SlowBuffer, Blob, File, atob, btoa, constants: { MAX_LENGTH: buffer.kMaxLength, MAX_STRING_LENGTH: 536870888 }, isUtf8: (b) => { try { new TextDecoder("utf-8", { fatal: true }).decode(b); return true; } catch { return false; } }, isAscii: (b) => new Uint8Array(b.buffer || b, b.byteOffset || 0, b.byteLength).every((x) => x < 128), transcode: (b, from, to) => Buffer.from(Buffer.from(b).toString(from), to) };
// (Node's names for the same encodings)
{
  // (the host does what is a loop over every byte)
  const { text, bytes, find, compare } = I.buffers, P = Buffer.prototype, { from, compare: compared } = Buffer, { toString, indexOf, lastIndexOf, write, fill, equals } = P;
  const NAMES = { utf8: "utf8", "utf-8": "utf8", hex: "hex", base64: "base64", base64url: "base64url", latin1: "latin1", binary: "latin1", ascii: "ascii", ucs2: "utf16le", "ucs-2": "utf16le", utf16le: "utf16le", "utf-16le": "utf16le" };
  const named = (e) => { if (e === undefined || e === "") return "utf8"; const n = NAMES[e] || (typeof e === "string" ? NAMES[e.toLowerCase()] : undefined); if (n === undefined) throw Object.assign(new TypeError("Unknown encoding: " + e), { code: "ERR_UNKNOWN_ENCODING" }); return n; };
  const exact = (b) => (b.byteOffset === 0 && b.byteLength === b.buffer.byteLength ? b.buffer : b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength));
  const encoded = (s, n) => (n === "utf8" ? I.utf8(s) : new Uint8Array(bytes(s, n === "ascii" ? "latin1" : n === "base64url" ? "base64" : n)));
  const wrap = (u) => from(u.buffer, u.byteOffset, u.byteLength);
  const clamp = (n, or, max) => { n = n === undefined ? or : Math.trunc(Number(n)) || 0; return n < 0 ? 0 : n > max ? max : n; };
  P.toString = function (e, a, b) {
    if (!(this instanceof Uint8Array)) return toString.call(this, e, a, b);
    const n = named(e), start = clamp(a, 0, this.length), end = clamp(b, this.length, this.length);
    return end <= start ? "" : text(exact(start === 0 && end === this.length ? this : new Uint8Array(this.buffer, this.byteOffset + start, end - start)), n);
  };
  P.toLocaleString = P.toString;
  for (const [k, n] of [["utf8Slice", "utf8"], ["hexSlice", "hex"], ["base64Slice", "base64"], ["base64urlSlice", "base64url"], ["latin1Slice", "latin1"], ["asciiSlice", "ascii"], ["ucs2Slice", "utf16le"]]) P[k] = function (a, b) { return this.toString(n, a, b); };
  Buffer.from = function (v, e, n) { return typeof v === "string" ? wrap(encoded(v, named(typeof e === "string" ? e : undefined))) : from(v, e, n); };
  const seek = (last, js) => function (v, at, e) {
    if (typeof at === "string") { e = at; at = undefined; }
    if (typeof v !== "string" && !(v instanceof Uint8Array)) return js.call(this, v, at, e);
    const part = typeof v === "string" ? encoded(v, named(e)) : v, len = this.length;
    at = Number(at); if (at !== at) at = last ? len : 0;
    at = Math.trunc(at); if (at < 0) at = Math.max(at + len, last ? -1 : 0);
    if (part.length === 0) return Math.max(0, Math.min(at, len));
    if (at < 0) return -1;
    if (!last && at >= len) return -1;
    return find(exact(this), exact(part), Math.min(at, len), last);
  };
  P.indexOf = seek(false, indexOf); P.lastIndexOf = seek(true, lastIndexOf);
  P.includes = function (v, at, e) { return this.indexOf(v, at, e) !== -1; };
  P.equals = function (o) { return o instanceof Uint8Array ? o === this || (o.length === this.length && compare(exact(this), exact(o)) === 0) : equals.call(this, o); };
  Buffer.compare = (a, b) => (a instanceof Uint8Array && b instanceof Uint8Array ? compare(exact(a), exact(b)) : compared(a, b));
  P.compare = function (o, a, b, c, d) { return o instanceof Uint8Array ? compare(exact(this.subarray(c === undefined ? 0 : c, d === undefined ? this.length : d)), exact(o.subarray(a === undefined ? 0 : a, b === undefined ? o.length : b))) : Buffer.compare(this, o); };
  P.fill = function (v, a, b, e) {
    if (typeof a === "string") { e = a; a = b = undefined; } else if (typeof b === "string") { e = b; b = undefined; }
    if (typeof v !== "string" && !(v instanceof Uint8Array)) return fill.call(this, v, a, b);
    const part = typeof v === "string" ? encoded(v, named(e ?? undefined)) : v; if (v.length && !part.length) throw Object.assign(new TypeError("The argument 'value' is invalid. Received '" + v + "'"), { code: "ERR_INVALID_ARG_VALUE" }); a = a === undefined ? 0 : a; b = b === undefined ? this.length : b;
    if (a < 0 || b > this.length || part.length < 2) return part.length && !(a < 0 || b > this.length) ? fill.call(this, part[0], a, b) : v === "" ? fill.call(this, 0, a, b) : fill.call(this, v, a, b);
    if (b <= a) return this;
    const to = this.subarray(a, b); let n = Math.min(part.length, to.length); to.set(part.subarray(0, n));
    for (; n < to.length; n *= 2) to.copyWithin(n, 0, Math.min(n, to.length - n));
    return this;
  };
  P.write = function (s, at, n, e) {
    if (typeof s !== "string") throw new TypeError('The "string" argument must be of type string. Received ' + (s === null || s === undefined ? s : "type " + typeof s));
    if (typeof at === "string") { e = at; at = n = undefined; } else if (typeof n === "string") { e = n; n = undefined; }
    at = at === undefined ? 0 : at;
    if (!(at >= 0 && at <= this.length)) return write.call(this, s, at, n, e);
    if (n !== undefined && !(n >= 0 && n <= this.length - at)) throw Object.assign(new RangeError('The value of "length" is out of range. It must be >= 0 && <= ' + (this.length - at) + ". Received " + n), { code: "ERR_OUT_OF_RANGE" });
    const kind = named(e ?? undefined), room = Math.min(n === undefined ? Infinity : n, this.length - at); let b = encoded(s, kind);
    // (no char is written in part)
    if (b.length > room) { let end = room; if (kind === "utf8") while (end > 0 && (b[end] & 0xc0) === 0x80) end--; else if (kind === "utf16le") end &= ~1; b = b.subarray(0, end); }
    this.set(b, at); return b.length;
  };
  for (const [k, n] of [["utf8Write", "utf8"], ["hexWrite", "hex"], ["base64Write", "base64"], ["base64urlWrite", "base64url"], ["latin1Write", "latin1"], ["asciiWrite", "ascii"], ["ucs2Write", "utf16le"]]) P[k] = function (s, a, b) { return this.write(s, a, b, n); };
  // (Node's names of these errors)
  for (const [o, names] of [[Buffer, ["from", "compare", "alloc", "concat"]], [P, ["indexOf", "lastIndexOf", "includes", "equals", "compare", "fill", "write"]]]) for (const k of names) { const f = o[k]; o[k] = { [k](...a) { try { return Reflect.apply(f, this, a); } catch (e) { if (e && e.code === undefined && (e instanceof TypeError || e instanceof RangeError)) e.code = e instanceof RangeError ? "ERR_OUT_OF_RANGE" : "ERR_INVALID_ARG_TYPE"; throw e; } } }[k]; }
  Object.defineProperty(Buffer, "name", { value: "Buffer" });
  Buffer.isEncoding = (e) => typeof e === "string" && e !== "" && NAMES[e.toLowerCase()] !== undefined;
  Buffer.byteLength = (v, e) => {
    if (typeof v !== "string") { if (ArrayBuffer.isView(v) || v instanceof ArrayBuffer) return v.byteLength; throw Object.assign(new TypeError('The "string" argument must be of type string or an instance of Buffer or ArrayBuffer. Received ' + (v === null || v === undefined ? v : "type " + typeof v)), { code: "ERR_INVALID_ARG_TYPE" }); }
    // (an encoding it does not know is taken for UTF-8)
    const n = NAMES[String(e).toLowerCase()] || "utf8";
    return n === "utf8" ? I.utf8(v).length : n === "utf16le" ? v.length * 2 : n === "hex" ? v.length >>> 1 : n === "latin1" || n === "ascii" ? v.length : Math.floor((v.replace(/=+$/, "").length * 3) / 4);
  };
  Buffer.copyBytesFrom = (v, at = 0, n) => { const s = v.subarray(at, n === undefined ? undefined : at + n); return Buffer.from(new Uint8Array(s.buffer, s.byteOffset, s.byteLength)); };
}

// ---- stream ----
stream.promises = stream.promises || {};
const web = {};
for (const k of ["ReadableStream", "ReadableStreamDefaultReader", "ReadableStreamBYOBReader", "WritableStream", "WritableStreamDefaultWriter", "TransformStream", "ByteLengthQueuingStrategy", "CountQueuingStrategy", "TextEncoderStream", "TextDecoderStream", "CompressionStream", "DecompressionStream"]) Object.defineProperty(web, k, { get: () => G[k], enumerable: true });
stream.Readable.fromWeb = (rs, o) => {
  const reader = rs.getReader();
  return new stream.Readable({ ...o, read() { reader.read().then(({ value, done }) => this.push(done ? null : value instanceof Uint8Array ? Buffer.from(value.buffer, value.byteOffset, value.byteLength) : value), (e) => this.destroy(e)); }, destroy(e, cb) { reader.cancel(e).then(() => cb(e), () => cb(e)); } });
};
stream.Readable.toWeb = (r) => { const it = r[Symbol.asyncIterator](); return new ReadableStream({ async pull(c) { const { value, done } = await it.next(); if (done) c.close(); else c.enqueue(typeof value === "string" ? I.utf8(value) : value); }, cancel(e) { r.destroy(e); } }); };
stream.Writable.fromWeb = (ws, o) => { const w = ws.getWriter(); return new stream.Writable({ ...o, write(chunk, _, cb) { w.write(chunk).then(() => cb(), cb); }, final(cb) { w.close().then(() => cb(), cb); }, destroy(e, cb) { if (e) w.abort(e).then(() => cb(e), () => cb(e)); else cb(); } }); };
stream.Writable.toWeb = (w) => new WritableStream({ write(chunk) { return new Promise((res, rej) => w.write(chunk, (e) => (e ? rej(e) : res()))); }, close() { return new Promise((res) => w.end(res)); }, abort(e) { w.destroy(e); } });
const consumers = {
  async buffer(s) { const all = []; for await (const c of s) all.push(typeof c === "string" ? Buffer.from(c) : c); return Buffer.concat(all); },
  async arrayBuffer(s) { const b = await consumers.buffer(s); return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength); },
  async text(s) { return (await consumers.buffer(s)).toString(); },
  async json(s) { return JSON.parse(await consumers.text(s)); },
  async blob(s) { return new Blob([await consumers.buffer(s)]); },
};

// ---- timers, os and what else is asked for ----
// (Node's timers are objects)
const START = globalThis.setTimeout, STOP = globalThis.clearTimeout, EVERY = globalThis.setInterval;
class Timeout {
  constructor(start, f, ms, a) { this._go = () => start(f, ms, ...a); this._id = this._go(); this._ref = true; }
  ref() { this._ref = true; return this; } unref() { this._ref = false; return this; } hasRef() { return this._ref; }
  refresh() { STOP(this._id); this._id = this._go(); return this; }
  close() { STOP(this._id); return this; }
  [Symbol.toPrimitive]() { return this._id; }
}
if (Symbol.dispose) Timeout.prototype[Symbol.dispose] = function () { this.close(); };
class Immediate extends Timeout {}
const setTimeout = (f, ms, ...a) => new Timeout(START, f, ms, a), setInterval = (f, ms, ...a) => new Timeout(EVERY, f, ms, a), setImmediate = (f, ...a) => new Immediate(START, f, 0, a);
const clearTimeout = (t) => STOP(t), clearInterval = clearTimeout, clearImmediate = clearTimeout;
const timersPromises = {
  setTimeout: (ms, v, o) => new Promise((res, rej) => { const s = o && o.signal; if (s && s.aborted) return rej(s.reason); const t = setTimeout(() => res(v), ms); if (s) s.addEventListener("abort", () => { clearTimeout(t); rej(s.reason); }, { once: true }); }),
  setImmediate: (v) => new Promise((res) => setTimeout(() => res(v), 0)),
  setInterval: async function* (ms, v) { for (;;) { await timersPromises.setTimeout(ms); yield v; } },
  scheduler: { wait: (ms) => timersPromises.setTimeout(ms), yield: () => timersPromises.setImmediate() },
};
const timers = { setTimeout, clearTimeout, setInterval, clearInterval, setImmediate, clearImmediate, promises: timersPromises };
const os = { EOL: "\n", platform: () => "linux", type: () => "Linux", release: () => "", version: () => "", arch: () => "x64", machine: () => "x86_64", hostname: () => "localhost", homedir: () => "/tmp", tmpdir: () => "/tmp", endianness: () => "LE", cpus: () => [], totalmem: () => 134217728, freemem: () => 134217728, loadavg: () => [0, 0, 0], uptime: () => 0, networkInterfaces: () => ({}), userInfo: () => ({ username: "worker", uid: 0, gid: 0, homedir: "/tmp", shell: null }), availableParallelism: () => 1, devNull: "/dev/null", constants: { signals: {}, errno: {} } };
const channels = new Map();
class Channel {
  constructor(name) { this.name = name; this._s = new Set(); this._b = new Map(); }
  get hasSubscribers() { return this._s.size > 0; }
  subscribe(f) { this._s.add(f); }
  unsubscribe(f) { return this._s.delete(f); }
  publish(m) { for (const f of this._s) { try { f(m, this.name); } catch (e) { queueMicrotask(() => { throw e; }); } } }
  bindStore(s, t) { this._b.set(s, t); }
  unbindStore(s) { return this._b.delete(s); }
  runStores(m, f, self, ...a) { let run = () => { this.publish(m); return Reflect.apply(f, self, a); }; for (const [s, t] of this._b) { const next = run; run = () => s.run(t ? t(m) : m, next); } return run(); }
}
const diagnosticsChannel = { Channel, channel: (n) => { if (!channels.has(n)) channels.set(n, new Channel(n)); return channels.get(n); }, hasSubscribers: (n) => channels.has(n) && channels.get(n).hasSubscribers, subscribe: (n, f) => diagnosticsChannel.channel(n).subscribe(f), unsubscribe: (n, f) => diagnosticsChannel.channel(n).unsubscribe(f),
  tracingChannel: (n) => { const t = {}; for (const k of ["start", "end", "asyncStart", "asyncEnd", "error"]) t[k] = diagnosticsChannel.channel("tracing:" + n + ":" + k); Object.assign(t, { hasSubscribers: false, subscribe(h) { for (const k in h) t[k].subscribe(h[k]); }, unsubscribe(h) { for (const k in h) t[k].unsubscribe(h[k]); }, traceSync: (f, c, self, ...a) => Reflect.apply(f, self, a), tracePromise: async (f, c, self, ...a) => Reflect.apply(f, self, a), traceCallback: (f, p, c, self, ...a) => Reflect.apply(f, self, a) }); return t; } };

// ---- zlib, on the codecs under CompressionStream ----
const zlib = { constants: { Z_NO_FLUSH: 0, Z_PARTIAL_FLUSH: 1, Z_SYNC_FLUSH: 2, Z_FULL_FLUSH: 3, Z_FINISH: 4, Z_BLOCK: 5, Z_NO_COMPRESSION: 0, Z_BEST_SPEED: 1, Z_BEST_COMPRESSION: 9, Z_DEFAULT_COMPRESSION: -1, Z_DEFAULT_STRATEGY: 0, BROTLI_OPERATION_PROCESS: 0, BROTLI_OPERATION_FLUSH: 1, BROTLI_OPERATION_FINISH: 2, BROTLI_PARAM_MODE: 0, BROTLI_PARAM_QUALITY: 1, BROTLI_PARAM_LGWIN: 2, BROTLI_PARAM_SIZE_HINT: 5, BROTLI_MODE_GENERIC: 0, BROTLI_MODE_TEXT: 1, BROTLI_MODE_FONT: 2 } };
{
  const { codec, codecPush } = I.codecs;
  const exact = (d) => { const b = typeof d === "string" ? I.utf8(d) : new Uint8Array(d.buffer || d, d.byteOffset || 0, d.byteLength); return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength); };
  const bad = (e) => Object.assign(new Error("incorrect header check"), { cause: e, code: "Z_DATA_ERROR", errno: -3 });
  const once = (format, pack) => (d) => { try { const id = codec(format, pack), a = Buffer.from(codecPush(id, exact(d), false)), b = Buffer.from(codecPush(id, new ArrayBuffer(0), true)); return Buffer.concat([a, b]); } catch (e) { throw bad(e); } };
  const make = (name, format, pack) => {
    const sync = once(format, pack), low = name[0].toLowerCase() + name.slice(1);
    zlib[low + "Sync"] = sync;
    zlib[low] = (d, o, cb) => { if (typeof o === "function") cb = o; let r; try { r = sync(d); } catch (e) { queueMicrotask(() => cb(e)); return; } queueMicrotask(() => cb(null, r)); };
    const C = class extends stream.Transform {
      constructor(o) { super(o); this._id = codec(format, pack); }
      _transform(c, _, cb) { try { this.push(Buffer.from(codecPush(this._id, exact(c), false))); cb(); } catch (e) { cb(bad(e)); } }
      _flush(cb) { try { this.push(Buffer.from(codecPush(this._id, new ArrayBuffer(0), true))); cb(); } catch (e) { cb(bad(e)); } }
      close(cb) { this.destroy(); if (cb) cb(); }
    };
    zlib[name] = C; zlib["create" + name] = (o) => new C(o);
  };
  make("Gzip", "gzip", true); make("Gunzip", "gzip", false); make("Deflate", "deflate", true); make("Inflate", "deflate", false); make("DeflateRaw", "deflate-raw", true); make("InflateRaw", "deflate-raw", false); make("BrotliCompress", "brotli", true); make("BrotliDecompress", "brotli", false);
  zlib.unzipSync = (d) => { const b = new Uint8Array(exact(d)); return b[0] === 31 && b[1] === 139 ? zlib.gunzipSync(b) : zlib.inflateSync(b); };
  zlib.unzip = (d, o, cb) => { if (typeof o === "function") cb = o; let r; try { r = zlib.unzipSync(d); } catch (e) { queueMicrotask(() => cb(e)); return; } queueMicrotask(() => cb(null, r)); };
  zlib.crc32 = (d, start = 0) => I.crc32(exact(d), start >>> 0);
}

// ---- What a Worker has no use for: there, so that a library that names it
// loads, and an error that says so once it is called ----
const absent = (name, functions, more) => {
  const m = {};
  for (const f of functions.split(" ")) m[f] = Object.defineProperty(function () { const e = new Error("node:" + name + ": " + f + "() is not available in a Worker"); e.code = "ERR_METHOD_NOT_IMPLEMENTED"; throw e; }, "name", { value: f });
  return Object.assign(m, more);
};
const FS = "access appendFile chmod chown copyFile cp lstat mkdir mkdtemp open opendir readFile readdir readlink realpath rename rm rmdir stat symlink truncate unlink utimes writeFile";
const fsPromises = absent("fs/promises", FS + " watch", { constants: {} });
const fs = absent("fs", FS + " " + FS.split(" ").map((f) => f + "Sync").join(" ") + " close closeSync read readSync write writeSync fstat fstatSync createReadStream createWriteStream watch watchFile unwatchFile", { existsSync: () => false, exists: (_, cb) => cb(false), promises: fsPromises, constants: { F_OK: 0, R_OK: 4, W_OK: 2, X_OK: 1 } });
const http = absent("http", "createServer", { ...httpClient, ...httpClasses, ServerResponse: class ServerResponse extends httpClasses.OutgoingMessage {}, maxHeaderSize: 16384,  Server: class Server extends events {}, METHODS: ["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"], STATUS_CODES: { 200: "OK", 201: "Created", 202: "Accepted", 204: "No Content", 206: "Partial Content", 301: "Moved Permanently", 302: "Found", 303: "See Other", 304: "Not Modified", 307: "Temporary Redirect", 308: "Permanent Redirect", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 406: "Not Acceptable", 408: "Request Timeout", 409: "Conflict", 410: "Gone", 411: "Length Required", 412: "Precondition Failed", 413: "Payload Too Large", 414: "URI Too Long", 415: "Unsupported Media Type", 416: "Range Not Satisfiable", 418: "I'm a Teapot", 421: "Misdirected Request", 422: "Unprocessable Entity", 425: "Too Early", 426: "Upgrade Required", 428: "Precondition Required", 429: "Too Many Requests", 431: "Request Header Fields Too Large", 451: "Unavailable For Legal Reasons", 500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout", 505: "HTTP Version Not Supported" } });
const DNS = "lookup resolve resolve4 resolve6 resolveMx resolveTxt resolveCname resolveNs resolveSrv resolveCaa reverse setServers getServers";

const all = {
  assert, "assert/strict": assert.strict, async_hooks: asyncHooks, buffer: bufferModule, console: Object.assign(Object.create(null), { ...G.console, Console: class Console {} }), constants: { ...crypto.constants },
  crypto, diagnostics_channel: diagnosticsChannel, events, os, path, "path/posix": path, perf_hooks: { performance: G.performance }, process, punycode, querystring,
  stream, "stream/consumers": consumers, "stream/promises": stream.promises, "stream/web": web, string_decoder: { StringDecoder }, sys: util, zlib, fs, "fs/promises": fsPromises, http, https: absent("https", "createServer", { ...httpsClient, Server: http.Server }),
  net: absent("net", "createServer", { ...net, Server: class Server extends events {} }), tls: absent("tls", "createServer", tls),
  dns: absent("dns", DNS, { promises: absent("dns/promises", DNS) }), "dns/promises": absent("dns/promises", DNS), child_process: absent("child_process", "exec execFile execFileSync execSync fork spawn spawnSync"), cluster: absent("cluster", "fork", { isMaster: true, isPrimary: true, isWorker: false }), dgram: absent("dgram", "createSocket"), http2: absent("http2", "connect createServer createSecureServer", { constants: {} }), inspector: absent("inspector", "open close url"),
  module: { createRequire: () => Object.assign((n) => { const m = I.moduleOf(String(n)); if (!m) throw Object.assign(new Error("Cannot find module '" + n + "'"), { code: "MODULE_NOT_FOUND" }); return m; }, { resolve: (n) => n }), builtinModules: [], isBuiltin: (n) => !!I.moduleOf(String(n)) },
  readline: absent("readline", "createInterface clearLine cursorTo"), repl: absent("repl", "start"), tty: { isatty: () => false }, v8: absent("v8", "serialize deserialize getHeapStatistics"), vm: absent("vm", "createContext runInContext runInNewContext runInThisContext", { Script: class Script {}, isContext: () => false }), worker_threads: { isMainThread: true, threadId: 0, parentPort: null, workerData: null, get MessageChannel() { return G.MessageChannel; }, get MessagePort() { return G.MessagePort; } }, timers, "timers/promises": timersPromises, url, util, "util/types": types,
};
path.posix = path;
{
  const { errorMonitor = Symbol("events.errorMonitor"), captureRejectionSymbol = Symbol.for("nodejs.rejection") } = events;
  Object.assign(events, { errorMonitor, captureRejectionSymbol, captureRejections: false, usingDomains: false, getMaxListeners: (e) => (typeof e.getMaxListeners === "function" ? e.getMaxListeners() : events.defaultMaxListeners), addAbortListener(signal, f) { if (signal.aborted) queueMicrotask(() => f()); else signal.addEventListener("abort", f, { once: true }); return { [Symbol.dispose || Symbol.for("nodejs.dispose")]() { signal.removeEventListener("abort", f); } }; } });
}
{
  const { once } = events;
  // (the package's has no `signal`)
  events.once = (from, name, o) => {
    const signal = o && o.signal;
    if (!signal) return once(from, name, o);
    const gone = () => Object.assign(new Error("The operation was aborted", { cause: signal.reason }), { name: "AbortError", code: "ABORT_ERR" });
    if (signal.aborted) return Promise.reject(gone());
    return new Promise((resolve, reject) => {
      const off = () => { signal.removeEventListener("abort", stop); if (from.removeListener) { from.removeListener(name, yes); from.removeListener("error", no); } else from.removeEventListener(name, yes); };
      const yes = (...a) => { off(); resolve(a); }, no = (e) => { off(); reject(e); }, stop = () => { off(); reject(gone()); };
      signal.addEventListener("abort", stop, { once: true });
      if (typeof from.once === "function") { from.once(name, yes); if (name !== "error") from.once("error", no); } else from.addEventListener(name, yes, { once: true });
    });
  };
  events.on = (from, name, o) => {
    const signal = o && o.signal, last = (o && o.close) || [], got = [], want = []; let end = null;
    const gone = () => Object.assign(new Error("The operation was aborted", { cause: signal.reason }), { name: "AbortError", code: "ABORT_ERR" });
    if (signal && signal.aborted) throw gone();
    const node = typeof from.on === "function", add = (n, f) => (node ? from.on(n, f) : from.addEventListener(n, f)), off = (n, f) => (node ? from.removeListener(n, f) : from.removeEventListener(n, f));
    const yes = (...a) => { if (want.length) want.shift().resolve({ value: a, done: false }); else got.push(a); };
    const stop = (e) => { if (end) return; end = { e }; off(name, yes); if (node) off("error", stop); for (const n of last) off(n, close); if (signal) signal.removeEventListener("abort", aborted); for (const w of want.splice(0)) if (e) w.reject(e); else w.resolve({ value: undefined, done: true }); };
    const close = () => stop(), aborted = () => stop(gone());
    add(name, yes); if (node && name !== "error") add("error", stop);
    for (const n of last) add(n, close);
    if (signal) signal.addEventListener("abort", aborted, { once: true });
    return {
      next() { if (got.length) return Promise.resolve({ value: got.shift(), done: false }); if (end) { const { e } = end; end = {}; return e ? Promise.reject(e) : Promise.resolve({ value: undefined, done: true }); } return new Promise((resolve, reject) => want.push({ resolve, reject })); },
      return() { stop(); return Promise.resolve({ value: undefined, done: true }); }, throw(e) { stop(e); return Promise.resolve({ value: undefined, done: true }); }, [Symbol.asyncIterator]() { return this; },
    };
  };
}
// process.on("unhandledRejection"), told by the runtime
process.on("newListener", (name) => { if (name === "unhandledRejection") { I.heedRejections(); I.onRejection = (e, p) => process.emit("unhandledRejection", e, p); } });
for (const k of ["Duplex", "PassThrough", "Readable", "Transform", "Writable"]) all["_stream_" + k.toLowerCase()] = Object.assign(stream[k], { [k]: stream[k] });
for (const k of ["getuid", "geteuid", "getgid", "getegid"]) process[k] = () => 0;
// What a module has at Cloudflare besides (names.json, a line for each): a
// script that imports more than it uses has to load.
const filled = new Set();
I.nodeModules = (name) => {
  if (filled.has(name)) return all[name];
  const from = names.indexOf("\n" + JSON.stringify(name) + ": ");
  if (from < 0) return all[name];
  filled.add(name);
  const m = all[name] || (all[name] = {});
  const has = JSON.parse(names.slice(names.indexOf(": ", from) + 2, names.indexOf("\n", from + 1)).replace(/,$/, ""));
  for (const [k, what] of Object.entries(has)) {
    if (Object.prototype.hasOwnProperty.call(m, k)) { if (k === "constants" && what && what.v) for (const c in what.v) if (!(c in m[k])) m[k][c] = what.v[c]; continue; }
    const value = k in m ? (typeof m[k] === "function" ? m[k].bind(m) : m[k]) : what && "v" in what ? what.v : name === "process" || name === "console" ? undefined : what === 0 ? absent(name, k)[k] : /^(default)?[a-z]*Symbol|^k[A-Z]|sensitiveHeaders/.test(k) ? Symbol(k) : {};
    try { Object.defineProperty(m, k, { value, enumerable: true, writable: true, configurable: true }); } catch {}
  }
  return m;
};
I.expose({ Buffer, process, setTimeout, clearTimeout, setInterval, clearInterval, setImmediate, clearImmediate, global: G });
