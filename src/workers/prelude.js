// Runtime prelude for fucf Workers: the bindings, the Cache API, WebCrypto,
// the console, and how each handler of a script is called, on top of the host
// functions of mod.rs, crypto.rs, text.rs and web.rs. The web platform itself
// (streams, events, bodies, fetch, …) is in js/*.js, see `I.part` below.
// `globalThis.__hooks` is what the host calls when something the script waits
// for has come (ops.rs); it is taken away before the script runs.
(function () {
  "use strict";
  const JSON = { parse: globalThis.JSON.parse, stringify: globalThis.JSON.stringify };
  // The parts of the runtime (js/*.js), each a function of the internals `I`
  // they share: `I.expose` makes names global. The first two are part of
  // every context, the rest is evaluated when a script first names something
  // of it (`lazy`): a context is set up faster without them.
  const I = {
    bodyLimit: __BODY_LIMIT,
    expose(names) {
      for (const k of Object.keys(names)) Object.defineProperty(globalThis, k, { value: names[k], writable: true, configurable: true, enumerable: false });
    },
    part(name) { __part(name)(I); },
  };
  I.utf8 = (s) => new Uint8Array(__textBytes(s));
  I.buffers = { text: __bufferText, bytes: __bufferBytes, find: __bufferFind, compare: __bufferCompare };
  I.JSON = JSON;
  I.decodeUtf8 = (b) => __textDecode("utf-8", exactBuffer(toUint8(b)), false, false);
  I.isBlob = (v) => I.Blob !== undefined && v instanceof I.Blob;
  I.isFormData = (v) => I.FormData !== undefined && v instanceof I.FormData;
  function lazy(part, names, more) {
    let loaded = false;
    const load = () => { if (!loaded) { loaded = true; I.part(part); } };
    for (const k of names) {
      Object.defineProperty(globalThis, k, {
        get() { load(); return globalThis[k]; },
        set(v) { Object.defineProperty(globalThis, k, { value: v, writable: true, configurable: true, enumerable: false }); },
        configurable: true, enumerable: false,
      });
    }
    // functions of `I` that are there once the part is
    for (const k of more || []) I[k] = (...args) => { const stub = I[k]; load(); if (I[k] === stub) throw new Error("no " + k); return I[k](...args); };
  }
  I.part("dates");
  I.part("streams");
  I.part("web");
  I.nativeIntl = Intl;
  lazy("intl", ["Intl"], ["localeDate", "localeNumber"]);
  {
    const method = (P, k, f) => Object.defineProperty(P, k, { value: f, writable: true, configurable: true, enumerable: false });
    method(Date.prototype, "toLocaleString", function toLocaleString(locales, options) { return I.localeDate(this, "any", locales, options); });
    method(Date.prototype, "toLocaleDateString", function toLocaleDateString(locales, options) { return I.localeDate(this, "date", locales, options); });
    method(Date.prototype, "toLocaleTimeString", function toLocaleTimeString(locales, options) { return I.localeDate(this, "time", locales, options); });
    method(Number.prototype, "toLocaleString", function toLocaleString(locales, options) { return I.localeNumber(Number.prototype.valueOf.call(this), locales, options); });
    method(BigInt.prototype, "toLocaleString", function toLocaleString(locales, options) { return I.localeNumber(BigInt.prototype.valueOf.call(this), locales, options); });
  }
  lazy("forms", ["Blob", "File", "FormData"], ["parseForm", "encodeForm", "dataUrl", "blobBytes"]);
  lazy("extras", ["CompressionStream", "DecompressionStream", "TextEncoderStream", "TextDecoderStream", "MessageChannel", "MessagePort", "EventSource"]);
  lazy("sockets", ["WebSocket", "WebSocketPair"], ["openSocket", "handSocket"]);
  I.socketNews = () => {};
  I.socketsClosed = async () => {};
  I.forgetSockets = () => {};
  lazy("crypto", ["crypto", "CryptoKey", "Crypto", "SubtleCrypto"], ["cryptoNative"]);
  lazy("html", ["HTMLRewriter"]);
  lazy("urlpattern", ["URLPattern"]);
  const { Headers, Request, Response, fetch, EventTarget, Event } = globalThis;
  const { kB, op, trusted } = I;

  // ---- Cache API ----
  // `caches.default` and `caches.open(name)`: what `put` keeps stays on this
  // node, for this script and zone alone (src/edge/cacheapi.rs). The errors
  // and what is dropped without one are Cloudflare's.
  const CACHE_GUARD = {};
  class Cache {
    #name;
    constructor(guard, name) {
      if (guard !== CACHE_GUARD) throw new TypeError("Illegal constructor");
      this.#name = name;
    }
    // the request as its key; undefined for one that no GET can have kept
    static #key(input, options) {
      const req = input instanceof Request ? input : new Request(input);
      if (req.method !== "GET" && !(options && options.ignoreMethod)) return undefined;
      return req;
    }
    static #url(req) { const h = req.url.indexOf("#"); return h < 0 ? req.url : req.url.slice(0, h); }
    async match(request, options) {
      const req = Cache.#key(request, options);
      if (req === undefined) return undefined;
      const out = JSON.parse(__cacheMatch(JSON.stringify({ name: this.#name, url: Cache.#url(req), headers: req.headers.__fucfH })));
      if (out === null) return undefined;
      out.url = req.url;
      return I.responseOf(out);
    }
    async put(request, response) {
      const req = request instanceof Request ? request : new Request(request);
      if (!(response instanceof Response)) throw new TypeError("Cache.put() takes a Response");
      if (req.method !== "GET") throw new TypeError("Cannot cache response to non-GET request.");
      if (response.status === 206) throw new TypeError("Cannot cache response to a range request (206 Partial Content).");
      if ((response.headers.get("vary") || "").split(",").some((v) => v.trim() === "*")) {
        throw new TypeError("Cannot cache response with 'Vary: *' header.");
      }
      let body;
      try { body = await I.handOverWhole(response[kB]); } catch (e) {
        // (one too large to keep is not kept, and says nothing)
        if (e instanceof RangeError) return;
        throw e;
      }
      __cachePut(JSON.stringify({
        name: this.#name, url: Cache.#url(req), status: response.status, headers: response.headers.__fucfH, body: body.text, bodyId: body.id,
      }));
    }
    async delete(request, options) {
      const req = Cache.#key(request, options);
      if (req === undefined) return false;
      return __cacheDelete(JSON.stringify({ name: this.#name, url: Cache.#url(req) }));
    }
  }
  class CacheStorage {
    #default;
    constructor(guard) {
      if (guard !== CACHE_GUARD) throw new TypeError("Illegal constructor");
      this.#default = new Cache(CACHE_GUARD, "");
    }
    get default() { return this.#default; }
    async open(name) {
      if (name === undefined) throw new TypeError("caches.open() takes a name");
      // (the default cache is none of the named ones, whatever they are called)
      return new Cache(CACHE_GUARD, "=" + String(name));
    }
  }
  const caches = new CacheStorage(CACHE_GUARD);

  const hiddenOn = (o, k, value) => Object.defineProperty(o, k, { value, writable: true, configurable: true, enumerable: false });

  // ---- console ----
  // A value as the log shows it, much as Node.js prints one.
  let quoted = JSON.stringify;
  const INSPECT = Symbol.for("nodejs.util.inspect.custom");
  function show(v, depth, seen) {
    if (typeof v === "string") return quoted(v);
    if (typeof v === "bigint") return v + "n";
    if (typeof v === "function") return (/^class\b/.test(Function.prototype.toString.call(v)) ? "[class " + (v.name || "(anonymous)") : "[Function" + (v.name ? ": " + v.name : " (anonymous)")) + "]";
    if (v === null || typeof v !== "object") return Object.is(v, -0) ? "-0" : String(v);
    if (v instanceof Error) {
      const text = errorText(v);
      const more = Object.keys(v).filter((k) => k !== "stack" && k !== "message");
      return more.length && depth > 0 ? text + " " + fields(v, more, depth, seen) : text;
    }
    const own = v[INSPECT];
    if (typeof own === "function" && own !== I.inspect) {
      const text = own.call(v, depth, { depth, stylize: String }, (x) => show(x, depth, seen));
      if (text !== v) return typeof text === "string" ? text : show(text, depth, seen);
    }
    if (v instanceof Date) return isNaN(v) ? "Invalid Date" : v.toISOString();
    if (v instanceof RegExp || v instanceof URL || v instanceof URLSearchParams) return String(v);
    if (v instanceof Number || v instanceof String || v instanceof Boolean) return "[" + v.constructor.name + ": " + show(v.valueOf(), 0, seen) + "]";
    if (seen.includes(v)) return "[Circular]";
    if (v instanceof Promise) return "Promise {}";
    const name = v.constructor && v.constructor.name && v.constructor !== Object ? v.constructor.name + " " : "";
    if (depth === 0) return Array.isArray(v) ? "[Array]" : "[" + (name.trim() || "Object") + "]";
    seen = seen.concat([v]);
    const inner = (x) => show(x, depth - 1, seen);
    const cutAt = (list) => (list.length > 100 ? list.slice(0, 100).concat("... " + (list.length - 100) + " more items") : list);
    if (Array.isArray(v)) return v.length ? "[ " + cutAt(v.slice(0, 101).map(inner).concat(new Array(Math.max(0, v.length - 101)).fill(""))).join(", ") + " ]" : "[]";
    if (v instanceof ArrayBuffer) return "ArrayBuffer { byteLength: " + v.byteLength + " }";
    if (ArrayBuffer.isView(v) && !(v instanceof DataView)) return name.trim() + "(" + v.length + ") [ " + cutAt(Array.from(v.subarray(0, 101), String).concat(new Array(Math.max(0, v.length - 101)).fill(""))).join(", ") + " ]";
    if (v instanceof Map) return "Map(" + v.size + ") {" + (v.size ? " " + cutAt(Array.from(v, ([k, x]) => inner(k) + " => " + inner(x))).join(", ") + " " : "") + "}";
    if (v instanceof Set) return "Set(" + v.size + ") {" + (v.size ? " " + cutAt(Array.from(v, inner)).join(", ") + " " : "") + "}";
    if (v instanceof Headers) return "Headers(" + v.__fucfH.length + ") { " + Array.from(v, ([k, x]) => show(k, 0, seen) + " => " + show(x, 0, seen)).join(", ") + " }";
    if (v instanceof Request) return "Request { method: " + show(v.method, 0, seen) + ", url: " + show(v.url, 0, seen) + ", headers: " + inner(v.headers) + " }";
    if (v instanceof Response) return "Response { status: " + v.status + ", url: " + show(v.url, 0, seen) + ", headers: " + inner(v.headers) + " }";
    return name + fields(v, Object.keys(v), depth, seen);
  }
  const fields = (v, keys, depth, seen) => {
    if (!keys.length) return "{}";
    const next = seen.includes(v) ? seen : seen.concat([v]);
    return "{ " + keys.slice(0, 100).map((k) => {
      const d = Object.getOwnPropertyDescriptor(v, k);
      return (/^[A-Za-z_$][\w$]*$/.test(k) ? k : JSON.stringify(k)) + ": " + (d && d.get ? "[Getter]" : show(v[k], depth - 1, next));
    }).join(", ") + (keys.length > 100 ? ", ..." : "") + " }";
  };
  // an error with where it came from, whichever of the two the engine puts into `stack`
  function errorText(e, before) {
    let head = "Error";
    try { head = String(e.name) + (e.message ? ": " + e.message : ""); } catch (x) { /* a getter threw */ }
    const stack = typeof e.stack === "string" ? e.stack.trim() : "";
    let text = stack === "" ? head : stack.includes(e.message) ? stack : head + "\n" + stack;
    if ("cause" in e && e.cause !== undefined && e.cause !== e) text += "\n  [cause]: " + (e.cause instanceof Error ? (before && before.includes(e.cause) ? "[Circular]" : errorText(e.cause, [...(before || []), e])) : show(e.cause, 2, []));
    return text;
  }
  // (what cannot be looked at, such as a getter that throws, is no reason to end the script)
  const shown = (v, depth) => { try { return show(v, depth, []); } catch (e) { return typeof v === "function" ? "[Function]" : "[Object]"; } };
  I.show = (v) => (typeof v === "string" ? v : shown(v, 2));
  // the arguments as one line, `%s` and its like filled in
  const fmt = (args) => {
    args = Array.from(args);
    let head = "";
    if (typeof args[0] === "string" && args.length > 1 && args[0].includes("%")) {
      head = args.shift().replace(/%([sdifjoOc%])/g, (all, k) => {
        if (k === "%") return "%";
        if (!args.length) return all;
        const v = args.shift();
        if (k === "s") return typeof v === "string" ? v : shown(v, 0);
        if (typeof v === "symbol" && "dif".includes(k)) return "NaN";
        try {
          if (k === "d") return String(typeof v === "object" ? NaN : Number(v));
          if (k === "i") return String(parseInt(v, 10));
          if (k === "f") return String(parseFloat(v));
          if (k === "j") return JSON.stringify(v);
        } catch (e) { return k === "j" && e instanceof TypeError ? "[Circular]" : "NaN"; }
        if (k === "c") return "";
        return shown(v, 4);
      });
      if (args.length) head += " ";
    }
    return head + args.map(I.show).join(" ");
  };
  const console = {};
  {
    let indent = "";
    const counts = new Map(), started = new Map();
    const say = (level, text) => __log(level + ": " + indent + (indent && text.includes("\n") ? text.replace(/\n/g, "\n" + indent) : text));
    for (const level of ["log", "info", "warn", "error", "debug"]) console[level] = (...args) => say(level, fmt(args));
    const label = (l) => (l === undefined ? "default" : String(l));
    console.trace = (...args) => say("log", "Trace: " + fmt(args));
    console.assert = (ok, ...args) => { if (!ok) say("error", "Assertion failed" + (args.length ? ": " + fmt(args) : "")); };
    console.dir = (v) => say("log", show(v, 4, []));
    console.dirxml = console.log;
    console.table = (v) => say("log", show(v, 3, []));
    console.group = (...args) => { if (args.length) say("log", fmt(args)); indent += "  "; };
    console.groupCollapsed = console.group;
    console.groupEnd = () => { indent = indent.slice(2); };
    console.count = (l) => { l = label(l); const n = (counts.get(l) || 0) + 1; counts.set(l, n); say("log", l + ": " + n); };
    console.countReset = (l) => { counts.delete(label(l)); };
    console.time = (l) => { started.set(label(l), Date.now()); };
    console.timeLog = (l, ...args) => { l = label(l); if (started.has(l)) say("log", l + ": " + (Date.now() - started.get(l)) + "ms" + (args.length ? " " + fmt(args) : "")); };
    console.timeEnd = (l) => { console.timeLog(l); started.delete(label(l)); };
    for (const k of ["clear", "profile", "profileEnd", "timeStamp"]) console[k] = () => {};
  }

  // ---- Base64 / UTF-8 / TypedArray helpers ----
  // Base64 and text decoding are done by the host (text.rs): in JS they were
  // loops over every byte, far too slow in this engine for anything big.
  function exactBuffer(u8) {
    const whole = u8.buffer instanceof ArrayBuffer && u8.byteOffset === 0 && u8.byteLength === u8.buffer.byteLength;
    return whole ? u8.buffer : u8.slice().buffer;
  }
  function bytesToB64(bytes) {
    return __b64enc(exactBuffer(toUint8(bytes)));
  }
  function b64ToBytes(b64) {
    return new Uint8Array(__b64dec(String(b64)));
  }
  function toUint8(data) {
    // (of a subclass, like Buffer, `slice` may be another one)
    if (data instanceof Uint8Array) return Object.getPrototypeOf(data) === Uint8Array.prototype ? data : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    if (data instanceof ArrayBuffer) return new Uint8Array(data);
    if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    throw new TypeError("Expected BufferSource");
  }

  class TextEncoder {
    get encoding() { return "utf-8"; }
    encode(input) {
      return new Uint8Array(__textBytes(input === undefined ? "" : String(input)));
    }
    encodeInto(input, dest) {
      const bytes = this.encode(input);
      // whole characters only, as the standard has it
      let n = Math.min(bytes.length, dest.length);
      while (n > 0 && n < bytes.length && (bytes[n] & 0xc0) === 0x80) n--;
      dest.set(bytes.subarray(0, n));
      const read = new TextDecoder("utf-8", { ignoreBOM: true }).decode(bytes.subarray(0, n)).length;
      return { read, written: n };
    }
  }
  Object.defineProperty(TextEncoder.prototype, Symbol.toStringTag, { value: "TextEncoder", configurable: true });
  class TextDecoder {
    #name; #fatal; #ignoreBOM; #open = null;
    constructor(label, options) {
      const name = __encodingName(label === undefined ? "utf-8" : String(label));
      if (name === null) throw new RangeError('"' + label + '" is not a valid encoding.');
      this.#name = name;
      this.#fatal = !!(options && options.fatal);
      this.#ignoreBOM = !!(options && options.ignoreBOM);
    }
    get encoding() { return this.#name; }
    get fatal() { return this.#fatal; }
    get ignoreBOM() { return this.#ignoreBOM; }
    decode(input, options) {
      const more = !!(options && options.stream);
      if (input === undefined || input === null) input = new Uint8Array(0);
      const bytes = exactBuffer(toUint8(input));
      if (!more && this.#open === null) return bytes.byteLength === 0 ? "" : __textDecode(this.#name, bytes, this.#fatal, this.#ignoreBOM);
      // (a character may be cut in two: the host keeps the rest of it)
      if (this.#open === null) this.#open = __textDecoder(this.#name, this.#fatal, this.#ignoreBOM);
      const id = this.#open;
      if (!more) this.#open = null;
      try { return __textDecodeStream(id, bytes, !more); } catch (e) { this.#open = null; throw e; }
    }
  }
  Object.defineProperty(TextDecoder.prototype, Symbol.toStringTag, { value: "TextDecoder", configurable: true });
  Object.assign(I, { exactBuffer, toUint8, bytesToB64, b64ToBytes });
  const _enc = new TextEncoder();
  const _dec = new TextDecoder();

  const invalidCharacter = (f, message) => (s) => { try { return f(String(s)); } catch (e) { throw new DOMException(message, "InvalidCharacterError"); } };
  I.expose({
    btoa: invalidCharacter(__btoa, "btoa() can only operate on characters in the Latin1 (ISO/IEC 8859-1) range."),
    atob: invalidCharacter(__atob, "atob() called with invalid base64-encoded data. (Only whitespace, '+', '/', alphanumeric ASCII, and up to two terminal '=' signs when the input data length is divisible by 4 are allowed.)"),
  });
  // what every runtime a script was written for has, and this engine has not
  if (typeof Error.captureStackTrace !== "function") hiddenOn(Error, "captureStackTrace", (o) => { if (!("stack" in o)) hiddenOn(o, "stack", String(new Error().stack || "")); });
  if (typeof Error.isError !== "function") hiddenOn(Error, "isError", (e) => e instanceof Error);
  if (typeof Array.fromAsync !== "function") {
    hiddenOn(Array, "fromAsync", async function (items, map, self) {
      const out = [];
      if (items && (typeof items[Symbol.asyncIterator] === "function" || typeof items[Symbol.iterator] === "function")) for await (const x of items) out.push(map ? await map.call(self, x, out.length) : x);
      else for (let i = 0; i < Math.trunc(items.length) || 0; i++) { const x = await items[i]; out.push(map ? await map.call(self, x, i) : x); }
      return out;
    });
  }
  if (typeof Uint8Array.fromHex !== "function") {
    const hex = (s) => {
      if (typeof s !== "string") throw new TypeError("expected a string");
      const b = s.length % 2 ? null : new Uint8Array(__bufferBytes(s, "hex"));
      if (b === null || b.length !== s.length / 2) throw new SyntaxError("Input string must contain hex characters in even length");
      return b;
    };
    hiddenOn(Uint8Array, "fromHex", (s) => hex(s));
    hiddenOn(Uint8Array.prototype, "toHex", function toHex() { return __bufferText(exactBuffer(toUint8(this)), "hex"); });
    hiddenOn(Uint8Array.prototype, "setFromHex", function setFromHex(s) { const b = hex(s).subarray(0, this.length); this.set(b); return { read: b.length * 2, written: b.length }; });
    hiddenOn(Uint8Array.prototype, "setFromBase64", function setFromBase64(s, options) { const b = Uint8Array.fromBase64(s, options), n = b.length > this.length ? this.length - (this.length % 3) : b.length; this.set(b.subarray(0, n)); return { read: n === b.length ? s.length : (n / 3) * 4, written: n }; });
  }
  // Uint8Array.fromBase64 / toBase64 (ES2026), where the engine has not got them
  if (typeof Uint8Array.fromBase64 !== "function") {
    Object.defineProperty(Uint8Array, "fromBase64", {
      value(s, options) {
        if (typeof s !== "string") throw new TypeError("expected a string");
        if (options && options.alphabet === "base64url") {
          if (/[+/]/.test(s)) throw new SyntaxError("not base64url");
          s = s.replace(/-/g, "+").replace(/_/g, "/");
        } else if (/[-_]/.test(s)) throw new SyntaxError("not base64");
        try { return b64ToBytes(s); } catch (e) { throw new SyntaxError(String(e && e.message || e)); }
      },
      writable: true, configurable: true,
    });
  }
  if (typeof Uint8Array.prototype.toBase64 !== "function") {
    Object.defineProperty(Uint8Array.prototype, "toBase64", {
      value(options) {
        let s = bytesToB64(this);
        if (options && options.alphabet === "base64url") s = s.replace(/\+/g, "-").replace(/\//g, "_");
        if (options && options.omitPadding) s = s.replace(/=+$/, "");
        return s;
      },
      writable: true, configurable: true,
    });
  }

  // ---- KV & D1 Binding Builders ----
  function decodeKvVal(b64, type) {
    if (b64 === null || b64 === undefined) return null;
    const u8 = b64ToBytes(b64);
    if (!type || type === "text") return _dec.decode(u8);
    if (type === "json") return JSON.parse(_dec.decode(u8));
    if (type === "arrayBuffer") return u8.buffer;
    if (type === "stream") return u8.byteLength ? new Response(u8).body : new Response("").body;
    throw new TypeError("Unsupported KV type: " + type);
  }

  // an object of a class that has a name and no more
  const named = (name, o) => {
    const P = {};
    Object.defineProperty(P, "constructor", { value: { [name]: class { constructor() { throw new TypeError("Illegal constructor"); } } }[name], writable: true, configurable: true });
    Object.defineProperty(P, Symbol.toStringTag, { value: name, configurable: true });
    for (const k of Object.keys(o)) Object.defineProperty(P, k, { value: o[k], writable: true, configurable: true });
    return Object.create(P);
  };
  // the words Cloudflare's KV refuses a key, a type or a time with
  const kvKey = (k, what) => {
    k = String(k);
    if (k === "") throw new TypeError("Key name cannot be empty.");
    if (k === "." || k === "..") throw new TypeError('"' + k + '" is not allowed as a key name.');
    const n = _enc.encode(k).length;
    if (n > 512) throw new Error("KV " + what + " failed: 414 UTF-8 encoded length of " + n + " exceeds key length limit of 512.");
    return k;
  };
  const kvType = (opts, many) => {
    const t = (typeof opts === "string" ? opts : opts && opts.type) || "text";
    if (!["text", "json", "arrayBuffer", "stream"].includes(t)) throw new TypeError('Unknown response type. Possible types are "text", "arrayBuffer", "json", and "stream".');
    if (many && t !== "text" && t !== "json") throw new Error('KV GET_BULK failed: 400 "' + t + '" is not a valid type. Use "json" or "text"');
    const ttl = opts && typeof opts === "object" ? opts.cacheTtl : undefined;
    if (ttl !== undefined && ttl !== null && !(Number(ttl) >= 30)) throw new Error("KV GET failed: 400 Invalid cache_ttl of " + ttl + ". Cache TTL must be at least 30.");
    return t;
  };
  const kvSeconds = (v, name) => {
    if (v === undefined || v === null) return undefined;
    const n = Math.trunc(Number(v)) || 0;
    if (n <= 0) throw new Error("KV PUT failed: 400 Invalid " + name + " of " + n + ". Please specify integer greater than 0.");
    if (name === "expiration_ttl" && n < 60) throw new Error("KV PUT failed: 400 Invalid expiration_ttl of " + n + ". Expiration TTL must be at least 60.");
    if (name === "expiration" && n * 1000 <= Date.now()) throw new Error("KV PUT failed: 400 Invalid expiration of " + n + ". Please specify integer greater than the current number of seconds since the UNIX epoch.");
    return n;
  };
  function makeKvBinding(nsId) {
    return named("KvNamespace", {
      get(keyOrKeys, opts) {
        try {
          const t = kvType(opts, Array.isArray(keyOrKeys));
          if (Array.isArray(keyOrKeys)) {
            const rows = JSON.parse(__kvGet(JSON.stringify({ ns_id: nsId, keys: keyOrKeys.map((k) => kvKey(k, "GET_BULK")) })));
            const m = new Map();
            rows.forEach((r) => m.set(r.key, decodeKvVal(r.value_b64, t)));
            return Promise.resolve(m);
          }
          const rows = JSON.parse(__kvGet(JSON.stringify({ ns_id: nsId, keys: [kvKey(keyOrKeys, "GET")] })));
          return Promise.resolve(decodeKvVal(rows[0].value_b64, t));
        } catch (e) { return Promise.reject(e); }
      },
      getWithMetadata(keyOrKeys, opts) {
        try {
          const t = kvType(opts, Array.isArray(keyOrKeys));
          if (Array.isArray(keyOrKeys)) {
            const rows = JSON.parse(__kvGet(JSON.stringify({ ns_id: nsId, keys: keyOrKeys.map((k) => kvKey(k, "GET_BULK")) })));
            const m = new Map();
            rows.forEach((r) => m.set(r.key, { value: decodeKvVal(r.value_b64, t), metadata: r.metadata ?? null }));
            return Promise.resolve(m);
          }
          const rows = JSON.parse(__kvGet(JSON.stringify({ ns_id: nsId, keys: [kvKey(keyOrKeys, "GET")] })));
          return Promise.resolve({
            value: decodeKvVal(rows[0].value_b64, t),
            metadata: rows[0].metadata ?? null,
            cacheStatus: null,
          });
        } catch (e) { return Promise.reject(e); }
      },
      async put(key, value, opts) {
          opts = opts || {};
          if (value instanceof ReadableStream) value = new Uint8Array(await new Response(value).arrayBuffer());
          let value_b64;
          if (typeof value === "string") value_b64 = bytesToB64(_enc.encode(value));
          else if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) value_b64 = bytesToB64(toUint8(value));
          else if (value === undefined) throw new TypeError("Failed to execute 'put' on 'KvNamespace': parameter 2 is not of type 'string or JsObject'.");
          else if (value !== null && typeof value === "object") throw new TypeError("KV put() accepts only strings, ArrayBuffers, ArrayBufferViews, and ReadableStreams as values.");
          else value_b64 = bytesToB64(_enc.encode(String(value)));
          const about = opts.metadata === undefined || opts.metadata === null ? undefined : JSON.stringify(opts.metadata);
          if (about !== undefined && _enc.encode(about).length > 1024) throw new Error("KV PUT failed: 413 Metadata length of " + _enc.encode(about).length + " exceeds limit of 1024.");
          __kvPut(JSON.stringify({
            ns_id: nsId,
            key: kvKey(key, "PUT"),
            value_b64,
            expiration: kvSeconds(opts.expiration, "expiration"),
            expirationTtl: kvSeconds(opts.expirationTtl, "expiration_ttl"),
            metadata: opts.metadata === undefined || opts.metadata === null ? undefined : opts.metadata,
          }));
      },
      delete(key) {
        try {
          __kvDelete(JSON.stringify({ ns_id: nsId, key: kvKey(key, "DELETE") }));
          return Promise.resolve();
        } catch (e) { return Promise.reject(e); }
      },
      list(opts) {
        try {
          opts = opts || {};
          const limit = Math.trunc(Number(opts.limit)) || undefined;
          if (limit > 1000) throw new Error("KV GET failed: 400 Invalid key_count_limit of " + limit + ". Please specify an integer less than 1000.");
          if (limit < 0) throw new Error("KV GET failed: 400 Invalid key_count_limit of " + limit + ". Please specify an integer greater than 0.");
          const got = JSON.parse(__kvList(JSON.stringify({
            ns_id: nsId,
            prefix: opts.prefix == null ? undefined : String(opts.prefix),
            limit,
            cursor: opts.cursor == null ? undefined : String(opts.cursor),
          })));
          const out = { keys: got.keys.map((k) => ({ name: k.name, ...k })), list_complete: got.list_complete };
          if (!got.list_complete) out.cursor = got.cursor;
          out.cacheStatus = null;
          return Promise.resolve(out);
        } catch (e) { return Promise.reject(e); }
      },
    });
  }

  // an error of D1's, as Cloudflare makes one: its cause has the message alone
  const d1Error = (message) => new Error(message, { cause: new Error(message.replace(/^D1_\w+: /, "")) });
  const d1Try = (f) => { try { return Promise.resolve(f()); } catch (e) { return Promise.reject(e); } };
  function encodeD1Param(v) {
    if (v === null || typeof v === "boolean" || typeof v === "number" || typeof v === "string") return v;
    if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) return { __d1_blob: bytesToB64(toUint8(v)) };
    if (Array.isArray(v) && v.every((x) => typeof x === "number" && x >= 0 && x < 256)) return { __d1_blob: bytesToB64(Uint8Array.from(v)) };
    throw d1Error("D1_TYPE_ERROR: Type '" + typeof v + "' not supported for value '" + String(v) + "'");
  }
  function decodeD1Val(v) {
    if (v && typeof v === "object" && !Array.isArray(v) && typeof v.__d1_blob === "string") {
      return b64ToBytes(v.__d1_blob).buffer;
    }
    if (Array.isArray(v)) return v.map(decodeD1Val);
    if (v && typeof v === "object") {
      const out = {};
      Object.keys(v).forEach((k) => { out[k] = decodeD1Val(v[k]); });
      return out;
    }
    return v;
  }
  // the rows of a result, their columns in the order of the query
  function d1Result(r) {
    if (!r || typeof r !== "object" || !Array.isArray(r.results)) return decodeD1Val(r);
    const columns = Array.isArray(r.columns) ? r.columns : null;
    const results = r.results.map((row) => {
      if (columns === null) return decodeD1Val(row);
      const out = {};
      for (const k of columns) out[k] = decodeD1Val(row[k]);
      return out;
    });
    return { success: r.success, meta: r.meta, results };
  }
  // `exec` takes one query a line, also without semicolons
  const D1_LINE = /^\s*(CREATE|INSERT|UPDATE|DELETE|DROP|ALTER|PRAGMA)\b/i;
  const d1Lines = (sql) => {
    const lines = sql.split("\n").filter((l) => l.trim() !== "");
    return lines.length > 1 && !sql.includes(";") && lines.every((l) => D1_LINE.test(l)) ? lines.join(";\n") : sql;
  };
  // D1: a write runs on the database's primary node, wherever the Worker
  // runs; a read is answered here unless a session asks for more. A session
  // (withSession) keeps the bookmark of the newest copy it has read from, so
  // that its later reads see at least that much.
  function makeD1Binding(dbId) {
    function d1Call(fn, session, payload) {
      payload.db_id = dbId;
      payload.wrap = true;
      if (session) {
        if (session.bookmark) payload.bookmark = session.bookmark;
        else if (session.constraint) payload.constraint = session.constraint;
      }
      let res;
      try { res = JSON.parse(fn(JSON.stringify(payload))); } catch (e) { throw d1Error(String(e && e.message)); }
      if (session && res.bm && (!session.bookmark || res.bm > session.bookmark)) session.bookmark = res.bm;
      return res.v;
    }
    class D1PreparedStatement {
      constructor(sql, params, session) {
        this._sql = String(sql);
        this._params = params || [];
        this._session = session || null;
      }
      bind(...vals) {
        const encoded = vals.map(encodeD1Param);
        return new D1PreparedStatement(this._sql, encoded, this._session);
      }
      first(col) {
        return d1Try(() => {
          const res = d1Call(__d1Query, this._session, { sql: this._sql, params: this._params, raw: true, column_names: true, first_col: "" });
          if (!Array.isArray(res) || res.length < 2) return null;
          const row = {};
          res[0].forEach((k, i) => { row[k] = decodeD1Val(res[1][i]); });
          if (col === undefined) return row;
          if (row[col] === undefined) throw d1Error("D1_COLUMN_NOTFOUND: Column not found (" + col + ")");
          return row[col];
        });
      }
      run() { return d1Try(() => d1Result(d1Call(__d1Query, this._session, { sql: this._sql, params: this._params }))); }
      all() { return this.run(); }
      raw(opts) { return d1Try(() => decodeD1Val(d1Call(__d1Query, this._session, { sql: this._sql, params: this._params, raw: true, column_names: !!(opts && opts.columnNames) }))); }
    }
    const batchOf = (session) => (stmts) => {
      try {
        const payload = stmts.map((s) => ({ sql: s._sql, params: s._params }));
        const res = d1Call(__d1Batch, session, { statements: payload });
        return Promise.resolve(res.map(d1Result));
      } catch (e) { return Promise.reject(e); }
    };
    return named("D1Database", {
      prepare(sql) { return new D1PreparedStatement(sql, [], null); },
      batch: batchOf(null),
      exec(sql) {
        return d1Try(() => {
          try { return d1Call(__d1Exec, null, { sql: d1Lines(String(sql)) }); } catch (e) { throw d1Error(e.message.replace(/^D1_ERROR: /, "D1_EXEC_ERROR: ")); }
        });
      },
      // "first-unconstrained" (the default): the first read may be answered
      // by any copy; "first-primary": by the primary; or a bookmark from
      // getBookmark() of an earlier session: by a copy at least that new.
      withSession(start) {
        const s = String(start === undefined || start === null ? "first-unconstrained" : start);
        const session = s === "first-primary" || s === "first-unconstrained"
          ? { constraint: s, bookmark: null }
          : { constraint: null, bookmark: s };
        return {
          prepare(sql) { return new D1PreparedStatement(sql, [], session); },
          batch: batchOf(session),
          getBookmark() { return session.bookmark; },
        };
      },
    });
  }
  // ---- Hyperdrive (PostgreSQL) ----
  // Parameters go as PostgreSQL text, the way node-postgres sends them;
  // results come back as text and are turned into JS values for the
  // types node-postgres turns (bool, int2/int4/oid, float4/float8, json,
  // jsonb, bytea); int8, numeric, dates and the rest stay strings.
  function hdArrayLiteral(arr) {
    return "{" + arr.map((v) => {
      if (v === null || v === undefined) return "NULL";
      if (Array.isArray(v)) return hdArrayLiteral(v);
      const t = encodeHdParam(v);
      return '"' + t.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
    }).join(",") + "}";
  }
  function encodeHdParam(v) {
    if (v === null || v === undefined) return null;
    if (typeof v === "boolean") return v ? "true" : "false";
    if (typeof v === "number" || typeof v === "bigint") return String(v);
    if (typeof v === "string") return v;
    if (v instanceof Date) return v.toISOString();
    if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) {
      const u8 = toUint8(v);
      let hex = "\\x";
      for (let i = 0; i < u8.length; i++) hex += (u8[i] < 16 ? "0" : "") + u8[i].toString(16);
      return hex;
    }
    if (Array.isArray(v)) return hdArrayLiteral(v);
    return JSON.stringify(v);
  }
  function decodeHdVal(v, type) {
    if (v === null) return null;
    switch (type) {
      case 16: return v === "t";
      case 21: case 23: case 26: return parseInt(v, 10);
      case 700: case 701: return parseFloat(v);
      case 114: case 3802: return JSON.parse(v);
      case 17: {
        if (!v.startsWith("\\x")) return v;
        const out = new Uint8Array((v.length - 2) / 2);
        for (let i = 0; i < out.length; i++) out[i] = parseInt(v.slice(2 + 2 * i, 4 + 2 * i), 16);
        return out;
      }
      default: return v;
    }
  }
  function makeHyperdriveBinding(b) {
    return {
      connectionString: b.connectionString,
      host: b.host,
      port: b.port,
      user: b.user,
      password: b.password,
      database: b.database,
      connect() {
        throw new Error("a database driver cannot connect through a Hyperdrive binding here: use its query(sql, params)");
      },
      // query(sql, params) or query({ text, values, rowMode: "array" })
      query(sql, params) {
        try {
          let rowMode = "object";
          if (sql && typeof sql === "object") {
            if (params === undefined) params = sql.values;
            if (sql.rowMode === "array") rowMode = "array";
            sql = sql.text;
          }
          if (typeof sql !== "string") throw new TypeError("query: the SQL must be a string");
          const values = params === undefined || params === null ? [] : Array.from(params).map(encodeHdParam);
          const res = JSON.parse(__hyperdriveQuery(JSON.stringify({ id: b.id, sql, params: values })));
          if (res.error) {
            const e = new Error(res.error.message);
            ["code", "severity", "detail", "hint", "position"].forEach((k) => { if (res.error[k] !== undefined) e[k] = res.error[k]; });
            return Promise.reject(e);
          }
          const types = res.fields.map((f) => f.dataTypeID);
          const rows = res.rows.map((r) => {
            const vals = r.map((v, i) => decodeHdVal(v, types[i]));
            if (rowMode === "array") return vals;
            const o = {};
            res.fields.forEach((f, i) => { o[f.name] = vals[i]; });
            return o;
          });
          return Promise.resolve({ command: res.command, rowCount: res.rowCount, fields: res.fields, rows });
        } catch (e) { return Promise.reject(e); }
      },
    };
  }
  // Workflows (src/workers/workflows.rs): the binding's host calls take and
  // give JSON; an instance is only its id, everything else is asked anew.
  function wfCall(fn, arg) {
    try { return Promise.resolve(JSON.parse(fn(JSON.stringify(arg)))); } catch (e) { return Promise.reject(e); }
  }
  function makeWorkflowInstance(workflow, id) {
    const control = (action) => wfCall(__wfControl, { workflow, id, action }).then(() => undefined);
    return {
      id,
      status() { return wfCall(__wfStatus, { workflow, id }); },
      pause() { return control("pause"); },
      resume() { return control("resume"); },
      terminate() { return control("terminate"); },
      restart() { return control("restart"); },
    };
  }
  function makeWorkflowBinding(workflow) {
    const createMany = (list) => wfCall(__wfCreate, {
      workflow,
      instances: list.map((o) => {
        o = o || {};
        return { id: o.id === undefined || o.id === null ? null : String(o.id), params: o.params === undefined ? null : o.params };
      }),
    });
    return {
      create(opts) { return createMany([opts]).then((ids) => makeWorkflowInstance(workflow, ids[0])); },
      createBatch(list) {
        if (!Array.isArray(list)) return Promise.reject(new TypeError("createBatch takes an array"));
        return createMany(list).then((ids) => ids.map((id) => makeWorkflowInstance(workflow, id)));
      },
      get(id) {
        id = String(id);
        return wfCall(__wfStatus, { workflow, id }).then(() => makeWorkflowInstance(workflow, id));
      },
    };
  }
  class WorkflowEntrypoint {
    constructor(ctx, env) { this.ctx = ctx; this.env = env; }
  }
  // A step error that is not retried, whatever the step's retry limit says.
  class NonRetryableError extends Error {
    constructor(message, name) {
      super(message);
      this.name = name === undefined ? "NonRetryableError" : String(name);
      this.__nonRetryable = true;
    }
  }
  // ---- Analytics Engine ----
  // writeDataPoint({ blobs, doubles, indexes }) returns nothing and never
  // waits: the host checks the point again, cuts an index over 96 bytes and
  // blobs over 16 KiB together, and drops what it cannot keep (see
  // analytics_engine.rs). Wrong types throw a TypeError, as at Cloudflare.
  function aeCell(v, what) {
    if (v === null || v === undefined) return null;
    if (typeof v === "string") return v;
    if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) return { b64: bytesToB64(toUint8(v)) };
    throw new TypeError("writeDataPoint: " + what + " must be strings, ArrayBuffers or null");
  }
  function makeAnalyticsEngineBinding(dataset) {
    return {
      writeDataPoint(point) {
        if (point === undefined || point === null) point = {};
        if (typeof point !== "object" || Array.isArray(point)) throw new TypeError("writeDataPoint: the data point must be an object");
        const list = (k) => {
          const v = point[k];
          if (v === undefined || v === null) return [];
          if (!Array.isArray(v)) throw new TypeError("writeDataPoint: " + k + " must be an array");
          return v;
        };
        const out = {
          blobs: list("blobs").map((v) => aeCell(v, "blobs")),
          doubles: list("doubles").map((v) => {
            if (typeof v === "number") return Number.isFinite(v) ? v : null;
            if (typeof v === "bigint") return Number(v);
            throw new TypeError("writeDataPoint: doubles must be numbers");
          }),
          indexes: list("indexes").map((v) => aeCell(v, "indexes")),
        };
        __aeWrite(JSON.stringify({ dataset, point: out }));
      },
    };
  }
  // `cloudflare:email`: a message for a send_email binding or for
  // `message.reply()`. The host checks and sends it (mod.rs, host_send_email).
  class EmailMessage {
    constructor(from, to, raw) {
      this.from = String(from);
      this.to = to;
      this.raw = raw;
    }
  }
  function emailRawId(raw) {
    const put = (u8) => __bodyPut(u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength));
    if (typeof raw === "string") return Promise.resolve(put(new TextEncoder().encode(raw)));
    if (raw instanceof ArrayBuffer) return Promise.resolve(__bodyPut(raw.slice(0)));
    if (ArrayBuffer.isView(raw)) return Promise.resolve(put(new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength)));
    if (raw instanceof ReadableStream) return new Response(raw).arrayBuffer().then((b) => __bodyPut(b));
    if (raw && typeof raw.arrayBuffer === "function") return Promise.resolve(raw.arrayBuffer()).then((b) => __bodyPut(b));
    if (raw && typeof raw.text === "function") return Promise.resolve(raw.text()).then((t) => put(new TextEncoder().encode(String(t))));
    return Promise.reject(new TypeError("EmailMessage: raw must be a string, an ArrayBuffer, a typed array or a Response"));
  }
  function sendEmail(binding, reply, message) {
    if (!message || typeof message !== "object") return Promise.reject(new TypeError("send() takes an EmailMessage"));
    return emailRawId(message.raw).then((bodyId) => {
      const to = Array.isArray(message.to) ? message.to.map(String) : [String(message.to)];
      const messageId = __sendEmail(JSON.stringify({ binding, reply, from: String(message.from), to, bodyId }));
      return { messageId };
    });
  }
  function makeSendEmailBinding(name) {
    return { send(message) { return sendEmail(name, false, message); } };
  }
  // A kept context (crate::workers::isolate) hands every invocation the same
  // `env`, as Cloudflare does: a script may key a cache on its bindings.
  let builtEnv = null;
  let builtEnvJson = null;
  function buildEnv(envJson) {
    if (builtEnv === null || builtEnvJson !== envJson) {
      builtEnv = makeEnv(envJson);
      builtEnvJson = envJson;
    }
    return builtEnv;
  }
  function makeEnv(envJson) {
    const raw = JSON.parse(envJson);
    // Backward compatibility: if __env is a plain { KEY: "val" } object without __vars, return it directly.
    if (!raw || typeof raw !== "object" || (!raw.__vars && !raw.__kv && !raw.__d1 && !raw.__hd && !raw.__wf && !raw.__ae && !raw.__se)) return raw;
    const env = Object.assign({}, raw.__vars || {});
    if (raw.__kv) Object.keys(raw.__kv).forEach((b) => { env[b] = makeKvBinding(raw.__kv[b]); });
    if (raw.__d1) Object.keys(raw.__d1).forEach((b) => { env[b] = makeD1Binding(raw.__d1[b]); });
    if (raw.__hd) Object.keys(raw.__hd).forEach((b) => { env[b] = makeHyperdriveBinding(raw.__hd[b]); });
    if (raw.__wf) Object.keys(raw.__wf).forEach((b) => { env[b] = makeWorkflowBinding(raw.__wf[b]); });
    if (raw.__ae) Object.keys(raw.__ae).forEach((b) => { env[b] = makeAnalyticsEngineBinding(raw.__ae[b]); });
    if (Array.isArray(raw.__se)) raw.__se.forEach((b) => { env[b] = makeSendEmailBinding(String(b)); });
    return env;
  }

  // ---- What a script is, and what its handlers are given ----
  class WorkerEntrypoint {
    constructor(ctx, env) { this.ctx = ctx; this.env = env; }
  }
  class DurableObject {
    constructor(ctx, env) { this.ctx = ctx; this.env = env; }
  }
  class RpcTarget {}
  const never = () => new Promise(() => {});
  // `addEventListener("fetch", …)`: a script in the service worker's way
  const scope = new EventTarget();
  I.global = scope;
  const listens = new Set();
  I.expose({
    console, caches, Cache, CacheStorage, TextEncoder, TextDecoder,
    addEventListener(type, fn, options) { listens.add(String(type)); if (String(type) === "unhandledrejection") __heedRejections(); scope.addEventListener(type, fn, options); },
    removeEventListener(type, fn, options) { scope.removeEventListener(type, fn, options); },
    dispatchEvent(event) { return scope.dispatchEvent(event); },
    self: globalThis,
  });
  let current = null;
  // the modules of the runtime itself, by name (modules.rs)
  const modules = {
    "cloudflare:workers": () => ({
      WorkerEntrypoint, WorkflowEntrypoint, DurableObject, RpcTarget,
      env: envProxy, waitUntil: (x) => { if (current) current.ctx.waitUntil(x); },
      // (for what `f` starts, and for nobody else)
      withEnv(env, f) {
        const before = __asyncContext();
        __asyncContext(new Map(before).set(GIVEN, env));
        try { return f(); } finally { __asyncContext(before); }
      },
      // What this runtime has not got, for a script that imports it and may never use it.
      ...Object.fromEntries(["RpcStub", "RpcPromise", "RpcProperty", "ServiceStub"].map((k) => [k, { [k]: class { constructor() { throw new TypeError("Illegal constructor"); } } }[k]])),
      ...Object.fromEntries(["withExports", "withEnvAndExports", "abortIsolate", "restore"].map((k) => [k, () => { throw new Error(k + "() is not available in Workers here"); }])),
      exports: {}, cache: {}, tracing: { enterSpan: (name, f, ...args) => f({ isTraced: false, setAttribute() {} }, ...args) },
    }),
    "cloudflare:workflows": () => ({ NonRetryableError }),
    "cloudflare:email": () => ({ EmailMessage }),
    "cloudflare:sockets": () => { if (!I.sockets) I.part("tcp"); return I.sockets; },
  };
  // `import { env } from "cloudflare:workers"`: the bindings, from the script's top level on
  const GIVEN = Symbol("env");
  const envNow = () => { const c = __asyncContext(); return (c && c.get(GIVEN)) || buildEnv(globalThis.__env); };
  const envProxy = new Proxy({}, {
    get(_, k) { return envNow()[k]; },
    has(_, k) { return k in envNow(); },
    ownKeys() { return Reflect.ownKeys(envNow()); },
    getOwnPropertyDescriptor(_, k) { const d = Object.getOwnPropertyDescriptor(envNow(), k); return d && { ...d, configurable: true }; },
  });
  const loaded = new Map();
  I.bindings = () => (globalThis.__env === undefined ? {} : buildEnv(globalThis.__env));
  I.crc32 = __crc32;
  I.heedRejections = __heedRejections;
  I.codecs = { codec: __codec, codecPush: __codecPush };
  I.inspect = (v, o) => {
    quoted = (s) => { const q = s.includes("'") ? (s.includes('"') ? (s.includes("`") ? "'" : "`") : '"') : "'"; const t = JSON.stringify(s).slice(1, -1).replace(/\\"/g, '"'); return q + (q === "'" ? t.replace(/'/g, "\\'") : t) + q; };
    try { return show(v, o && typeof o === "object" && o.depth !== undefined ? (o.depth === null ? Infinity : o.depth + 1) : 3, []); } finally { quoted = JSON.stringify; }
  };
  I.format = fmt;
  // the `node:` modules (js/node.js), under their names with `node:` and without
  let node = false;
  const NODE = new Set(["assert", "assert/strict", "async_hooks", "buffer", "child_process", "cluster", "console", "constants", "crypto", "dgram", "diagnostics_channel", "dns", "dns/promises", "domain", "events", "fs", "fs/promises", "http", "http2", "https", "inspector", "inspector/promises", "module", "net", "os", "path", "path/posix", "path/win32", "perf_hooks", "process", "punycode", "querystring", "readline", "readline/promises", "repl", "stream", "stream/consumers", "stream/promises", "stream/web", "string_decoder", "sys", "timers", "timers/promises", "tls", "trace_events", "tty", "url", "util", "util/types", "v8", "vm", "wasi", "worker_threads", "zlib"]);
  const nodeModule = (name) => {
    if (!node) { node = true; I.part("node"); }
    return I.nodeModules(name) || null;
  };
  I.moduleOf = (name) => {
    if (!loaded.has(name)) loaded.set(name, Object.prototype.hasOwnProperty.call(modules, name) ? modules[name]() : /^(node:)?[a-z0-9_]+(\/[a-z0-9]+)?$/.test(name) && (name.startsWith("node:") || NODE.has(name)) ? nodeModule(name.replace("node:", "")) : null);
    return loaded.get(name);
  };
  // what an `import` that mod.rs, transform turned into a constant reads
  globalThis.__cloudflare = new Proxy({}, { get(_, name) { return I.moduleOf(name) || {}; } });

  // The third argument of a handler. What `waitUntil` is given goes on after
  // the handler returned, and one that fails is written to the log: it takes
  // neither the answer nor the others with it.
  function makeCtx() {
    const waits = [];
    class ExecutionContext {
      get props() { return {}; }
      waitUntil(x) { waits.push(Promise.resolve(x)); quiet(waits[waits.length - 1]); }
      passThroughOnException() { state.passThrough = true; }
    }
    Object.defineProperty(ExecutionContext.prototype, Symbol.toStringTag, { value: "ExecutionContext", configurable: true });
    const state = {
      ctx: new ExecutionContext(),
      waits,
      passThrough: false,
      // (a `waitUntil` may add another one)
      async settled() {
        for (let i = 0; i < waits.length; i++) {
          try { await waits[i]; } catch (e) { __log("error: waitUntil() rejected: " + fmt([e])); }
        }
      },
    };
    current = state;
    return state;
  }
  const quiet = I.quiet;
  // The script's handler `name`: of its default export, an object or a class
  // (WorkerEntrypoint); undefined for none.
  function handlerOf(name, env, ctx) {
    let d = globalThis.__default;
    if (typeof d === "function" && d.prototype && !Object.prototype.hasOwnProperty.call(d, name)) d = new d(ctx, env);
    if (d === undefined || d === null || typeof d[name] !== "function") return undefined;
    return (...args) => d[name](...args);
  }
  // an event for the listeners of the service worker's way
  function eventOf(type, life, more) {
    const e = trusted(Event, type);
    if (I.eventClass[type]) Object.setPrototypeOf(e, I.eventClass[type].prototype);
    const own = { waitUntil: (x) => life.ctx.waitUntil(x), passThroughOnException: () => life.ctx.passThroughOnException(), ...more };
    for (const k of Object.keys(own)) Object.defineProperty(e, k, { value: own[k], configurable: true });
    return e;
  }
  const start = (f) => new Promise((resolve) => resolve(f()));

  // An answer's stream, written to the visitor as the script makes it.
  let writing = null;
  async function pump(stream) {
    let reader = null;
    try {
      reader = stream.getReader();
      writing = reader;
      await I.sendStream(reader, 0);
      writing = null;
      __bodyEnd(0, true);
    } catch (e) {
      const gone = writing === null;
      writing = null;
      __bodyEnd(0, false);
      if (reader) quiet(reader.cancel(e));
      if (!gone && String(e && e.message) !== "the visitor is gone") __log("error: the answer's stream failed: " + fmt([e]));
    }
  }

  globalThis.__run = function (reqJson, envJson) {
    const r = JSON.parse(reqJson);
    const request = new Request(r.url, { method: r.method, redirect: "manual" });
    request.headers.__fucfH = r.headers;
    if (r.hasBody) request[kB] = I.bodyState("id", { id: globalThis.__bodyBase || 0 });
    request.cf = r.cf;
    const env = buildEnv(envJson);
    const life = makeCtx();
    start(() => {
      const handler = handlerOf("fetch", env, life.ctx);
      if (handler) return handler(request, env, life.ctx);
      if (!listens.has("fetch")) throw new Error("the script has no fetch handler");
      let responded, late = false;
      let failed = null;
      const event = eventOf("fetch", life, { request, respondWith(x) { if (late) throw new DOMException("Too late to call FetchEvent.respondWith(). It must be called synchronously in the event handler.", "InvalidStateError"); if (responded !== undefined) throw new DOMException("FetchEvent.respondWith() has already been called.", "InvalidStateError"); responded = Promise.resolve(x); quiet(responded); event.stopImmediatePropagation(); } });
      I.reported = (e) => { failed = failed || { e }; };
      try { scope.dispatchEvent(event); } finally { I.reported = null; late = true; }
      if (responded === undefined && failed) throw failed.e;
      return responded === undefined ? fetch(request) : responded;
    }).then((res) => {
      if (!(res instanceof Response)) throw new TypeError("Incorrect type for Promise: the Promise did not resolve to 'Response'.");
      if (res.__fucfR.webSocket) {
        const headers = res.headers.__fucfH.filter((e) => !e[0].startsWith("sec-websocket-") || e[0] === "sec-websocket-protocol");
        __answer(JSON.stringify({ status: 101, headers, socket: I.handSocket(res.__fucfR.webSocket) }));
        return I.socketsClosed();
      }
      const h = I.handOver(res[kB]);
      const out = { status: res.status, headers: res.headers.__fucfH, encodeBody: res.__fucfR.encodeBody };
      if (h.stream) out.stream = h.length === null || h.length === undefined ? -1 : h.length;
      else if (h.text !== undefined) out.body = h.text;
      else if (h.remote !== undefined) out.remote = h.remote;
      else if (h.id !== undefined) out.bodyId = h.id;
      // the answer stands from here on, whatever becomes of the rest
      __answer(JSON.stringify(out));
      return h.stream ? pump(h.stream) : undefined;
    }).catch((e) => {
      // passThroughOnException(): the origin answers instead (mod.rs, run_at)
      if (!life.passThrough) throw e;
      __answer(JSON.stringify({ status: 500, headers: [], passThrough: fmt([e]) }));
    }).then(() => life.settled()).then(() => I.socketsClosed()).then(uploaded).then(__finished, (e) => __fail(fmt([e])));
  };

  const uploaded = async () => { if (I.uploadsDone) await I.uploadsDone(); };
  globalThis.__runEmail = function (msgJson, envJson) {
    const m = JSON.parse(msgJson);
    const env = buildEnv(envJson);
    const life = makeCtx();
    const forwards = [];
    let rejectReason = null;
    const body = I.bodyState("id", { id: globalThis.__bodyBase || 0 });
    const raw = I.streamOf(body);
    Object.defineProperty(raw, "text", { value: () => I.takeText(body), configurable: true });
    const headers = new Headers();
    headers.__fucfH = m.headers.map(([k, v]) => [k.toLowerCase(), v]);
    const message = {
      from: m.from,
      to: m.to,
      headers,
      rawSize: m.rawSize,
      raw,
      forward(rcptTo) {
        forwards.push(String(rcptTo));
        return Promise.resolve();
      },
      reply(reply) {
        return sendEmail(null, true, reply);
      },
      setReject(reason) {
        rejectReason = String(reason || "rejected");
      },
    };
    start(() => {
      const handler = handlerOf("email", env, life.ctx);
      if (handler) return handler(message, env, life.ctx);
      if (!listens.has("email")) throw new Error("the script has no email handler");
      scope.dispatchEvent(eventOf("email", life, { message }));
    }).then(() => life.settled()).then(() => {
      __answer(JSON.stringify({ reject: rejectReason, forwards }));
      return uploaded().then(__finished);
    }).catch((e) => __fail(fmt([e])));
  };

  globalThis.__runScheduled = function (ctrlJson, envJson) {
    const c = JSON.parse(ctrlJson);
    const env = buildEnv(envJson);
    const life = makeCtx();
    const controller = {
      cron: c.cron,
      type: "scheduled",
      scheduledTime: c.scheduledTime,
      noRetry() {},
    };
    start(() => {
      const handler = handlerOf("scheduled", env, life.ctx);
      if (handler) return handler(controller, env, life.ctx);
      if (!listens.has("scheduled")) throw new Error("the script has no scheduled handler");
      scope.dispatchEvent(eventOf("scheduled", life, { cron: c.cron, scheduledTime: c.scheduledTime, noRetry() {} }));
    }).then(async () => {
      for (let i = 0; i < life.waits.length; i++) await life.waits[i];
      __answer("{}");
      await uploaded();
      __finished();
    }).catch((e) => __fail(fmt([e])));
  };

  // One execution of a workflow instance. `run` is replayed from the top:
  // a step already done hands back its stored result (or its final error),
  // a sleep already over resolves, and the first step that is not done is
  // the one thing this execution does. Once it has settled (or a sleep is
  // reached) the outcome goes to the host and every promise the script waits
  // on from then on stays pending, so `run` stops there; the host stores the
  // outcome and starts the next execution (crate::workers::workflows).
  globalThis.__runWorkflow = function (inputJson, envJson) {
    const input = JSON.parse(inputJson);
    const env = buildEnv(envJson);
    const steps = input.steps || {};
    const own = (name) => (Object.prototype.hasOwnProperty.call(steps, name) ? steps[name] : undefined);
    let done = false;
    let claimed = false;
    const settle = (outcome) => {
      if (done) return;
      done = true;
      __answer(JSON.stringify(outcome));
      __finished();
    };
    const errorOf = (e) => ({
      name: String((e && e.name) || "Error"),
      message: String(e && e.message !== undefined ? e.message : e),
    });
    // the value as JSON (undefined as null), or why it cannot be stored
    const asJson = (v) => {
      try {
        const text = JSON.stringify(v === undefined ? null : v);
        return { ok: true, value: text === undefined ? null : JSON.parse(text) };
      } catch (e) {
        return { ok: false, why: String((e && e.message) || e) };
      }
    };
    const sleepDone = (past) => past && (past.state === "complete" || (past.state === "sleeping" && past.wake <= input.now));
    const step = {
      do(name, config, callback) {
        if (typeof config === "function") { callback = config; config = undefined; }
        name = String(name);
        if (typeof callback !== "function") return Promise.reject(new TypeError("step.do needs a callback"));
        const past = own(name);
        if (past && past.state === "complete") return Promise.resolve(past.result);
        if (past && past.state === "failed") {
          const e = new Error(past.error.message);
          e.name = past.error.name;
          return Promise.reject(e);
        }
        if (done || claimed) return never();
        claimed = true;
        const cfg = asJson(config);
        const config_ = cfg.ok ? cfg.value : null;
        const started = Date.now();
        const attempt = ((past && past.attempts) || 0) + 1;
        return new Promise((resolve) => resolve(callback({ attempt }))).then((result) => {
          const json = asJson(result);
          settle(json.ok
            ? { kind: "step", name, ok: true, result: json.value, config: config_, ms: Date.now() - started }
            : { kind: "step", name, ok: false, error: { name: "TypeError", message: "the step's result is not JSON: " + json.why }, nonRetryable: true, config: config_, ms: Date.now() - started });
          return never();
        }, (e) => {
          settle({ kind: "step", name, ok: false, error: errorOf(e), nonRetryable: !!(e && e.__nonRetryable), config: config_, ms: Date.now() - started });
          return never();
        });
      },
      sleep(name, duration) {
        name = String(name);
        const past = own(name);
        if (sleepDone(past)) return Promise.resolve();
        if (done || claimed) return never();
        claimed = true;
        if (past && past.state === "sleeping") settle({ kind: "sleep", name, until: past.wake });
        else settle({ kind: "sleep", name, duration: duration === undefined ? null : duration });
        return never();
      },
      sleepUntil(name, timestamp) {
        name = String(name);
        const past = own(name);
        if (sleepDone(past)) return Promise.resolve();
        if (done || claimed) return never();
        claimed = true;
        const until = past && past.state === "sleeping" ? past.wake
          : timestamp instanceof Date ? timestamp.getTime()
          : typeof timestamp === "number" ? timestamp : new Date(String(timestamp)).getTime();
        settle({ kind: "sleep", name, until: Number.isFinite(until) ? until : null });
        return never();
      },
    };
    let p;
    try {
      const exported = globalThis.__exports || {};
      const Cls = Object.prototype.hasOwnProperty.call(exported, input.class) ? exported[input.class] : undefined;
      if (typeof Cls !== "function") throw new Error("the script exports no class named " + input.class);
      const instance = new Cls({ waitUntil() {}, passThroughOnException() {} }, env);
      if (typeof instance.run !== "function") throw new Error("the class " + input.class + " has no run(event, step) method");
      const event = { payload: input.event.payload, timestamp: new Date(input.event.timestamp), instanceId: input.event.instanceId };
      p = instance.run(event, step);
    } catch (e) {
      p = Promise.reject(e);
    }
    Promise.resolve(p).then((output) => {
      const json = asJson(output);
      settle(json.ok ? { kind: "complete", output: json.value } : { kind: "error", error: { name: "TypeError", message: "the output of run is not JSON: " + json.why } });
    }, (e) => settle({ kind: "error", error: errorOf(e) }));
  };

  globalThis.__hooks = {
    settle: I.settle,
    fire: I.fire,
    left(id) { if (id !== 0) { I.uploadLeft(id); return; } const r = writing; writing = null; if (r) quiet(r.cancel(new Error("The client has disconnected"))); },
    socket(...args) { I.socketNews(...args); },
    forget() { current = null; I.forgetSockets(); writing = null; I.forget(); },
    // a promise that was rejected, and nobody handles it
    unhandled(promise, reason) {
      const on = I.onRejection;
      if (on) on(reason, promise);
      scope.dispatchEvent(I.trusted(PromiseRejectionEvent, "unhandledrejection", { promise, reason, cancelable: true }));
    },
    moduleOf: I.moduleOf,
    // globals of Node's for a script that uses them without an import
    offer(names) {
      for (const k of names.split(",")) Object.defineProperty(globalThis, k, {
        get() { nodeModule("buffer"); return globalThis[k]; },
        set(v) { Object.defineProperty(globalThis, k, { value: v, writable: true, configurable: true, enumerable: false }); },
        configurable: true, enumerable: false,
      });
    },
    // a script in the service worker's way finds its bindings among its globals
    bindGlobals(envJson) {
      const env = buildEnv(envJson);
      for (const k of Object.keys(env)) if (!k.startsWith("__")) Object.defineProperty(globalThis, k, { value: env[k], writable: true, configurable: true, enumerable: true });
    },
  };
})();
