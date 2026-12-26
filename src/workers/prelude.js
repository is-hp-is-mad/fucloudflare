// Runtime prelude for fucf workers: a small implementation of the Fetch API
// surface (Headers, Request, Response, URL, fetch) on top of host functions:
// __fetch(json) -> json, __bodyText(id) -> string, __bodyBytes(id) ->
// ArrayBuffer, __bodyPut(ArrayBuffer) -> id, __textBytes(string) ->
// ArrayBuffer, __log(string), base64 and text decoding (text.rs), and the crypto / KV / D1 / Hyperdrive / workflow /
// Analytics Engine ones (see mod.rs).
(function () {
  "use strict";
  const lower = (s) => String(s).toLowerCase();

  class Headers {
    constructor(init) {
      this._h = [];
      if (init instanceof Headers) init._h.forEach((e) => this.append(e[0], e[1]));
      else if (Array.isArray(init)) init.forEach((e) => this.append(e[0], e[1]));
      else if (init) Object.keys(init).forEach((k) => this.append(k, init[k]));
    }
    append(k, v) { this._h.push([lower(k), String(v)]); }
    set(k, v) { this.delete(k); this.append(k, v); }
    get(k) {
      k = lower(k);
      const v = this._h.filter((e) => e[0] === k).map((e) => e[1]);
      return v.length ? v.join(", ") : null;
    }
    has(k) { k = lower(k); return this._h.some((e) => e[0] === k); }
    delete(k) { k = lower(k); this._h = this._h.filter((e) => e[0] !== k); }
    forEach(fn, thisArg) { this._h.forEach((e) => fn.call(thisArg, e[1], e[0], this)); }
    entries() { return this._h.map((e) => [e[0], e[1]])[Symbol.iterator](); }
    keys() { return this._h.map((e) => e[0])[Symbol.iterator](); }
    values() { return this._h.map((e) => e[1])[Symbol.iterator](); }
    [Symbol.iterator]() { return this.entries(); }
  }

  class URLSearchParams {
    constructor(init, url) {
      this._p = [];
      this._url = url || null;
      const dec = (s) => decodeURIComponent(s.replace(/\+/g, " "));
      if (typeof init === "string") {
        init.replace(/^\?/, "").split("&").filter(Boolean).forEach((kv) => {
          const i = kv.indexOf("=");
          this._p.push(i < 0 ? [dec(kv), ""] : [dec(kv.slice(0, i)), dec(kv.slice(i + 1))]);
        });
      } else if (init instanceof URLSearchParams) this._p = init._p.map((e) => [e[0], e[1]]);
      else if (init) Object.keys(init).forEach((k) => this._p.push([k, String(init[k])]));
    }
    _sync() { if (this._url) { const s = this.toString(); this._url.search = s ? "?" + s : ""; } }
    get(k) { const e = this._p.find((e) => e[0] === k); return e ? e[1] : null; }
    getAll(k) { return this._p.filter((e) => e[0] === k).map((e) => e[1]); }
    has(k) { return this._p.some((e) => e[0] === k); }
    set(k, v) {
      const i = this._p.findIndex((e) => e[0] === k);
      this._p = this._p.filter((e, j) => e[0] !== k || j === i);
      if (i < 0) this._p.push([k, String(v)]); else this._p.find((e) => e[0] === k)[1] = String(v);
      this._sync();
    }
    append(k, v) { this._p.push([k, String(v)]); this._sync(); }
    delete(k) { this._p = this._p.filter((e) => e[0] !== k); this._sync(); }
    forEach(fn, thisArg) { this._p.forEach((e) => fn.call(thisArg, e[1], e[0], this)); }
    entries() { return this._p.map((e) => [e[0], e[1]])[Symbol.iterator](); }
    keys() { return this._p.map((e) => e[0])[Symbol.iterator](); }
    [Symbol.iterator]() { return this.entries(); }
    toString() { return this._p.map((e) => encodeURIComponent(e[0]) + "=" + encodeURIComponent(e[1])).join("&"); }
  }

  const URL_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^\/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/;
  class URL {
    constructor(input, base) {
      let s = String(input);
      let m = URL_RE.exec(s);
      if (!m && base !== undefined) {
        const b = new URL(base);
        if (s.startsWith("//")) s = b.protocol + s;
        else if (s.startsWith("/")) s = b.origin + s;
        else if (s.startsWith("?")) s = b.origin + b.pathname + s;
        else s = b.origin + b.pathname.replace(/[^\/]*$/, "") + s;
        m = URL_RE.exec(s);
      }
      if (!m) throw new TypeError("Invalid URL: " + input);
      this.protocol = m[1].toLowerCase() + ":";
      const at = m[2].lastIndexOf("@");
      const hostport = at < 0 ? m[2] : m[2].slice(at + 1);
      const pm = /^(.*?)(?::(\d+))?$/.exec(hostport);
      this.hostname = pm[1].toLowerCase();
      this.port = pm[2] || "";
      this.pathname = m[3] || "/";
      this.search = m[4] && m[4] !== "?" ? m[4] : "";
      this.hash = m[5] && m[5] !== "#" ? m[5] : "";
    }
    get host() { return this.hostname + (this.port ? ":" + this.port : ""); }
    set host(v) { const pm = /^(.*?)(?::(\d+))?$/.exec(String(v)); this.hostname = pm[1]; this.port = pm[2] || ""; }
    get origin() { return this.protocol + "//" + this.host; }
    get href() { return this.origin + this.pathname + this.search + this.hash; }
    get searchParams() { return new URLSearchParams(this.search, this); }
    toString() { return this.href; }
    toJSON() { return this.href; }
  }

  // Bodies are strings (`_text`) or opaque host-side byte buffers (`_bodyId`),
  // so binary bodies pass through a worker untouched. An ArrayBuffer or a view
  // (Uint8Array, DataView, ...) is copied to the host when the body is made,
  // as the Fetch API snapshots it then.
  function putBytes(data) {
    const u8 = toUint8(data);
    const whole = u8.buffer instanceof ArrayBuffer && u8.byteOffset === 0 && u8.byteLength === u8.buffer.byteLength;
    const exact = whole ? u8.buffer : u8.slice().buffer;
    return __bodyPut(exact);
  }
  function initBody(self, body) {
    self._text = null;
    self._bodyId = null;
    self.bodyUsed = false;
    if (body === null || body === undefined) return;
    if (body && body.__bodyOf) {
      self._text = body.__bodyOf._text;
      self._bodyId = body.__bodyOf._bodyId;
    } else if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) self._bodyId = putBytes(body);
    else self._text = String(body);
  }
  function takeBody(self) {
    if (self.bodyUsed) throw new TypeError("Body has already been used");
    self.bodyUsed = true;
  }
  const bodyMethods = {
    text() {
      try { takeBody(this); } catch (e) { return Promise.reject(e); }
      if (this._text !== null) return Promise.resolve(this._text);
      if (this._bodyId !== null) return Promise.resolve(__bodyText(this._bodyId));
      return Promise.resolve("");
    },
    json() { return this.text().then(JSON.parse); },
    arrayBuffer() {
      try {
        takeBody(this);
        if (this._bodyId !== null) return Promise.resolve(__bodyBytes(this._bodyId));
        if (this._text !== null) return Promise.resolve(__textBytes(this._text));
        return Promise.resolve(new ArrayBuffer(0));
      } catch (e) { return Promise.reject(e); }
    },
    bytes() { return this.arrayBuffer().then((b) => new Uint8Array(b)); },
  };
  const bodyGetter = {
    get() { return this._text === null && this._bodyId === null ? null : { __bodyOf: this }; },
    configurable: true,
  };

  class Request {
    constructor(input, init) {
      init = init || {};
      const from = input instanceof Request ? input : null;
      this.url = from ? from.url : new URL(String(input)).href;
      this.method = String(init.method || (from ? from.method : "GET")).toUpperCase();
      this.headers = new Headers(init.headers || (from ? from.headers : undefined));
      this.redirect = init.redirect || (from ? from.redirect : "follow");
      this.cf = from ? from.cf : {};
      if ("body" in init) initBody(this, init.body);
      else if (from) initBody(this, { __bodyOf: from });
      else initBody(this, null);
    }
    clone() { return new Request(this); }
  }
  Object.assign(Request.prototype, bodyMethods);
  Object.defineProperty(Request.prototype, "body", bodyGetter);

  class Response {
    constructor(body, init) {
      init = init || {};
      this.status = init.status === undefined ? 200 : Number(init.status);
      if (!(this.status >= 200 && this.status <= 599)) throw new RangeError("Invalid status " + init.status);
      this.statusText = init.statusText || "";
      this.headers = new Headers(init.headers);
      this.url = "";
      initBody(this, body);
      if (typeof body === "string" && !this.headers.has("content-type")) {
        this.headers.set("content-type", "text/plain;charset=UTF-8");
      }
    }
    get ok() { return this.status >= 200 && this.status < 300; }
    clone() {
      const r = new Response(null, this);
      r._text = this._text; r._bodyId = this._bodyId; r.url = this.url;
      return r;
    }
    static json(data, init) {
      const r = new Response(JSON.stringify(data), init);
      if (!(init && init.headers && new Headers(init.headers).has("content-type"))) {
        r.headers.set("content-type", "application/json");
      }
      return r;
    }
    static redirect(url, status) {
      const code = status === undefined ? 302 : Number(status);
      if (![301, 302, 303, 307, 308].includes(code)) {
        throw new RangeError("Invalid redirect status " + status);
      }
      return new Response(null, { status: code, headers: { location: String(url) } });
    }
  }
  Object.assign(Response.prototype, bodyMethods);
  Object.defineProperty(Response.prototype, "body", bodyGetter);

  function fetch(input, init) {
    try {
      const req = new Request(input, init);
      const out = JSON.parse(__fetch(JSON.stringify({
        method: req.method, url: req.url, headers: req.headers._h, body: req._text, bodyId: req._bodyId,
      })));
      const res = new Response(null, { status: out.status, headers: out.headers });
      res._bodyId = out.bodyId;
      res.url = req.url;
      return Promise.resolve(res);
    } catch (e) {
      return Promise.reject(e);
    }
  }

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
      const out = JSON.parse(__cacheMatch(JSON.stringify({ name: this.#name, url: Cache.#url(req), headers: req.headers._h })));
      if (out === null) return undefined;
      const res = new Response(null, { status: out.status, headers: out.headers });
      res._bodyId = out.bodyId;
      res.url = req.url;
      return res;
    }
    async put(request, response) {
      const req = request instanceof Request ? request : new Request(request);
      if (!(response instanceof Response)) throw new TypeError("Cache.put() takes a Response");
      if (req.method !== "GET") throw new TypeError("Cannot cache response to non-GET request.");
      if (response.status === 206) throw new TypeError("Cannot cache response to a range request (206 Partial Content).");
      if ((response.headers.get("vary") || "").split(",").some((v) => v.trim() === "*")) {
        throw new TypeError("Cannot cache response with 'Vary: *' header.");
      }
      takeBody(response);
      __cachePut(JSON.stringify({
        name: this.#name, url: Cache.#url(req), status: response.status, headers: response.headers._h,
        body: response._text, bodyId: response._bodyId,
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

  const fmt = (args) => args.map((a) => {
    if (typeof a === "string") return a;
    if (a instanceof Error) return String(a.stack || a);
    try { return JSON.stringify(a); } catch (e) { return String(a); }
  }).join(" ");
  const console = {};
  ["log", "info", "warn", "error", "debug"].forEach((level) => {
    console[level] = (...args) => __log(level + ": " + fmt(args));
  });

  let listener = null;
  // ---- Base64 / UTF-8 / TypedArray helpers ----
  // Base64 and text decoding are done by the host (text.rs): in JS they were
  // loops over every byte, far too slow in this engine for anything big.
  function exactBuffer(u8) {
    const whole = u8.buffer instanceof ArrayBuffer && u8.byteOffset === 0 && u8.byteLength === u8.buffer.byteLength;
    return whole ? u8.buffer : u8.slice().buffer;
  }
  function bytesToB64(bytes) {
    return __b64enc(exactBuffer(bytes instanceof Uint8Array ? bytes : toUint8(bytes)));
  }
  function b64ToBytes(b64) {
    return new Uint8Array(__b64dec(String(b64)));
  }
  function toUint8(data) {
    if (data instanceof Uint8Array) return data;
    if (data instanceof ArrayBuffer) return new Uint8Array(data);
    if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    throw new TypeError("Expected BufferSource");
  }

  class TextEncoder {
    constructor() { this.encoding = "utf-8"; }
    encode(input) {
      return new Uint8Array(__textBytes(input === undefined ? "" : String(input)));
    }
    encodeInto(input, dest) {
      const bytes = this.encode(input);
      // whole characters only, as the standard has it
      let n = Math.min(bytes.length, dest.length);
      while (n > 0 && n < bytes.length && (bytes[n] & 0xc0) === 0x80) n--;
      dest.set(bytes.subarray(0, n));
      const read = new TextDecoder().decode(bytes.subarray(0, n)).length;
      return { read, written: n };
    }
  }
  class TextDecoder {
    constructor(label, options) {
      const name = __encodingName(label === undefined ? "utf-8" : String(label));
      if (name === null) throw new RangeError("The encoding label provided ('" + label + "') is invalid.");
      this.encoding = name;
      this.fatal = !!(options && options.fatal);
      this.ignoreBOM = !!(options && options.ignoreBOM);
    }
    decode(input) {
      if (input === undefined || input === null) return "";
      return __textDecode(this.encoding, exactBuffer(toUint8(input)), this.fatal, this.ignoreBOM);
    }
  }
  const _enc = new TextEncoder();
  const _dec = new TextDecoder();

  if (typeof globalThis.btoa !== "function") globalThis.btoa = (s) => __btoa(String(s));
  if (typeof globalThis.atob !== "function") globalThis.atob = (s) => __atob(String(s));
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

  // ---- WebCrypto ----
  function normAlg(alg) {
    if (typeof alg === "string") return { name: alg };
    return Object.assign({}, alg);
  }
  function hashName(alg) {
    if (!alg || !alg.hash) return undefined;
    return typeof alg.hash === "string" ? alg.hash : alg.hash.name;
  }
  class CryptoKey {
    constructor(type, extractable, algorithm, usages, format, keyB64, pubB64) {
      this.type = type;
      this.extractable = !!extractable;
      this.algorithm = algorithm;
      this.usages = Array.isArray(usages) ? usages.slice() : [];
      this._format = format;
      this._keyB64 = keyB64;
      this._pubB64 = pubB64 || null;
    }
  }
  const crypto = {
    getRandomValues(arr) {
      if (!arr || typeof arr.byteLength !== "number" || !ArrayBuffer.isView(arr)) {
        throw new TypeError("Expected TypedArray");
      }
      const bytes = b64ToBytes(__cryptoRandom(arr.byteLength));
      const view = new Uint8Array(arr.buffer, arr.byteOffset, arr.byteLength);
      view.set(bytes);
      return arr;
    },
    randomUUID() {
      const b = b64ToBytes(__cryptoRandom(16));
      b[6] = (b[6] & 0x0f) | 0x40;
      b[8] = (b[8] & 0x3f) | 0x80;
      const hex = Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
      return hex.slice(0, 8) + "-" + hex.slice(8, 12) + "-" + hex.slice(12, 16) + "-" + hex.slice(16, 20) + "-" + hex.slice(20);
    },
    subtle: {
      digest(alg, data) {
        try {
          const a = normAlg(alg);
          const b64 = __cryptoDigest(a.name, bytesToB64(toUint8(data)));
          return Promise.resolve(b64ToBytes(b64).buffer);
        } catch (e) { return Promise.reject(e); }
      },
      importKey(format, keyData, alg, extractable, usages) {
        try {
          const a = normAlg(alg);
          let keyB64;
          if (format === "jwk") keyB64 = bytesToB64(_enc.encode(JSON.stringify(keyData)));
          else keyB64 = bytesToB64(toUint8(keyData));
          let type = "secret";
          if (format === "pkcs8") type = "private";
          else if (format === "spki") type = "public";
          else if (format === "jwk" && keyData && keyData.kty !== "oct") type = keyData.d ? "private" : "public";
          if (format === "jwk" && keyData && keyData.kty === "oct" && keyData.k) {
            const raw = b64ToBytes(keyData.k.replace(/-/g, "+").replace(/_/g, "/"));
            return Promise.resolve(new CryptoKey("secret", extractable, a, usages, "raw", bytesToB64(raw)));
          }
          return Promise.resolve(new CryptoKey(type, extractable, a, usages, format, keyB64));
        } catch (e) { return Promise.reject(e); }
      },
      exportKey(format, key) {
        try {
          if (!key || !key.extractable) throw new Error("Key is not extractable");
          if (format === "raw" && key._format === "raw") return Promise.resolve(b64ToBytes(key._keyB64).buffer);
          if (format === "raw" && key._pubB64) return Promise.resolve(b64ToBytes(key._pubB64).buffer);
          if (format === "pkcs8" && key._format === "pkcs8") return Promise.resolve(b64ToBytes(key._keyB64).buffer);
          if (format === "spki" && key._format === "spki") return Promise.resolve(b64ToBytes(key._keyB64).buffer);
          if (format === "jwk" && key._format === "raw") {
            const k = key._keyB64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
            return Promise.resolve({ kty: "oct", k, ext: true, key_ops: key.usages });
          }
          throw new Error("Unsupported exportKey format: " + format);
        } catch (e) { return Promise.reject(e); }
      },
      generateKey(alg, extractable, usages) {
        try {
          const a = normAlg(alg);
          const name = a.name.toUpperCase();
          if (name === "AES-GCM") {
            const len = (a.length || 256) / 8;
            return Promise.resolve(new CryptoKey("secret", extractable, a, usages, "raw", __cryptoRandom(len)));
          }
          if (name === "HMAC") {
            const len = a.length ? Math.ceil(a.length / 8) : 32;
            return Promise.resolve(new CryptoKey("secret", extractable, a, usages, "raw", __cryptoRandom(len)));
          }
          if (name === "ECDSA") {
            const curve = a.namedCurve || "P-256";
            const kp = JSON.parse(__cryptoGenerateEc(curve));
            const priv = new CryptoKey("private", extractable, a, usages.filter((u) => u === "sign"), "pkcs8", kp.pkcs8_b64, kp.raw_pub_b64);
            const pub = new CryptoKey("public", true, a, usages.filter((u) => u === "verify"), "raw", kp.raw_pub_b64, kp.raw_pub_b64);
            return Promise.resolve({ privateKey: priv, publicKey: pub });
          }
          throw new Error("Unsupported generateKey algorithm: " + a.name);
        } catch (e) { return Promise.reject(e); }
      },
      sign(alg, key, data) {
        try {
          const a = normAlg(alg);
          const ka = normAlg(key.algorithm || a);
          const b64 = __cryptoSign(JSON.stringify({
            alg: a.name,
            hash: hashName(a) || hashName(ka),
            curve: ka.namedCurve || a.namedCurve,
            key_format: key._format,
            key_b64: key._keyB64,
            data_b64: bytesToB64(toUint8(data)),
          }));
          return Promise.resolve(b64ToBytes(b64).buffer);
        } catch (e) { return Promise.reject(e); }
      },
      verify(alg, key, signature, data) {
        try {
          const a = normAlg(alg);
          const ka = normAlg(key.algorithm || a);
          const ok = __cryptoVerify(JSON.stringify({
            alg: a.name,
            hash: hashName(a) || hashName(ka),
            curve: ka.namedCurve || a.namedCurve,
            key_format: key._format,
            key_b64: key._keyB64,
            sig_b64: bytesToB64(toUint8(signature)),
            data_b64: bytesToB64(toUint8(data)),
          }));
          return Promise.resolve(!!ok);
        } catch (e) { return Promise.reject(e); }
      },
      encrypt(alg, key, data) {
        try {
          const a = normAlg(alg);
          const b64 = __cryptoEncrypt(JSON.stringify({
            key_b64: key._keyB64,
            iv_b64: bytesToB64(toUint8(a.iv)),
            aad_b64: a.additionalData ? bytesToB64(toUint8(a.additionalData)) : null,
            data_b64: bytesToB64(toUint8(data)),
          }));
          return Promise.resolve(b64ToBytes(b64).buffer);
        } catch (e) { return Promise.reject(e); }
      },
      decrypt(alg, key, data) {
        try {
          const a = normAlg(alg);
          const b64 = __cryptoDecrypt(JSON.stringify({
            key_b64: key._keyB64,
            iv_b64: bytesToB64(toUint8(a.iv)),
            aad_b64: a.additionalData ? bytesToB64(toUint8(a.additionalData)) : null,
            data_b64: bytesToB64(toUint8(data)),
          }));
          return Promise.resolve(b64ToBytes(b64).buffer);
        } catch (e) { return Promise.reject(e); }
      },
      deriveBits(alg, baseKey, length) {
        try {
          const a = normAlg(alg);
          const b64 = __cryptoDeriveBits(JSON.stringify({
            alg: a.name,
            hash: hashName(a) || "SHA-256",
            key_b64: baseKey._keyB64,
            salt_b64: a.salt ? bytesToB64(toUint8(a.salt)) : "",
            iterations: a.iterations || 0,
            length_bits: length,
          }));
          return Promise.resolve(b64ToBytes(b64).buffer);
        } catch (e) { return Promise.reject(e); }
      },
    },
  };

  // ---- KV & D1 Binding Builders ----
  function decodeKvVal(b64, type) {
    if (b64 === null || b64 === undefined) return null;
    const u8 = b64ToBytes(b64);
    if (!type || type === "text") return _dec.decode(u8);
    if (type === "json") return JSON.parse(_dec.decode(u8));
    if (type === "arrayBuffer") return u8.buffer;
    if (type === "stream") {
      return {
        getReader() {
          let done = false;
          return {
            read() {
              if (done) return Promise.resolve({ done: true, value: undefined });
              done = true;
              return Promise.resolve({ done: false, value: u8 });
            },
            releaseLock() {},
          };
        },
      };
    }
    throw new TypeError("Unsupported KV type: " + type);
  }

  function makeKvBinding(nsId) {
    const parseType = (opts) => (typeof opts === "string" ? opts : (opts && opts.type) || "text");
    return {
      get(keyOrKeys, opts) {
        try {
          const t = parseType(opts);
          if (Array.isArray(keyOrKeys)) {
            const rows = JSON.parse(__kvGet(JSON.stringify({ ns_id: nsId, keys: keyOrKeys.map(String) })));
            const m = new Map();
            rows.forEach((r) => m.set(r.key, decodeKvVal(r.value_b64, t)));
            return Promise.resolve(m);
          }
          const rows = JSON.parse(__kvGet(JSON.stringify({ ns_id: nsId, keys: [String(keyOrKeys)] })));
          return Promise.resolve(decodeKvVal(rows[0].value_b64, t));
        } catch (e) { return Promise.reject(e); }
      },
      getWithMetadata(keyOrKeys, opts) {
        try {
          const t = parseType(opts);
          if (Array.isArray(keyOrKeys)) {
            const rows = JSON.parse(__kvGet(JSON.stringify({ ns_id: nsId, keys: keyOrKeys.map(String) })));
            const m = new Map();
            rows.forEach((r) => m.set(r.key, { value: decodeKvVal(r.value_b64, t), metadata: r.metadata ?? null, cacheStatus: null }));
            return Promise.resolve(m);
          }
          const rows = JSON.parse(__kvGet(JSON.stringify({ ns_id: nsId, keys: [String(keyOrKeys)] })));
          return Promise.resolve({
            value: decodeKvVal(rows[0].value_b64, t),
            metadata: rows[0].metadata ?? null,
            cacheStatus: null,
          });
        } catch (e) { return Promise.reject(e); }
      },
      put(key, value, opts) {
        try {
          opts = opts || {};
          let value_b64;
          if (typeof value === "string") value_b64 = bytesToB64(_enc.encode(value));
          else value_b64 = bytesToB64(toUint8(value));
          __kvPut(JSON.stringify({
            ns_id: nsId,
            key: String(key),
            value_b64,
            expiration: opts.expiration,
            expirationTtl: opts.expirationTtl,
            metadata: opts.metadata,
          }));
          return Promise.resolve();
        } catch (e) { return Promise.reject(e); }
      },
      delete(key) {
        try {
          __kvDelete(JSON.stringify({ ns_id: nsId, key: String(key) }));
          return Promise.resolve();
        } catch (e) { return Promise.reject(e); }
      },
      list(opts) {
        try {
          opts = opts || {};
          return Promise.resolve(JSON.parse(__kvList(JSON.stringify({
            ns_id: nsId,
            prefix: opts.prefix,
            limit: opts.limit,
            cursor: opts.cursor,
          }))));
        } catch (e) { return Promise.reject(e); }
      },
    };
  }

  function encodeD1Param(v) {
    if (v === undefined) throw new TypeError("D1_TYPE_ERROR: Type 'undefined' not supported for value");
    if (v === null || typeof v === "boolean" || typeof v === "number" || typeof v === "string") return v;
    if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) return { __d1_blob: bytesToB64(toUint8(v)) };
    throw new TypeError("D1_TYPE_ERROR: Unsupported parameter type");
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
      const res = JSON.parse(fn(JSON.stringify(payload)));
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
        try {
          const res = d1Call(__d1Query, this._session, {
            sql: this._sql, params: this._params, first_col: col === undefined ? "" : String(col),
          });
          return Promise.resolve(decodeD1Val(res));
        } catch (e) { return Promise.reject(e); }
      }
      run() {
        try {
          const res = d1Call(__d1Query, this._session, { sql: this._sql, params: this._params });
          return Promise.resolve(decodeD1Val(res));
        } catch (e) { return Promise.reject(e); }
      }
      all() { return this.run(); }
      raw(opts) {
        try {
          const res = d1Call(__d1Query, this._session, {
            sql: this._sql, params: this._params, raw: true, column_names: !!(opts && opts.columnNames),
          });
          return Promise.resolve(decodeD1Val(res));
        } catch (e) { return Promise.reject(e); }
      }
    }
    const batchOf = (session) => (stmts) => {
      try {
        const payload = stmts.map((s) => ({ sql: s._sql, params: s._params }));
        const res = d1Call(__d1Batch, session, { statements: payload });
        return Promise.resolve(decodeD1Val(res));
      } catch (e) { return Promise.reject(e); }
    };
    return {
      prepare(sql) { return new D1PreparedStatement(sql, [], null); },
      batch: batchOf(null),
      exec(sql) {
        try {
          return Promise.resolve(d1Call(__d1Exec, null, { sql: String(sql) }));
        } catch (e) { return Promise.reject(e); }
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
    };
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
        for (let i = 0; i < out.length; i++) out[i] = parseInt(v.substr(2 + 2 * i, 2), 16);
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
        throw new Error("Workers here have no TCP sockets: use query(sql, params) on the Hyperdrive binding instead of a database driver");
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

  Object.assign(globalThis, {
    Headers, Request, Response, URL, URLSearchParams, fetch, console,
    caches, Cache, CacheStorage,
    TextEncoder, TextDecoder, crypto, CryptoKey,
    addEventListener(type, fn) { if (type === "fetch") listener = fn; },
    // what `import { ... } from "cloudflare:workers"` reads (mod.rs, transform)
    __cloudflare: {
      "cloudflare:workers": { WorkflowEntrypoint },
      "cloudflare:workflows": { NonRetryableError },
      "cloudflare:email": { EmailMessage },
    },
  });

  // The third argument of a handler. What `waitUntil` is given goes on after
  // the handler returned, and one that fails is written to the log: it takes
  // neither the answer nor the others with it.
  function makeCtx() {
    const waits = [];
    const ctx = {
      props: {},
      waitUntil(x) { waits.push(Promise.resolve(x)); },
      passThroughOnException() { state.passThrough = true; },
    };
    const state = {
      ctx,
      waits,
      passThrough: false,
      // (a `waitUntil` may add another one)
      async settled() {
        for (let i = 0; i < waits.length; i++) {
          try { await waits[i]; } catch (e) { __log("error: waitUntil() rejected: " + fmt([e])); }
        }
      },
    };
    return state;
  }

  globalThis.__run = function (reqJson, envJson) {
    const r = JSON.parse(reqJson);
    const request = new Request(r.url, { method: r.method, headers: r.headers });
    if (r.hasBody) request._bodyId = globalThis.__bodyBase || 0;
    request.cf = r.cf;
    const env = buildEnv(envJson);
    const life = makeCtx();
    const ctx = life.ctx;
    let p;
    try {
      const d = globalThis.__default;
      if (d && typeof d.fetch === "function") p = d.fetch(request, env, ctx);
      else if (listener) {
        let responded;
        listener({
          type: "fetch", request,
          waitUntil: ctx.waitUntil, passThroughOnException: ctx.passThroughOnException,
          respondWith(x) { responded = x; },
        });
        p = responded === undefined ? fetch(request) : responded;
      } else throw new Error("the script has no fetch handler");
    } catch (e) {
      p = Promise.reject(e);
    }
    Promise.resolve(p).then((res) => {
      if (!(res instanceof Response)) throw new TypeError("the fetch handler did not return a Response");
      return res;
    }).then((res) => {
      // the answer stands from here on, whatever becomes of the rest
      __answer(globalThis.__out = JSON.stringify({
        status: res.status, headers: res.headers._h, body: res._text, bodyId: res._bodyId,
      }));
    }, (e) => {
      // passThroughOnException(): the origin answers instead (mod.rs, run_at)
      if (!life.passThrough) throw e;
      __answer(globalThis.__out = JSON.stringify({ status: 500, headers: [], body: null, bodyId: null, passThrough: fmt([e]) }));
    }).then(() => life.settled()).then(() => {
      globalThis.__settled = true;
    }).catch((e) => {
      globalThis.__err = String((e && e.stack) || e);
    });
  };

  globalThis.__runEmail = function (msgJson, envJson) {
    const m = JSON.parse(msgJson);
    const env = buildEnv(envJson);
    const life = makeCtx();
    const ctx = life.ctx;
    const forwards = [];
    let rejectReason = null;
    const rawId = globalThis.__bodyBase || 0;
    const rawHolder = { _text: null, _bodyId: rawId };
    const message = {
      from: m.from,
      to: m.to,
      headers: new Headers(m.headers),
      rawSize: m.rawSize,
      raw: {
        __bodyOf: rawHolder,
        text() { return Promise.resolve(__bodyText(rawId)); },
      },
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
    let p;
    try {
      const d = globalThis.__default;
      if (d && typeof d.email === "function") p = d.email(message, env, ctx);
      else throw new Error("the script has no email handler");
    } catch (e) {
      p = Promise.reject(e);
    }
    Promise.resolve(p).then(() => life.settled()).then(() => {
      globalThis.__out = JSON.stringify({ reject: rejectReason, forwards });
      globalThis.__settled = true;
    }).catch((e) => {
      globalThis.__err = String((e && e.stack) || e);
    });
  };

  globalThis.__runScheduled = function (ctrlJson, envJson) {
    const c = JSON.parse(ctrlJson);
    const env = buildEnv(envJson);
    const waits = [];
    const ctx = { waitUntil(x) { waits.push(Promise.resolve(x)); }, passThroughOnException() {} };
    const controller = {
      cron: c.cron,
      type: "scheduled",
      scheduledTime: c.scheduledTime,
      noRetry() {},
    };
    let p;
    try {
      const d = globalThis.__default;
      if (d && typeof d.scheduled === "function") p = d.scheduled(controller, env, ctx);
      else throw new Error("the script has no scheduled handler");
    } catch (e) {
      p = Promise.reject(e);
    }
    Promise.resolve(p).then(() => Promise.all(waits)).then(() => {
      globalThis.__out = JSON.stringify({ ok: true });
      globalThis.__settled = true;
    }).catch((e) => {
      globalThis.__err = String((e && e.stack) || e);
    });
  };

  // One execution of a workflow instance. `run` is replayed from the top:
  // a step already done hands back its stored result (or its final error),
  // a sleep already over resolves, and the first step that is not done is
  // the one thing this execution does. Once it has settled (or a sleep is
  // reached) the outcome goes to `__out` and every promise the script waits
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
      globalThis.__out = JSON.stringify(outcome);
    };
    const errorOf = (e) => ({
      name: String((e && e.name) || "Error"),
      message: String(e && e.message !== undefined ? e.message : e),
    });
    const never = () => new Promise(() => {});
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
})();
