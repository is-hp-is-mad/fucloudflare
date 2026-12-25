// Runtime prelude for snippets (see snippets.rs): the only things a snippet
// has beyond the language itself. There are no host functions at all: the
// request or response comes in as the JSON string `__input`, and what the
// snippet left behind goes out as the JSON string `__out`. Everything a
// Worker could reach (fetch, timers, bindings, bodies) is either missing or a
// stub that throws, so a snippet can only change headers and the URL.
(function () {
  "use strict";

  const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
  // what the host accepts as a header value: anything but control characters
  // and half an emoji (a site's cookies may hold Chinese text)
  const VALUE = /^[\t\x20-\x7e\x80-\u{d7ff}\u{e000}-\u{10ffff}]*$/u;
  const BODY = "snippets cannot read or change bodies";
  const refuse = (why) => function () { throw new TypeError(why); };

  // URL and URLSearchParams: a copy of the ones in prelude.js (keep the two in step).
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
    values() { return this._p.map((e) => e[1])[Symbol.iterator](); }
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

  // The headers of the request or the response, over a plain list of
  // [name, value] pairs that goes back to the host as it is. Names the host
  // keeps for itself (`protect`) throw at once; the host checks the list
  // again, since a snippet can change anything in its own context.
  function makeHeaders(pairs, writable, protect) {
    const list = pairs.map((p) => [String(p[0]).toLowerCase(), String(p[1])]);
    const name = (n) => {
      n = String(n).toLowerCase();
      if (!TOKEN.test(n)) throw new TypeError("invalid header name: " + n);
      return n;
    };
    const guard = (n) => {
      if (!writable) throw new TypeError("the request's headers can only be changed in request()");
      if (protect.indexOf(n) >= 0) throw new TypeError("snippets cannot change the header " + n);
    };
    const value = (v) => {
      v = String(v).replace(/^[\t ]+|[\t ]+$/g, "");
      if (!VALUE.test(v)) throw new TypeError("invalid header value (no line breaks or other control characters)");
      return v;
    };
    const remove = (n) => {
      for (let i = list.length - 1; i >= 0; i--) if (list[i][0] === n) list.splice(i, 1);
    };
    const headers = {
      get(n) {
        n = name(n);
        const vs = list.filter((p) => p[0] === n).map((p) => p[1]);
        return vs.length ? vs.join(", ") : null;
      },
      getSetCookie() { return list.filter((p) => p[0] === "set-cookie").map((p) => p[1]); },
      has(n) { n = name(n); return list.some((p) => p[0] === n); },
      set(n, v) { n = name(n); guard(n); v = value(v); remove(n); list.push([n, v]); },
      append(n, v) { n = name(n); guard(n); list.push([n, value(v)]); },
      delete(n) { n = name(n); guard(n); remove(n); },
      // a plain loop and a plain call: a callback run by a built-in could not be stopped on time (snippets.rs)
      forEach(fn, thisArg) {
        for (const p of list.slice()) {
          if (thisArg === undefined) fn(p[1], p[0], headers);
          else fn.call(thisArg, p[1], p[0], headers);
        }
      },
      entries() { return list.map((p) => [p[0], p[1]])[Symbol.iterator](); },
      keys() { return list.map((p) => p[0])[Symbol.iterator](); },
      values() { return list.map((p) => p[1])[Symbol.iterator](); },
      [Symbol.iterator]() { return headers.entries(); },
    };
    return [Object.freeze(headers), list];
  }

  const noBody = { body: { get: refuse(BODY), set: refuse(BODY) } };
  for (const m of ["text", "json", "arrayBuffer", "bytes", "formData", "blob", "clone"]) noBody[m] = { value: refuse(BODY) };

  // The request: `url` and the headers change in request(); everything else reads only.
  function makeRequest(input, writable, protect) {
    let url = String(input.url);
    const [headers, list] = makeHeaders(input.headers, writable, protect);
    const cf = Object.freeze(Object.assign({}, input.cf));
    const req = {};
    Object.defineProperties(req, Object.assign({
      url: {
        get() { return url; },
        set(v) {
          if (!writable) throw new TypeError("the request's URL can only be changed in request()");
          url = String(v);
        },
        enumerable: true,
      },
      method: { get() { return input.method; }, set: refuse("snippets cannot change the method"), enumerable: true },
      headers: { get() { return headers; }, set: refuse("change the headers with request.headers.set() and .delete()"), enumerable: true },
      cf: { get() { return cf; }, set: refuse("request.cf reads only"), enumerable: true },
    }, noBody));
    Object.preventExtensions(req);
    return [req, () => ({ url, headers: list })];
  }

  // The response: only its headers change.
  function makeResponse(input, protect) {
    const [headers, list] = makeHeaders(input.headers, true, protect);
    const res = {};
    Object.defineProperties(res, Object.assign({
      status: { get() { return input.status; }, set: refuse("snippets cannot change the status"), enumerable: true },
      ok: { get() { return input.status >= 200 && input.status < 300; }, enumerable: true },
      headers: { get() { return headers; }, set: refuse("change the headers with response.headers.set() and .delete()"), enumerable: true },
    }, noBody));
    Object.preventExtensions(res);
    return [res, () => ({ headers: list })];
  }

  const logs = [];
  const log = (level) => function () {
    if (logs.length >= 20) return;
    const line = Array.prototype.map.call(arguments, (a) => {
      if (typeof a === "string") return a;
      try { return JSON.stringify(a); } catch (e) { return String(a); }
    }).join(" ");
    logs.push(level + ": " + line.slice(0, 512));
  };

  const missing = (what) => refuse(what + " is not available in snippets: a snippet only changes headers and the URL");
  Object.assign(globalThis, {
    URL, URLSearchParams,
    console: Object.freeze({ log: log("log"), info: log("info"), warn: log("warn"), error: log("error"), debug: log("debug") }),
    fetch: refuse("snippets cannot make subrequests (fetch)"),
    Request: missing("Request"), Response: missing("Response"), WebSocket: missing("WebSocket"), HTMLRewriter: missing("HTMLRewriter"),
    setTimeout: missing("setTimeout"), setInterval: missing("setInterval"), clearTimeout: missing("clearTimeout"), clearInterval: missing("clearInterval"),
    addEventListener: missing("addEventListener (use export default { request, response })"),
  });
  Object.defineProperty(globalThis, "caches", { get: missing("caches"), configurable: false });

  // Run one phase. `__input` holds { phase, protect, request, response? }; the
  // handler's promise, if it gave one, is left in `__promise` for the host to
  // check: it must already have settled, since nothing could finish it later.
  globalThis.__snippetRun = function () {
    const input = JSON.parse(globalThis.__input);
    const mod = globalThis.__default;
    if (mod === null || (typeof mod !== "object" && typeof mod !== "function")) {
      throw new TypeError("a snippet must `export default { request(request) { ... }, response(response, request) { ... } }`");
    }
    const handler = mod[input.phase];
    if (handler === undefined || handler === null) {
      globalThis.__out = JSON.stringify({ skipped: true, logs });
      return;
    }
    if (typeof handler !== "function") throw new TypeError(input.phase + " must be a function");
    // called as methods, not through Function.prototype.call: the engine can stop
    // a handler it calls itself on time, not one a built-in calls (snippets.rs)
    let result, done;
    if (input.phase === "request") {
      const [req, finish] = makeRequest(input.request, true, input.protect);
      result = mod.request(req);
      done = finish;
    } else {
      const [req] = makeRequest(input.request, false, input.protect);
      const [res, finish] = makeResponse(input.response, input.protect);
      result = mod.response(res, req);
      done = finish;
    }
    if (result !== null && (typeof result === "object" || typeof result === "function") && typeof result.then === "function") {
      globalThis.__promise = result;
    }
    globalThis.__out = JSON.stringify(Object.assign(done(), { logs }));
  };
})();
