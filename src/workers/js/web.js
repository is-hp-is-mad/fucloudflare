// The web platform under Workers: errors, events, abort signals, timers,
// headers, URLs, bodies, Request, Response and fetch, on the host functions
// of mod.rs (`__op` starts work the host does beside the script and calls
// `I.settle` for, see src/workers/ops.rs). Evaluated after streams.js.
(function (I) {
  "use strict";
  const JSON = I.JSON;
  const { kS, isBytes, asU8, quiet, defer } = I;
  const lower = (s) => String(s).toLowerCase();
  const tag = (C, name) => Object.defineProperty(C.prototype, Symbol.toStringTag, { value: name || C.name, configurable: true });
  const hidden = (o, k, v) => Object.defineProperty(o, k, { value: v, writable: true, configurable: true, enumerable: false });
  const HIDE = Symbol("hide");

  // ---- DOMException ----
  const CODES = {
    IndexSizeError: 1, HierarchyRequestError: 3, WrongDocumentError: 4, InvalidCharacterError: 5, NoModificationAllowedError: 7, NotFoundError: 8,
    NotSupportedError: 9, InUseAttributeError: 10, InvalidStateError: 11, SyntaxError: 12, InvalidModificationError: 13, NamespaceError: 14,
    InvalidAccessError: 15, TypeMismatchError: 17, SecurityError: 18, NetworkError: 19, AbortError: 20, URLMismatchError: 21, QuotaExceededError: 22,
    TimeoutError: 23, InvalidNodeTypeError: 24, DataCloneError: 25,
  };
  class DOMException extends Error {
    #name;
    constructor(message, options) {
      super(message === undefined ? "" : String(message));
      const name = options !== null && typeof options === "object" ? options.name : options;
      this.#name = name === undefined ? "Error" : String(name);
      if (options !== null && typeof options === "object" && "cause" in options) hidden(this, "cause", options.cause);
    }
    get name() { return this.#name; }
    get code() { return CODES[this.#name] || 0; }
  }
  tag(DOMException);
  Object.entries({
    INDEX_SIZE_ERR: 1, DOMSTRING_SIZE_ERR: 2, HIERARCHY_REQUEST_ERR: 3, WRONG_DOCUMENT_ERR: 4, INVALID_CHARACTER_ERR: 5, NO_DATA_ALLOWED_ERR: 6,
    NO_MODIFICATION_ALLOWED_ERR: 7, NOT_FOUND_ERR: 8, NOT_SUPPORTED_ERR: 9, INUSE_ATTRIBUTE_ERR: 10, INVALID_STATE_ERR: 11, SYNTAX_ERR: 12,
    INVALID_MODIFICATION_ERR: 13, NAMESPACE_ERR: 14, INVALID_ACCESS_ERR: 15, VALIDATION_ERR: 16, TYPE_MISMATCH_ERR: 17, SECURITY_ERR: 18,
    NETWORK_ERR: 19, ABORT_ERR: 20, URL_MISMATCH_ERR: 21, QUOTA_EXCEEDED_ERR: 22, TIMEOUT_ERR: 23, INVALID_NODE_TYPE_ERR: 24, DATA_CLONE_ERR: 25,
  }).forEach(([k, v]) => { for (const o of [DOMException, DOMException.prototype]) Object.defineProperty(o, k, { value: v, enumerable: true }); });

  // ---- Host work beside the script ----
  // `op(kind, arg, bytes)`: a promise of what the host answers (parsed JSON, a
  // string or an ArrayBuffer). `run(resolve)` is what `I.settle` calls.
  const waiting = new Map();
  function op(kind, arg, bytes) {
    return new Promise((resolve, reject) => {
      const id = __op(kind, JSON.stringify(arg === undefined ? null : arg), bytes);
      waiting.set(id, { resolve, reject });
    });
  }
  // the same, with its number: `cancelOp(id)` ends it without an answer
  function opWithId(kind, arg) {
    let id;
    const promise = new Promise((resolve, reject) => {
      id = __op(kind, JSON.stringify(arg));
      waiting.set(id, { resolve, reject });
    });
    return { id, promise };
  }
  function cancelOp(id) { waiting.delete(id); __opCancel(id); }
  I.settle = (id, ok, value, json) => {
    const w = waiting.get(id);
    if (w === undefined) return;
    waiting.delete(id);
    if (ok) w.resolve(json ? JSON.parse(value) : value);
    else w.reject(value.startsWith("TypeError: ") ? new TypeError(value.slice(11)) : new Error(value));
  };

  // ---- Timers ----
  const timers = new Map();
  // (what an AsyncLocalStorage holds goes with a timer too)
  const kept = (fn) => { const c = __asyncContext(); return c === undefined ? fn : function (...args) { const before = __asyncContext(); __asyncContext(c); try { return fn.apply(this, args); } finally { __asyncContext(before); } }; };
  let lastTimer = 0;
  const delay = (ms) => { ms = Number(ms); return ms > 0 ? Math.min(ms, 0x7fffffff) : 0; };
  function setTimer(fn, ms, args, every) {
    if (typeof fn !== "function") throw new TypeError("Failed to execute 'set" + (every ? "Interval" : "Timeout") + "': parameter 1 is not of type 'Function'.");
    const id = ++lastTimer;
    timers.set(id, { fn: kept(fn), args, ms: delay(ms), every });
    __timer(id, delay(ms));
    return id;
  }
  const setTimeout = (fn, ms, ...args) => setTimer(fn, ms, args, false);
  const setInterval = (fn, ms, ...args) => setTimer(fn, ms, args, true);
  const clearTimer = (id) => { id = Number(id); if (timers.delete(id)) __timer(id, -1); };
  const clearTimeout = (id) => clearTimer(id);
  const clearInterval = (id) => clearTimer(id);
  I.fire = (id) => {
    const t = timers.get(id);
    if (t === undefined) return;
    if (t.every) __timer(id, Math.max(t.ms, 1)); else timers.delete(id);
    try { t.fn.apply(globalThis, t.args); } catch (e) { reportError(e); }
  };
  // what one invocation left behind is nothing to the next one in this context
  I.forget = () => { waiting.clear(); timers.clear(); __asyncContext(undefined); };

  // ---- Events ----
  class Event {
    #type; #init; #stopped = false; #prevented = false;
    constructor(type, init) {
      if (type === undefined) throw new TypeError("Event takes a type");
      this.#type = String(type);
      this.#init = init || {};
      hidden(this, "__fucfT", null);
      hidden(this, "__fucfStop", false);
    }
    get type() { return this.#type; }
    get bubbles() { return !!this.#init.bubbles; }
    get cancelable() { return !!this.#init.cancelable; }
    get composed() { return !!this.#init.composed; }
    get target() { return this.__fucfT; }
    get srcElement() { return this.__fucfT; }
    get currentTarget() { return this.__fucfT; }
    get eventPhase() { return this.__fucfT ? 2 : 0; }
    get defaultPrevented() { return this.#prevented; }
    get returnValue() { return !this.#prevented; }
    get isTrusted() { return !!this.#init[HIDE]; }
    get timeStamp() { return 0; }
    get cancelBubble() { return this.#stopped; }
    set cancelBubble(v) { if (v) this.#stopped = true; }
    composedPath() { return this.__fucfT ? [this.__fucfT] : []; }
    preventDefault() { if (this.cancelable) this.#prevented = true; }
    stopPropagation() { this.#stopped = true; }
    stopImmediatePropagation() { this.#stopped = true; this.__fucfStop = true; }
  }
  tag(Event);
  Object.entries({ NONE: 0, CAPTURING_PHASE: 1, AT_TARGET: 2, BUBBLING_PHASE: 3 }).forEach(([k, v]) => { Event[k] = v; Object.defineProperty(Event.prototype, k, { value: v }); });
  class CustomEvent extends Event {
    #detail;
    constructor(type, init) { super(type, init); this.#detail = init && init.detail !== undefined ? init.detail : null; }
    get detail() { return this.#detail; }
  }
  tag(CustomEvent);
  const eventClass = (name, defaults) => {
    const C = { [name]: class extends Event {
      constructor(type, init) {
        super(type, init);
        for (const k of Object.keys(defaults)) Object.defineProperty(this, k, { value: init && init[k] !== undefined ? init[k] : defaults[k], enumerable: true, configurable: true });
      }
    } }[name];
    tag(C, name);
    return C;
  };
  const MessageEvent = eventClass("MessageEvent", { data: null, origin: "", lastEventId: "", source: null, ports: [] });
  const CloseEvent = eventClass("CloseEvent", { code: 0, reason: "", wasClean: false });
  const ErrorEvent = eventClass("ErrorEvent", { message: "", filename: "", lineno: 0, colno: 0, error: undefined });
  const PromiseRejectionEvent = eventClass("PromiseRejectionEvent", { promise: undefined, reason: undefined });
  class EventTarget {
    #l = new Map();
    addEventListener(type, fn, options) {
      if (fn === null || fn === undefined) return;
      if (typeof fn !== "function" && typeof fn !== "object") throw new TypeError("addEventListener() takes a function or an object with handleEvent()");
      const o = options !== null && typeof options === "object" ? options : {};
      if (o.signal && o.signal.aborted) return;
      type = String(type);
      const list = this.#l.get(type) || [];
      if (list.some((x) => x.fn === fn)) return;
      this.#l.set(type, list.concat({ fn, once: !!o.once }));
      if (o.signal) o.signal.addEventListener("abort", () => this.removeEventListener(type, fn), { once: true });
      if (this.__fucfListens) this.__fucfListens(type);
    }
    removeEventListener(type, fn) {
      type = String(type);
      const list = this.#l.get(type);
      if (list) this.#l.set(type, list.filter((x) => x.fn !== fn || !(x.gone = true)));
    }
    dispatchEvent(event) {
      if (!(event instanceof Event)) throw new TypeError("dispatchEvent() takes an Event");
      event.__fucfT = this === undefined ? globalThis : this;
      const on = this["on" + event.type];
      const list = this.#l.get(event.type) || [];
      const run = (fn) => {
        try { if (typeof fn === "function") fn.call(this, event); else fn.handleEvent(event); } catch (e) { reportError(e); }
      };
      if (typeof on === "function") run(on);
      for (const x of list) {
        if (event.__fucfStop) break;
        if (x.gone) continue;
        if (x.once) this.removeEventListener(event.type, x.fn);
        run(x.fn);
      }
      return !event.defaultPrevented;
    }
  }
  tag(EventTarget);
  hidden(EventTarget.prototype, "__fucfListens", null);
  const trusted = (C, type, init) => new C(type, Object.assign({ [HIDE]: true }, init));

  // ---- AbortController, AbortSignal ----
  class AbortSignal extends EventTarget {
    #aborted = false; #reason = undefined; #handler = null;
    constructor(key) { super(); if (key !== HIDE) throw new TypeError("Illegal constructor"); }
    get aborted() { return this.#aborted; }
    get reason() { return this.#reason; }
    get onabort() { return this.#handler; }
    set onabort(f) { this.#handler = typeof f === "function" ? f : null; }
    throwIfAborted() { if (this.#aborted) throw this.#reason; }
    static #abort(s, reason) {
      if (s.#aborted) return;
      s.#aborted = true;
      s.#reason = reason === undefined ? new DOMException("The operation was aborted", "AbortError") : reason;
      s.dispatchEvent(trusted(Event, "abort"));
    }
    static { I.abortSignal = AbortSignal.#abort; }
    static abort(reason) { const s = new AbortSignal(HIDE); AbortSignal.#abort(s, reason); return s; }
    static timeout(ms) {
      const s = new AbortSignal(HIDE);
      setTimeout(() => AbortSignal.#abort(s, new DOMException("The operation was aborted due to timeout", "TimeoutError")), ms);
      return s;
    }
    static any(signals) {
      const s = new AbortSignal(HIDE);
      for (const one of signals) {
        if (one.aborted) { AbortSignal.#abort(s, one.reason); return s; }
      }
      for (const one of signals) one.addEventListener("abort", () => AbortSignal.#abort(s, one.reason), { once: true });
      return s;
    }
  }
  tag(AbortSignal);
  class AbortController {
    #signal = new AbortSignal(HIDE);
    get signal() { return this.#signal; }
    abort(reason) { I.abortSignal(this.#signal, reason); }
  }
  tag(AbortController);

  // ---- Headers ----
  const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
  const headerName = (k) => {
    k = String(k);
    if (!TOKEN.test(k)) throw new TypeError("Invalid header name.");
    return k.toLowerCase();
  };
  const headerValue = (v) => {
    v = String(v).replace(/^[\t\n\r ]+|[\t\n\r ]+$/g, "");
    if (/[\0\r\n]/.test(v)) throw new TypeError("Invalid header value.");
    return v;
  };
  class Headers {
    constructor(init) {
      hidden(this, "__fucfH", []);
      if (init === undefined || init === null) return;
      if (init instanceof Headers) this.__fucfH = init.__fucfH.map((e) => [e[0], e[1]]);
      else if (typeof init === "object" && typeof init[Symbol.iterator] === "function") {
        for (const e of init) {
          const pair = Array.isArray(e) ? e : Array.from(e);
          if (pair.length !== 2) throw new TypeError("Sequence initializer must only contain pair elements.");
          this.append(pair[0], pair[1]);
        }
      } else if (typeof init === "object") for (const k of Object.keys(init)) this.append(k, init[k]);
      else throw new TypeError("Headers takes an object or a list of pairs");
    }
    append(k, v) { this.__fucfH.push([headerName(k), headerValue(v)]); }
    set(k, v) {
      k = headerName(k); v = headerValue(v);
      const at = this.__fucfH.findIndex((e) => e[0] === k);
      if (at < 0) { this.__fucfH.push([k, v]); return; }
      this.__fucfH = this.__fucfH.filter((e, i) => e[0] !== k || i === at);
      this.__fucfH[at][1] = v;
    }
    get(k) {
      k = headerName(k);
      let out = null;
      for (const e of this.__fucfH) if (e[0] === k) out = out === null ? e[1] : out + ", " + e[1];
      return out;
    }
    getSetCookie() { return this.__fucfH.filter((e) => e[0] === "set-cookie").map((e) => e[1]); }
    getAll(k) {
      if (lower(k) !== "set-cookie") throw new TypeError("getAll() can only be used with the header name \"Set-Cookie\".");
      return this.getSetCookie();
    }
    has(k) { k = headerName(k); return this.__fucfH.some((e) => e[0] === k); }
    delete(k) { k = headerName(k); this.__fucfH = this.__fucfH.filter((e) => e[0] !== k); }
    // by name, the values of one name together, each Set-Cookie by itself
    #sorted() {
      const names = [...new Set(this.__fucfH.map((e) => e[0]))].sort();
      const out = [];
      for (const k of names) {
        if (k === "set-cookie") for (const v of this.getSetCookie()) out.push([k, v]);
        else out.push([k, this.get(k)]);
      }
      return out;
    }
    forEach(fn, thisArg) { for (const [k, v] of this.#sorted()) fn.call(thisArg, v, k, this); }
    entries() { return this.#sorted()[Symbol.iterator](); }
    keys() { return this.#sorted().map((e) => e[0])[Symbol.iterator](); }
    values() { return this.#sorted().map((e) => e[1])[Symbol.iterator](); }
    [Symbol.iterator]() { return this.entries(); }
  }
  tag(Headers);

  // ---- URL (parsed by the host, as the URL Standard has it) ----
  const kU = Symbol("url");
  // over the parameters as they are at each step: what a loop deletes is seen
  class Pairs {
    #of; #take; #at = 0;
    constructor(of, take) { this.#of = of; this.#take = take; }
    next() { const p = this.#of._p; return this.#at < p.length ? { value: this.#take(p[this.#at++]), done: false } : { value: undefined, done: true }; }
  }
  Object.setPrototypeOf(Pairs.prototype, Object.getPrototypeOf(Object.getPrototypeOf([][Symbol.iterator]())));
  Object.defineProperty(Pairs.prototype, Symbol.toStringTag, { value: "URLSearchParams Iterator", configurable: true });
  class URLSearchParams {
    constructor(init) {
      hidden(this, "_p", []);
      hidden(this, "_url", null);
      if (init === undefined || init === null) return;
      if (typeof init === "object" && typeof init[Symbol.iterator] === "function") {
        for (const e of init) {
          const pair = Array.isArray(e) ? e : Array.from(e);
          if (pair.length !== 2) throw new TypeError("Sequence initializer must only contain pair elements.");
          this._p.push([String(pair[0]), String(pair[1])]);
        }
      } else if (typeof init === "object") for (const k of Object.keys(init)) this._p.push([k, String(init[k])]);
      else { const s = String(init); this._p = JSON.parse(__formParse(s.startsWith("?") ? s.slice(1) : s)); }
    }
    #sync() { if (this._url) this._url[kU] = JSON.parse(__urlSet(this._url[kU].href, "search", this.toString())); }
    get size() { return this._p.length; }
    get(k) { k = String(k); const e = this._p.find((e) => e[0] === k); return e ? e[1] : null; }
    getAll(k) { k = String(k); return this._p.filter((e) => e[0] === k).map((e) => e[1]); }
    has(k, v) { k = String(k); return this._p.some((e) => e[0] === k && (v === undefined || e[1] === String(v))); }
    set(k, v) {
      k = String(k); v = String(v);
      const i = this._p.findIndex((e) => e[0] === k);
      if (i < 0) this._p.push([k, v]);
      else { this._p = this._p.filter((e, j) => e[0] !== k || j === i); this._p[i][1] = v; }
      this.#sync();
    }
    append(k, v) { this._p.push([String(k), String(v)]); this.#sync(); }
    delete(k, v) { k = String(k); this._p = this._p.filter((e) => e[0] !== k || (v !== undefined && e[1] !== String(v))); this.#sync(); }
    sort() { this._p.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)); this.#sync(); }
    forEach(fn, thisArg) { for (const [k, v] of this) fn.call(thisArg, v, k, this); }
    entries() { return new Pairs(this, (e) => [e[0], e[1]]); }
    keys() { return new Pairs(this, (e) => e[0]); }
    values() { return new Pairs(this, (e) => e[1]); }
    [Symbol.iterator]() { return this.entries(); }
    toString() { return __formEncode(JSON.stringify(this._p)); }
  }
  tag(URLSearchParams);
  class URL {
    constructor(input, base) {
      const parsed = __urlParse(String(input), base === undefined ? undefined : String(base));
      if (parsed === null) throw new TypeError("Invalid URL: " + String(input).slice(0, 200));
      hidden(this, kU, JSON.parse(parsed));
      hidden(this, "_q", null);
    }
    static canParse(input, base) { return __urlParse(String(input), base === undefined ? undefined : String(base)) !== null; }
    static parse(input, base) { try { return new URL(input, base); } catch (e) { return null; } }
    get origin() { return this[kU].origin; }
    get searchParams() {
      if (this._q === null) {
        this._q = new URLSearchParams(this[kU].search);
        this._q._url = this;
      }
      return this._q;
    }
    toString() { return this[kU].href; }
    toJSON() { return this[kU].href; }
  }
  tag(URL);
  for (const part of ["href", "protocol", "username", "password", "host", "hostname", "port", "pathname", "search", "hash"]) {
    Object.defineProperty(URL.prototype, part, {
      get() { return this[kU][part]; },
      set(v) {
        const parsed = __urlSet(this[kU].href, part, String(v));
        if (parsed === null) { if (part === "href") throw new TypeError("Invalid URL: " + v); return; }
        this[kU] = JSON.parse(parsed);
        if (this._q !== null && (part === "search" || part === "href")) {
          this._q._p = new URLSearchParams(this[kU].search)._p;
        }
      },
      enumerable: true, configurable: true,
    });
  }

  // ---- Bodies ----
  // A body is one of: nothing, a string (`text`), bytes the host holds
  // (`id`), a body the host is still receiving (`remote`), or a stream of
  // the script's. The first three go through a Worker without passing
  // through JavaScript unless it reads them. `stream` is made when `.body`
  // is asked for; reading it reads the same body.
  const kB = Symbol("body");
  const USED = "Body has already been used. It can only be used once. Use tee() first if you need to read it twice.";
  const bodyState = (kind, value) => ({ kind, text: null, id: null, stream: null, used: false, length: null, ...value });
  const NONE = () => bodyState("none");
  function putBytes(data) {
    const b = asU8(data);
    const whole = b.buffer instanceof ArrayBuffer && b.byteOffset === 0 && b.byteLength === b.buffer.byteLength;
    return __bodyPut(whole ? b.buffer : b.slice().buffer);
  }
  // [the body, its content type]
  function bodyFrom(init) {
    if (init === null || init === undefined) return [NONE(), null];
    if (typeof init === "string") return [bodyState("text", { text: init }), "text/plain;charset=UTF-8"];
    if (init instanceof ReadableStream) {
      const s = init[kS];
      if (s.disturbed) throw new TypeError("This ReadableStream is disturbed (has already been read from), and cannot be used as a body.");
      if (s.reader) throw new TypeError("This ReadableStream is currently locked to a reader.");
      if (s.src !== null && !s.src.used) {
        // a body as it came, handed on: the host passes it on itself
        const from = s.src;
        s.disturbed = true;
        from.used = true;
        return [bodyState(from.kind, { text: from.text, id: from.id }), null];
      }
      return [bodyState("stream", { stream: init, length: s.length === undefined ? null : s.length }), null];
    }
    if (isBytes(init)) return [bodyState("id", { id: putBytes(init) }), null];
    if (init instanceof URLSearchParams) return [bodyState("text", { text: init.toString() }), "application/x-www-form-urlencoded;charset=UTF-8"];
    if (I.isBlob(init)) return [bodyState("id", { id: putBytes(I.blobBytes(init)) }), init.type || null];
    if (I.isFormData(init)) { const [bytes, type] = I.encodeForm(init); return [bodyState("id", { id: putBytes(bytes) }), type]; }
    if (typeof init === "object" && typeof init[Symbol.asyncIterator] === "function") return [bodyState("stream", { stream: ReadableStream.from(init) }), null];
    return [bodyState("text", { text: String(init) }), "text/plain;charset=UTF-8"];
  }
  const isUsed = (b) => b.used || (b.stream !== null && b.stream[kS].disturbed);
  const isLocked = (b) => b.stream !== null && b.stream[kS].reader !== null;
  function claim(b) {
    if (b.kind === "none") return;
    if (isUsed(b)) throw new TypeError(USED);
    if (isLocked(b)) throw new TypeError("This ReadableStream is currently locked to a reader.");
    b.used = true;
    if (b.stream !== null && b.kind !== "stream") b.stream[kS].disturbed = true;
  }
  // (a body that goes out may be text too)
  async function readAll(stream, text) {
    const reader = stream.getReader();
    const chunks = [];
    let n = 0;
    for (;;) {
      let { value, done } = await reader.read();
      if (done) break;
      if (text && typeof value === "string") value = I.utf8(value);
      if (!isBytes(value)) {
        const e = new TypeError("This ReadableStream did not return bytes.");
        quiet(reader.cancel(e));
        throw e;
      }
      const b = asU8(value);
      n += b.byteLength;
      if (n > I.bodyLimit) { const e = new RangeError("The body is too large to read into memory"); quiet(reader.cancel(e)); throw e; }
      chunks.push(b);
    }
    if (chunks.length === 1) return chunks[0].slice().buffer;
    const out = new Uint8Array(n);
    let at = 0;
    for (const c of chunks) { out.set(c, at); at += c.byteLength; }
    return out.buffer;
  }
  // read one that is still coming in; an abort of its `fetch()` ends that
  function takeRemote(b, kind) {
    if (b.failed) throw b.failed.e;
    return new Promise((resolve, reject) => {
      const { id, promise } = opWithId(kind, { id: b.id });
      b.stop = (e) => { cancelOp(id); reject(e); };
      promise.then(resolve, reject).then(() => { b.stop = null; });
    });
  }
  async function takeText(b) {
    claim(b);
    switch (b.kind) {
      case "none": return "";
      case "text": return b.text;
      case "id": return __bodyText(b.id);
      case "remote": return takeRemote(b, "bodyText");
      default: return I.decodeUtf8(await readAll(b.stream));
    }
  }
  async function takeBytes(b) {
    claim(b);
    switch (b.kind) {
      case "none": return new ArrayBuffer(0);
      case "text": return __textBytes(b.text);
      case "id": return __bodyBytes(b.id);
      case "remote": return takeRemote(b, "bodyBytes");
      default: return readAll(b.stream);
    }
  }
  function streamOf(b) {
    if (b.kind === "none") return null;
    if (b.stream === null) {
      const src = { kind: b.kind, text: b.text, id: b.id, get used() { return b.used; }, set used(v) { b.used = v; } };
      const { id, text, kind } = b;
      if (kind === "remote") {
        b.stream = I.byteStream({
          async pull(c) {
            const chunk = await op("bodyChunk", { id });
            if (chunk === null) c.close(); else c.enqueue(new Uint8Array(chunk));
          },
          cancel() { __bodyDrop(id); },
        }, src);
        b.source = b.stream;
        if (b.failed) I.rError(b.stream[kS], b.failed.e);
      } else {
        b.stream = I.byteStream({
          pull(c) {
            const bytes = kind === "text" ? __textBytes(text) : __bodyBytes(id);
            if (bytes.byteLength > 0) c.enqueue(new Uint8Array(bytes));
            c.close();
          },
        }, src);
      }
      if (b.used) b.stream[kS].disturbed = true;
    }
    return b.stream;
  }
  function cloneBody(b) {
    if (b.kind === "none") return NONE();
    if (isUsed(b)) throw new TypeError(USED);
    if (isLocked(b)) throw new TypeError("This ReadableStream is currently locked to a reader.");
    if (b.kind === "text" || b.kind === "id") return bodyState(b.kind, { text: b.text, id: b.id });
    const [mine, theirs] = streamOf(b).tee();
    const length = b.length;
    Object.assign(b, { kind: "stream", id: null, stream: mine, length });
    return bodyState("stream", { stream: theirs, length });
  }
  // the body as the host is told of it: { text } | { id } | { remote } | {}, or a stream
  function handOver(b) {
    if (b.kind === "none") return {};
    claim(b);
    if (b.kind === "text") return { text: b.text };
    if (b.kind === "id") return { id: b.id };
    if (b.kind === "remote") return { remote: b.id };
    return { stream: b.stream, length: b.length };
  }
  // the same without streams: read to the end first
  async function handOverWhole(b) {
    const h = handOver(b);
    if (h.stream) return { id: __bodyPut(await readAll(h.stream, true)) };
    if (h.remote !== undefined) return { id: await op("bodyKeep", { id: h.remote }) };
    return h;
  }
  // Write a stream to the host piece by piece, as body number `out`.
  async function sendStream(reader, out) {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return;
      if (typeof value !== "string" && !isBytes(value)) throw new TypeError("This ReadableStream did not return bytes: a body's stream takes Uint8Arrays (see TextEncoderStream), not " + (value === null ? "null" : typeof value) + "s.");
      const b = typeof value === "string" ? I.utf8(value) : asU8(value);
      if (b.byteLength > 0) await op("bodyWrite", { id: out }, b.byteOffset === 0 && b.byteLength === b.buffer.byteLength ? b.buffer : b.slice().buffer);
    }
  }
  // Bodies of `fetch()`es on their way, by that number.
  const uploads = new Map();
  // (an answer may be there before all of the body is sent: the rest goes out all the same)
  I.uploadsDone = async () => { while (uploads.size > 0) await uploads.values().next().value.over; };
  I.uploadLeft = (out) => { const u = uploads.get(out); uploads.delete(out); if (u) quiet(u.reader.cancel(new Error("The other side takes no more of the body"))); };
  // The stream `h` (see `handOver`) as the body of a `fetch()`: its number,
  // and a promise that fails when the stream does.
  function upload(h) {
    const [out, id] = JSON.parse(__bodyOpen(typeof h.length === "number" ? h.length : -1));
    const reader = h.stream.getReader();
    const failed = defer();
    quiet(failed.promise);
    const sent = sendStream(reader, out);
    uploads.set(out, { reader, over: sent.then(() => {}, () => {}) });
    sent.then(() => { __bodyEnd(out, true); uploads.delete(out); }, (e) => {
      __bodyEnd(out, false);
      if (!uploads.delete(out)) return;
      quiet(reader.cancel(e));
      failed.reject(e);
    });
    return { remote: id, failed: failed.promise };
  }
  class Body {
    get body() { return streamOf(this[kB]); }
    get bodyUsed() { return isUsed(this[kB]); }
    text() { return takeText(this[kB]); }
    async json() { return JSON.parse(await takeText(this[kB])); }
    arrayBuffer() { return takeBytes(this[kB]); }
    async bytes() { return new Uint8Array(await takeBytes(this[kB])); }
    async blob() { return new Blob([await takeBytes(this[kB])], { type: this.headers.get("content-type") || "" }); }
    async formData() {
      const type = this.headers.get("content-type") || "";
      return I.parseForm(await takeBytes(this[kB]), type);
    }
  }

  const METHODS = new Set(["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"]);
  const NO_SIGNAL = () => new AbortController().signal;
  class Request extends Body {
    constructor(input, init) {
      super();
      if (input === undefined) throw new TypeError("Request takes a URL or a Request");
      init = init === undefined || init === null ? {} : init;
      const from = input instanceof Request ? input : null;
      const set = {};
      if (from) set.url = from.url;
      else {
        const parsed = __urlParse(String(input), undefined);
        if (parsed === null) throw new TypeError("Invalid URL: " + String(input).slice(0, 200));
        set.url = JSON.parse(parsed).href;
      }
      let method = init.method !== undefined ? String(init.method) : from ? from.method : "GET";
      if (!TOKEN.test(method)) throw new TypeError("Invalid HTTP method string: " + method);
      if (METHODS.has(method.toUpperCase())) method = method.toUpperCase();
      set.method = method;
      set.headers = new Headers(init.headers !== undefined ? init.headers : from ? from.headers : undefined);
      set.redirect = init.redirect !== undefined ? String(init.redirect) : from ? from.redirect : "follow";
      if (!["follow", "manual"].includes(set.redirect)) throw new TypeError("Invalid redirect value, must be one of \"follow\" or \"manual\" (\"error\" won't be implemented since it does not make sense at the edge; use \"manual\" and check the response status code).");
      set.cf = init.cf !== undefined ? init.cf : from ? from.cf : undefined;
      set.signal = init.signal !== undefined && init.signal !== null ? init.signal : from && init.signal !== null ? from.__fucfR.signal : null;
      set.cache = init.cache !== undefined ? init.cache : from ? from.cache : undefined;
      let body = NONE(), type = null;
      if (init.body !== undefined && init.body !== null) {
        if (method === "GET" || method === "HEAD") throw new TypeError("Request with a GET or HEAD method cannot have a body.");
        [body, type] = bodyFrom(init.body);
      } else if (from && init.body !== null && from[kB].kind !== "none") {
        const b = from[kB];
        if (isUsed(b)) throw new TypeError(USED);
        // (one that can be read again stays readable where it came from)
        if (b.kind === "text" || b.kind === "id") body = bodyState(b.kind, { text: b.text, id: b.id });
        else [body] = bodyFrom(streamOf(b));
      }
      if (type !== null && !set.headers.has("content-type")) set.headers.set("content-type", type);
      hidden(this, "__fucfR", set);
      hidden(this, kB, body);
    }
    get url() { return this.__fucfR.url; }
    get method() { return this.__fucfR.method; }
    get headers() { return this.__fucfR.headers; }
    get redirect() { return this.__fucfR.redirect; }
    get cf() { return this.__fucfR.cf; }
    set cf(v) { this.__fucfR.cf = v; }
    get signal() { if (this.__fucfR.signal === null) this.__fucfR.signal = NO_SIGNAL(); return this.__fucfR.signal; }
    get cache() { return this.__fucfR.cache; }
    get integrity() { return ""; }
    get keepalive() { return false; }
    clone() {
      const body = cloneBody(this[kB]);
      const r = new Request(this, { body: null });
      r[kB] = body;
      r.__fucfR.signal = this.__fucfR.signal;
      return r;
    }
  }
  tag(Request);

  const NULL_BODY = [101, 204, 205, 304];
  const REASONS = {
    100: "Continue", 101: "Switching Protocols", 102: "Processing", 103: "Early Hints", 200: "OK", 201: "Created", 202: "Accepted", 203: "Non-Authoritative Information",
    204: "No Content", 205: "Reset Content", 206: "Partial Content", 207: "Multi-Status", 208: "Already Reported", 226: "IM Used", 300: "Multiple Choices", 301: "Moved Permanently",
    302: "Found", 303: "See Other", 304: "Not Modified", 305: "Use Proxy", 307: "Temporary Redirect", 308: "Permanent Redirect", 400: "Bad Request", 401: "Unauthorized",
    402: "Payment Required", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 406: "Not Acceptable", 407: "Proxy Authentication Required", 408: "Request Timeout",
    409: "Conflict", 410: "Gone", 411: "Length Required", 412: "Precondition Failed", 413: "Payload Too Large", 414: "URI Too Long", 415: "Unsupported Media Type",
    416: "Range Not Satisfiable", 417: "Expectation Failed", 418: "I'm a teapot", 421: "Misdirected Request", 422: "Unprocessable Entity", 423: "Locked", 424: "Failed Dependency",
    425: "Too Early", 426: "Upgrade Required", 428: "Precondition Required", 429: "Too Many Requests", 431: "Request Header Fields Too Large", 451: "Unavailable For Legal Reasons",
    500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout", 505: "HTTP Version Not Supported",
    506: "Variant Also Negotiates", 507: "Insufficient Storage", 508: "Loop Detected", 510: "Not Extended", 511: "Network Authentication Required",
  };
  class Response extends Body {
    constructor(body, init) {
      super();
      init = init === undefined || init === null ? {} : init;
      const status = init.status === undefined ? 200 : Number(init.status);
      const webSocket = init.webSocket || null;
      if (!((status >= 200 && status <= 599) || (status === 101 && webSocket))) throw new RangeError("Responses may only be constructed with status codes in the range 200 to 599, inclusive.");
      if (webSocket && status !== 101) throw new RangeError("Responses with a WebSocket must have status code 101.");
      let [b, type] = bodyFrom(body);
      if (NULL_BODY.includes(status) && b.kind !== "none") {
        if (b.kind === "stream" || b.kind === "remote" || (b.kind === "text" && b.text !== "")) {
          throw new TypeError("Response with null body status (101, 204, 205, or 304) cannot have a body.");
        }
        [b, type] = [NONE(), null];
      }
      const headers = new Headers(init.headers);
      if (type !== null && !headers.has("content-type")) headers.set("content-type", type);
      hidden(this, "__fucfR", { status, statusText: init.statusText === undefined ? REASONS[status] || "" : String(init.statusText), headers, url: "", redirected: false, webSocket, cf: init.cf, encodeBody: init.encodeBody || "automatic", type: "default" });
      hidden(this, kB, b);
    }
    get status() { return this.__fucfR.status; }
    get statusText() { return this.__fucfR.statusText; }
    get headers() { return this.__fucfR.headers; }
    get url() { return this.__fucfR.url; }
    get redirected() { return this.__fucfR.redirected; }
    get ok() { return this.__fucfR.status >= 200 && this.__fucfR.status < 300; }
    get type() { return this.__fucfR.type; }
    get webSocket() { return this.__fucfR.webSocket; }
    get cf() { return this.__fucfR.cf; }
    clone() {
      if (this.__fucfR.webSocket) throw new TypeError("Cannot clone a response to a WebSocket handshake.");
      const body = cloneBody(this[kB]);
      const r = new Response(null);
      r.__fucfR = Object.assign({}, this.__fucfR, { headers: new Headers(this.__fucfR.headers) });
      r[kB] = body;
      return r;
    }
    static json(data, init) {
      const text = JSON.stringify(data);
      const r = new Response(text, init);
      if (!(init && init.headers && new Headers(init.headers).has("content-type"))) r.headers.set("content-type", "application/json");
      return r;
    }
    static redirect(url, status) {
      const code = status === undefined ? 302 : Number(status);
      if (![301, 302, 303, 307, 308].includes(code)) throw new RangeError(code + " is not a redirect status code. It must be one of: 301, 302, 303, 307, or 308.");
      const to = __urlParse(String(url), undefined);
      // (a path alone is taken too: the visitor's browser knows where it is)
      return new Response(null, { status: code, headers: { location: to === null ? String(url) : JSON.parse(to).href } });
    }
    static error() { const r = new Response(null); r.__fucfR.status = 0; r.__fucfR.type = "error"; return r; }
  }
  tag(Response);

  // an answer the host gives: { status, statusText, headers, url, redirected } and its body
  I.responseOf = (out) => {
    const r = new Response(null);
    r.__fucfR = {
      status: out.status, statusText: out.statusText || "", headers: new Headers(), url: out.url || "", redirected: !!out.redirected,
      webSocket: null, cf: out.cf, encodeBody: "automatic", type: "default",
    };
    r.__fucfR.statusText = REASONS[out.status] || "";
    r.__fucfR.headers.__fucfH = out.headers;
    r[kB] = out.remote !== undefined ? bodyState("remote", { id: out.remote }) : out.bodyId !== undefined ? bodyState("id", { id: out.bodyId }) : NONE();
    if (NULL_BODY.includes(out.status)) r[kB] = NONE();
    return r;
  };

  async function fetch(input, init) {
    const req = new Request(input, init);
    const signal = req.__fucfR.signal;
    if (signal) signal.throwIfAborted();
    const scheme = req.url.slice(0, req.url.indexOf(":"));
    if (scheme === "data") return I.dataUrl(req.url);
    if (scheme !== "http" && scheme !== "https") throw new TypeError("Fetch API cannot load: " + req.url);
    let body = handOver(req[kB]);
    if (body.stream) body = upload(body);
    const cf = req.__fucfR.cf;
    const call = { method: req.method, url: req.url, headers: req.headers.__fucfH, body: body.text, bodyId: body.id, remote: body.remote, redirect: req.redirect, cf: fetchOptions(cf) };
    if (lower(req.headers.get("upgrade") || "") === "websocket") return I.openSocket(call, req);
    const { id, promise } = opWithId("fetch", call);
    // (whichever comes first)
    const first = [promise];
    if (body.failed) first.push(body.failed.catch((e) => { cancelOp(id); throw e; }));
    let onAbort;
    if (signal) {
      const aborted = defer();
      onAbort = () => { cancelOp(id); aborted.reject(signal.reason); };
      signal.addEventListener("abort", onAbort, { once: true });
      first.push(aborted.promise);
    }
    let out;
    try { out = first.length === 1 ? await promise : await Promise.race(first); } finally { if (signal) signal.removeEventListener("abort", onAbort); }
    const res = I.responseOf(out);
    if (signal && out.remote !== undefined) {
      // (the body as it came: a clone() puts another in its place)
      const b = res[kB];
      signal.addEventListener("abort", () => {
        b.failed = { e: signal.reason };
        if (b.stop) b.stop(signal.reason);
        else if (b.source) I.rError(b.source[kS], signal.reason);
        __bodyDrop(out.remote);
      }, { once: true });
    }
    return res;
  }
  // of `cf`, what this edge does something with (src/workers/ops.rs)
  function fetchOptions(cf) {
    if (cf === null || typeof cf !== "object") return undefined;
    const out = {};
    if (cf.cacheEverything) out.cacheEverything = true;
    if (typeof cf.cacheTtl === "number") out.cacheTtl = Math.trunc(cf.cacheTtl);
    if (cf.cacheKey !== undefined && cf.cacheKey !== null) out.cacheKey = String(cf.cacheKey);
    if (Array.isArray(cf.cacheTags)) out.cacheTags = cf.cacheTags.map(String);
    if (cf.cacheTtlByStatus !== null && typeof cf.cacheTtlByStatus === "object") {
      out.cacheTtlByStatus = Object.entries(cf.cacheTtlByStatus).map(([k, v]) => [String(k), Math.trunc(Number(v))]);
    }
    return Object.keys(out).length ? out : undefined;
  }

  function reportError(e) {
    // (a listener of the "fetch" event that throws fails the request, see prelude.js)
    if (I.reported) { I.reported(e); return; }
    if (I.global && I.global.dispatchEvent(trusted(ErrorEvent, "error", { message: String((e && e.message) || e), error: e, cancelable: true })) === false) return;
    __log("error: Uncaught " + I.show(e));
  }

  // ---- structuredClone ----
  {
    const len = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength").get;
    const detached = (b) => { len.call(b); try { new Uint8Array(b); return false; } catch (e) { return true; } };
    const move = (b, n, fixed) => {
      const was = len.call(b);
      if (detached(b)) throw new TypeError("Cannot perform ArrayBuffer.prototype.transfer on a detached ArrayBuffer");
      n = n === undefined ? was : Math.trunc(Number(n)) || 0;
      if (n < 0) throw new RangeError("Array buffer allocation failed");
      const max = b.resizable && !fixed ? b.maxByteLength : undefined;
      const taken = __bufferTake(b);
      if (n === was && max === undefined) return taken;
      const out = max === undefined ? new ArrayBuffer(n) : new ArrayBuffer(n, { maxByteLength: max });
      new Uint8Array(out).set(new Uint8Array(taken, 0, Math.min(n, was)));
      return out;
    };
    for (const [k, f] of Object.entries({ transfer(n) { return move(this, n, false); }, transferToFixedLength(n) { return move(this, n, true); } })) if (!(k in ArrayBuffer.prototype)) hidden(ArrayBuffer.prototype, k, f);
    if (!("detached" in ArrayBuffer.prototype)) Object.defineProperty(ArrayBuffer.prototype, "detached", { get() { return detached(this); }, configurable: true });
  }
  function structuredClone(value, options) {
    const seen = new Map();
    const transfer = new Set((options && options.transfer) || []);
    const refuse = (v) => { throw new DOMException((typeof v === "symbol" || typeof v === "function" ? String(v) : "#<" + ((v && v.constructor && v.constructor.name) || "Object") + ">") + " could not be cloned.", "DataCloneError"); };
    const buffer = (b) => (transfer.has(b) && typeof b.transfer === "function" ? b.transfer() : b.slice(0));
    const go = (v) => {
      if (typeof v === "function" || typeof v === "symbol") refuse(v);
      if (v === null || typeof v !== "object") return v;
      if (seen.has(v)) return seen.get(v);
      const keep = (c) => { seen.set(v, c); return c; };
      if (Array.isArray(v)) { const c = keep(new Array(v.length)); for (const k of Object.keys(v)) c[k] = go(v[k]); return c; }
      if (v instanceof Date) return keep(new Date(v.getTime()));
      if (v instanceof RegExp) return keep(new RegExp(v.source, v.flags));
      if (v instanceof ArrayBuffer) return keep(buffer(v));
      if (ArrayBuffer.isView(v)) {
        const at = v.byteOffset, n = v instanceof DataView ? v.byteLength : v.length, b = go(v.buffer);
        const T = v instanceof DataView ? DataView : v instanceof Uint8Array ? Uint8Array : v.constructor;
        return keep(new T(b, at, n));
      }
      if (v instanceof Map) { const c = keep(new Map()); for (const [k, x] of [...v]) c.set(go(k), go(x)); return c; }
      if (v instanceof Set) { const c = keep(new Set()); for (const x of [...v]) c.add(go(x)); return c; }
      if (v instanceof DOMException) return keep(new DOMException(v.message, v.name));
      if (v instanceof Error) {
        const Kinds = { EvalError, RangeError, ReferenceError, SyntaxError, TypeError, URIError };
        const c = keep(new (Kinds[v.name] || Error)(v.message));
        if ("cause" in v) hidden(c, "cause", go(v.cause));
        if (typeof v.stack === "string") hidden(c, "stack", v.stack);
        return c;
      }
      if (v instanceof Boolean || v instanceof Number || v instanceof String || (typeof BigInt === "function" && v instanceof BigInt)) return keep(Object(v.valueOf()));
      if (v instanceof Promise || v instanceof WeakMap || v instanceof WeakSet || v instanceof WeakRef) refuse(v);
      if (v instanceof Headers) return keep(new Headers(v));
      if (I.isBlob(v) && !(v instanceof globalThis.File)) return keep(new Blob([v], { type: v.type }));
      // (what is of the platform and not among these)
      const kind = v[Symbol.toStringTag];
      if (typeof kind === "string" && typeof globalThis[kind] === "function" && v instanceof globalThis[kind]) throw new DOMException("Could not serialize object of type \"" + kind + "\". This type does not support serialization.", "DataCloneError");
      const c = keep({});
      for (const k of Object.keys(v)) c[k] = go(v[k]);
      return c;
    };
    const out = go(value);
    for (const b of transfer) if (b instanceof ArrayBuffer && !b.detached) b.transfer();
    return out;
  }

  // The names of the scope and of its events, for a script that asks where it runs
  const Scope = { WorkerGlobalScope: class WorkerGlobalScope extends EventTarget { constructor() { throw new TypeError("Illegal constructor"); } static [Symbol.hasInstance](v) { return v === globalThis; } } };
  Scope.ServiceWorkerGlobalScope = class ServiceWorkerGlobalScope extends Scope.WorkerGlobalScope {};
  for (const name of ["ExtendableEvent", "FetchEvent", "ScheduledEvent", "TailEvent", "TraceEvent"]) Scope[name] = { [name]: class extends (name === "ExtendableEvent" ? Event : Scope.ExtendableEvent) { constructor() { throw new TypeError("Illegal constructor"); } } }[name];
  Object.assign(I, { eventClass: { fetch: Scope.FetchEvent, scheduled: Scope.ScheduledEvent } });
  Scope.Cloudflare = { compatibilityFlags: {} };
  I.expose(Scope);
  hidden(globalThis, Symbol.toStringTag, "ServiceWorkerGlobalScope");

  const performance = Object.create({ now() { return Date.now(); }, get timeOrigin() { return 0; }, toJSON() { return { timeOrigin: 0 }; } });
  const scheduler = {
    wait(ms, options) {
      return new Promise((resolve, reject) => {
        const signal = options && options.signal;
        if (signal && signal.aborted) { reject(signal.reason); return; }
        const id = setTimeout(resolve, ms);
        if (signal) signal.addEventListener("abort", () => { clearTimeout(id); reject(signal.reason); }, { once: true });
      });
    },
  };
  const navigator = {
    userAgent: "Cloudflare-Workers", hardwareConcurrency: 1, language: "en", languages: ["en"], platform: "linux",
    sendBeacon(url, data) { quiet(fetch(url, { method: "POST", body: data === undefined ? "" : data })); return true; },
  };
  const queueMicrotask = (fn) => {
    if (typeof fn !== "function") throw new TypeError("queueMicrotask() takes a function");
    Promise.resolve().then(() => { try { fn(); } catch (e) { reportError(e); } });
  };

  Object.assign(I, { kB, op, opWithId, cancelOp, hidden, tag, trusted, HIDE, bodyFrom, bodyState, handOver, handOverWhole, sendStream, takeBytes, takeText, streamOf, timers });
  I.expose({
    DOMException, Event, EventTarget, CustomEvent, MessageEvent, CloseEvent, ErrorEvent, PromiseRejectionEvent, AbortController, AbortSignal,
    Headers, URL, URLSearchParams, Body, Request, Response, fetch, setTimeout, setInterval, clearTimeout, clearInterval, queueMicrotask, reportError,
    structuredClone, performance, scheduler, navigator,
  });
});
