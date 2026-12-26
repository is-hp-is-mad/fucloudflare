// What fewer scripts use: compression and text streams, EventSource,
// MessageChannel. Evaluated the first time a script names one of them.
(function (I) {
  "use strict";
  const { isBytes, asU8, tag, pair, trusted } = I;
  const exact = (b) => { b = asU8(b); return b.byteOffset === 0 && b.byteLength === b.buffer.byteLength && b.buffer instanceof ArrayBuffer ? b.buffer : b.slice().buffer; };

  // ---- CompressionStream, DecompressionStream ----
  const codec = (format, compress) => {
    format = String(format);
    if (!["gzip", "deflate", "deflate-raw", "brotli"].includes(format)) throw new TypeError("The compression format must be either 'deflate', 'deflate-raw', 'gzip' or 'brotli'.");
    let id = null;
    const push = (c, chunk, last) => {
      if (id === null) id = __codec(format, compress);
      const out = __codecPush(id, chunk, last);
      if (out.byteLength > 0) c.enqueue(new Uint8Array(out));
    };
    return {
      transform(chunk, c) {
        if (typeof chunk === "string") chunk = I.utf8(chunk);
        if (!isBytes(chunk)) throw new TypeError("chunk must be an ArrayBuffer or an ArrayBufferView");
        push(c, exact(chunk), false);
      },
      flush(c) { push(c, new ArrayBuffer(0), true); },
    };
  };
  // what comes out waits to be read, so that all may be written before that
  const ROOM = 32 * 1024 * 1024;
  class CompressionStream extends TransformStream {
    constructor(format) { super(); pair(this, codec(format, true), true, ROOM); }
  }
  class DecompressionStream extends TransformStream {
    constructor(format) { super(); pair(this, codec(format, false), true, ROOM); }
  }
  class TextEncoderStream extends TransformStream {
    constructor() {
      super();
      let high = "";
      pair(this, {
        transform(chunk, c) {
          let s = high + String(chunk);
          high = "";
          const last = s.charCodeAt(s.length - 1);
          if (last >= 0xd800 && last <= 0xdbff) { high = s.slice(-1); s = s.slice(0, -1); }
          if (s !== "") c.enqueue(I.utf8(s));
        },
        flush(c) { if (high !== "") c.enqueue(I.utf8("\ufffd")); },
      }, false);
    }
    get encoding() { return "utf-8"; }
  }
  class TextDecoderStream extends TransformStream {
    #d;
    constructor(label, options) {
      super();
      const d = new TextDecoder(label, options);
      this.#d = d;
      pair(this, {
        transform(chunk, c) { const s = d.decode(chunk, { stream: true }); if (s !== "") c.enqueue(s); },
        flush(c) { const s = d.decode(); if (s !== "") c.enqueue(s); },
      }, false);
    }
    get encoding() { return this.#d.encoding; }
    get fatal() { return this.#d.fatal; }
    get ignoreBOM() { return this.#d.ignoreBOM; }
  }
  [CompressionStream, DecompressionStream, TextEncoderStream, TextDecoderStream].forEach((C) => tag(C));

  // ---- MessageChannel ----
  class MessagePort extends EventTarget {
    constructor(key) { super(); if (key !== I.HIDE) throw new TypeError("Illegal constructor"); I.hidden(this, "_p", { other: null, open: true, started: false, queue: [], on: null }); }
    get onmessage() { return this._p.on; }
    set onmessage(f) { this._p.on = f; this.start(); }
    postMessage(data) {
      const { other, open } = this._p;
      if (!open || !other._p.open) return;
      const copy = structuredClone(data);
      if (other._p.started) queueMicrotask(() => other.dispatchEvent(trusted(MessageEvent, "message", { data: copy })));
      else other._p.queue.push(copy);
    }
    start() {
      if (this._p.started) return;
      this._p.started = true;
      const queue = this._p.queue;
      this._p.queue = [];
      for (const data of queue) queueMicrotask(() => this.dispatchEvent(trusted(MessageEvent, "message", { data })));
    }
    close() { this._p.open = false; }
  }
  tag(MessagePort);
  class MessageChannel {
    constructor() {
      this.port1 = new MessagePort(I.HIDE);
      this.port2 = new MessagePort(I.HIDE);
      this.port1._p.other = this.port2;
      this.port2._p.other = this.port1;
    }
  }
  tag(MessageChannel);

  // ---- EventSource ----
  class EventSource extends EventTarget {
    #state = 0; #url; #reader = null; #last = ""; #retry = 3000;
    constructor(url, options) {
      super();
      this.onopen = null; this.onmessage = null; this.onerror = null;
      if (options === I.HIDE) return;
      this.#url = new URL(url).href;
      this.withCredentials = !!(options && options.withCredentials);
      this.#connect(options && options.fetcher);
    }
    static from(stream) {
      const s = new EventSource("", I.HIDE);
      s.#url = null;
      s.#state = 1;
      I.quiet(s.#read(stream).then(() => s.close()));
      return s;
    }
    get readyState() { return this.#state; }
    get url() { return this.#url; }
    close() { this.#state = 2; if (this.#reader) I.quiet(this.#reader.cancel()); }
    async #connect(fetcher) {
      while (this.#state !== 2) {
        try {
          const headers = { accept: "text/event-stream", "cache-control": "no-cache" };
          if (this.#last !== "") headers["last-event-id"] = this.#last;
          const res = await (fetcher ? fetcher.fetch(this.#url, { headers }) : fetch(this.#url, { headers }));
          const type = res.headers.get("content-type") || "";
          if (res.status !== 200 || !type.toLowerCase().startsWith("text/event-stream")) {
            this.close();
            this.dispatchEvent(trusted(ErrorEvent, "error", { message: "The server did not answer with an event stream" }));
            return;
          }
          this.#state = 1;
          this.dispatchEvent(trusted(Event, "open"));
          await this.#read(res.body);
        } catch (e) { /* connected again below */ }
        if (this.#state === 2) return;
        this.#state = 0;
        this.dispatchEvent(trusted(ErrorEvent, "error", { message: "The connection was lost" }));
        await scheduler.wait(this.#retry);
      }
    }
    async #read(stream) {
      const reader = this.#reader = stream.getReader();
      const d = new TextDecoder();
      let text = "", data = [], type = "";
      const line = (s) => {
        if (s === "") {
          if (data.length) this.dispatchEvent(trusted(MessageEvent, type || "message", { data: data.join("\n"), lastEventId: this.#last }));
          data = []; type = "";
          return;
        }
        const at = s.indexOf(":");
        const field = at < 0 ? s : s.slice(0, at);
        const value = at < 0 ? "" : s.slice(at + 1).replace(/^ /, "");
        if (field === "data") data.push(value);
        else if (field === "event") type = value;
        else if (field === "id" && !value.includes("\0")) this.#last = value;
        else if (field === "retry" && /^\d+$/.test(value)) this.#retry = Number(value);
      };
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        text += d.decode(value, { stream: true });
        const lines = text.split(/\r\n|\n|\r(?!$)/);
        text = lines.pop();
        lines.forEach(line);
      }
    }
  }
  tag(EventSource);
  Object.entries({ CONNECTING: 0, OPEN: 1, CLOSED: 2 }).forEach(([k, v]) => { EventSource[k] = v; EventSource.prototype[k] = v; });

  I.expose({ CompressionStream, DecompressionStream, TextEncoderStream, TextDecoderStream, MessagePort, MessageChannel, EventSource });
});
