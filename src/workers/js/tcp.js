// connect() of `cloudflare:sockets`, on src/workers/tcp.rs. Evaluated the
// first time a script imports that module.
(function (I) {
  "use strict";
  const JSON = I.JSON;
  const { isBytes, asU8, tag, HIDE } = I;
  const exact = (b) => { b = asU8(b); return b.byteOffset === 0 && b.byteLength === b.buffer.byteLength && b.buffer instanceof ArrayBuffer ? b.buffer : b.slice().buffer; };
  const later = () => { const d = {}; d.promise = new Promise((ok, no) => { d.ok = ok; d.no = no; }); d.promise.catch(() => {}); return d; };

  // "host:port" or { hostname, port }
  const address = (a) => {
    if (a === undefined || a === null) throw new TypeError("Specified address could not be parsed.");
    if (typeof a === "object") {
      const port = Number(a.port);
      if (!Number.isFinite(port)) throw new TypeError("The value cannot be converted because it is not an integer.");
      if (port < 0 || port > 65535) throw new TypeError("Value out of range. Must be less than or equal to 65535.");
      return { host: String(a.hostname), port: Math.trunc(port) };
    }
    a = String(a);
    const m = /^(\[[^\]]*\]|[^:]*)(?::(\d+))?$/.exec(a);
    if (a === "") throw new TypeError("Specified address is missing hostname.");
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(a) || (m && m[2] === undefined)) throw new TypeError("Specified address is missing port.");
    if (!m || +m[2] > 65535 || /[\s/?#@\\]/.test(m[1])) throw new TypeError("Specified address could not be parsed.");
    if (m[1] === "") throw new TypeError("Specified address is missing hostname.");
    return { host: m[1], port: +m[2] };
  };

  class Socket {
    #id = null; #at; #options; #opened = later(); #closed = later(); #ready; #over = null; #readable; #writable; #stop = null; #in = null; #out = null;
    constructor(key, at, options, made) {
      if (key !== HIDE) throw new TypeError("Illegal constructor");
      this.#at = at;
      this.#options = options;
      this.#ready = made(this).then(({ id, info }) => { this.#id = id; this.#opened.ok(info); }, (e) => { this.#fail(e); throw e; });
      this.#ready.catch(() => {});
      this.#readable = new ReadableStream({
        type: "bytes",
        start: (c) => { this.#in = c; },
        pull: async (c) => {
          let data = null;
          try { await this.#ready; if (!this.#over) data = await I.op("tcpRead", { id: this.#id }); } catch {}
          if (this.#over === "closing") return;
          if (data !== null) return void c.enqueue(new Uint8Array(data));
          c.close();
          if (c.byobRequest) c.byobRequest.respond(0);
          // the other side is done: so is this one, unless told otherwise
          if (!this.#options.allowHalfOpen && this.#over === null) await this.#end("done");
        },
        cancel: () => {},
      }, { highWaterMark: 0 });
      this.#writable = new WritableStream({
        start: (c) => { this.#out = c; },
        write: async (chunk) => {
          if (typeof chunk === "string") chunk = new TextEncoder().encode(chunk);
          if (!isBytes(chunk)) throw new TypeError("This TransformStream is being used as a byte stream, but received an object of non-ArrayBuffer/ArrayBufferView type on its writable side.");
          const data = exact(chunk);
          await this.#ready;
          if (data.byteLength) await I.op("tcpWrite", { id: this.#id }, data);
        },
        close: async () => { await this.#ready; if (!this.#over) await I.op("tcpFinish", { id: this.#id }); },
        abort: () => this.#end("aborted"),
      });
    }
    static {
      I.tcpConnect = (at, options) => new Socket(HIDE, at, options, async () => {
        const got = JSON.parse(await I.op("tcpOpen", { host: at.host, port: at.port, tls: options.secureTransport === "on" }));
        return { id: got.id, info: { remoteAddress: got.remote, localAddress: undefined } };
      });
    }
    #fail(e) {
      if (this.#over === null) this.#over = "failed";
      this.#opened.no(e);
      this.#closed.no(e);
      try { this.#out.error(e); } catch {}
    }
    async #end(how) {
      if (this.#over !== null) return;
      this.#over = how;
      if (how !== "aborted") try { this.#out.error(new TypeError(how === "done" ? "This WritableStream has been closed." : "This WritableStream belongs to an object that is closing.")); } catch {}
      if (how === "closing") try { this.#in.error(this.#readable.locked ? new Error("Stream was cancelled.") : new TypeError("This ReadableStream belongs to an object that is closing.")); } catch {}
      try { await this.#ready; await I.op("tcpClose", { id: this.#id }); } catch {}
      this.#closed.ok();
    }
    get readable() { return this.#readable; }
    get writable() { return this.#writable; }
    get opened() { return this.#opened.promise; }
    get closed() { return this.#closed.promise; }
    get upgraded() { return false; }
    get secureTransport() { return this.#options.secureTransport; }
    async close() {
      if (this.#over === null) await this.#end("closing");
      else await this.#closed.promise.catch(() => {});
    }
    startTls(options) {
      if (this.#options.secureTransport === "on") throw new TypeError("Cannot startTls on a TLS socket.");
      if (this.#options.secureTransport !== "starttls") throw new TypeError("The `secureTransport` socket option must be set to 'starttls' for startTls to be used.");
      if (this.#over !== null) throw new TypeError("The connection was closed before startTls could be started.");
      this.#over = "upgraded";
      const host = options && options.expectedServerHostname !== undefined ? String(options.expectedServerHostname) : this.#at.host;
      const ready = this.#ready;
      // (what was written before goes out before)
      const next = new Socket(HIDE, this.#at, { ...this.#options, secureTransport: "on" }, async () => {
        await ready;
        const info = await this.#opened.promise;
        await I.op("tcpTls", { id: this.#id, host: host.replace(/^\[|\]$/g, "") });
        return { id: this.#id, info };
      });
      this.#closed.ok();
      return next;
    }
  }
  tag(Socket);

  const connect = function connect(where, options) {
    const at = address(where);
    if (options !== undefined && options !== null && typeof options !== "object") throw new TypeError("Failed to execute 'connect' on 'SocketsModule': parameter 2 is not of type 'SocketOptions'.");
    const o = options || {};
    const secureTransport = o.secureTransport === undefined ? "off" : String(o.secureTransport);
    if (!["off", "on", "starttls"].includes(secureTransport)) throw new TypeError("Unsupported value in secureTransport socket option: " + secureTransport);
    return I.tcpConnect(at, { secureTransport, allowHalfOpen: !!o.allowHalfOpen });
  };
  I.sockets = { connect };
});
