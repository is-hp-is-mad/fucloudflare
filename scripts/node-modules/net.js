// What `node:net` and `node:tls` connect with is connect() of
// `cloudflare:sockets`, and what `node:http` and `node:https` ask with is
// fetch(), as on Cloudflare: enough for database drivers and for libraries
// that ask in Node's way.
import { Buffer } from "buffer/";
import events from "events/";
import stream from "readable-stream";
const I = globalThis.__fucfInternals;
const coded = (e, code) => Object.assign(e, { code });
const isIPv4 = (s) => /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(s), isIPv6 = (s) => { s = String(s); if (!s.includes(":")) return false; try { new URL("http://[" + s.replace(/%.*$/, "") + "]"); return true; } catch { return false; } };
const isIP = (s) => (isIPv4(s) ? 4 : isIPv6(s) ? 6 : 0);
const view = (v, e) => (typeof v === "string" ? Buffer.from(v, e) : v);

class Socket extends stream.Duplex {
  constructor(o = {}) {
    super({ allowHalfOpen: !!o.allowHalfOpen, autoDestroy: true, emitClose: false, ...(o.highWaterMark !== undefined && { highWaterMark: o.highWaterMark }) });
    this._s = null; this._reader = null; this._writer = null; this._reading = false; this._timer = null; this.timeout = 0;
    this.connecting = false; this.pending = true; this.bytesRead = 0; this.bytesWritten = 0; this.encrypted = false; this.authorized = false;
    if (o.signal) o.signal.addEventListener("abort", () => this.destroy(o.signal.reason), { once: true });
  }
  get readyState() { return this.connecting ? "opening" : this.pending ? "closed" : this.readable && this.writable ? "open" : this.readable ? "readOnly" : this.writable ? "writeOnly" : "closed"; }
  get remoteFamily() { return this.remoteAddress && (isIPv6(this.remoteAddress) ? "IPv6" : "IPv4"); }
  connect(...given) {
    const { options: o, done } = asked(given);
    if (o.path !== undefined && o.port === undefined) throw coded(new Error("a socket of a file system is not available in a Worker"), "ERR_FEATURE_UNAVAILABLE_ON_PLATFORM");
    const port = Number(o.port), host = o.host || "localhost";
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw coded(new RangeError("Port should be >= 0 and < 65536. Received " + (typeof o.port === "string" ? "type string ('" + o.port + "')" : String(o.port)) + "."), "ERR_SOCKET_BAD_PORT");
    if (done) this.once("connect", done);
    if (o.timeout) this.setTimeout(o.timeout);
    this.remotePort = port; this._host = host;
    this._take(I.moduleOf("cloudflare:sockets").connect({ hostname: isIPv6(host) ? "[" + host + "]" : host, port }, { secureTransport: this._tls ? "on" : "starttls", allowHalfOpen: true }));
    return this;
  }
  // from here on `s` is what is read and written
  _take(s) {
    this._s = s; this._reader = s.readable.getReader(); this._writer = s.writable.getWriter(); this.connecting = true;
    s.closed.catch(() => {}); this._writer.closed.catch(() => {}); this._reader.closed.catch(() => {});
    s.opened.then((info) => {
      if (this.destroyed || this._s !== s) return;
      const at = /^\[?(.*?)\]?:\d+$/.exec(info.remoteAddress || "");
      this.remoteAddress = at ? at[1] : info.remoteAddress; this.connecting = this.pending = false; this._touch();
      this.emit("connect"); if (this._tls) { this.authorized = true; this.emit("secureConnect"); } this.emit("ready");
      if (this._want) this._read();
    }, (e) => { if (this._s === s) this.destroy(coded(new Error("connect ECONNREFUSED " + this._host + ":" + this.remotePort + " (" + (e && e.message) + ")"), "ECONNREFUSED")); });
  }
  // the connection, for a TLS socket that goes on with it
  _give() { const s = this._s; this._gone = true; this._s = null; this._reader.releaseLock(); this._writer.releaseLock(); clearTimeout(this._timer); return s; }
  _read() {
    this._want = true;
    if (this._reading || this.pending || !this._reader) return;
    this._reading = true;
    const reader = this._reader;
    reader.read().then(({ value, done }) => {
      this._reading = false;
      if (this._gone || this.destroyed) return;
      this._touch();
      if (done) return void this.push(null);
      this._want = false; this.bytesRead += value.byteLength;
      this.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
    }, (e) => { this._reading = false; if (!this._gone && !this.destroyed) this.destroy(coded(e instanceof Error ? e : new Error(String(e)), "ECONNRESET")); });
  }
  _send(b, cb) {
    if (this.connecting) return void this.once("connect", () => this._send(b, cb));
    if (!this._writer) return cb(coded(new Error("This socket has been ended by the other party"), "EPIPE"));
    this.bytesWritten += b.byteLength; this._touch();
    // (the caller may write over it once told that it is done, the host copies it before)
    this._writer.write(b).then(() => cb(), (e) => cb(coded(e instanceof Error ? e : new Error(String(e)), "EPIPE")));
  }
  _write(c, e, cb) { this._send(view(c, e), cb); }
  _writev(all, cb) { this._send(Buffer.concat(all.map(({ chunk, encoding }) => Buffer.from(view(chunk, encoding)))), cb); }
  _final(cb) { if (this.connecting) return void this.once("connect", () => this._final(cb)); if (!this._writer || this._gone) return cb(); this._writer.close().then(() => cb(), () => cb()); }
  _destroy(e, cb) { clearTimeout(this._timer); this.connecting = false; this.pending = true; const s = this._s; this._s = null; if (s) s.close().catch(() => {}); cb(e); queueMicrotask(() => queueMicrotask(() => this.emit("close", !!e))); }
  destroySoon() { if (this.writable) this.end(); if (this.writableFinished) this.destroy(); else this.once("finish", () => this.destroy()); }
  resetAndDestroy() { return this.destroy(); }
  _touch() { if (!this.timeout) return; clearTimeout(this._timer); this._timer = setTimeout(() => this.emit("timeout"), this.timeout); }
  setTimeout(ms, f) { this.timeout = Number(ms) || 0; clearTimeout(this._timer); if (f) { if (this.timeout) this.once("timeout", f); else this.removeListener("timeout", f); } this._touch(); return this; }
  setNoDelay() { return this; } setKeepAlive() { return this; } ref() { return this; } unref() { return this; }
  address() { return {}; }
}
class TLSSocket extends Socket {
  constructor(under, o = {}) { super(o); this._tls = true; this.encrypted = true; this._over(under, o); }
  _over(under, o) {
    if (!(under instanceof Socket)) return;
    const go = () => { this._host = under._host; this.remotePort = under.remotePort; const name = o.servername || (o.host && !isIP(o.host) && o.host); under.on("error", () => {}); this._take(under._give().startTls(name ? { expectedServerHostname: String(name) } : undefined)); };
    this.connecting = true;
    if (under.connecting) under.once("connect", go); else go();
  }
  getPeerCertificate() { return {}; } getProtocol() { return "TLSv1.3"; } getCipher() { return {}; } getSession() {} setServername() {} isSessionReused() { return false; } setMaxSendFragment() { return false; } disableRenegotiation() {}
}
// (port, host, f), (path, f), (options, f)
const asked = (given) => {
  let done = given.length && typeof given[given.length - 1] === "function" ? given[given.length - 1] : undefined, [a, b] = given;
  // (as it is handed on from createConnection)
  if (Array.isArray(a)) return asked(a);
  if (a !== null && typeof a === "object") return { options: a, done };
  if (typeof a === "string" && !/^\d+$/.test(a)) return { options: { path: a }, done };
  return { options: { port: a, ...(typeof b === "string" && { host: b }) }, done };
};
const connect = (...given) => { const { options } = asked(given); return new Socket(options).connect(...given); };
const tlsConnect = (...given) => {
  let { options, done } = asked(given);
  for (const g of given.slice(1)) if (g && typeof g === "object") options = { ...options, ...g };
  // (the hosts of the world are known by the public roots alone)
  if (options.socket) { const s = new TLSSocket(options.socket, options); if (done) s.once("secureConnect", done); return s; }
  const s = new TLSSocket(null, options);
  if (done) s.once("secureConnect", done);
  return s.connect(options);
};
export const net = { Socket, Stream: Socket, connect, createConnection: connect, isIP, isIPv4, isIPv6 };
export const tls = { TLSSocket, connect: tlsConnect, createSecureContext: (o) => ({ context: o || {} }), checkServerIdentity: () => undefined, rootCertificates: [], DEFAULT_MIN_VERSION: "TLSv1.2", DEFAULT_MAX_VERSION: "TLSv1.3" };

// ---- http and https ----
class IncomingMessage extends stream.Readable {
  constructor(res) {
    super();
    this.httpVersion = "1.1"; this.httpVersionMajor = 1; this.httpVersionMinor = 1; this.complete = false; this.aborted = false; this.url = ""; this.method = null; this.headers = {}; this.rawHeaders = []; this.trailers = {}; this.rawTrailers = [];
    if (!res) return;
    this.statusCode = res.status; this.statusMessage = res.statusText;
    // (the body is given unpacked, so that it is not to be unpacked again)
    const packed = /^(gzip|br|deflate)$/i.test(res.headers.get("content-encoding") || "");
    for (const [k, v] of res.headers) { if (packed && (k === "content-encoding" || k === "content-length")) continue; this.rawHeaders.push(k, v); if (k === "set-cookie") (this.headers[k] ||= []).push(v); else this.headers[k] = v; }
    this._r = res.body ? res.body.getReader() : null;
  }
  _read() { if (!this._r) { this.complete = true; this.push(null); return; } this._r.read().then(({ value, done }) => { if (done) { this.complete = true; this.push(null); } else this.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength)); }, (e) => this.destroy(e)); }
  _destroy(e, cb) { if (this._r && !this.complete) { this.aborted = true; this._r.cancel(e).catch(() => {}); } cb(e); }
  setTimeout() { return this; }
  get connection() { return this.socket; }
}
class OutgoingMessage extends stream.Writable {
  constructor(o) { super({ autoDestroy: false, ...o }); this._h = new Map(); this.headersSent = false; this.sendDate = false; }
  setHeader(k, v) { if (this.headersSent) throw coded(new Error("Cannot set headers after they are sent to the client"), "ERR_HTTP_HEADERS_SENT"); this._h.set(String(k).toLowerCase(), [String(k), v]); return this; }
  setHeaders(all) { for (const [k, v] of all) this.setHeader(k, v); return this; }
  appendHeader(k, v) { const had = this.getHeader(k); return this.setHeader(k, had === undefined ? v : [].concat(had, v)); }
  getHeader(k) { const e = this._h.get(String(k).toLowerCase()); return e && e[1]; }
  getHeaders() { const o = Object.create(null); for (const [k, [, v]] of this._h) o[k] = v; return o; }
  getHeaderNames() { return [...this._h.keys()]; } getRawHeaderNames() { return [...this._h.values()].map((e) => e[0]); }
  hasHeader(k) { return this._h.has(String(k).toLowerCase()); }
  removeHeader(k) { this._h.delete(String(k).toLowerCase()); }
  flushHeaders() {}
}
class ClientRequest extends OutgoingMessage {
  constructor(given, more, done, secure) {
    super({ decodeStrings: true });
    let o = typeof given === "string" || given instanceof URL ? (() => { const u = new URL(String(given)); return { protocol: u.protocol, hostname: u.hostname.replace(/^\[|\]$/g, ""), port: u.port, path: u.pathname + u.search, ...((u.username || u.password) && { auth: decodeURIComponent(u.username) + ":" + decodeURIComponent(u.password) }) }; })() : { ...given };
    if (typeof more === "function") done = more; else if (more) o = { ...o, ...more };
    const protocol = o.protocol || (o.agent && o.agent.protocol) || (secure ? "https:" : "http:");
    if (protocol !== (secure ? "https:" : "http:")) throw coded(new TypeError('Protocol "' + protocol + '" not supported. Expected "' + (secure ? "https:" : "http:") + '"'), "ERR_INVALID_PROTOCOL");
    this.method = String(o.method || "GET").toUpperCase(); this.path = o.path || "/"; this.protocol = protocol; this.host = o.hostname || o.host || "localhost"; this.aborted = false; this.reusedSocket = false; this.maxHeadersCount = null; this.res = null;
    if (/[^\x21-\xff]/.test(this.path)) throw coded(new TypeError("Request path contains unescaped characters"), "ERR_UNESCAPED_CHARACTERS");
    const bare = this.host.replace(/:\d+$/, (m) => (isIPv6(this.host) ? m : "")), port = o.port || (bare !== this.host ? this.host.slice(bare.length + 1) : "");
    this._url = protocol + "//" + (isIPv6(bare) ? "[" + bare + "]" : bare) + (port ? ":" + port : "") + this.path;
    const h = o.headers; if (h) for (const [k, v] of h instanceof Headers || h instanceof Map ? h : Array.isArray(h) ? (Array.isArray(h[0]) ? h : h.flatMap((x, i) => (i % 2 ? [] : [[x, h[i + 1]]]))) : Object.entries(h)) if (v !== undefined) this.setHeader(k, v);
    if (o.auth && !this.hasHeader("authorization")) this.setHeader("Authorization", "Basic " + Buffer.from(o.auth).toString("base64"));
    this._abort = new AbortController(); this._d = [];
    if (o.signal) { if (o.signal.aborted) queueMicrotask(() => this.destroy(o.signal.reason)); else o.signal.addEventListener("abort", () => this.destroy(o.signal.reason), { once: true }); }
    if (done) this.once("response", done);
    if (o.timeout) this.setTimeout(o.timeout);
    this.socket = this.connection = Object.assign(new events(), { setTimeout() { return this; }, setNoDelay() { return this; }, setKeepAlive() { return this; }, ref() { return this; }, unref() { return this; }, destroy: (e) => this.destroy(e), encrypted: secure, connecting: false, remoteAddress: undefined });
    queueMicrotask(() => { if (!this.destroyed) this.emit("socket", this.socket); });
  }
  _write(c, e, cb) { this._d.push(Buffer.from(view(c, e))); cb(); }
  _final(cb) {
    this.headersSent = true; cb();
    const headers = new Headers();
    // (these are the runtime's to write)
    for (const [k, [, v]] of this._h) if (!["host", "connection", "content-length", "transfer-encoding", "keep-alive", "upgrade", "expect"].includes(k)) for (const x of Array.isArray(v) ? v : [v]) headers.append(k, String(x));
    const body = this._d.length && this.method !== "GET" && this.method !== "HEAD" ? Buffer.concat(this._d) : undefined;
    fetch(this._url, { method: this.method, headers, body, redirect: "manual", signal: this._abort.signal }).then((r) => {
      clearTimeout(this._timer);
      if (this.destroyed) return;
      const res = (this.res = new IncomingMessage(r)); res.req = this; res.socket = this.socket;
      res.once("close", () => this.destroy());
      if (!this.emit("response", res)) res.resume();
    }, (e) => { if (!this.destroyed) this.destroy(coded(e instanceof Error ? e : new Error(String(e)), "ECONNREFUSED")); });
  }
  _destroy(e, cb) { clearTimeout(this._timer); this._abort.abort(); if (!e && !this.res) e = coded(new Error("socket hang up"), "ECONNRESET"); if (this.res && !this.res.complete && !this.res.destroyed) this.res.destroy(e); cb(e); }
  abort() { if (this.aborted) return; this.aborted = true; queueMicrotask(() => this.emit("abort")); this.destroy(); }
  setTimeout(ms, f) { if (f) this.once("timeout", f); clearTimeout(this._timer); if (ms) this._timer = setTimeout(() => this.emit("timeout"), ms); return this; }
  setNoDelay() {} setSocketKeepAlive() {}
}
class Agent extends events { constructor(o = {}) { super(); this.options = { ...o }; this.keepAlive = !!o.keepAlive; this.maxSockets = o.maxSockets || Infinity; this.maxFreeSockets = 256; this.maxTotalSockets = Infinity; this.requests = {}; this.sockets = {}; this.freeSockets = {}; this.protocol = "http:"; this.defaultPort = 80; } destroy() {} getName(o = {}) { return (o.host || "localhost") + ":" + (o.port || "") + ":" + (o.localAddress || ""); } }
class SecureAgent extends Agent { constructor(o) { super(o); this.protocol = "https:"; this.defaultPort = 443; } }
Object.defineProperty(SecureAgent, "name", { value: "Agent" });
const client = (secure) => { const request = (a, b, c) => new ClientRequest(a, b, c, secure); return { request, get: (a, b, c) => { const r = request(a, b, c); r.end(); return r; }, Agent: secure ? SecureAgent : Agent, globalAgent: new (secure ? SecureAgent : Agent)() }; };
export const httpClient = client(false), httpsClient = client(true), httpClasses = { IncomingMessage, OutgoingMessage, ClientRequest };
