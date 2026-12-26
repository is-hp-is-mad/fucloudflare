// WebSocket and WebSocketPair, on src/workers/sockets.rs. Evaluated the first
// time a script names one, or gets one from a fetch().
(function (I) {
  "use strict";
  const JSON = I.JSON;
  const { isBytes, asU8, trusted, tag, HIDE } = I;
  const [CONNECTING, OPEN, CLOSING, CLOSED] = [0, 1, 2, 3];
  // the ones the host talks for, by its number
  const byHost = new Map();
  const live = new Set();
  const size = (s) => I.utf8(s).byteLength;

  class WebSocket extends EventTarget {
    // `peer`: the other end of a pair that is still in the script; `host`: the
    // host's number of one that is not
    #state = OPEN; #accepted = false; #peer = null; #host = null; #inbox = []; #binary = "arraybuffer"; #url = null; #protocol = ""; #extensions = ""; #wasSent = false; #over = null; #handlers = {};
    constructor(url, protocols) {
      super();
      if (url === HIDE) return;
      if (!URL.canParse(String(url))) throw new DOMException("WebSocket Constructor: The url is invalid.", "SyntaxError");
      const parsed = new URL(String(url));
      if (parsed.protocol === "http:" || parsed.protocol === "https:") parsed.protocol = parsed.protocol === "http:" ? "ws:" : "wss:";
      if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") throw new DOMException("WebSocket Constructor: The url scheme must be ws, wss, http, or https.", "SyntaxError");
      if (parsed.hash !== "") throw new DOMException("WebSocket Constructor: The url fragment must be empty.", "SyntaxError");
      const list = protocols === undefined ? [] : Array.isArray(protocols) ? protocols.map(String) : [String(protocols)];
      if (new Set(list).size !== list.length) throw new DOMException("WebSocket Constructor: The protocols header cannot have repeating values.", "SyntaxError");
      if (list.some((p) => !/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(p))) throw new DOMException("WebSocket Constructor: The protocol header token is invalid.", "SyntaxError");
      this.#state = CONNECTING;
      this.#url = parsed.href;
      const headers = { upgrade: "websocket" };
      if (list.length) headers["sec-websocket-protocol"] = list.join(", ");
      const opening = (async () => {
        try {
          const res = await fetch(parsed.href.replace(/^ws/, "http"), { headers });
          const ws = res.webSocket;
          if (!ws) throw new Error("the server answered " + res.status + ", not a WebSocket");
          this.#host = ws.#host;
          this.#protocol = res.headers.get("sec-websocket-protocol") || "";
          this.#state = OPEN;
          this.#take();
          this.dispatchEvent(trusted(Event, "open"));
        } catch (e) {
          this.#state = CLOSED;
          this.dispatchEvent(trusted(ErrorEvent, "error", { message: "WebSocket connection failed: " + ((e && e.message) || e), error: e }));
          this.dispatchEvent(trusted(CloseEvent, "close", { code: 1006, reason: "Failed to establish websocket connection", wasClean: false }));
        }
      })();
      live.add(opening);
      opening.finally(() => live.delete(opening));
    }
    static {
      I.socketOf = (host, protocol) => { const w = new WebSocket(HIDE); w.#host = host; w.#protocol = protocol || ""; return w; };
      I.socketPair = () => { const a = new WebSocket(HIDE), b = new WebSocket(HIDE); a.#peer = b; b.#peer = a; return [a, b]; };
      // the host's number of the end that is given to the visitor
      I.handSocket = (w) => {
        if (w.#accepted) throw new TypeError("Can't return WebSocket in a Response after calling accept().");
        if (w.#wasSent || w.#state === CLOSED) throw new TypeError("Can't return WebSocket that was already used in a response.");
        w.#wasSent = true;
        if (w.#host !== null) return w.#host;
        const other = w.#peer;
        if (other === null) throw new TypeError("Can't return WebSocket whose other end is gone.");
        const id = __socketPair();
        other.#host = id;
        other.#peer = null;
        w.#peer = null;
        // what the script sent before the visitor was there
        const early = w.#inbox;
        w.#inbox = [];
        if (other.#accepted) other.#take();
        for (const m of early) other.#pass(m);
        return id + 1;
      };
      // what the host has to say about one
      I.socketNews = (id, data, code, reason, clean) => { const w = byHost.get(id); if (w) w.#hear(code === undefined ? { data } : { code, reason, clean }); };
      // until every WebSocket the script took is closed
      I.socketsClosed = async () => { while (live.size) await Promise.allSettled([...live]); };
      I.forgetSockets = () => { byHost.clear(); live.clear(); };
    }
    get readyState() { return this.#state; }
    get url() { return this.#url; }
    get protocol() { return this.#protocol; }
    get extensions() { return this.#extensions; }
    get bufferedAmount() { return 0; }
    get binaryType() { return this.#binary; }
    set binaryType(v) { v = String(v); if (v !== "blob" && v !== "arraybuffer") throw new DOMException("binaryType must be \"blob\" or \"arraybuffer\"", "SyntaxError"); this.#binary = v; }
    #take() {
      this.#accepted = true;
      if (this.#host !== null && !byHost.has(this.#host)) {
        __socketOpen(this.#host);
        byHost.set(this.#host, this);
        const open = new Promise((r) => { this.#over = r; });
        live.add(open);
        open.then(() => live.delete(open));
      }
      const early = this.#inbox;
      this.#inbox = [];
      if (early.length) queueMicrotask(() => { for (const m of early) this.#deliver(m); });
    }
    accept() {
      if (this.#wasSent) throw new TypeError("Can't accept() WebSocket that was already used in a response.");
      if (this.#accepted) return;
      if (this.#state === CONNECTING) throw new TypeError("Websockets obtained from the 'new WebSocket()' constructor cannot call accept");
      this.#take();
    }
    // to the other side
    #pass(m) {
      if (this.#host !== null) {
        if (m.data !== undefined) __socketSend(this.#host, m.data);
        else __socketClose(this.#host, m.code || 0, m.reason || "");
      } else if (this.#peer !== null) {
        const peer = this.#peer;
        if (peer.#accepted) queueMicrotask(() => peer.#deliver(m)); else peer.#inbox.push(m);
      }
    }
    send(data) {
      if (!this.#accepted) { if (this.#state === CONNECTING) throw new DOMException("The WebSocket is not open yet", "InvalidStateError"); throw new TypeError("You must call accept() on this WebSocket before sending messages."); }
      if (this.#state === CLOSING) throw new TypeError("Can't call WebSocket send() after close().");
      if (this.#state === CLOSED) return;
      if (isBytes(data)) { const b = asU8(data); this.#pass({ data: b.slice().buffer }); }
      else if (I.isBlob(data)) this.#pass({ data: I.blobBytes(data).slice().buffer });
      else this.#pass({ data: String(data) });
    }
    close(code, reason) {
      if (code !== undefined && code !== null) {
        code = Number(code);
        if (!(code === 1000 || (code >= 1001 && code <= 1014 && ![1004, 1005, 1006].includes(code)) || (code >= 3000 && code <= 4999))) throw new DOMException("Invalid WebSocket close code: " + code + ".", "InvalidAccessError");
      } else {
        if (reason !== undefined && reason !== null) throw new DOMException("If you specify a WebSocket close reason, you must also specify a code.", "InvalidAccessError");
        code = 0;
      }
      reason = reason === undefined || reason === null ? "" : String(reason);
      if (size(reason) > 123) throw new DOMException("WebSocket close reason must not be longer than 123 bytes when UTF-8 encoded.", "SyntaxError");
      if (!this.#accepted) {
        if (this.#state === CONNECTING) { this.#state = CLOSING; return; }
        throw new TypeError("You must call accept() on this WebSocket before sending messages.");
      }
      if (this.#state >= CLOSING) return;
      this.#state = CLOSING;
      this.#pass({ code: code || 0, reason, close: true });
    }
    #hear(m) { if (this.#accepted) this.#deliver(m); else this.#inbox.push(m); }
    #deliver(m) {
      if (m.data !== undefined) {
        if (this.#state === CLOSED) return;
        const data = typeof m.data === "string" ? m.data : this.#binary === "blob" ? new Blob([m.data]) : m.data;
        this.dispatchEvent(trusted(MessageEvent, "message", { data }));
        return;
      }
      if (this.#state === CLOSED) return;
      const answer = this.#state === OPEN && this.#host === null;
      this.#state = CLOSED;
      if (answer) this.#pass({ code: m.code, reason: m.reason, close: true });
      const code = m.code || 1005;
      if (this.#host !== null) byHost.delete(this.#host);
      const clean = m.clean === undefined ? true : m.clean;
      if (code === 1006 && !clean) this.dispatchEvent(trusted(ErrorEvent, "error", { message: m.reason, error: new Error(m.reason) }));
      this.dispatchEvent(trusted(CloseEvent, "close", { code, reason: m.reason || "", wasClean: clean }));
      if (this.#over) this.#over();
    }
  }
  for (const [k, v] of Object.entries({ CONNECTING, OPEN, CLOSING, CLOSED, READY_STATE_CONNECTING: 0, READY_STATE_OPEN: 1, READY_STATE_CLOSING: 2, READY_STATE_CLOSED: 3 })) for (const o of [WebSocket, WebSocket.prototype]) Object.defineProperty(o, k, { value: v, enumerable: true });
  tag(WebSocket);
  class WebSocketPair {
    constructor() { const [a, b] = I.socketPair(); this[0] = a; this[1] = b; }
    [Symbol.iterator]() { return [this[0], this[1]][Symbol.iterator](); }
  }
  tag(WebSocketPair);
  I.openSocket = async (call, req) => {
    const signal = req.__fucfR.signal;
    call.socket = true;
    const out = await I.op("fetch", call);
    if (signal) signal.throwIfAborted();
    const res = I.responseOf(out);
    if (out.socket !== undefined) res.__fucfR.webSocket = I.socketOf(out.socket, res.headers.get("sec-websocket-protocol"));
    return res;
  };
  I.expose({ WebSocket, WebSocketPair });
});
