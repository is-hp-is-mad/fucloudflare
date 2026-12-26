// WHATWG Streams for Workers, on promises alone: ReadableStream (default and
// byte streams, BYOB readers), WritableStream, TransformStream, their
// readers, writers and controllers, and Cloudflare's IdentityTransformStream
// and FixedLengthStream. Evaluated once per context by prelude.js with the
// internals object `I`; what it adds to `I` is listed at the end.
(function (I) {
  "use strict";
  const kS = Symbol("stream");
  const kC = Symbol("controller");
  const isBytes = (v) => v instanceof ArrayBuffer || ArrayBuffer.isView(v) || (typeof SharedArrayBuffer === "function" && v instanceof SharedArrayBuffer);
  // (not one of a subclass: `slice()` of a Buffer is no copy)
  const u8 = (v) => (v instanceof Uint8Array && Object.getPrototypeOf(v) === Uint8Array.prototype ? v : ArrayBuffer.isView(v) ? new Uint8Array(v.buffer, v.byteOffset, v.byteLength) : new Uint8Array(v));
  const quiet = (p) => { p.then(undefined, () => {}); return p; };
  const defer = () => { const d = Promise.withResolvers(); quiet(d.promise); return d; };
  const guard = (o, sym, what) => { if (o === null || typeof o !== "object" || !o[sym]) throw new TypeError("Illegal invocation: not a " + what); return o[sym]; };
  const attempt = (f) => { try { return Promise.resolve(f()); } catch (e) { return Promise.reject(e); } };
  const NEW = {};

  class ByteLengthQueuingStrategy {
    constructor(init) { this.highWaterMark = init.highWaterMark; }
    get size() { return (chunk) => chunk.byteLength; }
  }
  class CountQueuingStrategy {
    constructor(init) { this.highWaterMark = init.highWaterMark; }
    get size() { return () => 1; }
  }
  function strategyOf(strategy, standard) {
    strategy = strategy || {};
    const hwm = strategy.highWaterMark === undefined ? standard : Number(strategy.highWaterMark);
    if (Number.isNaN(hwm) || hwm < 0) throw new RangeError("Invalid highWaterMark");
    const size = strategy.size;
    return { hwm, size: size === undefined ? () => 1 : (c) => size(c) };
  }

  // ---- ReadableStream ----
  // s: { state, err, queue: [{ v, n }], total, hwm, size, bytes, pull, cancel,
  //      started, pulling, again, closing, reader, wants: [read requests],
  //      disturbed, pinned (locked by a pipe or a tee) }
  function rInit(self, source, strategy) {
    const s = {
      state: "readable", err: undefined, queue: [], total: 0, bytes: source.type === "bytes",
      started: false, pulling: false, again: false, closing: false, reader: null, wants: [], disturbed: false,
      pull: source.pull, cancel: source.cancel, source, auto: source.autoAllocateChunkSize, src: null, self,
    };
    if (source.type !== undefined && source.type !== "bytes") throw new TypeError("Invalid type is specified");
    const { hwm, size } = strategyOf(strategy, s.bytes ? 0 : 1);
    s.hwm = hwm;
    s.size = s.bytes ? (c) => c.byteLength : size;
    self[kS] = s;
    s.controller = s.bytes ? new ReadableByteStreamController(NEW, s) : new ReadableStreamDefaultController(NEW, s);
    const start = source.start === undefined ? undefined : source.start.call(source, s.controller);
    Promise.resolve(start).then(() => { s.started = true; rPull(s); }, (e) => rError(s, e));
    return s;
  }
  const rDesired = (s) => (s.state === "errored" ? null : s.state === "closed" ? 0 : s.hwm - s.total);
  function rPull(s) {
    if (!s.started || s.state !== "readable" || s.closing) return;
    if (!(s.wants.length > 0 || rDesired(s) > 0)) return;
    if (s.pulling) { s.again = true; return; }
    if (s.pull === undefined) return;
    s.pulling = true;
    attempt(() => s.pull.call(s.source, s.controller)).then(() => {
      s.pulling = false;
      if (s.again) { s.again = false; rPull(s); }
    }, (e) => rError(s, e));
  }
  function rClosed(s) {
    s.state = "closed";
    const wants = s.wants;
    s.wants = [];
    for (const w of wants) w.close();
    if (s.reader) s.reader.closed.resolve(undefined);
  }
  function rError(s, e) {
    if (s.state !== "readable") return;
    s.state = "errored";
    s.err = e;
    s.queue = [];
    s.total = 0;
    const wants = s.wants;
    s.wants = [];
    for (const w of wants) w.fail(e);
    if (s.reader) s.reader.closed.reject(e);
  }
  function rClose(s) {
    if (s.closing || s.state !== "readable") throw new TypeError("The stream is closed or closing");
    s.closing = true;
    if (s.queue.length === 0) rClosed(s);
  }
  function rEnqueue(s, chunk) {
    if (s.closing || s.state !== "readable") throw new TypeError("The stream is closed or closing");
    if (s.bytes) {
      if (!isBytes(chunk)) throw new TypeError("chunk must be an ArrayBuffer or an ArrayBufferView");
      chunk = u8(chunk);
      if (chunk.byteLength === 0) throw new TypeError("Cannot enqueue a zero-length ArrayBuffer.");
    }
    if (s.wants.length > 0 && s.queue.length === 0) {
      s.wants[0].give(chunk, s);
    } else {
      let n;
      try {
        n = Number(s.size(chunk));
        if (Number.isNaN(n) || n < 0 || n === Infinity) throw new RangeError("Invalid chunk size");
      } catch (e) { rError(s, e); throw e; }
      s.queue.push({ v: chunk, n });
      s.total += n;
    }
    rPull(s);
  }
  // take the next queued chunk (whole)
  function rTake(s) {
    const e = s.queue.shift();
    s.total -= e.n;
    if (s.total < 0) s.total = 0;
    if (s.closing && s.queue.length === 0) rClosed(s);
    else rPull(s);
    return e.v;
  }
  // a read request: `w.give(chunk)`, `w.close()` or `w.fail(e)` is called once
  function rRead(s, w) {
    s.disturbed = true;
    if (s.state === "closed") w.close();
    else if (s.state === "errored") w.fail(s.err);
    else if (s.queue.length > 0) w.take(s);
    else { s.wants.push(w); rPull(s); }
  }
  function wantDefault(resolve, reject) {
    return {
      take(s) { resolve({ value: rTake(s), done: false }); },
      give(chunk, s) { s.wants.shift(); resolve({ value: chunk, done: false }); },
      close() { resolve({ value: undefined, done: true }); },
      fail: reject,
    };
  }
  // fill `view` with what there is; `least`: elements to wait for
  function wantByob(view, least, resolve, reject) {
    const Kind = view.constructor;
    const unit = Kind.BYTES_PER_ELEMENT || 1;
    // (read before: the view given is left without its buffer)
    const { byteOffset: at, byteLength: room } = view;
    const buffer = typeof view.buffer.transfer === "function" ? view.buffer.transfer() : view.buffer;
    const target = new Uint8Array(buffer, at, room);
    let filled = 0;
    const done = () => resolve({ value: new Kind(buffer, at, Math.floor(filled / unit)), done: false });
    const enough = () => filled >= Math.max(unit, least * unit) && filled % unit === 0 || filled === target.length;
    const w = {
      target, get filled() { return filled; },
      advance(n, s) {
        filled += n;
        if (enough()) { if (s.wants[0] === w) s.wants.shift(); done(); rPull(s); }
      },
      take(s) {
        while (s.queue.length > 0 && !(filled > 0 && enough())) {
          const e = s.queue[0];
          const n = Math.min(e.v.byteLength, target.length - filled);
          target.set(e.v.subarray(0, n), filled);
          filled += n;
          if (n === e.v.byteLength) { s.queue.shift(); s.total -= e.n; } else { e.v = e.v.subarray(n); e.n -= n; s.total -= n; }
          if (filled === target.length) break;
        }
        if (enough()) {
          done();
          if (s.closing && s.queue.length === 0) rClosed(s); else rPull(s);
        } else if (s.closing) { rClosed(s); w.close(); } else { s.wants.push(w); rPull(s); }
      },
      give(chunk, s) {
        s.wants.shift();
        s.queue.push({ v: chunk, n: chunk.byteLength });
        s.total += chunk.byteLength;
        w.take(s);
        // (what waited behind it stays behind it)
        if (s.wants.length > 1 && s.wants[s.wants.length - 1] === w) s.wants.unshift(s.wants.pop());
        while (s.wants.length > 0 && s.queue.length > 0) s.wants.shift().take(s);
      },
      close() { if (filled > 0) done(); else resolve({ value: new Kind(buffer, at, 0), done: true }); },
      fail: reject,
    };
    return w;
  }
  function rCancel(s, reason) {
    s.disturbed = true;
    if (s.state === "closed") return Promise.resolve();
    if (s.state === "errored") return Promise.reject(s.err);
    s.queue = [];
    s.total = 0;
    rClosed(s);
    const cancel = s.cancel;
    s.pull = undefined;
    if (cancel === undefined) return Promise.resolve();
    return attempt(() => cancel.call(s.source, reason)).then(() => undefined);
  }
  function rLock(s, reader) {
    if (s.reader) throw new TypeError("This ReadableStream is currently locked to a reader.");
    const r = { s, closed: defer(), self: reader };
    s.reader = r;
    if (s.state === "closed") r.closed.resolve(undefined);
    else if (s.state === "errored") r.closed.reject(s.err);
    return r;
  }
  function rRelease(r) {
    const s = r.s;
    if (!s) return;
    const gone = new TypeError("This ReadableStream reader has been released.");
    if (s.state === "readable") r.closed.reject(gone);
    else { r.closed = defer(); r.closed.reject(gone); }
    const wants = s.wants;
    s.wants = [];
    for (const w of wants) w.fail(gone);
    s.reader = null;
    r.s = null;
  }

  class ReadableStreamDefaultController {
    constructor(guardian, s) { if (guardian !== NEW) throw new TypeError("Illegal constructor"); this[kC] = s; }
    get desiredSize() { return rDesired(guard(this, kC, "ReadableStreamDefaultController")); }
    close() { rClose(guard(this, kC, "ReadableStreamDefaultController")); }
    enqueue(chunk) { rEnqueue(guard(this, kC, "ReadableStreamDefaultController"), chunk); }
    error(e) { rError(guard(this, kC, "ReadableStreamDefaultController"), e); }
  }
  class ReadableStreamBYOBRequest {
    constructor(guardian, s, w) {
      if (guardian !== NEW) throw new TypeError("Illegal constructor");
      this[kC] = { s, w, view: w ? w.target.subarray(w.filled) : null };
    }
    get view() { return this[kC].view; }
    respond(n) {
      const c = this[kC];
      if (!c.view) throw new TypeError("This BYOB request has been invalidated");
      n = Number(n);
      if (!(n >= 0 && n <= c.view.byteLength)) throw new RangeError("Too many bytes");
      const view = c.view;
      c.view = null;
      c.s.byob = null;
      if (n === 0) {
        if (!c.s.closing && c.s.state === "readable") throw new TypeError("Zero bytes, and the stream is not closed");
        return;
      }
      if (c.w) c.w.advance(n, c.s);
      else rEnqueue(c.s, view.subarray(0, n));
    }
    respondWithNewView(view) {
      const c = this[kC];
      if (!c.view) throw new TypeError("This BYOB request has been invalidated");
      c.view = null;
      c.s.byob = null;
      if (view.byteLength > 0) rEnqueue(c.s, u8(view));
    }
  }
  class ReadableByteStreamController {
    constructor(guardian, s) { if (guardian !== NEW) throw new TypeError("Illegal constructor"); this[kC] = s; }
    get byobRequest() {
      const s = guard(this, kC, "ReadableByteStreamController");
      const w = s.wants[0];
      if (!w || !(w.target || s.auto)) return null;
      if (!s.byob) {
        s.byob = w.target ? new ReadableStreamBYOBRequest(NEW, s, w)
          : new ReadableStreamBYOBRequest(NEW, s, null);
        if (!w.target) s.byob[kC].view = new Uint8Array(s.auto);
      }
      return s.byob;
    }
    get desiredSize() { return rDesired(guard(this, kC, "ReadableByteStreamController")); }
    close() { rClose(guard(this, kC, "ReadableByteStreamController")); }
    enqueue(chunk) {
      const s = guard(this, kC, "ReadableByteStreamController");
      if (s.byob) { s.byob[kC].view = null; s.byob = null; }
      rEnqueue(s, chunk);
    }
    error(e) { rError(guard(this, kC, "ReadableByteStreamController"), e); }
  }

  class ReadableStreamDefaultReader {
    constructor(stream) { this[kC] = rLock(guard(stream, kS, "ReadableStream"), this); }
    get closed() { return this[kC].closed.promise; }
    read() {
      const r = this[kC];
      if (!r.s) return Promise.reject(new TypeError("This ReadableStream reader has been released."));
      return new Promise((resolve, reject) => rRead(r.s, wantDefault(resolve, reject)));
    }
    cancel(reason) {
      const r = this[kC];
      return r.s ? rCancel(r.s, reason) : Promise.reject(new TypeError("This ReadableStream reader has been released."));
    }
    releaseLock() { rRelease(this[kC]); }
  }
  class ReadableStreamBYOBReader {
    constructor(stream) {
      const s = guard(stream, kS, "ReadableStream");
      if (!s.bytes) throw new TypeError("This ReadableStream does not support BYOB reads.");
      this[kC] = rLock(s, this);
    }
    get closed() { return this[kC].closed.promise; }
    read(view, options) { return this.#read(view, (options && options.min) || 1); }
    readAtLeast(n, view) { return this.#read(view, n); }
    #read(view, least) {
      const r = this[kC];
      if (!r.s) return Promise.reject(new TypeError("This ReadableStream reader has been released."));
      if (!ArrayBuffer.isView(view)) return Promise.reject(new TypeError("read() takes an ArrayBufferView"));
      if (view.byteLength === 0) return Promise.reject(new TypeError("The view has no room"));
      return new Promise((resolve, reject) => rRead(r.s, wantByob(view, least, resolve, reject)));
    }
    cancel(reason) {
      const r = this[kC];
      return r.s ? rCancel(r.s, reason) : Promise.reject(new TypeError("This ReadableStream reader has been released."));
    }
    releaseLock() { rRelease(this[kC]); }
  }

  class ReadableStream {
    constructor(source, strategy) {
      if (source === null) throw new TypeError("The underlying source must be an object");
      rInit(this, source === undefined ? {} : source, strategy);
    }
    static from(iterable) {
      if (iterable instanceof ReadableStream) return iterable;
      const make = iterable !== null && iterable !== undefined && (iterable[Symbol.asyncIterator] || iterable[Symbol.iterator]);
      if (typeof make !== "function") throw new TypeError("ReadableStream.from() takes an iterable");
      const it = make.call(iterable);
      return new ReadableStream({
        async pull(c) {
          const r = await it.next();
          if (r.done) c.close(); else c.enqueue(await r.value);
        },
        async cancel(reason) { if (typeof it.return === "function") await it.return(reason); },
      }, { highWaterMark: 0 });
    }
    get locked() { return guard(this, kS, "ReadableStream").reader !== null; }
    cancel(reason) {
      const s = guard(this, kS, "ReadableStream");
      if (s.reader) return Promise.reject(new TypeError("This ReadableStream is currently locked to a reader."));
      return rCancel(s, reason);
    }
    getReader(options) {
      const mode = options && options.mode;
      if (mode !== undefined && mode !== "byob") throw new TypeError("Invalid mode");
      return mode === "byob" ? new ReadableStreamBYOBReader(this) : new ReadableStreamDefaultReader(this);
    }
    pipeThrough(pair, options) {
      if (!pair || !pair.readable || !pair.writable) throw new TypeError("pipeThrough() takes { readable, writable }");
      quiet(this.pipeTo(pair.writable, options));
      return pair.readable;
    }
    pipeTo(to, options) {
      let s, w;
      try {
        s = guard(this, kS, "ReadableStream");
        w = guard(to, kS, "WritableStream");
        if (s.reader) throw new TypeError("This ReadableStream is currently locked to a reader.");
        if (w.writer) throw new TypeError("This WritableStream is currently locked to a writer.");
      } catch (e) { return Promise.reject(e); }
      s.disturbed = true;
      return pipe(this, to, options || {});
    }
    tee() {
      const s = guard(this, kS, "ReadableStream");
      const reader = this.getReader();
      s.disturbed = true;
      const branches = [];
      const cancels = [];
      const both = defer();
      let reading = false;
      const pull = () => {
        if (reading) return undefined;
        reading = true;
        return reader.read().then(({ done, value }) => {
          reading = false;
          for (const b of branches) {
            if (b.over) continue;
            if (done) b.c.close();
            // (each branch has bytes of its own to change)
            else b.c.enqueue(b.i === 1 && isBytes(value) ? u8(value).slice() : value);
          }
        }, (e) => { for (const b of branches) if (!b.over) b.c.error(e); });
      };
      const branch = (i) => {
        const b = { i, over: false, c: null };
        const stream = new ReadableStream({
          type: s.bytes ? "bytes" : undefined,
          start(c) { b.c = c; },
          pull,
          cancel(reason) {
            b.over = true;
            cancels[i] = reason;
            if (branches.every((x) => x.over)) reader.cancel(cancels).then(both.resolve, both.reject);
            return both.promise;
          },
        }, s.bytes ? undefined : { highWaterMark: 1 });
        branches.push(b);
        return stream;
      };
      return [branch(0), branch(1)];
    }
    values(options) {
      const reader = this.getReader();
      const keep = !!(options && options.preventCancel);
      let over = false;
      return {
        async next() {
          if (over) return { value: undefined, done: true };
          let r;
          try { r = await reader.read(); } catch (e) { over = true; reader.releaseLock(); throw e; }
          if (r.done) { over = true; reader.releaseLock(); }
          return r;
        },
        async return(value) {
          if (!over) {
            over = true;
            if (!keep) await reader.cancel(value);
            reader.releaseLock();
          }
          return { value, done: true };
        },
        [Symbol.asyncIterator]() { return this; },
      };
    }
    [Symbol.asyncIterator](options) { return this.values(options); }
  }

  async function pipe(from, to, { preventClose, preventAbort, preventCancel, signal }) {
    const reader = from.getReader();
    const writer = to.getWriter();
    const w = to[kS];
    let stop;
    const stopped = new Promise((_, reject) => { stop = reject; });
    quiet(stopped);
    let onAbort;
    if (signal) {
      onAbort = () => stop({ aborted: true, e: signal.reason });
      if (signal.aborted) onAbort(); else signal.addEventListener("abort", onAbort);
    }
    quiet(writer.closed).then(undefined, (e) => stop({ e }));
    try {
      for (;;) {
        await Promise.race([writer.ready, stopped]);
        if (w.state === "closed" || w.closing) throw { e: new TypeError("This WritableStream has been closed."), closed: true };
        let r;
        try { r = await Promise.race([reader.read(), stopped]); } catch (e) {
          if (from[kS].state === "errored" && e === from[kS].err) throw { source: true, e };
          throw e;
        }
        if (r.done) break;
        // (a failed write is seen at the next `ready`, or by `close`)
        quiet(writer.write(r.value));
      }
      if (!preventClose) await writer.close();
      else await Promise.race([writer.ready, stopped]);
    } catch (why) {
      const wrapped = why !== null && typeof why === "object" && "e" in why;
      const e = wrapped ? why.e : why;
      const jobs = [];
      if (wrapped && (why.source || why.aborted) && !preventAbort) jobs.push(writer.abort(e));
      if (!(wrapped && why.source) && !preventCancel) jobs.push(reader.cancel(e));
      await Promise.allSettled(jobs);
      throw e;
    } finally {
      if (onAbort) signal.removeEventListener("abort", onAbort);
      reader.releaseLock();
      writer.releaseLock();
    }
  }

  // ---- WritableStream ----
  // w: { state: writable | erroring | closed | errored, err, queue: [{ v, n, d }],
  //      total, hwm, size, sink, started, busy, closing (its deferred), writer, ready }
  function wInit(self, sink, strategy) {
    if (sink.type !== undefined) throw new RangeError("Invalid type is specified");
    const w = {
      state: "writable", err: undefined, queue: [], total: 0, sink, started: false, busy: false, closing: null, writer: null,
      ready: defer(), closed: defer(), stop: null, abortion: null, wake: null, self,
    };
    Object.assign(w, strategyOf(strategy, 1));
    self[kS] = w;
    w.controller = new WritableStreamDefaultController(NEW, w);
    if (w.hwm - w.total > 0) w.ready.resolve(undefined);
    const start = sink.start === undefined ? undefined : sink.start.call(sink, w.controller);
    Promise.resolve(start).then(() => { w.started = true; wNext(w); }, (e) => { w.started = true; wError(w, e); });
  }
  const wDesired = (w) => (w.state === "errored" ? null : w.state === "closed" ? 0 : w.hwm - w.total);
  function wReady(w) {
    if (wDesired(w) > 0) w.ready.resolve(undefined);
  }
  function wError(w, e) {
    // (one that is being aborted has its error already)
    if (w.state === "closed" || w.state === "errored" || w.abortion) return;
    w.state = "errored";
    w.err = e;
    const queue = w.queue;
    w.queue = [];
    w.total = 0;
    for (const x of queue) x.d.reject(e);
    if (w.closing) w.closing.reject(e);
    w.ready.reject(e);
    w.ready = defer();
    w.ready.reject(e);
    w.closed.reject(e);
  }
  function wNext(w) {
    if (w.abortion && !w.busy) { abortNow(w); return; }
    if (!w.started || w.busy || w.state !== "writable") return;
    if (w.queue.length > 0) {
      const x = w.queue[0];
      w.busy = true;
      attempt(() => (w.sink.write === undefined ? undefined : w.sink.write.call(w.sink, x.v, w.controller))).then(() => {
        w.busy = false;
        x.d.resolve(undefined);
        if (w.state !== "writable") return;
        w.queue.shift();
        w.total -= x.n;
        if (!w.closing) wReady(w);
        wNext(w);
      }, (e) => { w.busy = false; x.d.reject(e); if (w.abortion) abortNow(w); else wError(w, e); });
    } else if (w.closing) {
      w.busy = true;
      attempt(() => (w.sink.close === undefined ? undefined : w.sink.close.call(w.sink))).then(() => {
        w.busy = false;
        if (w.state !== "writable") return;
        w.state = "closed";
        w.closing.resolve(undefined);
        w.closed.resolve(undefined);
        if (w.abortion) w.abortion.d.resolve(undefined);
      }, (e) => { w.busy = false; if (w.abortion) abortNow(w); else wError(w, e); });
    }
  }
  function wWrite(w, chunk) {
    if (w.state === "errored") return Promise.reject(w.err);
    if (w.abortion) return Promise.reject(w.abortion.reason);
    if (w.state === "closed" || w.closing) return Promise.reject(new TypeError("This WritableStream has been closed."));
    let n;
    try { n = Number(w.size(chunk)); if (Number.isNaN(n) || n < 0 || n === Infinity) throw new RangeError("Invalid chunk size"); } catch (e) { wError(w, e); return Promise.reject(e); }
    const d = defer();
    w.queue.push({ v: chunk, n, d });
    const before = wDesired(w);
    w.total += n;
    if (before > 0 && wDesired(w) <= 0) w.ready = defer();
    wNext(w);
    return d.promise;
  }
  function wClose(w) {
    if (w.state === "errored") return Promise.reject(w.err);
    if (w.state === "closed" || w.closing) return Promise.reject(new TypeError("This WritableStream has been closed."));
    w.closing = defer();
    w.ready.resolve(undefined);
    wNext(w);
    return w.closing.promise;
  }
  function wAbort(w, reason) {
    if (w.state === "closed" || w.state === "errored") return Promise.resolve();
    if (w.abortion) return w.abortion.d.promise;
    if (w.stop) w.stop.abort(reason);
    // (a write that is under way is waited for)
    if (w.busy) {
      w.abortion = { reason, d: defer() };
      w.ready.reject(reason);
      w.ready = defer();
      w.ready.reject(reason);
      if (w.wake) w.wake();
      return w.abortion.d.promise;
    }
    return abortAt(w, reason);
  }
  function abortNow(w) {
    const { reason, d } = w.abortion;
    w.abortion = null;
    abortAt(w, reason).then(d.resolve, d.reject);
  }
  function abortAt(w, reason) {
    wError(w, reason);
    if (w.sink.abort === undefined) return Promise.resolve();
    return attempt(() => w.sink.abort.call(w.sink, reason)).then(() => undefined);
  }
  class WritableStreamDefaultController {
    constructor(guardian, w) { if (guardian !== NEW) throw new TypeError("Illegal constructor"); this[kC] = w; }
    get signal() { const w = this[kC]; if (!w.stop) w.stop = new AbortController(); return w.stop.signal; }
    error(e) { wError(guard(this, kC, "WritableStreamDefaultController"), e); }
  }
  class WritableStreamDefaultWriter {
    constructor(stream) {
      const w = guard(stream, kS, "WritableStream");
      if (w.writer) throw new TypeError("This WritableStream is currently locked to a writer.");
      w.writer = this;
      this[kC] = { w };
    }
    #w() { const w = this[kC].w; if (!w) throw new TypeError("This WritableStream writer has been released."); return w; }
    get closed() { try { return this.#w().closed.promise; } catch (e) { return quiet(Promise.reject(e)); } }
    get ready() { try { return this.#w().ready.promise; } catch (e) { return quiet(Promise.reject(e)); } }
    get desiredSize() { return wDesired(this.#w()); }
    write(chunk) { try { return wWrite(this.#w(), chunk); } catch (e) { return Promise.reject(e); } }
    close() { try { return wClose(this.#w()); } catch (e) { return Promise.reject(e); } }
    abort(reason) { try { return wAbort(this.#w(), reason); } catch (e) { return Promise.reject(e); } }
    releaseLock() { const c = this[kC]; if (c.w) { c.w.writer = null; c.w = null; } }
  }
  class WritableStream {
    constructor(sink, strategy) { wInit(this, sink === undefined || sink === null ? {} : sink, strategy); }
    get locked() { return guard(this, kS, "WritableStream").writer !== null; }
    abort(reason) {
      const w = guard(this, kS, "WritableStream");
      return w.writer ? Promise.reject(new TypeError("This WritableStream is currently locked to a writer.")) : wAbort(w, reason);
    }
    close() {
      const w = guard(this, kS, "WritableStream");
      return w.writer ? Promise.reject(new TypeError("This WritableStream is currently locked to a writer.")) : wClose(w);
    }
    getWriter() { return new WritableStreamDefaultWriter(this); }
  }

  // ---- TransformStream ----
  class TransformStreamDefaultController {
    constructor(guardian, t) { if (guardian !== NEW) throw new TypeError("Illegal constructor"); this[kC] = t; }
    get desiredSize() { return rDesired(this[kC].r); }
    enqueue(chunk) { rEnqueue(this[kC].r, chunk); }
    error(e) { const t = this[kC]; rError(t.r, e); wError(t.w, e); t.go.resolve(); }
    terminate() {
      const t = this[kC];
      if (!t.r.closing && t.r.state === "readable") rClose(t.r);
      wError(t.w, new TypeError("The transform stream has been terminated"));
      t.go.resolve();
    }
  }
  function transform(self, tr, wStrategy, rStrategy, bytes) {
    const t = { r: null, w: null, go: defer() };
    let c;
    const call = (name, ...args) => (tr[name] === undefined ? undefined : tr[name].call(tr, ...args));
    const started = defer();
    const readable = new ReadableStream({
      type: bytes ? "bytes" : undefined,
      start() { return started.promise; },
      pull() { t.go.resolve(); t.go = defer(); },
      cancel(reason) {
        wError(t.w, reason);
        t.go.resolve();
        return call("cancel", reason);
      },
    }, rStrategy === undefined ? { highWaterMark: 0 } : rStrategy);
    t.r = readable[kS];
    const writable = new WritableStream({
      start() { return started.promise; },
      async write(chunk) {
        // backpressure: the readable side is asked, or has room
        while (t.r.state === "readable" && !t.w.abortion && !(t.r.wants.length > 0 || rDesired(t.r) > 0)) await t.go.promise;
        if (t.w.state === "errored") throw t.w.err;
        if (t.w.abortion) throw t.w.abortion.reason;
        try {
          if (tr.transform === undefined) rEnqueue(t.r, chunk); else await call("transform", chunk, c);
        } catch (e) { rError(t.r, e); throw e; }
      },
      async close() {
        try { await call("flush", c); } catch (e) { rError(t.r, e); throw e; }
        if (!t.r.closing && t.r.state === "readable") rClose(t.r);
        else if (t.r.state === "errored") throw t.r.err;
      },
      async abort(reason) { rError(t.r, reason); await call("cancel", reason); },
    }, wStrategy);
    t.w = writable[kS];
    t.w.wake = () => t.go.resolve();
    c = new TransformStreamDefaultController(NEW, t);
    self[kS] = { readable, writable };
    try { Promise.resolve(call("start", c)).then(started.resolve, started.reject); } catch (e) { started.reject(e); throw e; }
  }
  class TransformStream {
    constructor(transformer, writableStrategy, readableStrategy) {
      transform(this, transformer === undefined || transformer === null ? {} : transformer, writableStrategy, readableStrategy, false);
    }
    get readable() { return guard(this, kS, "TransformStream").readable; }
    get writable() { return guard(this, kS, "TransformStream").writable; }
  }
  const pair = (self, tr, bytes, room) => transform(self, tr, undefined, room === undefined ? undefined : { highWaterMark: room }, bytes);
  // bytes in, the same bytes out
  const passBytes = () => ({
    transform(chunk, c) {
      if (typeof chunk === "string") chunk = I.utf8(chunk);
      if (!isBytes(chunk)) throw new TypeError("This TransformStream is being used as a byte stream, but received an object of non-ArrayBuffer/ArrayBufferView type on its writable side.");
      if (chunk.byteLength > 0) c.enqueue(chunk);
    },
  });
  class IdentityTransformStream extends TransformStream {
    constructor() { super(); pair(this, passBytes(), true); }
  }
  class FixedLengthStream extends IdentityTransformStream {
    constructor(length) {
      super();
      length = Number(length);
      if (!(length >= 0)) throw new TypeError("FixedLengthStream takes a length");
      let seen = 0;
      const t = passBytes();
      pair(this, {
        transform(chunk, c) {
          seen += chunk.byteLength;
          if (seen > length) throw new TypeError("Attempt to write too many bytes through a FixedLengthStream.");
          t.transform(chunk, c);
        },
        flush() { if (seen < length) throw new TypeError("FixedLengthStream did not see all expected bytes before close()."); },
      }, true);
      this.readable[kS].length = length;
    }
  }

  Object.assign(I, {
    kS, isBytes, asU8: u8, rError, rCancel, pair, quiet, defer,
    streamState: (x) => (x instanceof ReadableStream ? x[kS] : null),
    // a byte stream over a host-side body, read as it is asked for
    byteStream(source, src) { const r = new ReadableStream(Object.assign({ type: "bytes" }, source)); r[kS].src = src; return r; },
  });
  const classes = {
    ByteLengthQueuingStrategy, CountQueuingStrategy, ReadableStream, ReadableStreamDefaultReader, ReadableStreamBYOBReader,
    ReadableStreamDefaultController, ReadableByteStreamController, ReadableStreamBYOBRequest, WritableStream, WritableStreamDefaultWriter,
    WritableStreamDefaultController, TransformStream, TransformStreamDefaultController, IdentityTransformStream, FixedLengthStream,
  };
  for (const [name, C] of Object.entries(classes)) Object.defineProperty(C.prototype, Symbol.toStringTag, { value: name, configurable: true });
  I.expose(classes);
});
