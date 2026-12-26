// HTMLRewriter for Workers, on lol_html in the host (src/workers/html.rs),
// which stops wherever it needs something: `pull` below gives it that (a
// piece of the page, a handler run and awaited, a piece of a stream that is
// put in) until there is output for the reader. Loaded by prelude.js when a
// script names HTMLRewriter.
(function (I) {
  "use strict";
  const JSON = I.JSON;
  const { kS, isBytes, asU8, quiet, tag } = I;
  const STALE = "This content token is no longer valid. Content tokens are only valid during the execution of the relevant content handler.";
  const LOCKED = "The ReadableStream has been locked to a reader.";
  const refused = (why) => new TypeError("Parser error: " + why);

  // ---- What handlers are given ----
  // `run`: the rewriter it is of; its `turn` goes up whenever the rewriter
  // goes on, so a token knows when its handler's time is over.
  class Token {
    #run; #turn;
    constructor(run) {
      if (!(run instanceof Run)) throw new TypeError("Illegal constructor");
      this.#run = run;
      this.#turn = run.turn;
    }
    static run(t) {
      if (t === null || typeof t !== "object" || !(#run in t)) throw new TypeError("Illegal invocation");
      if (t.#turn !== t.#run.turn) throw new TypeError(STALE);
      return t.#run;
    }
  }
  const ask = (t, what, a, b) => __htmlToken(Token.run(t).id, what, a, b);
  // the same, for what may be refused
  const tell = (t, what, a, b) => { const why = ask(t, what, a, b); if (why !== undefined) throw refused(why); };
  // the arguments of a method that takes text
  function strings(t, method, args, n) {
    for (let i = 0; i < n; i++) if (args[i] === undefined && i >= args.length) throw new TypeError("Failed to execute '" + method + "' on '" + t.constructor.name + "': parameter " + (i + 1) + " is not of type 'string'.");
    return args;
  }
  // put `args` = (content, { html }) where `what` says
  function put(t, method, what, args, streams) {
    const run = Token.run(t);
    const bad = (i, type) => new TypeError("Failed to execute '" + method + "' on '" + t.constructor.name + "': parameter " + i + " is not of type '" + type + "'.");
    if (args.length === 0) throw bad(1, "string or ReadableStream or Response");
    const [content, options] = args;
    if (options !== undefined && options !== null && typeof options !== "object" && typeof options !== "function") throw bad(2, "ContentOptions");
    const html = !!(options && options.html);
    let from = content;
    if (content instanceof Response) from = content.bodyUsed ? null : content.body;
    if (from instanceof ReadableStream) {
      if (!streams) throw new TypeError("Replacing content in HTML comments using a ReadableStream or Response object is not implemented. You must provide a string.");
      if (from.locked) throw new TypeError(LOCKED);
      from[kS].disturbed = true;
      ask(t, what, run.streams.push(from.getReader()) - 1, html);
    } else ask(t, what, from === null && content !== null ? "" : `${content}`, html);
    return t;
  }

  class Element extends Token {
    #changes = 0; #end = null;
    get tagName() { return ask(this, "name"); }
    set tagName(v) { tell(this, "setName", `${v}`); }
    get namespaceURI() { return ask(this, "space"); }
    get removed() { return ask(this, "removed"); }
    get attributes() { return new AttributesIterator(this, () => this.#changes, JSON.parse(ask(this, "list"))); }
    getAttribute(name) { return ask(this, "get", `${strings(this, "getAttribute", arguments, 1)[0]}`); }
    hasAttribute(name) { return ask(this, "has", `${strings(this, "hasAttribute", arguments, 1)[0]}`); }
    setAttribute(name, value) {
      strings(this, "setAttribute", arguments, 2);
      tell(this, "set", `${name}`, `${value}`);
      this.#changes++;
      return this;
    }
    removeAttribute(name) {
      ask(this, "unset", `${strings(this, "removeAttribute", arguments, 1)[0]}`);
      this.#changes++;
      return this;
    }
    before(content, options) { return put(this, "before", "before", arguments, true); }
    after(content, options) { return put(this, "after", "after", arguments, true); }
    prepend(content, options) { return put(this, "prepend", "prepend", arguments, true); }
    append(content, options) { return put(this, "append", "append", arguments, true); }
    replace(content, options) { return put(this, "replace", "replace", arguments, true); }
    setInnerContent(content, options) { return put(this, "setInnerContent", "inner", arguments, true); }
    remove() { ask(this, "remove"); return this; }
    removeAndKeepContent() { ask(this, "unwrap"); return this; }
    onEndTag(handler) {
      const run = Token.run(this);
      if (typeof handler !== "function") throw new TypeError("Failed to execute 'onEndTag' on 'Element': parameter 1 is not of type 'function'.");
      const n = run.lastEnd + 1;
      tell(this, "onEnd", n);
      // (one given earlier for this element does not run any more)
      if (this.#end !== null) run.ends.delete(this.#end);
      this.#end = run.lastEnd = n;
      run.ends.set(n, handler);
    }
  }
  class AttributesIterator {
    #of; #changes; #at; #list; #i = 0;
    constructor(of, changes, list) { this.#of = of; this.#changes = changes; this.#at = changes(); this.#list = list; }
    next() {
      Token.run(this.#of);
      if (this.#changes() !== this.#at) throw new Error("The attributes of this element have been modified during iteration. You must create a new iterator after modifying attributes.");
      return this.#i < this.#list.length ? { done: false, value: this.#list[this.#i++] } : { done: true, value: undefined };
    }
    [Symbol.iterator]() { return this; }
  }
  class EndTag extends Token {
    get name() { return ask(this, "name"); }
    set name(v) { ask(this, "setName", `${v}`); }
    before(content, options) { return put(this, "before", "before", arguments, true); }
    after(content, options) { return put(this, "after", "after", arguments, true); }
    remove() { ask(this, "remove"); return this; }
  }
  class Text extends Token {
    get text() { return ask(this, "text"); }
    get lastInTextNode() { return ask(this, "last"); }
    get removed() { return ask(this, "removed"); }
    before(content, options) { return put(this, "before", "before", arguments, true); }
    after(content, options) { return put(this, "after", "after", arguments, true); }
    replace(content, options) { return put(this, "replace", "replace", arguments, true); }
    remove() { ask(this, "remove"); return this; }
  }
  class Comment extends Token {
    get text() { return ask(this, "text"); }
    set text(v) { tell(this, "setText", `${v}`); }
    get removed() { return ask(this, "removed"); }
    before(content, options) { return put(this, "before", "before", arguments, false); }
    after(content, options) { return put(this, "after", "after", arguments, false); }
    replace(content, options) { return put(this, "replace", "replace", arguments, false); }
    remove() { ask(this, "remove"); return this; }
  }
  class Doctype extends Token {
    get name() { return ask(this, "name"); }
    get publicId() { return ask(this, "publicId"); }
    get systemId() { return ask(this, "systemId"); }
  }
  class DocumentEnd extends Token {
    append(content, options) { return put(this, "append", "append", arguments, false); }
  }
  for (const C of [Element, AttributesIterator, EndTag, Text, Comment, Doctype, DocumentEnd]) tag(C);

  // ---- One page on its way through ----
  // what `__htmlRun` answers, see html.rs
  const HUNGRY = -1, FULL = -2, ENDED = -3, STREAMS = -10;
  const KINDS = [["element", Element], ["comments", Comment], ["text", Text], [null, EndTag], ["doctype", Doctype], ["comments", Comment], ["text", Text], ["end", DocumentEnd]];
  function bytesOf(chunk) {
    if (typeof chunk === "string") return I.utf8(chunk).buffer;
    if (!isBytes(chunk)) throw new TypeError("Draining read encountered a value that cannot be converted to bytes");
    return I.exactBuffer(asU8(chunk));
  }
  class Run {
    turn = 0; streams = []; ends = new Map(); lastEnd = -1; over = false;
    #reader; #on; #doc; #said = HUNGRY; #failed = null;
    constructor(id, reader, on, doc) { this.id = id; this.#reader = reader; this.#on = on; this.#doc = doc; }

    #go(order, bytes) { this.turn++; this.#said = __htmlRun(this.id, order, bytes); }
    // hand on what has come out
    #flush(c) {
      const out = __htmlOut(this.id);
      if (out === null) return false;
      c.enqueue(new Uint8Array(out));
      return true;
    }
    close() {
      if (this.over) return;
      this.over = true;
      this.turn++;
      __htmlClose(this.id);
    }

    async #call(c, code) {
      const i = Math.floor(code / 8), [name, Kind] = KINDS[code % 8];
      let handler, self;
      if (name === null) { handler = this.ends.get(i); this.ends.delete(i); } else { self = (code % 8 < 4 ? this.#on : this.#doc)[i]; handler = self.fns[name]; self = self.self; }
      const answer = handler.call(self, new Kind(this));
      if (answer !== null && (typeof answer === "object" || typeof answer === "function") && typeof answer.then === "function") {
        // (it may take long: what comes before it need not wait for it)
        this.#flush(c);
        await answer;
      }
    }

    // until something has come out, or all has
    async pull(c) {
      if (this.#failed !== null) throw this.#failed.e;
      try {
        for (;;) {
          const said = this.#said;
          if (typeof said === "string") throw refused(said);
          if (said >= 0) {
            await this.#call(c, said);
            if (this.over) return;
            this.#go(0);
          } else if (said === HUNGRY) {
            if (this.#flush(c)) return;
            const { done, value } = await this.#reader.read();
            if (this.over) return;
            if (done) this.#go(2); else this.#go(1, bytesOf(value));
          } else if (said === FULL) {
            this.#flush(c);
            this.#go(0);
            return;
          } else if (said === ENDED) {
            this.#flush(c);
            this.close();
            c.close();
            return;
          } else {
            const { done, value } = await this.streams[STREAMS - said].read();
            if (this.over) return;
            if (done) { this.streams[STREAMS - said] = null; this.#go(4); } else this.#go(3, bytesOf(value));
          }
        }
      } catch (e) {
        if (this.over) return;
        this.#flush(c);
        this.close();
        // (what is thrown is an error for the reader, as on Cloudflare)
        if (!(e instanceof Error)) e = new Error(String(e));
        quiet(this.#reader.cancel(e));
        for (const s of this.streams) if (s !== null) quiet(s.cancel(e));
        // what came out before is read first
        if (c.desiredSize <= 0) { this.#failed = { e }; return; }
        throw e;
      }
    }
    async cancel(reason) {
      if (this.over) return;
      this.close();
      for (const s of this.streams) if (s !== null) quiet(s.cancel(reason));
      await this.#reader.cancel(reason);
    }
  }

  // ---- HTMLRewriter ----
  // the handlers of one `on()` or `onDocument()`, as they are now
  function handlersOf(given, names, type) {
    const fns = {};
    let kinds = 0;
    if (given !== null) {
      names.forEach((name, i) => {
        const f = given[name];
        if (f === undefined) return;
        if (typeof f !== "function") throw new TypeError("Incorrect type for the '" + name + "' field on '" + type + "': the provided value is not of type 'function'.");
        fns[name] = f;
        kinds |= 1 << i;
      });
    }
    return { fns, kinds, self: given };
  }
  const objectArg = (v, method, i, type) => {
    if (v === undefined || (v !== null && typeof v !== "object" && typeof v !== "function")) throw new TypeError("Failed to execute '" + method + "' on 'HTMLRewriter': parameter " + i + " is not of type '" + type + "'.");
    return v;
  };
  // the page's character set: what its Content-Type says, or UTF-8
  function charsetOf(headers) {
    const m = /;\s*charset\s*=\s*(?:"([^"]*)"|([^;]*))/i.exec(headers.get("content-type") || "");
    return (m && (m[1] === undefined ? m[2] : m[1]).trim()) || "utf-8";
  }
  class HTMLRewriter {
    #on = []; #doc = [];
    on(selector, handlers) {
      if (selector === undefined) throw new TypeError("Failed to execute 'on' on 'HTMLRewriter': parameter 1 is not of type 'string'.");
      selector = `${selector}`;
      const h = handlersOf(objectArg(handlers, "on", 2, "ElementContentHandlers"), ["element", "comments", "text"], "ElementContentHandlers");
      const why = __htmlSelector(selector);
      if (why !== undefined) throw refused(why);
      this.#on.push(Object.assign(h, { selector }));
      return this;
    }
    onDocument(handlers) {
      this.#doc.push(handlersOf(objectArg(handlers, "onDocument", 1, "DocumentContentHandlers"), ["doctype", "comments", "text", "end"], "DocumentContentHandlers"));
      return this;
    }
    transform(response) {
      if (!(response instanceof Response)) throw new TypeError("Failed to execute 'transform' on 'HTMLRewriter': parameter 1 is not of type 'Response'.");
      const body = response.body;
      if (body === null) return response;
      if (response.bodyUsed || body.locked) throw new TypeError(LOCKED);
      const on = this.#on.slice(), doc = this.#doc.slice();
      const id = __htmlOpen(JSON.stringify({ charset: charsetOf(response.headers), on: on.map((h) => [h.selector, h.kinds]), doc: doc.map((h) => h.kinds) }));
      if (typeof id === "string") throw refused(id);
      const run = new Run(id, body.getReader(), on, doc);
      body[kS].disturbed = true;
      // (one piece ahead of its reader: the handlers run without one too, as on Cloudflare)
      const out = new Response(new ReadableStream({ type: "bytes", pull: (c) => run.pull(c), cancel: (reason) => run.cancel(reason) }, { highWaterMark: 1 }), response);
      // (what comes out is as long as it is)
      out.headers.delete("content-length");
      return out;
    }
  }
  tag(HTMLRewriter);
  I.expose({ HTMLRewriter });
});
