// Blob, File, FormData, `data:` URLs. Evaluated the first time a script
// names one of them (see prelude.js, lazy).
(function (I) {
  "use strict";
  const JSON = I.JSON;
  const { isBytes, asU8, tag, hidden } = I;
  const kBytes = Symbol("bytes");
  function joined(parts) {
    if (parts === undefined) return new Uint8Array(0);
    if (parts === null || typeof parts !== "object" || typeof parts[Symbol.iterator] !== "function") throw new TypeError("Blob takes a list of parts");
    const all = [];
    let n = 0;
    for (const p of parts) {
      const b = p instanceof Blob ? p[kBytes] : isBytes(p) ? asU8(p) : I.utf8(String(p));
      all.push(b);
      n += b.byteLength;
    }
    const out = new Uint8Array(n);
    let at = 0;
    for (const b of all) { out.set(b, at); at += b.byteLength; }
    return out;
  }
  class Blob {
    #type;
    constructor(parts, options) {
      hidden(this, kBytes, joined(parts));
      const type = options && options.type !== undefined ? String(options.type) : "";
      this.#type = /[^\x20-\x7e]/.test(type) ? "" : type.toLowerCase();
    }
    get size() { return this[kBytes].byteLength; }
    get type() { return this.#type; }
    async arrayBuffer() { return this[kBytes].slice().buffer; }
    async bytes() { return this[kBytes].slice(); }
    async text() { return I.decodeUtf8(this[kBytes]); }
    slice(start, end, type) {
      const b = new Blob([], { type: type === undefined ? "" : type });
      b[kBytes] = this[kBytes].slice(start === undefined ? 0 : start, end === undefined ? this.size : end);
      return b;
    }
    stream() {
      const bytes = this[kBytes];
      let at = 0;
      return I.byteStream({
        pull(c) {
          if (at < bytes.byteLength) { c.enqueue(bytes.slice(at, at + 65536)); at += 65536; }
          if (at >= bytes.byteLength) c.close();
        },
      }, null);
    }
  }
  tag(Blob);
  class File extends Blob {
    #name; #at;
    constructor(parts, name, options) {
      super(parts, options);
      if (name === undefined) throw new TypeError("File takes a name");
      this.#name = String(name);
      this.#at = options && options.lastModified !== undefined ? Math.trunc(Number(options.lastModified)) || 0 : Date.now();
    }
    get name() { return this.#name; }
    get lastModified() { return this.#at; }
  }
  tag(File);

  const entry = (name, value, filename) => {
    name = String(name);
    if (!(value instanceof Blob)) return [name, String(value)];
    if (filename === undefined && value instanceof File) return [name, value];
    const f = new File([], filename === undefined ? "blob" : filename, { type: value.type, lastModified: value instanceof File ? value.lastModified : undefined });
    f[kBytes] = value[kBytes];
    return [name, f];
  };
  class FormData {
    constructor(form) {
      if (form !== undefined) throw new TypeError("FormData takes no arguments here");
      hidden(this, "_e", []);
    }
    append(name, value, filename) { this._e.push(entry(name, value, filename)); }
    set(name, value, filename) {
      const e = entry(name, value, filename);
      const at = this._e.findIndex((x) => x[0] === e[0]);
      if (at < 0) { this._e.push(e); return; }
      this._e = this._e.filter((x, i) => x[0] !== e[0] || i === at);
      this._e[at] = e;
    }
    delete(name) { name = String(name); this._e = this._e.filter((x) => x[0] !== name); }
    get(name) { name = String(name); const e = this._e.find((x) => x[0] === name); return e ? e[1] : null; }
    getAll(name) { name = String(name); return this._e.filter((x) => x[0] === name).map((x) => x[1]); }
    has(name) { name = String(name); return this._e.some((x) => x[0] === name); }
    forEach(fn, thisArg) { for (const [k, v] of this._e.slice()) fn.call(thisArg, v, k, this); }
    entries() { return this._e.map((e) => [e[0], e[1]])[Symbol.iterator](); }
    keys() { return this._e.map((e) => e[0])[Symbol.iterator](); }
    values() { return this._e.map((e) => e[1])[Symbol.iterator](); }
    [Symbol.iterator]() { return this.entries(); }
  }
  tag(FormData);

  I.Blob = Blob;
  I.FormData = FormData;
  I.blobBytes = (b) => b[kBytes];
  // [bytes, content type] of a form, as multipart/form-data
  I.encodeForm = (form) => {
    const boundary = "----fucfFormBoundary" + crypto.randomUUID().replace(/-/g, "");
    const quote = (s) => s.replace(/\r\n|\r|\n/g, "%0D%0A").replace(/"/g, "%22");
    const parts = [];
    for (const [name, value] of form._e) {
      const head = "--" + boundary + '\r\nContent-Disposition: form-data; name="' + quote(name) + '"';
      if (typeof value === "string") parts.push(head + "\r\n\r\n" + value + "\r\n");
      else parts.push(head + '; filename="' + quote(value.name) + '"\r\nContent-Type: ' + (value.type || "application/octet-stream") + "\r\n\r\n", value, "\r\n");
    }
    parts.push("--" + boundary + "--");
    return [joined(parts), "multipart/form-data; boundary=" + boundary];
  };
  I.parseForm = (buffer, type) => {
    const kind = type.split(";")[0].trim().toLowerCase();
    const form = new FormData();
    if (kind === "application/x-www-form-urlencoded") {
      form._e = JSON.parse(__formParse(I.decodeUtf8(buffer)));
      return form;
    }
    if (kind !== "multipart/form-data") {
      throw new TypeError("Unrecognized Content-Type header value. FormData can only parse the following MIME types: multipart/form-data, application/x-www-form-urlencoded");
    }
    const m = /;\s*boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(type);
    if (!m) throw new TypeError("No boundary string in Content-Type header. The multipart/form-data MIME type requires a boundary parameter, e.g. 'Content-Type: multipart/form-data; boundary=\"abcd\"'.");
    const bytes = new Uint8Array(buffer);
    // [{ name, filename, type, from, to }], the ranges being those of the parts' bodies
    for (const p of JSON.parse(__multipart(m[1] || m[2], buffer))) {
      const part = bytes.subarray(p.from, p.to);
      form._e.push([p.name, p.filename === null ? I.decodeUtf8(part) : new File([part], p.filename, { type: p.type || "application/octet-stream" })]);
    }
    return form;
  };
  I.dataUrl = (url) => {
    const at = url.indexOf(",");
    if (at < 0) throw new TypeError("Invalid data URL");
    let type = url.slice(5, at).trim();
    const text = url.slice(at + 1).replace(/#.*$/s, "");
    const b64 = /;\s*base64$/i.test(type);
    if (b64) type = type.replace(/;\s*base64$/i, "");
    if (type.startsWith(";")) type = "text/plain" + type;
    const bytes = new Uint8Array(__percentDecode(text));
    const r = new Response(b64 ? b64ToU8(I.decodeUtf8(bytes)) : bytes, { headers: { "content-type": type || "text/plain;charset=US-ASCII" } });
    r.__fucfR.url = url;
    return r;
  };
  const b64ToU8 = (s) => new Uint8Array(__b64dec(s));
  I.expose({ Blob, File, FormData });
});
