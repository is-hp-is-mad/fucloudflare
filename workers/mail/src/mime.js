// MIME parsing for the mail Worker (workers/mail/worker.js).
//
// Everything here reads mail from strangers, so every loop and every buffer
// has a cap: the header block, the number of headers and of addresses, the
// depth and number of MIME parts, the size of what is decoded. A message
// that goes past a cap is still stored; what did not fit is noted in
// `warnings`, and the raw message stays downloadable.
//
// The message is worked on as a "binary string" (one char per byte, codes
// 0-255), so that searching for boundaries and header ends uses the
// engine's native string search instead of a loop over bytes in JS.
// Part bodies are cut out of the original bytes by offset.

export const LIMITS = {
  headerBytes: 256 * 1024, // header block of the message or of a part
  headers: 1000, // header fields kept per block
  headerValue: 64 * 1024, // one (unfolded) header value
  addresses: 200, // addresses kept from one address header
  depth: 12, // nesting of multiparts
  parts: 300, // MIME parts looked at
  attachments: 100, // attachments kept
  text: 2 * 1024 * 1024, // decoded plain text kept (characters)
  html: 4 * 1024 * 1024, // decoded HTML kept (characters)
  attachmentBytes: 16 * 1024 * 1024, // one attachment; a Worker response carries at most 16 MiB, so a bigger one could not be downloaded
  totalAttachmentBytes: 40 * 1024 * 1024, // all attachments of a message
};

// ------------------------------------------------------------ bytes ----

/** Bytes -> binary string (char code = byte), in chunks so no loop runs per byte. */
export function bytesToBinary(u8) {
  const CH = 8192;
  if (u8.length <= CH) return String.fromCharCode.apply(null, u8);
  const parts = [];
  for (let i = 0; i < u8.length; i += CH) parts.push(String.fromCharCode.apply(null, u8.subarray(i, i + CH)));
  return parts.join("");
}

/** Binary string -> bytes. */
export function binaryToBytes(s) {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 255;
  return out;
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_INV = (() => {
  const t = new Int16Array(256).fill(-1);
  for (let i = 0; i < 64; i++) t[B64.charCodeAt(i)] = i;
  t["-".charCodeAt(0)] = 62; // base64url, seen in the wild
  t["_".charCodeAt(0)] = 63;
  return t;
})();

const hasNativeFromBase64 = typeof Uint8Array.fromBase64 === "function";

/** Base64 (as found in mail: line breaks, junk, missing padding) -> bytes, at most `max` of them. */
export function decodeBase64(s, max) {
  let clean = s.replace(/[^A-Za-z0-9+/\-_]/g, "");
  const cap = Math.ceil((max + 3) / 3) * 4;
  if (clean.length > cap) clean = clean.slice(0, cap);
  clean = clean.slice(0, clean.length - (clean.length % 4 === 1 ? 1 : 0));
  if (hasNativeFromBase64) {
    try {
      const std = clean.replace(/-/g, "+").replace(/_/g, "/");
      const u8 = Uint8Array.fromBase64(std, { lastChunkHandling: "loose" });
      return u8.length > max ? u8.subarray(0, max) : u8;
    } catch (_) { /* fall through to the JS decoder */ }
  }
  const out = new Uint8Array(Math.floor((clean.length * 3) / 4));
  let p = 0;
  const n = clean.length - (clean.length % 4);
  for (let i = 0; i < n; i += 4) {
    const v = (B64_INV[clean.charCodeAt(i)] << 18) | (B64_INV[clean.charCodeAt(i + 1)] << 12) |
      (B64_INV[clean.charCodeAt(i + 2)] << 6) | B64_INV[clean.charCodeAt(i + 3)];
    out[p++] = (v >> 16) & 255;
    out[p++] = (v >> 8) & 255;
    out[p++] = v & 255;
  }
  const rest = clean.length - n;
  if (rest >= 2) {
    const v = (B64_INV[clean.charCodeAt(n)] << 18) | (B64_INV[clean.charCodeAt(n + 1)] << 12) |
      (rest === 3 ? B64_INV[clean.charCodeAt(n + 2)] << 6 : 0);
    out[p++] = (v >> 16) & 255;
    if (rest === 3) out[p++] = (v >> 8) & 255;
  }
  return out.subarray(0, Math.min(p, max));
}

/** Quoted-printable (binary string in, binary string out). */
export function decodeQuotedPrintable(s) {
  return s
    .replace(/[ \t]+(\r?\n)/g, "$1")
    .replace(/=\r?\n/g, "")
    .replace(/=([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
}

// --------------------------------------------------------- charsets ----

const CHARSET_ALIASES = {
  utf8: "utf-8", "utf-8": "utf-8", "us-ascii": "utf-8", ascii: "utf-8", "ansi_x3.4-1968": "utf-8",
  cp936: "gbk", ms936: "gbk", "windows-936": "gbk", "x-gbk": "gbk", gb2312: "gbk", "gb_2312": "gbk",
  "euc-cn": "gbk", "x-euc-cn": "gbk", hz: "gbk", "gb-18030": "gb18030", "big5-hkscs": "big5", cp950: "big5",
  ms932: "shift_jis", cp932: "shift_jis", "windows-31j": "shift_jis", sjis: "shift_jis", "x-sjis": "shift_jis",
  cp949: "euc-kr", "ks_c_5601-1987": "euc-kr", "iso-8859-8-i": "iso-8859-8", latin1: "windows-1252",
  "iso-8859-1": "windows-1252", "iso_8859-1": "windows-1252", cp1252: "windows-1252",
};

export function normalizeCharset(label) {
  const l = String(label || "utf-8").trim().toLowerCase().replace(/^["']|["']$/g, "");
  return CHARSET_ALIASES[l] || l;
}

const decoderSupport = new Map();
function nativeDecoder(label) {
  if (!decoderSupport.has(label)) {
    let d = null;
    try { d = new TextDecoder(label); } catch (_) { d = null; }
    decoderSupport.set(label, d);
  }
  return decoderSupport.get(label);
}

// windows-1252's 0x80-0x9f (WHATWG; the five unassigned bytes stay C1 controls)
const W1252 = [0x20ac, 0x81, 0x201a, 0x192, 0x201e, 0x2026, 0x2020, 0x2021, 0x2c6, 0x2030, 0x160, 0x2039, 0x152, 0x8d, 0x17d, 0x8f,
  0x90, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014, 0x2dc, 0x2122, 0x161, 0x203a, 0x153, 0x9d, 0x17e, 0x178];

const UTF8 = typeof TextDecoder === "function" ? new TextDecoder("utf-8") : null;

function utf8Decode(bin) {
  // binary string of UTF-8 -> text, with U+FFFD for what is not UTF-8
  if (UTF8) return UTF8.decode(binaryToBytes(bin));
  try {
    return decodeURIComponent(escape(bin));
  } catch (_) { /* not valid UTF-8 as a whole: decode piece by piece */ }
  let out = "";
  const re = /[\x00-\x7f]+|[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2}|[\s\S]/g;
  let m;
  while ((m = re.exec(bin))) {
    const t = m[0];
    if (t.length === 1 && t.charCodeAt(0) >= 0x80) out += "�";
    else if (t.charCodeAt(0) < 0x80) out += t;
    else out += decodeURIComponent(escape(t));
  }
  return out;
}

/**
 * Bytes (as a binary string) in `charset` -> text. `{ text, exact }`: exact
 * is false when the charset is not known here and the text is a best guess.
 */
export function decodeCharset(bin, charset) {
  // no charset, or "us-ascii", on 8-bit text: nearly always UTF-8 sent by a careless mailer
  if ((!charset || /^\s*"?(us-)?ascii"?\s*$/i.test(charset)) && /[\x80-\xff]/.test(bin)) {
    const t = utf8Decode(bin);
    if (t.indexOf("\ufffd") < 0) return { text: t, exact: true };
  }
  const cs = normalizeCharset(charset);
  if (cs === "utf-8") return { text: utf8Decode(bin), exact: true };
  if (cs === "windows-1252") return { text: bin.replace(/[\x80-\x9f]/g, (c) => String.fromCharCode(W1252[c.charCodeAt(0) - 0x80])), exact: true };
  const dec = nativeDecoder(cs);
  if (dec) {
    try { return { text: dec.decode(binaryToBytes(bin)), exact: true }; } catch (_) { /* below */ }
  }
  if (cs === "utf-16le" || cs === "utf-16be" || cs === "utf-16") {
    let out = "";
    const be = cs === "utf-16be";
    for (let i = 0; i + 1 < bin.length; i += 2) {
      const a = bin.charCodeAt(i), b = bin.charCodeAt(i + 1);
      out += String.fromCharCode(be ? (a << 8) | b : (b << 8) | a);
    }
    return { text: out, exact: true };
  }
  // unknown here: UTF-8 if it is UTF-8, else Latin-1 so nothing is lost silently
  if (!/[\x80-\xff]/.test(bin)) return { text: bin, exact: true };
  const asUtf8 = utf8Decode(bin);
  return { text: asUtf8.indexOf("�") < 0 ? asUtf8 : bin, exact: false };
}

// ---------------------------------------------------------- headers ----

/** RFC 2047 encoded words ("=?utf-8?B?...?=") in a header value. */
export function decodeWords(value) {
  if (value.indexOf("=?") < 0) return looksBinary(value) ? utf8Decode(value) : value;
  // adjacent encoded words are joined without the space between them
  const joined = value.replace(/(=\?[^?\s]+\?[bBqQ]\?[^?\s]*\?=)\s+(?==\?[^?\s]+\?[bBqQ]\?[^?\s]*\?=)/g, "$1");
  // runs of words in the same charset are decoded together (a multi-byte char may be split across words)
  const out = [];
  const re = /=\?([^?\s*]+)(?:\*[^?\s]*)?\?([bBqQ])\?([^?\s]*)\?=/g;
  let last = 0, m, run = null;
  const flush = () => {
    if (run) out.push(decodeCharset(run.bin, run.cs).text);
    run = null;
  };
  while ((m = re.exec(joined))) {
    if (m.index > last) {
      flush();
      const plain = joined.slice(last, m.index);
      out.push(looksBinary(plain) ? utf8Decode(plain) : plain);
    }
    const cs = normalizeCharset(m[1]);
    let bin;
    if (m[2] === "b" || m[2] === "B") bin = bytesToBinary(decodeBase64(m[3], LIMITS.headerValue));
    else bin = m[3].replace(/_/g, " ").replace(/=([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
    if (run && run.cs === cs) run.bin += bin;
    else {
      flush();
      run = { cs, bin };
    }
    last = re.lastIndex;
  }
  flush();
  if (last < joined.length) {
    const plain = joined.slice(last);
    out.push(looksBinary(plain) ? utf8Decode(plain) : plain);
  }
  return out.join("");
}

function looksBinary(s) {
  return /[\x80-\xff]/.test(s);
}

/**
 * The header block (binary string, without the blank line) -> list of
 * [lowercase name, raw value] with folding undone. Capped.
 */
export function parseHeaderBlock(block, warnings) {
  if (block.length > LIMITS.headerBytes) {
    block = block.slice(0, LIMITS.headerBytes);
    warnings.add("header_truncated");
  }
  const lines = block.split(/\r?\n/);
  const out = [];
  for (const line of lines) {
    if (!line) continue;
    if ((line[0] === " " || line[0] === "\t") && out.length) {
      const last = out[out.length - 1];
      if (last[1].length < LIMITS.headerValue) last[1] += " " + line.trim();
      continue;
    }
    const c = line.indexOf(":");
    if (c <= 0) continue;
    if (out.length >= LIMITS.headers) {
      warnings.add("too_many_headers");
      break;
    }
    out.push([line.slice(0, c).trim().toLowerCase(), line.slice(c + 1).trim()]);
  }
  for (const h of out) if (h[1].length > LIMITS.headerValue) h[1] = h[1].slice(0, LIMITS.headerValue);
  return out;
}

export function headerGet(headers, name) {
  for (const h of headers) if (h[0] === name) return h[1];
  return null;
}

/** `type/sub; a=b; c="d"` -> { value, params } (RFC 2231 continuations and charsets too). */
export function parseParams(value) {
  const res = { value: "", params: {} };
  if (!value) return res;
  const semi = value.indexOf(";");
  res.value = (semi < 0 ? value : value.slice(0, semi)).trim().toLowerCase();
  if (semi < 0) return res;
  const re = /;\s*([^=;\s]+)\s*=\s*("(?:[^"\\]|\\.)*"|[^;]*)/g;
  const cont = {};
  let m, guard = 0;
  while ((m = re.exec(value.slice(semi))) && guard++ < 100) {
    const key = m[1].toLowerCase();
    let v = m[2].trim();
    if (v[0] === '"') v = v.slice(1, -1).replace(/\\(.)/g, "$1");
    const k2231 = /^([^*]+)\*(\d+)?(\*)?$/.exec(key);
    if (k2231) {
      const base = k2231[1];
      (cont[base] = cont[base] || []).push({ n: k2231[2] ? +k2231[2] : 0, enc: !!k2231[3] || (!k2231[2] && key.endsWith("*")), v });
    } else if (!(key in res.params)) res.params[key] = v;
  }
  for (const base of Object.keys(cont)) {
    const pieces = cont[base].sort((a, b) => a.n - b.n);
    let charset = "utf-8", bin = "";
    pieces.forEach((p, i) => {
      let v = p.v;
      if (p.enc) {
        if (i === 0) {
          const q = /^([^']*)'[^']*'(.*)$/.exec(v);
          if (q) {
            charset = q[1] || charset;
            v = q[2];
          }
        }
        v = v.replace(/%([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
      }
      bin += v;
    });
    res.params[base] = decodeCharset(bin, charset).text;
  }
  return res;
}

/** An address header -> [{ name, address }], at most LIMITS.addresses. */
export function parseAddressList(value, warnings) {
  if (!value) return [];
  const out = [];
  // strip comments (not nested deeper than the simple case) outside quotes
  let s = value.length > LIMITS.headerValue ? value.slice(0, LIMITS.headerValue) : value;
  // split on commas that are outside quotes and angle brackets
  const items = [];
  let cur = "", q = false, a = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "\\" && q) { cur += c + (s[i + 1] || ""); i++; continue; }
    if (c === '"') q = !q;
    else if (c === "<" && !q) a = true;
    else if (c === ">" && !q) a = false;
    if ((c === "," || c === ";") && !q && !a) {
      items.push(cur);
      cur = "";
      if (items.length > LIMITS.addresses) break;
      continue;
    }
    cur += c;
  }
  if (cur.trim()) items.push(cur);
  for (let item of items) {
    item = item.trim();
    if (!item) continue;
    // group syntax "name: a, b;" -> drop the group name
    const g = /^[^"<]*:(.*)$/.exec(item);
    if (g && !/@/.test(item.slice(0, item.indexOf(":")))) item = g[1].trim();
    if (!item) continue;
    let name = "", address = "";
    const lt = item.lastIndexOf("<");
    if (lt >= 0 && item.indexOf(">", lt) > lt) {
      address = item.slice(lt + 1, item.indexOf(">", lt)).trim();
      name = item.slice(0, lt).trim();
    } else {
      const paren = /^([^\s(]+@[^\s(]+)\s*\((.*)\)\s*$/.exec(item);
      if (paren) {
        address = paren[1];
        name = paren[2];
      } else address = item.replace(/\s+/g, "");
    }
    if (name[0] === '"' && name[name.length - 1] === '"') name = name.slice(1, -1).replace(/\\(.)/g, "$1");
    name = decodeWords(name).trim();
    address = address.replace(/^mailto:/i, "");
    if (!address && !name) continue;
    out.push({ name: name.slice(0, 200), address: address.slice(0, 320) });
    if (out.length >= LIMITS.addresses) {
      if (items.length > LIMITS.addresses) warnings.add("addresses_truncated");
      break;
    }
  }
  return out;
}

export function parseDate(value) {
  if (!value) return null;
  const t = Date.parse(value.replace(/\s*\([^)]*\)\s*$/, "").replace(/\s+/g, " "));
  return Number.isFinite(t) ? t : null;
}

// ------------------------------------------------------------ parts ----

function splitHead(bin, start, end) {
  // the blank line that ends a header block, from `start`
  let i = start;
  // a body may start right away with a blank line (no headers)
  if (bin.startsWith("\r\n", i)) return { head: "", body: i + 2 };
  if (bin.charCodeAt(i) === 10) return { head: "", body: i + 1 };
  const limit = Math.min(end, start + LIMITS.headerBytes + 4);
  const a = bin.indexOf("\r\n\r\n", i);
  const b = bin.indexOf("\n\n", i);
  let headEnd = -1, bodyStart = end;
  if (a >= 0 && a < end && (b < 0 || a <= b)) {
    headEnd = a;
    bodyStart = a + 4;
  } else if (b >= 0 && b < end) {
    headEnd = b;
    bodyStart = b + 2;
  }
  if (headEnd < 0 || headEnd > limit) {
    // no blank line (or a header block too big to be one): all of it is headers, capped
    return { head: bin.slice(start, Math.min(end, limit)), body: end };
  }
  return { head: bin.slice(start, headEnd), body: bodyStart };
}

function decodeTransfer(bin, encoding, max) {
  const enc = (encoding || "").trim().toLowerCase();
  if (enc === "base64") return bytesToBinary(decodeBase64(bin, max));
  if (enc === "quoted-printable") {
    const s = decodeQuotedPrintable(bin.length > max * 3 ? bin.slice(0, max * 3) : bin);
    return s.length > max ? s.slice(0, max) : s;
  }
  return bin.length > max ? bin.slice(0, max) : bin;
}

function decodeTransferBytes(bin, encoding, max) {
  const enc = (encoding || "").trim().toLowerCase();
  if (enc === "base64") return decodeBase64(bin, max);
  return binaryToBytes(decodeTransfer(bin, enc, max));
}

function safeFilename(name) {
  let n = String(name || "").replace(/[\x00-\x1f\x7f/\\]/g, "_").replace(/^\.+/, "_").trim();
  if (n.length > 200) {
    const dot = n.lastIndexOf(".");
    const ext = dot > 0 && n.length - dot <= 12 ? n.slice(dot) : "";
    n = n.slice(0, 200 - ext.length) + ext;
  }
  return n;
}

const EXT_FOR = { "text/calendar": ".ics", "message/rfc822": ".eml", "image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif", "application/pdf": ".pdf" };

/**
 * Parse a whole message. `u8` is the raw message. Returns
 * { headers, subject, from, to, cc, replyTo, date, messageId, inReplyTo,
 *   references, text, html, attachments, warnings }.
 * Attachments carry `bytes` (Uint8Array).
 */
export function parseMessage(u8) {
  const warnings = new Set();
  const bin = bytesToBinary(u8);
  const msg = { text: "", html: "", attachments: [], warnings };
  const st = { parts: 0, attachmentBytes: 0, textParts: [], htmlParts: [] };
  const top = splitHead(bin, 0, bin.length);
  const headers = parseHeaderBlock(top.head, warnings);
  msg.headers = headers;
  walk(bin, headers, top.body, bin.length, 0, st, msg, "text/plain");

  msg.text = st.textParts.join("\n\n");
  if (msg.text.length > LIMITS.text) {
    msg.text = msg.text.slice(0, LIMITS.text);
    warnings.add("text_truncated");
  }
  msg.html = st.htmlParts.length > 1 ? st.htmlParts.map((h) => `<div>${h}</div>`).join("<hr>") : st.htmlParts[0] || "";
  if (msg.html.length > LIMITS.html) {
    msg.html = msg.html.slice(0, LIMITS.html);
    warnings.add("html_truncated");
  }

  const get = (n) => headerGet(headers, n);
  msg.subject = decodeWords(get("subject") || "").replace(/[\r\n]+/g, " ").trim().slice(0, 1000);
  msg.from = parseAddressList(get("from"), warnings);
  msg.to = parseAddressList(get("to"), warnings);
  msg.cc = parseAddressList(get("cc"), warnings);
  msg.replyTo = parseAddressList(get("reply-to"), warnings);
  msg.date = parseDate(get("date"));
  const id = (v) => {
    const m = /<([^<>\s]{1,500})>/.exec(v || "");
    return m ? m[1] : null;
  };
  msg.messageId = id(get("message-id"));
  msg.inReplyTo = id(get("in-reply-to"));
  msg.references = ((get("references") || "").match(/<[^<>\s]{1,500}>/g) || []).slice(-20).map((r) => r.slice(1, -1));
  return msg;
}

function walk(bin, headers, start, end, depth, st, msg, defaultType) {
  if (++st.parts > LIMITS.parts) {
    msg.warnings.add("too_many_parts");
    return;
  }
  const ct = parseParams(headerGet(headers, "content-type") || defaultType || "text/plain");
  let type = ct.value || "text/plain";
  if (!/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(type)) type = "application/octet-stream";
  const cte = headerGet(headers, "content-transfer-encoding") || "";
  const disp = parseParams(headerGet(headers, "content-disposition") || "");
  const filename = disp.params.filename || ct.params.name || "";
  const cid = (/<([^<>]{1,500})>/.exec(headerGet(headers, "content-id") || "") || [])[1] || null;

  if (type.startsWith("multipart/")) {
    const boundary = ct.params.boundary;
    if (!boundary || depth >= LIMITS.depth) {
      if (depth >= LIMITS.depth) msg.warnings.add("too_deep");
      return;
    }
    const childDefault = type === "multipart/digest" ? "message/rfc822" : "text/plain";
    const delim = "--" + boundary;
    // boundary lines: "--b" at the start of a line, "--b--" closes
    let pos = start;
    const find = (from) => {
      let i = from;
      for (;;) {
        i = bin.indexOf(delim, i);
        if (i < 0 || i >= end) return -1;
        if (i === start || bin.charCodeAt(i - 1) === 10) return i;
        i += delim.length;
      }
    };
    let b = find(pos);
    const alternatives = [];
    let guard = 0;
    while (b >= 0 && guard++ < LIMITS.parts) {
      const afterDelim = b + delim.length;
      if (bin.startsWith("--", afterDelim)) break; // closing delimiter
      let partStart = bin.indexOf("\n", afterDelim);
      if (partStart < 0 || partStart >= end) break;
      partStart += 1;
      const next = find(partStart);
      let partEnd = next < 0 ? end : next;
      // the line break before the next delimiter belongs to the delimiter
      if (partEnd > partStart && bin.charCodeAt(partEnd - 1) === 10) partEnd--;
      if (partEnd > partStart && bin.charCodeAt(partEnd - 1) === 13) partEnd--;
      const ph = splitHead(bin, partStart, partEnd);
      const childHeaders = parseHeaderBlock(ph.head, msg.warnings);
      if (type === "multipart/alternative") alternatives.push({ headers: childHeaders, start: ph.body, end: Math.max(ph.body, partEnd) });
      else walk(bin, childHeaders, ph.body, Math.max(ph.body, partEnd), depth + 1, st, msg, childDefault);
      if (next < 0) break;
      b = next;
      if (st.parts > LIMITS.parts) break;
    }
    if (alternatives.length) {
      // keep the plain text and the HTML version; anything else of the alternatives is not shown
      let gotText = false, gotHtml = false;
      for (const alt of alternatives) {
        const t = (parseParams(headerGet(alt.headers, "content-type") || "text/plain").value || "text/plain");
        if (t === "text/plain" && !gotText) gotText = true;
        else if (t === "text/html" && !gotHtml) gotHtml = true;
        else if (!t.startsWith("multipart/")) continue;
        walk(bin, alt.headers, alt.start, alt.end, depth + 1, st, msg, "text/plain");
      }
    }
    return;
  }

  const isAttachment = disp.value === "attachment" || (!!filename && disp.value !== "inline") ||
    !(type === "text/plain" || type === "text/html") || (disp.value === "inline" && !!filename && !type.startsWith("text/"));
  if (!isAttachment) {
    const raw = bin.slice(start, end);
    const max = type === "text/html" ? LIMITS.html : LIMITS.text;
    const decoded = decodeTransfer(raw, cte, max + 4);
    const dc = decodeCharset(decoded, ct.params.charset || "utf-8");
    const exact = dc.exact;
    const text = type === "text/html" ? dc.text : dc.text.replace(/\r\n?/g, "\n").replace(/\s+$/, "");
    if (!exact) msg.warnings.add("unknown_charset:" + normalizeCharset(ct.params.charset).slice(0, 40));
    if (type === "text/html") st.htmlParts.push(text);
    else if (ct.params.format === "flowed") st.textParts.push(unflow(text, (ct.params.delsp || "").toLowerCase() === "yes"));
    else st.textParts.push(text);
    return;
  }

  if (msg.attachments.length >= LIMITS.attachments) {
    msg.warnings.add("too_many_attachments");
    return;
  }
  const left = LIMITS.totalAttachmentBytes - st.attachmentBytes;
  if (left <= 0) {
    msg.warnings.add("attachments_too_big");
    return;
  }
  const max = Math.min(LIMITS.attachmentBytes, left);
  const bytes = decodeTransferBytes(bin.slice(start, end), cte, max + 1);
  let kept = bytes;
  if (bytes.length > max) {
    kept = bytes.subarray(0, max);
    msg.warnings.add("attachment_truncated");
  }
  st.attachmentBytes += kept.length;
  let name = safeFilename(decodeWords(filename));
  if (!name) name = "attachment-" + (msg.attachments.length + 1) + (EXT_FOR[type] || ".bin");
  msg.attachments.push({
    filename: name,
    contentType: type,
    size: kept.length,
    contentId: cid,
    inline: disp.value === "inline" || (!!cid && disp.value !== "attachment"),
    truncated: kept.length < bytes.length,
    bytes: kept,
  });
}

/** format=flowed (RFC 3676): join soft-broken lines. */
function unflow(text, delsp) {
  const lines = text.split(/\r?\n/);
  const out = [];
  let cur = null;
  for (let line of lines) {
    if (line !== "-- " && line.startsWith(" ")) line = line.slice(1); // space-stuffing
    const soft = line.endsWith(" ") && line !== "-- ";
    const piece = soft && delsp ? line.slice(0, -1) : line;
    if (cur === null) cur = piece;
    else cur += piece;
    if (!soft) {
      out.push(cur);
      cur = null;
    }
  }
  if (cur !== null) out.push(cur);
  return out.join("\n");
}

// ------------------------------------------------------------- text ----

/** HTML -> rough plain text (for the snippet and search when there is no text part). */
export function htmlToText(html) {
  return decodeEntities(
    String(html)
      .slice(0, 512 * 1024)
      .replace(/<(script|style|head|title)\b[\s\S]*?<\/\1\s*>/gi, " ")
      .replace(/<br\s*\/?>/gi, "\n")
      .replace(/<\/(p|div|tr|li|h[1-6]|blockquote)\s*>/gi, "\n")
      .replace(/<[^>]*>/g, " ")
  )
    .replace(/[ \t ]+/g, " ")
    .replace(/\n\s*\n+/g, "\n\n")
    .trim();
}

const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", copy: "©", reg: "®", hellip: "…", mdash: "—", ndash: "–", rsquo: "’", lsquo: "‘", rdquo: "”", ldquo: "“", middot: "·", bull: "•", yen: "¥", euro: "€", zwnj: "", zwj: "", shy: "" };

export function decodeEntities(s) {
  return s.replace(/&(#x[0-9a-f]{1,6}|#[0-9]{1,7}|[a-z]{2,8});/gi, (all, e) => {
    if (e[0] === "#") {
      const cp = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return cp > 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff) ? String.fromCodePoint(cp) : "�";
    }
    const v = ENTITIES[e.toLowerCase()];
    return v === undefined ? all : v;
  });
}

export function snippetOf(text) {
  return String(text)
    .replace(/^>.*$/gm, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 200);
}
