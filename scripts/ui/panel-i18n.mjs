// The Chinese text of src/panel.html, found in its script: every piece of a string or template literal that a
// page can show, split where HTML tags are, with "{}" where a template puts a value. The panel's English
// dictionary (I18N_EN in panel.html) is keyed by these pieces; panel-i18n.test.mjs checks it covers them.
//   node scripts/ui/panel-i18n.mjs            lists the pieces the dictionary lacks
//   node scripts/ui/panel-i18n.mjs --all      lists every piece
import { readFileSync } from "node:fs";

export const HAN = /[㐀-鿿豈-﫿]/;
// as the panel normalizes a text before it looks it up
export const norm = s => s.replace(/\s+/g, " ").trim();
const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', "#39": "'", nbsp: " ", middot: "·", hellip: "…", times: "×", larr: "←", rarr: "→" };
const decode = s => s.replace(/&(#?\w+);/g, (m, e) => ENTITIES[e] ?? m);

// The string and template literals of a script, as lists of parts: text, and null where a template puts a value.
// Comments and regular expressions are skipped.
export function literals(src) {
  const out = [];
  let i = 0, prev = "";
  const regexAfter = /[(,=:[!&|?{};+\-*%<>~^]$|^$|\b(return|typeof|case|in|of|delete|void|throw|new|else|do)$/;
  function str(q) {
    let s = "";
    i++;
    while (i < src.length && src[i] !== q) {
      if (src[i] === "\\") { s += unescape(src.slice(i, i + 2), i); continue; }
      s += src[i++];
    }
    i++;
    return s;
  }
  function unescape(two) {
    const c = two[1];
    if (c === "u") {
      if (src[i + 2] === "{") { const e = src.indexOf("}", i); const v = String.fromCodePoint(parseInt(src.slice(i + 3, e), 16)); i = e + 1; return v; }
      const v = String.fromCharCode(parseInt(src.slice(i + 2, i + 6), 16)); i += 6; return v;
    }
    if (c === "x") { const v = String.fromCharCode(parseInt(src.slice(i + 2, i + 4), 16)); i += 4; return v; }
    i += 2;
    return { n: "\n", t: "\t", r: "", "\n": "" }[c] ?? c;
  }
  function template() {
    const parts = [];
    let s = "";
    i++;
    while (i < src.length && src[i] !== "`") {
      if (src[i] === "\\") { s += unescape(src.slice(i, i + 2)); continue; }
      if (src[i] === "$" && src[i + 1] === "{") {
        parts.push(s, null);
        s = "";
        i += 2;
        code(true);
        continue;
      }
      s += src[i++];
    }
    i++;
    parts.push(s);
    out.push(parts);
  }
  // until the end, or the "}" that closes a template's value
  function code(inner) {
    let depth = 0;
    while (i < src.length) {
      const c = src[i];
      if (c === "/" && src[i + 1] === "/") { i = src.indexOf("\n", i); if (i < 0) i = src.length; continue; }
      if (c === "/" && src[i + 1] === "*") { i = src.indexOf("*/", i) + 2; continue; }
      if (c === '"' || c === "'") { out.push([str(c)]); prev = "x"; continue; }
      if (c === "`") { template(); prev = "x"; continue; }
      if (c === "/" && regexAfter.test(prev)) {
        // a regular expression: to its closing slash, past classes and escapes
        let cls = false;
        i++;
        while (i < src.length && (cls || src[i] !== "/")) {
          if (src[i] === "\\") i++;
          else if (src[i] === "[") cls = true;
          else if (src[i] === "]") cls = false;
          i++;
        }
        i++;
        while (/[a-z]/.test(src[i])) i++;
        prev = "x";
        continue;
      }
      if (c === "{") depth++;
      if (c === "}") { if (inner && depth === 0) { i++; return; } depth--; }
      if (!/\s/.test(c)) {
        // what came before, for telling a division from a regular expression
        const word = /[\w$]/.test(c) ? src.slice(i).match(/^[\w$]+/)[0] : c;
        prev = /[\w$]/.test(c) ? (/^(return|typeof|case|in|of|delete|void|throw|new|else|do)$/.test(word) ? word : "x") : (c === ")" || c === "]" ? "x" : c);
        i += word.length;
        continue;
      }
      i++;
    }
  }
  code(false);
  return out;
}

// The pieces of one literal a page can show: its text between tags (with "{}" for values), and the words of
// the attributes people read (title, aria-label, placeholder, alt).
export function pieces(parts) {
  const text = parts.map(p => (p === null ? "\u0000" : p)).join("");
  const found = [];
  const add = s => {
    s = norm(decode(s)).replace(/\u0000/g, "{}");
    if (HAN.test(s)) found.push(s);
  };
  // a string of attributes for a tag written elsewhere: only the words of those attributes
  if (/^\s*(?:[\w-]+="[^"]*"\s*|[\w-]+(?:\s+|$))+$/.test(text) && text.includes('="')) {
    for (const a of text.matchAll(/\b(?:title|aria-label|placeholder|alt)="([^"]*)"/g)) add(a[1]);
    return found;
  }
  const tag = /<\/?[a-zA-Z][^<>]*>/g;
  let last = 0, m;
  while ((m = tag.exec(text))) {
    add(text.slice(last, m.index));
    for (const a of m[0].matchAll(/\b(?:title|aria-label|placeholder|alt)="([^"]*)"/g)) add(a[1]);
    last = m.index + m[0].length;
  }
  add(text.slice(last));
  return found;
}

// The script of the page, without the parts that are not shown as they are: the dictionary itself and the
// Chinese the English pages do without (marked <i18n-skip> ... </i18n-skip>).
export function panelScript(html) {
  let js = html.slice(html.indexOf("<script>"), html.lastIndexOf("</script>"));
  for (const [a, b] of [["// <i18n-dict>", "// </i18n-dict>"], ["// <i18n-skip>", "// </i18n-skip>"]]) {
    for (let at; (at = js.indexOf(a)) >= 0;) {
      const end = js.indexOf(b, at);
      if (end < 0) throw new Error(`${a} without ${b}`);
      js = js.slice(0, at) + js.slice(end + b.length);
    }
  }
  return js;
}

export function chinesePieces(html) {
  const set = new Set();
  for (const lit of literals(panelScript(html))) for (const p of pieces(lit)) set.add(p);
  return [...set];
}

// The dictionary as panel.html holds it: the object literal between "// <i18n-dict>" and "// </i18n-dict>".
export function dictionary(html) {
  const a = html.indexOf("// <i18n-dict>"), b = html.indexOf("// </i18n-dict>");
  if (a < 0 || b < 0) return {};
  return new Function(`${html.slice(a, b)}; return I18N_EN;`)();
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
  const dict = dictionary(html);
  const all = process.argv.includes("--all");
  const list = chinesePieces(html).filter(p => all || !(p in dict));
  for (const p of list) console.log(p);
  console.error(`${list.length} pieces${all ? "" : " without English"}`);
}
