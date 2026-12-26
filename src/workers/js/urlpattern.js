// URLPattern for Workers, as the URL Pattern Standard has it: the names of
// the functions below are, shortened, those of its algorithms. What makes a
// part of a URL canonical is the runtime's own `URL`. Loaded by prelude.js
// when a script names URLPattern.
(function (I) {
  "use strict";
  const JSON = I.JSON;
  const PARTS = ["protocol", "username", "password", "hostname", "port", "pathname", "search", "hash"];
  const PORTS = { http: "80", https: "443", ws: "80", wss: "443", ftp: "21", file: "" };
  const special = (scheme) => Object.hasOwn(PORTS, scheme);
  const bad = (why) => new TypeError("Failed to construct 'URLPattern': " + why);

  // ---- Tokens of a pattern ----
  const FIRST = /^[$_\p{ID_Start}]$/u, REST = /^[$_\u200c\u200d\p{ID_Continue}]$/u;
  // [{ type, at, value }]: `at` counts in code points (`chars`), as all the
  // positions here do; `lenient`: what is no pattern is an "invalid" token
  function tokenize(chars, lenient) {
    const out = [];
    let i = 0;
    const add = (type, next, from, to) => { out.push({ type, at: i, value: chars.slice(from, to).join("") }); i = next; };
    const wrong = (next, from) => {
      if (!lenient) throw bad("the pattern '" + chars.join("").slice(0, 200) + "' is not valid at " + i);
      add("invalid", next, from, next);
    };
    while (i < chars.length) {
      const c = chars[i];
      if (c === "*") add("*", i + 1, i, i + 1);
      else if (c === "+" || c === "?") add("modifier", i + 1, i, i + 1);
      else if (c === "{") add("open", i + 1, i, i + 1);
      else if (c === "}") add("close", i + 1, i, i + 1);
      else if (c === "\\") {
        if (i === chars.length - 1) wrong(i + 1, i); else add("escaped", i + 2, i + 1, i + 2);
      } else if (c === ":") {
        let n = i + 1;
        while (n < chars.length && (n === i + 1 ? FIRST : REST).test(chars[n])) n++;
        if (n === i + 1) wrong(i + 1, i); else add("name", n, i + 1, n);
      } else if (c === "(") {
        const n = regexpEnd(chars, i + 1);
        if (n < 0) wrong(i + 1, i); else add("regexp", n, i + 1, n - 1);
      } else add("char", i + 1, i, i + 1);
    }
    out.push({ type: "end", at: i, value: "" });
    return out;
  }
  // where the "(…)" ends whose inside begins at `from`; -1: it is none
  function regexpEnd(chars, from) {
    let depth = 1, n = from;
    while (n < chars.length) {
      const c = chars[n];
      if (c > "\x7f" || (n === from && c === "?")) return -1;
      if (c === "\\") {
        if (n === chars.length - 1 || chars[n + 1] > "\x7f") return -1;
        n += 2;
        continue;
      }
      if (c === ")") {
        if (--depth === 0) return n === from ? -1 : n + 1;
      } else if (c === "(") {
        depth++;
        // (a group inside catches nothing, or the numbers would be off)
        if (chars[n + 1] !== "?") return -1;
      }
      n++;
    }
    return -1;
  }

  // ---- A component: its parts, as a regular expression and as text ----
  const escapeRegExp = (s) => s.replace(/[.+*?^${}()[\]|/\\]/g, "\\$&");
  const escapePattern = (s) => s.replace(/[+*?:{}()\\]/g, "\\$&");
  const PLAIN = { delimiter: "", prefix: "" }, HOST = { delimiter: ".", prefix: "" }, PATH = { delimiter: "/", prefix: "/" };
  const segment = (o) => "[^" + escapeRegExp(o.delimiter) + "]+?";

  // [{ type: fixed | regexp | segment | full, value, modifier, name, prefix, suffix }]
  function partsOf(input, o, canonical) {
    const tokens = tokenize(Array.from(input), false);
    const parts = [], names = new Set();
    let i = 0, pending = "", number = 0;
    const take = (type) => (tokens[i].type === type ? tokens[i++] : null);
    const value = (name) => take("regexp") || (name === null ? take("*") : null);
    const modifier = () => { const t = take("modifier") || take("*"); return t === null ? "" : t.value; };
    const need = (type) => { if (take(type) === null) throw bad("'" + tokens[i].value + "' is not expected at " + tokens[i].at + " of the pattern '" + input.slice(0, 200) + "'"); };
    const flush = () => {
      if (pending === "") return;
      parts.push({ type: "fixed", value: canonical(pending), modifier: "", name: "", prefix: "", suffix: "" });
      pending = "";
    };
    const text = () => { let s = ""; for (;;) { const t = take("char") || take("escaped"); if (t === null) return s; s += t.value; } };
    const add = (prefix, name, re, suffix, modifier) => {
      if (name === null && re === null && modifier === "") { pending += prefix; return; }
      flush();
      if (name === null && re === null) {
        if (prefix !== "") parts.push({ type: "fixed", value: canonical(prefix), modifier, name: "", prefix: "", suffix: "" });
        return;
      }
      let v = re === null ? segment(o) : re.type === "*" ? ".*" : re.value;
      const type = v === segment(o) ? "segment" : v === ".*" ? "full" : "regexp";
      if (type !== "regexp") v = "";
      const called = name !== null ? name.value : String(number++);
      if (names.has(called)) throw bad("the group name '" + called + "' is used twice");
      names.add(called);
      parts.push({ type, value: v, modifier, name: called, prefix: canonical(prefix), suffix: canonical(suffix) });
    };
    while (i < tokens.length) {
      const c = take("char"), name = take("name"), re = value(name);
      if (name !== null || re !== null) {
        let prefix = c === null ? "" : c.value;
        if (prefix !== "" && prefix !== o.prefix) { pending += prefix; prefix = ""; }
        flush();
        add(prefix, name, re, "", modifier());
        continue;
      }
      const fixed = c || take("escaped");
      if (fixed !== null) { pending += fixed.value; continue; }
      if (take("open") !== null) {
        const prefix = text(), name = take("name"), re = value(name), suffix = text();
        need("close");
        add(prefix, name, re, suffix, modifier());
        continue;
      }
      flush();
      need("end");
    }
    return parts;
  }
  function regexpOf(parts, o) {
    let s = "^";
    for (const p of parts) {
      if (p.type === "fixed") { s += p.modifier === "" ? escapeRegExp(p.value) : "(?:" + escapeRegExp(p.value) + ")" + p.modifier; continue; }
      const v = p.type === "segment" ? segment(o) : p.type === "full" ? ".*" : p.value;
      const once = p.modifier === "" || p.modifier === "?";
      if (p.prefix === "" && p.suffix === "") { s += once ? "(" + v + ")" + p.modifier : "((?:" + v + ")" + p.modifier + ")"; continue; }
      const a = escapeRegExp(p.prefix), b = escapeRegExp(p.suffix);
      if (once) s += "(?:" + a + "(" + v + ")" + b + ")" + p.modifier;
      else s += "(?:" + a + "((?:" + v + ")(?:" + b + a + "(?:" + v + "))*)" + b + ")" + (p.modifier === "*" ? "?" : "");
    }
    return s + "$";
  }
  const digit = (s) => /^[0-9]/.test(s);
  const goesOn = (s) => { const [c] = s; return c !== undefined && REST.test(c); };
  function textOf(parts, o) {
    let s = "";
    parts.forEach((p, i) => {
      if (p.type === "fixed") { s += p.modifier === "" ? escapePattern(p.value) : "{" + escapePattern(p.value) + "}" + p.modifier; return; }
      const before = parts[i - 1], after = parts[i + 1];
      const named = !digit(p.name);
      let group = p.suffix !== "" || (p.prefix !== "" && p.prefix !== o.prefix);
      if (!group && named && p.type === "segment" && p.modifier === "" && after !== undefined && after.prefix === "" && after.suffix === "") {
        group = after.type === "fixed" ? goesOn(after.value) : digit(after.name);
      }
      if (!group && p.prefix === "" && before !== undefined && before.type === "fixed") group = o.prefix !== "" && before.value.endsWith(o.prefix);
      if (group) s += "{";
      s += escapePattern(p.prefix);
      if (named) s += ":" + p.name;
      if (p.type === "regexp") s += "(" + p.value + ")";
      else if (p.type === "segment") { if (!named) s += "(" + segment(o) + ")"; } else if (!named && (before === undefined || before.type === "fixed" || before.modifier !== "" || group || p.prefix !== "")) s += "*";
      else s += "(.*)";
      if (p.type === "segment" && named && goesOn(p.suffix)) s += "\\";
      s += escapePattern(p.suffix);
      if (group) s += "}";
      s += p.modifier;
    });
    return s;
  }
  // { text, names, exec(input), regexps }
  function compile(input, canonical, o, ignoreCase) {
    const parts = partsOf(input, o, canonical);
    const names = parts.filter((p) => p.type !== "fixed").map((p) => p.name);
    const out = { text: textOf(parts, o), names, regexps: parts.some((p) => p.type === "regexp"), exec: null };
    const [p] = parts;
    // most components are `*`, nothing or plain text: those need no regular expression
    if (parts.length === 0) out.exec = (s) => (s === "" ? [s] : null);
    else if (parts.length === 1 && p.type === "full" && p.prefix === "" && p.suffix === "" && p.modifier === "") out.exec = (s) => [s, s];
    else if (parts.length === 1 && p.type === "fixed" && p.modifier === "" && !ignoreCase) out.exec = (s) => (s === p.value ? [s] : null);
    else {
      let re;
      try { re = new RegExp(regexpOf(parts, o), ignoreCase ? "vi" : "v"); } catch (e) { throw bad("the pattern '" + input.slice(0, 200) + "' is no regular expression: " + e.message); }
      out.exec = (s) => re.exec(s);
    }
    return out;
  }

  // ---- The parts of a URL made canonical ----
  const noBreaks = (s) => s.replace(/[\t\n\r]/g, "");
  const set = (part, value) => { const u = new URL("https://dummy.test/"); u[part] = value; return u[part]; };
  const canonical = {
    protocol(v) {
      if (v === "") return v;
      let u;
      try { u = new URL(v + "://dummy.test"); } catch (e) { throw bad("'" + v + "' is no protocol"); }
      // (the whole of it, not the scheme of something longer)
      if (u.protocol !== noBreaks(v).toLowerCase() + ":") throw bad("'" + v + "' is no protocol");
      return u.protocol.slice(0, -1);
    },
    username: (v) => (v === "" ? v : set("username", v)),
    password: (v) => (v === "" ? v : set("password", v)),
    hostname(v) {
      // (a name as it is; and the piece of a pattern, `10.` of `10.*`, is no number of an address)
      if (/^[a-z0-9.-]*$/.test(v) && !v.includes("xn--")) return v;
      const host = noBreaks(v).split(/[/?#\\]/)[0];
      const rest = host.startsWith("[") ? host.slice(host.indexOf("]") + 1) : host;
      if (host !== "" && !/[:@]/.test(rest)) try { return new URL("https://" + host + "/").hostname; } catch (e) { /* said below */ }
      throw bad("'" + v + "' is no hostname");
    },
    ipv6(v) {
      if (/[^0-9a-fA-F[\]:]/.test(v)) throw bad("'" + v + "' is no IPv6 address");
      return v.toLowerCase();
    },
    port(v, scheme) {
      if (v === "") return v;
      const m = /^[0-9]+/.exec(noBreaks(v));
      if (m === null || Number(m[0]) > 65535) throw bad("'" + v + "' is no port");
      const n = String(Number(m[0]));
      return scheme !== undefined && PORTS[scheme] === n ? "" : n;
    },
    pathname(v) {
      if (v === "") return v;
      const whole = v.startsWith("/");
      const out = set("pathname", whole ? v : "/-" + v);
      return whole ? out : out.slice(2);
    },
    opaquePathname(v) {
      if (v === "") return v;
      try { return new URL("data:" + v + "#").pathname; } catch (e) { throw bad("'" + v + "' is no path"); }
    },
    search: (v) => (v === "" ? v : set("search", "?" + v).slice(1)),
    hash: (v) => (v === "" ? v : set("hash", "#" + v).slice(1)),
  };

  // ---- URLPatternInit ----
  // `init` with what its baseURL adds; `pattern`: it is one, and only put
  // together here, or the parts of a URL to match, made canonical
  function complete(init, pattern) {
    const out = {};
    const has = (...names) => names.some((n) => init[n] !== undefined);
    const given = (s) => (pattern ? escapePattern(s) : s);
    let base = null;
    if (!pattern) for (const p of PARTS) out[p] = "";
    if (init.baseURL !== undefined) {
      try { base = new URL(init.baseURL); } catch (e) { throw bad("'" + init.baseURL + "' is no base URL"); }
      if (!has("protocol")) out.protocol = given(base.protocol.slice(0, -1));
      if (!pattern && !has("protocol", "hostname", "port", "username")) out.username = base.username;
      if (!pattern && !has("protocol", "hostname", "port", "username", "password")) out.password = base.password;
      if (!has("protocol", "hostname")) out.hostname = given(base.hostname);
      if (!has("protocol", "hostname", "port")) out.port = base.port;
      if (!has("protocol", "hostname", "port", "pathname")) out.pathname = given(base.pathname);
      if (!has("protocol", "hostname", "port", "pathname", "search")) out.search = given(base.search.slice(1));
      if (!has("protocol", "hostname", "port", "pathname", "search", "hash")) out.hash = given(base.hash.slice(1));
    }
    if (has("protocol")) { const v = init.protocol.replace(/:$/, ""); out.protocol = pattern ? v : canonical.protocol(v); }
    if (has("username")) out.username = pattern ? init.username : canonical.username(init.username);
    if (has("password")) out.password = pattern ? init.password : canonical.password(init.password);
    if (has("hostname")) out.hostname = pattern ? init.hostname : canonical.hostname(init.hostname);
    if (has("port")) out.port = pattern ? init.port : canonical.port(init.port, out.protocol);
    if (has("pathname")) {
      let v = init.pathname;
      const absolute = v.startsWith("/") || (pattern && (v.startsWith("\\/") || v.startsWith("{/")));
      if (base !== null && base.pathname.startsWith("/") && !absolute) {
        const path = given(base.pathname);
        v = path.slice(0, path.lastIndexOf("/") + 1) + v;
      }
      out.pathname = pattern ? v : out.protocol === "" || special(out.protocol) ? canonical.pathname(v) : canonical.opaquePathname(v);
    }
    if (has("search")) { const v = init.search.replace(/^\?/, ""); out.search = pattern ? v : canonical.search(v); }
    if (has("hash")) { const v = init.hash.replace(/^#/, ""); out.hash = pattern ? v : canonical.hash(v); }
    return out;
  }
  // the dictionary a script gave, its members as text
  function initOf(v) {
    const out = {};
    for (const k of ["baseURL", ...PARTS]) { const x = v[k]; if (x !== undefined) out[k] = `${x}`.toWellFormed(); }
    return out;
  }

  // ---- A pattern in one string, taken apart ----
  function takeApart(input) {
    const chars = Array.from(input), tokens = tokenize(chars, true), out = {};
    let i = 0, step = 1, from = 0, depth = 0, brackets = 0, state = "init", isSpecial = false;
    const order = (s) => PARTS.indexOf(s);
    const is = (n, c) => { const t = tokens[Math.min(n, tokens.length - 1)]; return t.value === c && (t.type === "char" || t.type === "escaped" || t.type === "invalid"); };
    const text = () => chars.slice(tokens[from].at, tokens[i].at).join("");
    const isSearch = () => is(i, "?") || (tokens[i].value === "?" && !(i > 0 && ["name", "regexp", "close", "*"].includes(tokens[i - 1].type)));
    const back = (to) => { i = from; step = 0; if (to !== undefined) state = to; };
    const change = (to, skip) => {
      if (state !== "init" && state !== "authority" && state !== "done") out[state] = text();
      if (state !== "init" && to !== "done") {
        // what is left out between the two is empty
        const at = state === "authority" ? 0 : order(state), next = order(to);
        if (at < order("hostname") && next >= order("port") && out.hostname === undefined) out.hostname = "";
        if (at < order("pathname") && next >= order("search") && out.pathname === undefined) out.pathname = isSpecial ? "/" : "";
        if (at < order("search") && next === order("hash") && out.search === undefined) out.search = "";
      }
      state = to;
      i += skip;
      from = i;
      step = 0;
    };
    const afterHost = () => {
      if (is(i, "/")) change("pathname", 0); else if (isSearch()) change("search", 1); else if (is(i, "#")) change("hash", 1);
    };
    for (; i < tokens.length; i += step) {
      step = 1;
      const { type } = tokens[i];
      if (type === "end") {
        if (state === "init") {
          back();
          if (is(i, "#")) change("hash", 1); else if (isSearch()) change("search", 1); else change("pathname", 0);
          continue;
        }
        if (state === "authority") { back("hostname"); continue; }
        change("done", 0);
        break;
      }
      if (type === "open") { depth++; continue; }
      if (depth > 0) { if (type === "close") depth--; else continue; }
      switch (state) {
        case "init": if (is(i, ":")) back("protocol"); break;
        case "protocol":
          if (is(i, ":")) {
            isSpecial = matchesSpecial(compile(text(), canonical.protocol, PLAIN, false));
            if (is(i + 1, "/") && is(i + 2, "/")) change("authority", 3); else change(isSpecial ? "authority" : "pathname", 1);
          }
          break;
        case "authority": if (is(i, "@")) back("username"); else if (is(i, "/") || isSearch() || is(i, "#")) back("hostname"); break;
        case "username": if (is(i, ":")) change("password", 1); else if (is(i, "@")) change("hostname", 1); break;
        case "password": if (is(i, "@")) change("hostname", 1); break;
        case "hostname":
          if (is(i, "[")) brackets++; else if (is(i, "]")) brackets--; else if (is(i, ":") && brackets === 0) change("port", 1); else afterHost();
          break;
        case "port": afterHost(); break;
        case "pathname": if (isSearch()) change("search", 1); else if (is(i, "#")) change("hash", 1); break;
        case "search": if (is(i, "#")) change("hash", 1); break;
        default:
      }
    }
    if (out.hostname !== undefined && out.port === undefined) out.port = "";
    return out;
  }
  const matchesSpecial = (protocol) => Object.keys(PORTS).some((s) => protocol.exec(s) !== null);

  // ---- URLPattern ----
  // the parts of a URL to match; null: it is none. A relative one without a
  // base (`test("/a")`) is taken for the parts it has, as on Cloudflare; the
  // standard has it match nothing.
  function apart(input, base) {
    const text = input.replace(/^[\0- ]+/, "");
    const alone = base === undefined && !/^[a-z][a-z0-9+.-]*:/i.test(text);
    let u;
    try { u = new URL(input, alone ? "https://dummy.test/" : base); } catch (e) { return null; }
    const out = { protocol: u.protocol.slice(0, -1), username: u.username, password: u.password, hostname: u.hostname, port: u.port, pathname: u.pathname, search: u.search.slice(1), hash: u.hash.slice(1) };
    if (alone) {
      out.protocol = "";
      if (!/^[/\\]{2}/.test(text)) out.hostname = "";
      if (/^([?#]|$)/.test(text)) out.pathname = "";
    }
    return out;
  }
  const isObject = (v) => v !== null && (typeof v === "object" || typeof v === "function");
  class URLPattern {
    #c = {};
    constructor(input, baseURL, options) {
      if (options === undefined && (isObject(baseURL) || baseURL === null)) { options = baseURL; baseURL = undefined; }
      let init;
      if (input === undefined || input === null) input = {};
      if (isObject(input)) {
        if (baseURL !== undefined) throw bad("a base URL goes with a pattern that is a string");
        init = initOf(input);
      } else {
        init = takeApart(`${input}`.toWellFormed());
        if (baseURL !== undefined) init.baseURL = `${baseURL}`.toWellFormed();
        else if (init.protocol === undefined) throw bad("a pattern without a protocol needs a base URL");
      }
      const p = complete(init, true);
      for (const k of PARTS) if (p[k] === undefined) p[k] = "*";
      if (special(p.protocol) && p.port === PORTS[p.protocol]) p.port = "";
      const ignoreCase = !!(options && options.ignoreCase);
      const c = this.#c;
      c.protocol = compile(p.protocol, canonical.protocol, PLAIN, false);
      c.username = compile(p.username, canonical.username, PLAIN, false);
      c.password = compile(p.password, canonical.password, PLAIN, false);
      const web = matchesSpecial(c.protocol);
      c.hostname = compile(p.hostname, /^(\[|\{\[|\\\[)/.test(p.hostname) ? canonical.ipv6 : canonical.hostname, HOST, false);
      c.port = compile(p.port, (v) => canonical.port(v), PLAIN, false);
      c.pathname = web ? compile(p.pathname, canonical.pathname, PATH, ignoreCase) : compile(p.pathname, canonical.opaquePathname, PLAIN, ignoreCase);
      c.search = compile(p.search, canonical.search, PLAIN, ignoreCase);
      c.hash = compile(p.hash, canonical.hash, PLAIN, ignoreCase);
    }
    // [what was matched, for each component what its expression found]; null: no match
    #match(input, baseURL) {
      let url;
      const inputs = [input];
      if (isObject(input)) {
        if (baseURL !== undefined) throw new TypeError("A base URL goes with an input that is a string");
        const init = inputs[0] = initOf(input);
        try { url = complete(init, false); } catch (e) { return null; }
      } else {
        inputs[0] = `${input}`.toWellFormed();
        if (baseURL !== undefined) inputs.push(`${baseURL}`.toWellFormed());
        if ((url = apart(...inputs)) === null) return null;
      }
      const found = {};
      for (const k of PARTS) if ((found[k] = this.#c[k].exec(url[k])) === null) return null;
      return { inputs, url, found };
    }
    test(input = {}, baseURL = undefined) { return this.#match(input === null ? {} : input, baseURL) !== null; }
    exec(input = {}, baseURL = undefined) {
      const m = this.#match(input === null ? {} : input, baseURL);
      if (m === null) return null;
      const out = { inputs: m.inputs };
      for (const k of PARTS) {
        const groups = {};
        this.#c[k].names.forEach((name, i) => { groups[name] = m.found[k][i + 1]; });
        out[k] = { input: m.url[k], groups };
      }
      return out;
    }
    get protocol() { return this.#c.protocol.text; }
    get username() { return this.#c.username.text; }
    get password() { return this.#c.password.text; }
    get hostname() { return this.#c.hostname.text; }
    get port() { return this.#c.port.text; }
    get pathname() { return this.#c.pathname.text; }
    get search() { return this.#c.search.text; }
    get hash() { return this.#c.hash.text; }
    get hasRegExpGroups() { return PARTS.some((k) => this.#c[k].regexps); }
  }
  I.tag(URLPattern);
  I.expose({ URLPattern });
});
