// `Intl` and the `toLocale…String` methods, for the languages in intl.txt
// (scripts/intl-data.mjs). The engine has some of it on its own, but writes
// years with two digits, knows no currencies, percent or zone names, and has no
// `formatToParts`, `RelativeTimeFormat` or `DisplayNames`. Time zones, the
// Chinese calendar, plural rules, collation, lists and segments are the
// engine's. Evaluated the first time a script names `Intl` or writes something
// the way a language does.
(function (I) {
  "use strict";
  const JSON = I.JSON;
  const Native = I.nativeIntl;
  const { DateTimeFormat: NativeDTF, PluralRules, Locale } = Native;
  const hidden = (o, k, value) => Object.defineProperty(o, k, { value, writable: true, configurable: true, enumerable: false });
  const pad = (n, w) => String(n).padStart(w, "0");
  const DEFAULT = "en-US";
  const known = __intlLocales().split(" ");
  const data = new Map();
  // the data of `locale` of the kind d, n, r or w (dates, numbers, relative times, names)
  const dataOf = (locale, kind) => {
    const key = locale + kind;
    if (!data.has(key)) { const text = __intlData(locale, kind); data.set(key, text === null ? null : JSON.parse(text)); }
    return data.get(key);
  };
  // [the locale to say, the one whose data is used, its -u- keys]
  function resolve(locales) {
    const list = locales === undefined ? [] : typeof locales === "string" || locales instanceof Locale ? [locales] : Array.from(locales);
    for (const one of list) {
      if (typeof one !== "string" && !(one instanceof Locale)) throw new TypeError("Incorrect locale information provided");
      let l;
      try { l = one instanceof Locale ? one : new Locale(one); } catch (e) { throw new RangeError("Incorrect locale information provided"); }
      const keys = { ca: l.calendar, nu: l.numberingSystem, hc: l.hourCycle };
      const base = l.baseName;
      if (known.includes(base)) return { say: base, use: base, keys };
      let region = l.region;
      if (l.language === "zh") region = l.script === "Hant" ? (region === "HK" || region === "MO" ? "HK" : "TW") : l.script === "Hans" ? "CN" : region === "MO" ? "HK" : region === "SG" ? "CN" : region;
      if (l.language === "no") { const no = "nb-NO"; return { say: base, use: no, keys }; }
      if (region && known.includes(l.language + "-" + region)) return { say: base, use: l.language + "-" + region, keys };
      const other = known.find((k) => k.startsWith(l.language + "-"));
      if (other) return { say: base, use: l.language === "en" && region && !["US", "PH", "LR", "GU"].includes(region) ? "en-GB" : other, keys };
    }
    return { say: DEFAULT, use: DEFAULT, keys: {} };
  }
  const supportedLocalesOf = (locales) => {
    const list = locales === undefined ? [] : typeof locales === "string" ? [locales] : Array.from(locales);
    return Native.getCanonicalLocales(list).filter((l) => known.some((k) => k.split("-")[0] === l.split("-")[0]));
  };
  const pick = (options, name, allowed, fallback) => {
    const v = options[name];
    if (v === undefined) return fallback;
    const s = String(v);
    if (allowed && !allowed.includes(s)) throw new RangeError("Value " + s + " out of range for Intl options property " + name);
    return s;
  };
  const joined = (parts) => parts.map((p) => p.value).join("");

  // ---- Time zones ----
  const ZONE_NAMES = {
    "America/New_York": ["EST", "EDT", "Eastern"], "America/Detroit": ["EST", "EDT", "Eastern"], "America/Toronto": ["EST", "EDT", "Eastern"], "America/Chicago": ["CST", "CDT", "Central"], "America/Winnipeg": ["CST", "CDT", "Central"],
    "America/Denver": ["MST", "MDT", "Mountain"], "America/Phoenix": ["MST", "MST", "Mountain"], "America/Edmonton": ["MST", "MDT", "Mountain"], "America/Los_Angeles": ["PST", "PDT", "Pacific"], "America/Vancouver": ["PST", "PDT", "Pacific"],
    "America/Anchorage": ["AKST", "AKDT", "Alaska"], "Pacific/Honolulu": ["HST", "HST", "Hawaii-Aleutian"],
  };
  const LONG_ZONES = {
    "Asia/Shanghai": ["China Standard Time", "中国标准时间"], "Asia/Hong_Kong": ["Hong Kong Standard Time", "香港标准时间"], "Asia/Taipei": ["Taipei Standard Time", "台北标准时间"], "Asia/Tokyo": ["Japan Standard Time", "日本标准时间"],
    "Asia/Seoul": ["Korean Standard Time", "韩国标准时间"], "Asia/Singapore": ["Singapore Standard Time", "新加坡标准时间"], "Asia/Kolkata": ["India Standard Time", "印度标准时间"], UTC: ["Coordinated Universal Time", "协调世界时"],
  };
  const zones = new Map();
  // a zone by its name as the tz database spells it; throws for none
  function zoneOf(name) {
    const s = String(name);
    const fixed = /^([+-])(\d{2}):?(\d{2})?$/.exec(s);
    if (fixed && +fixed[2] < 24 && +(fixed[3] || 0) < 60) {
      const minutes = (fixed[1] === "-" ? -1 : 1) * (+fixed[2] * 60 + +(fixed[3] || 0));
      return { name: fixed[1] + fixed[2] + ":" + (fixed[3] || "00"), fixed: minutes };
    }
    if (/^(etc\/)?(utc|gmt|uct|zulu)$|^gmt0$|^etc\/greenwich$|^greenwich$/i.test(s)) return { name: "UTC", fixed: 0 };
    const key = s.toLowerCase();
    if (!zones.has(key)) {
      let f;
      try { f = new NativeDTF("en-US-u-hc-h23", { timeZone: s, month: "numeric", day: "numeric", hour: "numeric", minute: "numeric", second: "numeric" }); } catch (e) { throw new RangeError("Invalid time zone specified: " + s); }
      const small = { of: 1, es: 1, au: 1 };
      const spelt = /^[A-Z]{3,4}\d?([A-Z]{3})?$/i.test(s) ? s.toUpperCase() : s.split("/").map((p) => p.split(/([_-])/).map((w) => (small[w.toLowerCase()] ? w.toLowerCase() : w.charAt(0).toUpperCase() + w.slice(1).toLowerCase())).join("")).join("/");
      zones.set(key, { name: { "Asia/Calcutta": "Asia/Kolkata", "Asia/Saigon": "Asia/Ho_Chi_Minh", PRC: "Asia/Shanghai" }[spelt] || spelt, f, at: new Map() });
    }
    return zones.get(key);
  }
  // minutes east of Greenwich at a moment
  function offsetAt(zone, t) {
    if (zone.fixed !== undefined) return zone.fixed;
    const hour = Math.floor(t / 900000);
    let m = zone.at.get(hour);
    if (m === undefined) {
      const n = zone.f.format(new Date(hour * 900000)).match(/\d+/g).map(Number);
      const d = new Date(hour * 900000);
      let there = Date.UTC(d.getUTCFullYear(), n[0] - 1, n[1], n[2] % 24, n[3], n[4]);
      const year = 366 * 864e5 / 2;
      if (there - d.getTime() > year) there = Date.UTC(d.getUTCFullYear() - 1, n[0] - 1, n[1], n[2] % 24, n[3], n[4]);
      else if (d.getTime() - there > year) there = Date.UTC(d.getUTCFullYear() + 1, n[0] - 1, n[1], n[2] % 24, n[3], n[4]);
      m = Math.round((there - d.getTime()) / 60000);
      if (zone.at.size > 2000) zone.at.clear();
      zone.at.set(hour, m);
    }
    return m;
  }
  const gmt = (m, long) => {
    if (m === 0) return "GMT";
    const a = Math.abs(m), h = Math.floor(a / 60), rest = a % 60;
    return "GMT" + (m < 0 ? "-" : "+") + (long ? pad(h, 2) + ":" + pad(rest, 2) : h + (rest ? ":" + pad(rest, 2) : ""));
  };
  function zoneName(zone, style, t, locale) {
    const m = offsetAt(zone, t);
    if (style === "longOffset") return gmt(m, true);
    if (style === "shortOffset") return gmt(m, false);
    const own = ZONE_NAMES[zone.name];
    const summer = own && m !== Math.min(offsetAt(zone, Date.UTC(new Date(t).getUTCFullYear(), 0, 1)), offsetAt(zone, Date.UTC(new Date(t).getUTCFullYear(), 6, 1)));
    if (style === "long" || style === "longGeneric") {
      if (LONG_ZONES[zone.name] && /^(en|zh)/.test(locale)) return LONG_ZONES[zone.name][locale.startsWith("zh") ? 1 : 0];
      if (own && locale.startsWith("en")) return own[2] + (style === "longGeneric" ? "" : summer ? " Daylight" : " Standard") + " Time";
      return gmt(m, true);
    }
    if (zone.name === "UTC") return "UTC";
    if (own && locale === "en-US") return style === "shortGeneric" ? own[0][0] + "T" : own[summer ? 1 : 0];
    return gmt(m, false);
  }

  // ---- The Chinese calendar ----
  const NUMERALS = "〇一二三四五六七八九十";
  const lunarDay = (s) => {
    s = s.replace(/^初/, "");
    if (/^\d+$/.test(s)) return +s;
    s = s.replace("廿", "二十").replace("卅", "三十");
    const at = s.indexOf("十");
    if (at < 0) return NUMERALS.indexOf(s);
    return (at === 0 ? 1 : NUMERALS.indexOf(s[0])) * 10 + (at + 1 < s.length ? NUMERALS.indexOf(s[at + 1]) : 0);
  };
  const LUNAR_MONTHS = ["正月", "二月", "三月", "四月", "五月", "六月", "七月", "八月", "九月", "十月", "十一月", "腊月"];
  let lunarFormat = null;
  // y/m/d of a day by the Chinese calendar
  function lunar(y, m, d) {
    if (lunarFormat === null) lunarFormat = new NativeDTF("zh-CN-u-ca-chinese", { month: "long", day: "numeric", timeZone: "UTC" });
    const text = lunarFormat.format(new Date(Date.UTC(y, m - 1, d, 12)));
    const at = text.indexOf("月");
    let name = text.slice(0, at);
    const leap = name.startsWith("闰");
    if (leap) name = name.slice(1);
    const month = { 正: 1, 一: 1, 十一: 11, 冬: 11, 十二: 12, 腊: 12 }[name] || NUMERALS.indexOf(name);
    const day = lunarDay(text.slice(at + 1).replace(/日$/, ""));
    // (the year begins with its first month, some day in January or February)
    const year = m <= 2 && month >= 11 ? y - 1 : y;
    return { year, month, day, leap, cycle: "甲乙丙丁戊己庚辛壬癸"[(year + 5996) % 10] + "子丑寅卯辰巳午未申酉戌亥"[(year + 5996) % 12] };
  }

  // ---- DateTimeFormat ----
  const DATE_FIELDS = ["weekday", "year", "month", "day"];
  const TIME_FIELDS = ["dayPeriod", "hour", "minute", "second", "fractionalSecondDigits"];
  const WORDS = ["narrow", "short", "long"], DIGITS = ["numeric", "2-digit"];
  const FIELD = /\{(\w+)\}/g;
  class DateTimeFormat {
    #r; #d; #zone; #pattern; #native = null; #bound = null;
    constructor(locales, options, defaults) {
      if (new.target === undefined) return new DateTimeFormat(locales, options);
      const o = options === undefined || options === null ? {} : Object(options);
      const l = resolve(locales);
      const d = dataOf(l.use, "d");
      const calendar = (o.calendar !== undefined ? String(o.calendar) : l.keys.ca) || "gregory";
      const r = { locale: l.say + (l.keys.ca && o.calendar === undefined && l.keys.ca !== "gregory" ? "-u-ca-" + l.keys.ca : ""), calendar, numberingSystem: "latn" };
      this.#zone = zoneOf(o.timeZone === undefined ? "UTC" : o.timeZone);
      r.timeZone = this.#zone.name;
      const f = {};
      f.weekday = pick(o, "weekday", WORDS);
      f.era = pick(o, "era", WORDS);
      f.year = pick(o, "year", DIGITS);
      f.month = pick(o, "month", [...DIGITS, ...WORDS]);
      f.day = pick(o, "day", DIGITS);
      f.dayPeriod = pick(o, "dayPeriod", WORDS);
      f.hour = pick(o, "hour", DIGITS);
      f.minute = pick(o, "minute", DIGITS);
      f.second = pick(o, "second", DIGITS);
      if (o.fractionalSecondDigits !== undefined) {
        f.fractionalSecondDigits = Math.trunc(Number(o.fractionalSecondDigits));
        if (!(f.fractionalSecondDigits >= 1 && f.fractionalSecondDigits <= 3)) throw new RangeError("fractionalSecondDigits value is out of range.");
      }
      f.timeZoneName = pick(o, "timeZoneName", ["short", "long", "shortOffset", "longOffset", "shortGeneric", "longGeneric"]);
      const dateStyle = pick(o, "dateStyle", ["full", "long", "medium", "short"]);
      const timeStyle = pick(o, "timeStyle", ["full", "long", "medium", "short"]);
      const has = (list) => list.some((k) => f[k] !== undefined);
      if (dateStyle || timeStyle) {
        for (const k of Object.keys(f)) if (f[k] !== undefined) throw new TypeError("Can't set option " + k + " when " + (dateStyle ? "dateStyle" : "timeStyle") + " is used");
        if (defaults === "date" && timeStyle) throw new TypeError("Invalid option : timeStyle");
        if (defaults === "time" && dateStyle) throw new TypeError("Invalid option : dateStyle");
        r.dateStyle = dateStyle;
        r.timeStyle = timeStyle;
      } else {
        const wants = defaults === "date" ? !has(DATE_FIELDS) : defaults === "time" ? !has(TIME_FIELDS) : !has(DATE_FIELDS) && !has(TIME_FIELDS);
        if (wants && defaults !== "time") f.year = f.month = f.day = "numeric";
        if (wants && (defaults === "time" || defaults === "any")) f.hour = f.minute = f.second = "numeric";
      }
      if (f.hour !== undefined || timeStyle) {
        let cycle = pick(o, "hourCycle", ["h11", "h12", "h23", "h24"], ["h11", "h12", "h23", "h24"].includes(l.keys.hc) ? l.keys.hc : d.cycle);
        if (o.hour12 !== undefined) cycle = o.hour12 ? (l.use === "ja-JP" ? "h11" : "h12") : "h23";
        r.hourCycle = cycle;
        r.hour12 = cycle === "h12" || cycle === "h11";
      }
      for (const k of ["weekday", "era", "year", "month", "day", "dayPeriod", "hour", "minute", "second", "fractionalSecondDigits", "timeZoneName"]) if (f[k] !== undefined) r[k] = f[k];
      this.#r = r;
      this.#d = d;
      if (!["gregory", "iso8601", "chinese", "dangi"].includes(calendar)) this.#native = new NativeDTF(l.say + "-u-ca-" + calendar, o);
      this.#pattern = this.#make(f, dateStyle, timeStyle);
    }
    // the pattern of the whole, like those in intl.txt
    #make(f, dateStyle, timeStyle) {
      const d = this.#d;
      const chinese = this.#r.calendar === "chinese" || this.#r.calendar === "dangi";
      let date = "", time = "", glue = d.glue;
      let zone = f.timeZoneName;
      const clock = this.#r.hour12 ? "12" : "24";
      if (dateStyle) {
        date = chinese ? { full: "{ly}{yn}年{lm}{ld}{EEEE}", long: "{ly}{yn}年{lm}{ld}", medium: "{ly}年{lm}{dn}", short: "{ly}/{ln}/{dn}" }[dateStyle] : d.styles[dateStyle];
        glue = d.styled[dateStyle];
      } else {
        const w = f.weekday === undefined ? "" : f.weekday === "long" ? "W" : "w";
        const m = f.month === undefined ? "" : { numeric: "n", "2-digit": "n", narrow: "s", short: "s", long: "l" }[f.month];
        const key = w + (f.year === undefined ? "" : "y") + m + (f.day === undefined ? "" : "d");
        if (key !== "") {
          if (chinese) date = this.#lunarPattern(f);
          else {
            date = d.p[key];
            if (date === undefined) date = [w && (w === "W" ? "{EEEE}" : "{E}"), f.day && "{d}", f.year && "{y}"].filter(Boolean).join(" ");
            if (f.month === "2-digit") date = date.replace("{M}", "{MM}");
            if (f.day === "2-digit") date = date.replace("{d}", "{dd}");
            if (f.year === "2-digit") date = date.replace("{y}", "{yy}");
            if (f.month === "narrow") date = date.replace(/\{MMMM?\}/, "{MMMMM}");
            if (f.weekday === "narrow") date = date.replace("{E}", "{EEEEE}");
            if (key === "l" || key === "yl" || key === "s" || key === "ys") date = date.replace("{MMMM}", f.day === undefined && f.year === undefined ? "{LLLL}" : "{MMMM}").replace("{MMM}", f.day === undefined && f.year === undefined ? "{LLL}" : "{MMM}");
            if (f.era !== undefined) date += " {G}";
          }
        }
      }
      if (timeStyle) {
        time = d.t[clock + (timeStyle === "short" ? "hm" : "hms")];
        if (timeStyle === "full") zone = "long"; else if (timeStyle === "long") zone = "short";
      } else {
        const key = (f.hour ? "h" : "") + (f.minute ? "m" : "") + (f.second ? "s" : "");
        if (key !== "") {
          time = d.t[clock + key] || d.t[clock + "hms"];
          if (f.hour === "2-digit") time = time.replace("{h}", "{hh}");
          if (f.minute === "2-digit") time = time.replace("{m}", "{mm}");
          if (f.second === "2-digit" && key !== "s") time = time.replace("{s}", "{ss}");
        }
        if (f.fractionalSecondDigits !== undefined) time = time === "" ? "{f}" : time.replace(/(\{ss?\})/, "$1.{f}");
      }
      if (zone !== undefined) {
        this.#r.timeZoneName = this.#r.timeZoneName || (timeStyle ? undefined : zone);
        const [sep, after] = d.zone;
        if (time === "" ) { date = date + (after ? ", " : " ") + "{z}"; } else time = after ? time + sep + "{z}" : "{z}" + (sep || (zone.startsWith("long") ? "" : " ")) + time;

      }
      return { text: date !== "" && time !== "" ? date + glue + time : date + time, zone };
    }
    #lunarPattern(f) {
      const year = f.year ? (f.month === "numeric" || f.month === "2-digit" || (f.day && !f.month) ? "{ly}年" : "{ly}{yn}年") : "";
      let month = "";
      if (f.month) month = !f.year && (f.month === "numeric" || f.month === "2-digit") ? "{ln}" : "{lm}";
      let day = f.day ? "{dn}" : "";
      if (f.day && !f.year) day = month === "{ln}" ? "-{dn}" : "{dn}日";
      return year + month + day + (f.weekday ? (f.weekday === "long" ? "{EEEE}" : "{E}") : "");
    }
    static #time(v) {
      if (v === undefined) return Date.now();
      const t = typeof v === "object" && v !== null && typeof v.epochMilliseconds === "number" ? v.epochMilliseconds : Number(v);
      if (!(Math.abs(t) <= 8.64e15)) throw new RangeError("Invalid time value");
      return Math.trunc(t);
    }
    #parts(t) {
      const d = this.#d, zone = this.#zone;
      const at = new Date(t + offsetAt(zone, t) * 60000);
      const y = at.getUTCFullYear(), month = at.getUTCMonth(), day = at.getUTCDate(), hour = at.getUTCHours();
      const cycle = this.#r.hourCycle;
      const h = cycle === "h12" ? hour % 12 || 12 : cycle === "h11" ? hour % 12 : cycle === "h24" ? hour || 24 : hour;
      let moon = null;
      const m = () => (moon = moon || lunar(y, month + 1, day));
      const of = {
        y: () => ["year", String(y > 0 ? y : 1 - y)], yy: () => ["year", pad(Math.abs(y) % 100, 2)],
        M: () => ["month", String(month + 1)], MM: () => ["month", pad(month + 1, 2)], MMM: () => ["month", d.Ms[month]], MMMM: () => ["month", d.M[month]], MMMMM: () => ["month", d.Mn[month]],
        LLL: () => ["month", d.Ls[month]], LLLL: () => ["month", d.L[month]],
        d: () => ["day", String(day)], dd: () => ["day", pad(day, 2)],
        E: () => ["weekday", d.Es[at.getUTCDay()]], EEEE: () => ["weekday", d.E[at.getUTCDay()]], EEEEE: () => ["weekday", d.En[at.getUTCDay()]],
        h: () => ["hour", String(h)], hh: () => ["hour", pad(h, 2)], m: () => ["minute", String(at.getUTCMinutes())], mm: () => ["minute", pad(at.getUTCMinutes(), 2)],
        s: () => ["second", String(at.getUTCSeconds())], ss: () => ["second", pad(at.getUTCSeconds(), 2)], f: () => ["fractionalSecond", pad(at.getUTCMilliseconds(), 3).slice(0, this.#r.fractionalSecondDigits)],
        a: () => ["dayPeriod", d.ap[hour < 12 ? 0 : 1]], G: () => ["era", y > 0 ? "AD" : "BC"], z: () => ["timeZoneName", zoneName(zone, this.#pattern.zone, t, this.#r.locale)],
        ly: () => ["relatedYear", String(m().year)], yn: () => ["yearName", m().cycle], lm: () => ["month", (m().leap ? "闰" : "") + LUNAR_MONTHS[m().month - 1]], ln: () => ["month", (m().leap ? "闰" : "") + m().month],
        dn: () => ["day", String(m().day)], ld: () => ["day", m().day <= 10 ? "初" + NUMERALS[m().day] : m().day === 20 ? "二十" : m().day === 30 ? "三十" : (m().day < 20 ? "十" : "廿") + NUMERALS[m().day % 10]],
      };
      const out = [];
      let last = 0;
      const text = this.#pattern.text.replace(/\u202f/g, " "); // (as V8 says them)
      const literal = (s) => { if (s !== "") { if (out.length && out[out.length - 1].type === "literal") out[out.length - 1].value += s; else out.push({ type: "literal", value: s }); } };
      for (const x of text.matchAll(FIELD)) {
        literal(text.slice(last, x.index));
        const [type, value] = of[x[1]]();
        out.push({ type, value });
        last = x.index + x[0].length;
      }
      literal(text.slice(last));
      return out;
    }
    get format() {
      if (this.#bound === null) this.#bound = (date) => { const t = DateTimeFormat.#time(date); return this.#native ? this.#native.format(new Date(t)) : joined(this.#parts(t)); };
      return this.#bound;
    }
    formatToParts(date) { const t = DateTimeFormat.#time(date); return this.#native ? [{ type: "literal", value: this.#native.format(new Date(t)) }] : this.#parts(t); }
    formatRangeToParts(from, to) {
      if (from === undefined || to === undefined) throw new TypeError("startDate or endDate cannot be undefined");
      const a = this.formatToParts(from), b = this.formatToParts(to);
      if (joined(a) === joined(b)) return a.map((p) => ({ ...p, source: "shared" }));
      return [...a.map((p) => ({ ...p, source: "startRange" })), { type: "literal", value: /^(zh|ja|ko)/.test(this.#r.locale) ? (this.#r.locale.startsWith("ko") ? " ~ " : this.#r.locale.startsWith("ja") ? "～" : " – ") : " – ", source: "shared" }, ...b.map((p) => ({ ...p, source: "endRange" }))];
    }
    formatRange(from, to) { return joined(this.formatRangeToParts(from, to)); }
    resolvedOptions() { const r = {}; for (const k of Object.keys(this.#r)) if (this.#r[k] !== undefined) r[k] = this.#r[k]; return r; }
    static supportedLocalesOf(locales) { return supportedLocalesOf(locales); }
  }

  // ---- NumberFormat ----
  const DIGITS_OF = { JPY: 0, KRW: 0, VND: 0, CLP: 0, ISK: 0, PYG: 0, UGX: 0, XAF: 0, XOF: 0, RWF: 0, BIF: 0, DJF: 0, GNF: 0, KMF: 0, VUV: 0, XPF: 0, BHD: 3, KWD: 3, OMR: 3, JOD: 3, TND: 3, IQD: 0, LYD: 3 };
  // a number as [negative, digits, exponent]: 0.<digits> × 10^exponent
  function decimal(v) {
    let s = typeof v === "bigint" ? v.toString() : typeof v === "string" ? v : String(v);
    const neg = s.startsWith("-") || Object.is(v, -0);
    s = s.replace(/^[+-]/, "");
    let e = 0;
    const at = s.search(/e/i);
    if (at >= 0) { e = +s.slice(at + 1); s = s.slice(0, at); }
    const dot = s.indexOf(".");
    let digits = dot < 0 ? s : s.slice(0, dot) + s.slice(dot + 1);
    e += dot < 0 ? s.length : dot;
    const lead = /^0*/.exec(digits)[0].length;
    digits = digits.slice(lead).replace(/0+$/, "");
    return digits === "" ? { neg, digits: "", e: 0 } : { neg, digits, e: e - lead };
  }
  // keep `n` of the digits
  function round(x, n, mode) {
    if (n >= x.digits.length) return x;
    const rest = n < 0 ? "0" + x.digits : x.digits.slice(n);
    let up;
    const half = rest[0] === "5" ? (/^50*$/.test(rest) ? 0 : 1) : rest[0] > "5" ? 1 : -1;
    const some = /[1-9]/.test(rest);
    const odd = n > 0 && (x.digits.charCodeAt(n - 1) & 1) === 1;
    switch (mode) {
      case "ceil": up = some && !x.neg; break;
      case "floor": up = some && x.neg; break;
      case "expand": up = some; break;
      case "trunc": up = false; break;
      case "halfCeil": up = half > 0 || (half === 0 && !x.neg); break;
      case "halfFloor": up = half > 0 || (half === 0 && x.neg); break;
      case "halfTrunc": up = half > 0; break;
      case "halfEven": up = half > 0 || (half === 0 && odd); break;
      default: up = half >= 0;
    }
    const kept = n <= 0 ? "" : x.digits.slice(0, n);
    if (!up) return { neg: x.neg, digits: kept.replace(/0+$/, ""), e: kept.replace(/0+$/, "") === "" ? 0 : x.e };
    if (n <= 0) return { neg: x.neg, digits: "1", e: x.e - n + 1 };
    const more = (BigInt(kept) + 1n).toString();
    return { neg: x.neg, digits: more.replace(/0+$/, ""), e: x.e + (more.length - kept.length) };
  }
  class NumberFormat {
    #r; #d; #bound = null; #rules = null; #use;
    constructor(locales, options) {
      if (new.target === undefined) return new NumberFormat(locales, options);
      const o = options === undefined || options === null ? {} : Object(options);
      const l = resolve(locales);
      this.#d = dataOf(l.use, "n");
      this.#use = l.use;
      const r = { locale: l.say, numberingSystem: "latn" };
      r.style = pick(o, "style", ["decimal", "percent", "currency", "unit"], "decimal");
      const currency = o.currency === undefined ? undefined : String(o.currency);
      if (currency !== undefined && !/^[A-Za-z]{3}$/.test(currency)) throw new RangeError("Invalid currency code : " + currency);
      const unit = o.unit === undefined ? undefined : String(o.unit);
      const unitDisplay = pick(o, "unitDisplay", ["short", "narrow", "long"], "short");
      const currencyDisplay = pick(o, "currencyDisplay", ["code", "symbol", "narrowSymbol", "name"], "symbol");
      const currencySign = pick(o, "currencySign", ["standard", "accounting"], "standard");
      if (r.style === "currency") {
        if (currency === undefined) throw new TypeError("Currency code is required with currency style.");
        Object.assign(r, { currency: currency.toUpperCase(), currencyDisplay, currencySign });
      }
      if (unit !== undefined && !unit.split("-per-").every((u) => this.#d.u[u] !== undefined || /^(acre|bit|byte|celsius|day|degree|fluid-ounce|gallon|hectare|inch|microsecond|nanosecond|petabyte|stone|terabit|yard|mile-scandinavian)$/.test(u))) throw new RangeError("Invalid unit argument for Intl.NumberFormat() '" + unit + "'");
      if (r.style === "unit") {
        if (unit === undefined) throw new TypeError("Unit is required with unit style.");
        Object.assign(r, { unit, unitDisplay });
      }
      r.notation = pick(o, "notation", ["standard", "scientific", "engineering", "compact"], "standard");
      if (r.notation === "compact") r.compactDisplay = pick(o, "compactDisplay", ["short", "long"], "short");
      const number = (name, min, max, fallback) => {
        if (o[name] === undefined) return fallback;
        const n = Number(o[name]);
        if (!(n >= min && n <= max)) throw new RangeError(name + " value is out of range.");
        return Math.floor(n);
      };
      r.minimumIntegerDigits = number("minimumIntegerDigits", 1, 21, 1);
      const own = r.style === "currency" && r.notation === "standard" ? (DIGITS_OF[r.currency] === undefined ? 2 : DIGITS_OF[r.currency]) : null;
      const significant = o.minimumSignificantDigits !== undefined || o.maximumSignificantDigits !== undefined;
      const fraction = o.minimumFractionDigits !== undefined || o.maximumFractionDigits !== undefined;
      if (significant) {
        r.minimumSignificantDigits = number("minimumSignificantDigits", 1, 21, 1);
        r.maximumSignificantDigits = number("maximumSignificantDigits", r.minimumSignificantDigits, 21, 21);
      } else {
        const low = own === null ? 0 : own, high = own === null ? (r.style === "percent" || r.notation === "compact" ? 0 : 3) : own;
        let min = number("minimumFractionDigits", 0, 100, undefined), max = number("maximumFractionDigits", 0, 100, undefined);
        if (min === undefined) min = max === undefined ? low : Math.min(low, max);
        if (max === undefined) max = Math.max(high, min);
        if (min > max) throw new RangeError("maximumFractionDigits value is out of range.");
        r.minimumFractionDigits = min;
        r.maximumFractionDigits = max;
      }
      const grouping = o.useGrouping === undefined ? (r.notation === "compact" ? "min2" : "auto") : o.useGrouping === true || o.useGrouping === "true" ? "always" : o.useGrouping === false || o.useGrouping === "false" ? false : String(o.useGrouping);
      r.useGrouping = grouping;
      r.signDisplay = pick(o, "signDisplay", ["auto", "never", "always", "exceptZero", "negative"], "auto");
      r.roundingIncrement = 1;
      r.roundingMode = pick(o, "roundingMode", ["ceil", "floor", "expand", "trunc", "halfCeil", "halfFloor", "halfExpand", "halfTrunc", "halfEven"], "halfExpand");
      r.roundingPriority = r.notation === "compact" && !significant && !fraction ? "morePrecision" : "auto";
      r.trailingZeroDisplay = pick(o, "trailingZeroDisplay", ["auto", "stripIfInteger"], "auto");
      this.#r = r;
    }
    // x rounded as the options say
    #rounded(x) {
      const r = this.#r;
      if (r.roundingPriority === "morePrecision") { const two = round(x, 2, r.roundingMode), whole = round(x, x.e, r.roundingMode); return x.e >= 2 ? whole : two; }
      if (r.maximumSignificantDigits !== undefined) return round(x, r.maximumSignificantDigits, r.roundingMode);
      return round(x, x.e + r.maximumFractionDigits, r.roundingMode);
    }
    // the digits of x as integer / group / decimal / fraction parts
    #digits(x) {
      const r = this.#r, d = this.#d;
      let int = x.digits === "" || x.e <= 0 ? "0" : x.digits.slice(0, x.e).padEnd(x.e, "0");
      let frac = x.digits === "" ? "" : x.e <= 0 ? "0".repeat(-x.e) + x.digits : x.digits.slice(x.e);
      if (r.minimumSignificantDigits !== undefined) {
        const have = (int === "0" ? 0 : int.length) + (int === "0" ? frac.replace(/^0+/, "").length : frac.length);
        const lack = r.minimumSignificantDigits - (x.digits === "" ? 1 : have);
        if (lack > 0) frac += "0".repeat(lack);
      } else if (r.roundingPriority !== "morePrecision") frac = frac.padEnd(r.minimumFractionDigits, "0");
      if (r.trailingZeroDisplay === "stripIfInteger" && /^0*$/.test(frac)) frac = "";
      int = int.padStart(r.minimumIntegerDigits, "0");
      const out = [];
      const [first, next] = d.g;
      const least = r.useGrouping === "always" ? 1 : r.useGrouping === "min2" ? 2 : d.min;
      if (r.useGrouping !== false && d.grp !== "" && int.length >= first + least) {
        const groups = [int.slice(-first)];
        for (let rest = int.slice(0, -first); rest !== ""; rest = rest.slice(0, -next)) groups.unshift(rest.slice(-next));
        groups.forEach((g, i) => { if (i) out.push({ type: "group", value: d.grp }); out.push({ type: "integer", value: g }); });
      } else out.push({ type: "integer", value: int });
      if (frac !== "") out.push({ type: "decimal", value: d.dec }, { type: "fraction", value: frac });
      return out;
    }
    #parts(v) {
      const r = this.#r, d = this.#d;
      if (typeof v === "string") { const s = v.trim(); v = /^[+-]?(\d+\.?\d*|\.\d+)(e[+-]?\d+)?$/i.test(s) ? s : Number(s); } else if (typeof v !== "bigint") v = Number(v);
      let core, x = { neg: Object.is(v, -0) || v < 0, digits: "", e: 0 }, tail = null;
      if (typeof v === "number" && v !== v) { core = [{ type: "nan", value: "NaN" }]; x.neg = false; x.nan = true; }
      else if (v === Infinity || v === -Infinity) { core = [{ type: "infinity", value: "∞" }]; x.digits = "1"; }
      else {
        x = decimal(v);
        if (r.style === "percent" && x.digits !== "") x = { ...x, e: x.e + 2 };
        if (r.notation === "compact") {
          const table = r.compactDisplay === "long" ? d.K : d.k;
          let shift = 0, y = this.#rounded(x), pattern = "{0}";
          for (let i = 0; i < 2; i++) {
            const size = y.digits === "" ? 1 : y.e + shift;
            const at = Math.min(size - 1, 14) - 3;
            if (at < 0) { shift = 0; pattern = "{0}"; } else { const [keep, p] = table[at]; shift = p === "{0}" ? 0 : Math.min(size - 1, 14) + 1 - keep; pattern = p; }
            y = this.#rounded({ ...x, e: x.e - shift });
          }
          x = y;
          core = this.#digits(x);
          const at = pattern.indexOf("{0}");
          const word = (s, side) => { if (s === "") return []; const m = /^(\s*)(.*?)(\s*)$/s.exec(s); return [m[1] && { type: "literal", value: m[1] }, m[2] && { type: "compact", value: m[2] }, m[3] && { type: "literal", value: m[3] }].filter(Boolean); };
          core = [...word(pattern.slice(0, at)), ...core, ...word(pattern.slice(at + 3))];
        } else if (r.notation === "scientific" || r.notation === "engineering") {
          let e = x.digits === "" ? 0 : x.e - 1;
          if (r.notation === "engineering") e = Math.floor(e / 3) * 3;
          x = this.#rounded({ ...x, e: x.e - e });
          core = [...this.#digits(x), { type: "exponentSeparator", value: "E" }, ...(e < 0 ? [{ type: "exponentMinusSign", value: "-" }] : []), { type: "exponentInteger", value: String(Math.abs(e)) }];
        } else {
          x = this.#rounded(x);
          core = this.#digits(x);
        }
      }
      const zero = x.digits === "" && !x.nan;
      let sign = "";
      switch (r.signDisplay) {
        case "auto": if (x.neg) sign = "-"; break;
        case "always": sign = x.neg ? "-" : "+"; break;
        case "exceptZero": if (!zero && !x.nan) sign = x.neg ? "-" : "+"; break;
        case "negative": if (x.neg && !zero) sign = "-"; break;
      }
      const signPart = sign === "" ? [] : [sign === "-" ? { type: "minusSign", value: d.neg } : { type: "plusSign", value: "+" }];
      const fill = (pattern, name, value) => {
        // the pattern around the number: what is not space is `name`
        const out = [];
        const at = pattern.indexOf("{0}");
        for (const [i, s] of [pattern.slice(0, at), null, pattern.slice(at + 3)].entries()) {
          if (s === null) { out.push(...core); continue; }
          const text = value === undefined ? s : s;
          for (const m of text.matchAll(/-|\{c\}|[\s\u00a0\u202f]+|[^\s\u00a0\u202f{}-]+/g)) {
            if (m[0] === "-") out.push(...signPart);
            else if (m[0] === "{c}") out.push({ type: name, value });
            else if (/^[\s\u00a0\u202f]/.test(m[0])) out.push({ type: "literal", value: m[0] });
            else out.push({ type: name, value: m[0] });
          }
        }
        return out;
      };
      if (r.style === "percent") return [...signPart, ...fill(d.pct, "percentSign")];
      if (r.style === "currency") {
        if (r.currencyDisplay === "name") {
          const names = dataOf(this.#use, "w") || dataOf(DEFAULT, "w");
          return [...signPart, ...core, { type: "literal", value: " " }, { type: "currency", value: names.currency[r.currency] || r.currency }];
        }
        const table = r.currencyDisplay === "narrowSymbol" ? d.nar : d.sym;
        const symbol = r.currencyDisplay === "code" ? r.currency : table[r.currency] || r.currency;
        const worded = /[A-Za-z]$/.test(symbol) && d.cur.startsWith("{c}{0}");
        let pattern = r.currencyDisplay === "code" || worded ? d.curCode : d.cur;
        if (sign !== "") {
          if (r.currencySign === "accounting" && sign === "-" && /^(en|zh|ja|ko)/.test(r.locale)) return [{ type: "literal", value: "(" }, ...fill(pattern, "currency", symbol), { type: "literal", value: ")" }];
          pattern = pattern === d.cur ? d.curNeg : "-" + pattern;
        }
        return fill(pattern, "currency", symbol);
      }
      if (r.style === "unit") {
        const table = r.unitDisplay === "long" ? d.U : d.u;
        let forms = table[r.unit];
        if (forms === undefined && r.unit.includes("-per-")) {
          const [a, b] = r.unit.split("-per-");
          const one = [].concat(table[a] || "{0} " + a), per = [].concat(table[b] || "{0} " + b)[0].replace("{0}", "").trim();
          forms = one.map((x) => x + "/" + per);
        }
        if (forms === undefined) forms = "{0} " + r.unit;
        if (Array.isArray(forms)) {
          if (this.#rules === null) this.#rules = new PluralRules(this.#use);
          forms = forms[this.#rules.select(typeof v === "bigint" ? Number(v) : Number(v)) === "one" ? 0 : 1];
        }
        return [...signPart, ...fill(forms, "unit")];
      }
      return [...signPart, ...core];
    }
    get format() {
      if (this.#bound === null) this.#bound = (v) => joined(this.#parts(v));
      return this.#bound;
    }
    formatToParts(v) { return this.#parts(v); }
    formatRange(a, b) { const x = this.format(a), y = this.format(b); return x === y ? "~" + x : x + (/\s|[^\d.,]/.test(x) ? " – " : "–") + y; }
    resolvedOptions() { return { ...this.#r }; }
    static supportedLocalesOf(locales) { return supportedLocalesOf(locales); }
  }

  // ---- RelativeTimeFormat, DisplayNames ----
  class RelativeTimeFormat {
    #r; #d; #numbers; #rules;
    constructor(locales, options) {
      const o = options === undefined || options === null ? {} : Object(options);
      const l = resolve(locales);
      this.#r = { locale: l.say, style: pick(o, "style", ["long", "short", "narrow"], "long"), numeric: pick(o, "numeric", ["always", "auto"], "always"), numberingSystem: "latn" };
      this.#d = dataOf(l.use, "r")[this.#r.style === "long" ? "long" : "short"];
      this.#numbers = new NumberFormat(locales);
      this.#rules = new PluralRules(l.use);
    }
    formatToParts(value, unit) {
      const v = Number(value);
      const u = String(unit).replace(/s$/, "");
      if (this.#d[u] === undefined) throw new RangeError("Invalid unit argument for format() '" + unit + "'");
      if (!Number.isFinite(v)) throw new RangeError("Invalid time value");
      const [forms, words] = this.#d[u];
      if (this.#r.numeric === "auto" && words[v] !== undefined && !Object.is(v, -0)) return [{ type: "literal", value: words[v] }];
      const n = Math.abs(v);
      const text = (forms[this.#rules.select(n)] || forms.other || Object.values(forms)[0])[v < 0 || Object.is(v, -0) ? 0 : 1];
      const at = text.indexOf("{0}");
      const out = [];
      if (at > 0) out.push({ type: "literal", value: text.slice(0, at) });
      if (at >= 0) out.push(...this.#numbers.formatToParts(n).map((p) => ({ ...p, unit: u })));
      if (at + 3 < text.length) out.push({ type: "literal", value: at < 0 ? text : text.slice(at + 3) });
      return out;
    }
    format(value, unit) { return joined(this.formatToParts(value, unit)); }
    resolvedOptions() { return { ...this.#r }; }
    static supportedLocalesOf(locales) { return supportedLocalesOf(locales); }
  }
  class DisplayNames {
    #r; #d;
    constructor(locales, options) {
      if (options === undefined) throw new TypeError("Cannot convert undefined or null to object");
      const l = resolve(locales);
      const type = pick(options, "type", ["language", "region", "script", "currency", "calendar", "dateTimeField"]);
      if (type === undefined) throw new TypeError("Required option \"type\" must not be undefined");
      this.#r = { locale: l.say, style: pick(options, "style", ["narrow", "short", "long"], "long"), type, fallback: pick(options, "fallback", ["code", "none"], "code") };
      // (languages without names of their own say them in English)
      this.#d = (dataOf(l.use, "w") || dataOf(DEFAULT, "w"))[type] || {};
    }
    of(code) {
      let c = String(code);
      const shapes = { region: /^([A-Za-z]{2}|\d{3})$/, currency: /^[A-Za-z]{3}$/, language: /^[A-Za-z]{2,8}([-_][A-Za-z0-9]{1,8})*$/ };
      if (shapes[this.#r.type] && !shapes[this.#r.type].test(c)) throw new RangeError("Invalid argument to Intl.DisplayNames.prototype.of");
      if (this.#r.type === "language") {
        c = Native.getCanonicalLocales(c)[0];
        if (this.#d[c] === undefined) { const base = c.split("-")[0]; if (this.#d[base] !== undefined && c !== base) return this.#d[base] + " (" + c.slice(base.length + 1) + ")"; }
      } else if (this.#r.type === "region" || this.#r.type === "currency") c = c.toUpperCase();
      return this.#d[c] !== undefined ? this.#d[c] : this.#r.fallback === "none" ? undefined : c;
    }
    resolvedOptions() { return { ...this.#r }; }
    static supportedLocalesOf(locales) { return supportedLocalesOf(locales); }
  }
  const VALUES = {
    calendar: ["chinese", "gregory", "iso8601"], collation: ["default", "emoji", "eor", "pinyin", "stroke"], numberingSystem: ["latn"],
    currency: Object.keys(dataOf(DEFAULT, "w").currency).sort(), unit: Object.keys(dataOf(DEFAULT, "n").u).filter((u) => !u.includes("-per-")).sort(),
    timeZone: ["UTC", ...Object.keys(ZONE_NAMES), ...Object.keys(LONG_ZONES), "Europe/London", "Europe/Paris", "Europe/Berlin", "Europe/Moscow", "Australia/Sydney"].filter((z, i, all) => all.indexOf(z) === i).sort(),
  };
  const all = { DateTimeFormat, NumberFormat, RelativeTimeFormat, DisplayNames };
  for (const [name, C] of Object.entries(all)) {
    Object.defineProperty(C.prototype, Symbol.toStringTag, { value: "Intl." + name, configurable: true });
    // (`Intl.DateTimeFormat()` without `new` makes one too)
    hidden(Native, name, name === "DateTimeFormat" || name === "NumberFormat" ? callable(C) : C);
  }
  function callable(C) {
    const F = function (locales, options) { return Reflect.construct(C, [locales, options], new.target === undefined ? C : new.target); };
    Object.defineProperty(F, "name", { value: C.name, configurable: true });
    Object.defineProperty(F, "length", { value: 0, configurable: true });
    F.prototype = C.prototype;
    hidden(C.prototype, "constructor", F);
    F.supportedLocalesOf = C.supportedLocalesOf;
    return F;
  }
  hidden(Native, "supportedValuesOf", (key) => {
    if (!Object.prototype.hasOwnProperty.call(VALUES, key)) throw new RangeError("Invalid key : " + key);
    return VALUES[key].slice();
  });

  // ---- toLocale…String ----
  const made = new Map();
  const cached = (kind, make, locales, options) => {
    if (options !== undefined && options !== null || (locales !== undefined && typeof locales !== "string")) return make();
    const key = kind + (locales || "");
    if (!made.has(key)) made.set(key, make());
    return made.get(key);
  };
  I.localeDate = (date, defaults, locales, options) => (date.getTime() !== date.getTime() ? "Invalid Date" : cached(defaults, () => new DateTimeFormat(locales, options, defaults), locales, options).format(date));
  I.localeNumber = (n, locales, options) => cached("n", () => new NumberFormat(locales, options), locales, options).format(n);
  I.expose({ Intl: Native });
});
