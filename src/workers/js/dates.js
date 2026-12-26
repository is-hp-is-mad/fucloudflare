// `Date` as scripts written for V8 know it: the engine reads ISO dates only,
// and `new Date("2026-12-26 10:00:00")`, which is how SQLite writes a time,
// was an invalid date. Evaluated with every context.
(function (I) {
  "use strict";
  const Native = Date;
  const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
  const ZONES = { utc: 0, gmt: 0, ut: 0, z: 0, est: -300, edt: -240, cst: -360, cdt: -300, mst: -420, mdt: -360, pst: -480, pdt: -420 };
  // What V8's own reader takes beside ISO: words and numbers in about any
  // order, a time, a zone, remarks in brackets. NaN for anything else.
  function loose(text) {
    let s = text.trim().toLowerCase();
    while (/\([^()]*\)/.test(s)) s = s.replace(/\([^()]*\)/g, " ");
    let hour = 0, minute = 0, second = 0, ms = 0, zone = null, month = null, half = null;
    const numbers = [];
    let year = null;
    s = s.replace(/(^|[\s,t])(\d{1,2}):(\d{1,2})(?::(\d{1,2})(?:[.,](\d+))?)?(?=$|[\s,a-z+-])/, (all, before, h, m, sec, f) => {
      hour = +h; minute = +m; second = +(sec || 0); ms = f ? Math.trunc(+("0." + f) * 1000) : 0;
      return " \u0001 ";
    });
    const timed = s.includes("\u0001");
    // a zone as a number, only after the time or after GMT / UTC
    s = s.replace(/(\u0001\s*(?:am|pm)?\s*|\b(?:gmt|utc)\s*)([+-])(\d{1,2}):?(\d{2})?(?!\d)/, (all, before, sign, h, m) => {
      zone = (sign === "-" ? -1 : 1) * (+h * 60 + +(m || 0));
      return before.replace(/gmt|utc/, " ") + " ";
    });
    s = s.replace(/\u0001/g, " ");
    // 2026-12-26, 2026/12/26, 2026-1-2
    s = s.replace(/(^|\s)(\d{4,6})[-/.](\d{1,2})[-/.](\d{1,2})(?=$|[\st,])/, (all, before, y, m, d) => { year = +y; month = +m; numbers.push(+d); return " "; });
    // 12/26/2026, 12-26-2026
    if (year === null) s = s.replace(/(^|\s)(\d{1,2})[-/](\d{1,2})(?:[-/](\d{2,6}))?(?=$|[\s,])/, (all, before, m, d, y) => { month = +m; numbers.push(+d); if (y !== undefined) year = +y; else year = 2001; return " "; });
    for (const word of s.split(/[\s,.\-/]+/)) {
      if (word === "") continue;
      if (/^\d+$/.test(word)) { numbers.push(+word); continue; }
      const m = /^(\d+)(st|nd|rd|th)?$/.exec(word);
      if (m) return NaN;
      if (word === "am" || word === "pm") { half = word; continue; }
      if (word === "t" && timed) continue;
      if (Object.prototype.hasOwnProperty.call(ZONES, word)) { if (zone === null) zone = ZONES[word]; continue; }
      if (!/^[a-z]+$/.test(word)) return NaN;
      const at = MONTHS.indexOf(word.slice(0, 3));
      if (at >= 0) { month = at + 1; continue; }
      // (a weekday, or any other word before the numbers, says nothing)
      if (numbers.length > 0 && year === null && !/^(sun|mon|tue|wed|thu|fri|sat)/.test(word)) return NaN;
    }
    if (month === null) return NaN;
    let day;
    if (year !== null) day = numbers.length ? numbers[0] : 1;
    else if (numbers.length === 1) { [day, year] = numbers[0] > 31 ? [1, numbers[0]] : [numbers[0], 2001]; }
    else if (numbers.length === 2) { [day, year] = numbers[0] > 31 ? [numbers[1], numbers[0]] : numbers; }
    else return NaN;
    if (year < 50) year += 2000; else if (year < 100) year += 1900;
    if (half !== null) { if (hour < 1 || hour > 12) return NaN; hour = (hour % 12) + (half === "pm" ? 12 : 0); }
    if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 24 || minute > 59 || second > 59 || (hour === 24 && (minute || second || ms))) return NaN;
    const t = Native.UTC(2000, month - 1, day, hour, minute, second, ms);
    const d = new Native(t);
    d.setUTCFullYear(year, month - 1, day);
    // (the clock of a Worker is UTC's)
    return d.getTime() - (zone || 0) * 60000;
  }
  const parse = (text) => {
    text = String(text);
    const t = Native.parse(text);
    return t === t ? t : loose(text);
  };
  const stringOf = Native.prototype.toString, timeOf = Native.prototype.toTimeString;
  function LooseDate(...args) {
    if (new.target === undefined) return new LooseDate().toString();
    const target = new.target;
    if (args.length === 1) {
      let v = args[0];
      if (v !== null && typeof v === "object" && !(v instanceof Native)) v = typeof v[Symbol.toPrimitive] === "function" ? v[Symbol.toPrimitive]("default") : typeof v.valueOf() !== "object" ? v.valueOf() : String(v);
      if (typeof v === "string") args = [parse(v)];
    }
    return Reflect.construct(Native, args, target);
  }
  const hidden = (o, k, value) => Object.defineProperty(o, k, { value, writable: true, configurable: true, enumerable: false });
  Object.defineProperty(LooseDate, "name", { value: "Date", configurable: true });
  Object.defineProperty(LooseDate, "length", { value: 7, configurable: true });
  Object.defineProperty(LooseDate, "prototype", { value: Native.prototype, writable: false, configurable: false, enumerable: false });
  hidden(Native.prototype, "constructor", LooseDate);
  hidden(LooseDate, "now", Native.now);
  hidden(LooseDate, "UTC", Native.UTC);
  hidden(LooseDate, "parse", { parse(text) { return parse(text); } }.parse);
  const named = (s) => (s === "Invalid Date" || s.endsWith(")") ? s : s + " (Coordinated Universal Time)");
  hidden(Native.prototype, "toString", { toString() { return named(stringOf.call(this)); } }.toString);
  hidden(Native.prototype, "toTimeString", { toTimeString() { return named(timeOf.call(this)); } }.toTimeString);
  I.expose({ Date: LooseDate });
});
