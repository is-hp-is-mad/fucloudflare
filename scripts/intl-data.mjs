// Writes src/workers/intl.txt: how dates and numbers are written in the
// languages Workers are asked for most, one line of JSON for each, taken from
// the ICU this Node.js was built with (the data is Unicode's CLDR). Run it with
// `node scripts/intl-data.mjs > src/workers/intl.txt`; js/intl.js reads it.
const LOCALES = ["en-US", "en-GB", "en-CA", "en-AU", "en-IN", "zh-CN", "zh-TW", "zh-HK", "ja-JP", "ko-KR", "de-DE", "de-CH", "fr-FR", "fr-CA", "es-ES", "es-MX", "it-IT", "pt-BR", "pt-PT", "nl-NL", "sv-SE", "da-DK", "nb-NO", "fi-FI", "pl-PL", "cs-CZ", "hu-HU", "ro-RO", "ru-RU", "uk-UA", "tr-TR", "vi-VN", "id-ID", "hi-IN", "el-GR", "he-IL"];
// a day whose fields are all one digit and differ, before noon
const DAY = new Date(Date.UTC(2023, 2, 5, 7, 8, 9));
const DAYS = [...Array(7)].map((_, i) => new Date(Date.UTC(2023, 0, 1 + i)));
const MONTHS = [...Array(12)].map((_, i) => new Date(Date.UTC(2023, i, 10)));
const parts = (l, o, d = DAY) => new Intl.DateTimeFormat(l, { timeZone: "UTC", ...o }).formatToParts(d);
// a pattern: fields as {y} {yy} {M} {MM} {MMM} {MMMM} {d} {dd} {E} {EEEE} {h} {hh} {m} {mm} {s} {ss} {a}
const pattern = (l, o) => parts(l, o).map(({ type, value }) => {
  switch (type) {
    case "year": return value.length === 2 ? "{yy}" : "{y}";
    case "month": return o.month === "long" || (!/^\d+$/.test(value) && o.month !== "short") ? "{MMMM}" : /^0/.test(value) ? "{MM}" : /^\d+$/.test(value) ? "{M}" : "{MMM}";
    case "day": return value.length > 1 ? "{dd}" : "{d}";
    case "weekday": return o.weekday === "long" ? "{EEEE}" : "{E}";
    case "hour": return value.length > 1 ? "{hh}" : "{h}";
    case "minute": return value.length > 1 ? "{mm}" : "{m}";
    case "second": return value.length > 1 ? "{ss}" : "{s}";
    case "dayPeriod": return "{a}";
    case "timeZoneName": return "{z}";
    default: return value;
  }
}).join("");
const name = (l, o, d, type) => parts(l, o, d).find((p) => p.type === type)?.value ?? "";
function dates(l) {
  const p = {};
  for (const w of ["", "w", "W"]) for (const y of ["", "y"]) for (const m of ["", "n", "s", "l"]) for (const d of ["", "d"]) {
    if (!(w || y || m || d) || (y && d && !m)) continue;
    const o = {};
    if (w) o.weekday = w === "w" ? "short" : "long";
    if (y) o.year = "numeric";
    if (m) o.month = { n: "numeric", s: "short", l: "long" }[m];
    if (d) o.day = "numeric";
    p[w + y + m + d] = pattern(l, o);
  }
  const t = {};
  for (const h12 of [true, false]) for (const f of ["h", "hm", "hms", "ms", "m", "s"]) {
    const o = { hourCycle: h12 ? "h12" : "h23" };
    if (f.includes("h")) o.hour = "numeric";
    if (f.includes("m")) o.minute = "numeric";
    if (f.includes("s")) o.second = "numeric";
    t[(h12 ? "12" : "24") + f] = pattern(l, o);
  }
  const styles = {}; // (months as words: `medium` has them short)
  for (const s of ["full", "long", "medium", "short"]) styles[s] = pattern(l, { dateStyle: s }).replace("{MMMM}", s === "medium" ? "{MMM}" : "{MMMM}");
  if (/\{E\}/.test(styles.full)) styles.full = styles.full.replace("{E}", "{EEEE}");
  // what stands between a date and a time, and before a zone's name
  const both = pattern(l, { year: "numeric", month: "numeric", day: "numeric", hour: "numeric", minute: "numeric" });
  const cycle = new Intl.DateTimeFormat(l, { hour: "numeric" }).resolvedOptions().hourCycle;
  const time = t[(cycle === "h12" || cycle === "h11" ? "12" : "24") + "hm"];
  const glue = both.startsWith(p.ynd) ? both.slice(p.ynd.length, both.length - time.length) : ", ";
  const styled = {};
  for (const s of ["full", "long", "medium", "short"]) {
    const all = pattern(l, { dateStyle: s, timeStyle: "short" });
    const at = all.search(/\{(h|hh|a)\}/), end = all.slice(0, at).lastIndexOf("}");
    let g = all.slice(end + 1, at);
    const tail = pattern(l, { dateStyle: s }).replace(/^.*\}/, "");
    if (tail && g.startsWith(tail)) g = g.slice(tail.length);
    styled[s] = g;
  }
  const ap = [name(l, { hour: "numeric", hourCycle: "h12" }, DAY, "dayPeriod"), name(l, { hour: "numeric", hourCycle: "h12" }, new Date(Date.UTC(2023, 2, 5, 19)), "dayPeriod")];
  const zoned = pattern(l, { hour: "numeric", minute: "numeric", timeZoneName: "short", hourCycle: "h23" });
  return {
    p, t, styles, glue, styled, cycle, ap, zone: zoned.startsWith("{z}") ? [zoned.slice(3, zoned.indexOf("{h")), 0] : [zoned.slice(zoned.lastIndexOf("{z}") - 1, zoned.lastIndexOf("{z}")), 1],
    M: MONTHS.map((d) => name(l, { month: "long", day: "numeric" }, d, "month")), Ms: MONTHS.map((d) => name(l, { month: "short", day: "numeric" }, d, "month")), Mn: MONTHS.map((d) => name(l, { month: "narrow" }, d, "month")),
    L: MONTHS.map((d) => name(l, { month: "long" }, d, "month")), Ls: MONTHS.map((d) => name(l, { month: "short" }, d, "month")),
    E: DAYS.map((d) => name(l, { weekday: "long" }, d, "weekday")), Es: DAYS.map((d) => name(l, { weekday: "short" }, d, "weekday")), En: DAYS.map((d) => name(l, { weekday: "narrow" }, d, "weekday")),
  };
}
const CURRENCIES = ["USD", "EUR", "GBP", "JPY", "CNY", "TWD", "HKD", "KRW", "INR", "RUB", "BRL", "CAD", "AUD", "CHF", "SGD", "THB", "VND", "IDR", "MYR", "PHP", "TRY", "MXN", "PLN", "SEK", "NOK", "DKK", "CZK", "HUF", "UAH", "ILS", "ZAR", "NZD", "AED", "SAR", "BTC"];
const UNITS = ["byte", "kilobyte", "megabyte", "gigabyte", "terabyte", "bit", "kilobit", "megabit", "gigabit", "percent", "second", "minute", "hour", "day", "week", "month", "year", "millisecond", "meter", "kilometer", "centimeter", "millimeter", "mile", "foot", "inch", "gram", "kilogram", "pound", "ounce", "liter", "milliliter", "celsius", "fahrenheit", "degree", "kilometer-per-hour", "mile-per-hour", "meter-per-second"];
function numbers(l) {
  const np = (o, n) => new Intl.NumberFormat(l, { numberingSystem: "latn", ...o }).formatToParts(n);
  const plain = np({}, 12345678.9);
  const at = (o, n) => np(o, n).map(({ type, value }) => (["integer", "group", "decimal", "fraction", "plusSign"].includes(type) ? "" : value) || (type === "integer" ? "\u0001" : type === "plusSign" ? "" : "")).join("").replace(/\u0001+/, "{0}");
  const group = plain.filter((x) => x.type === "integer").map((x) => x.value.length);
  const of = (o, n) => np(o, n).map(({ type, value }) => (type === "integer" ? "{0}" : type === "group" || type === "decimal" || type === "fraction" ? "" : value)).join("").replace(/(\{0\})+/, "{0}");
  const currency = np({ style: "currency", currency: "USD", currencyDisplay: "code" }, 5).map(({ type, value }) => (type === "currency" ? "{c}" : type === "integer" ? "{0}" : ["group", "decimal", "fraction"].includes(type) ? "" : value)).join("");
  const wide = np({ style: "currency", currency: "USD", currencyDisplay: "narrowSymbol" }, 5).map(({ type, value }) => (type === "currency" ? "{c}" : type === "integer" ? "{0}" : ["group", "decimal", "fraction"].includes(type) ? "" : value)).join("");
  const minus = np({ style: "currency", currency: "USD", currencyDisplay: "narrowSymbol" }, -5).map(({ type, value }) => (type === "currency" ? "{c}" : type === "minusSign" ? "-" : type === "integer" ? "{0}" : ["group", "decimal", "fraction"].includes(type) ? "" : value)).join("");
  const symbol = (d) => Object.fromEntries(CURRENCIES.map((c) => [c, np({ style: "currency", currency: c, currencyDisplay: d }, 5).find((x) => x.type === "currency").value]).filter(([c, s]) => c !== s));
  const compact = (d) => [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14].map((e) => {
    const p = np({ notation: "compact", compactDisplay: d }, 10 ** e);
    const digits = p.filter((x) => x.type === "integer").map((x) => x.value).join("").length;
    return [digits, p.map(({ type, value }) => (type === "integer" ? "{0}" : type === "group" ? "" : value)).join("").replace(/(\{0\})+/, "{0}")];
  });
  const unit = (d) => Object.fromEntries(UNITS.map((u) => [u, [of({ style: "unit", unit: u, unitDisplay: d }, 1), of({ style: "unit", unit: u, unitDisplay: d }, 5)]]).map(([u, [a, b]]) => [u, a === b ? a : [a, b]]));
  return {
    dec: plain.find((x) => x.type === "decimal").value, grp: plain.find((x) => x.type === "group")?.value ?? "", g: [group.at(-1), group.at(-2)], min: np({}, 1234).some((x) => x.type === "group") ? 1 : 2,
    neg: np({}, -1).find((x) => x.type === "minusSign").value.replace(/^\u200e|\u200f/, ""), pct: of({ style: "percent" }, 0.5), cur: wide, curCode: currency, curNeg: minus, sym: symbol("symbol"), nar: symbol("narrowSymbol"), k: compact("short"), K: compact("long"), u: unit("short"), U: unit("long"),
  };
}
const REL = ["second", "minute", "hour", "day", "week", "month", "quarter", "year"];
function relative(l) {
  const one = (style, u) => {
    const f = new Intl.RelativeTimeFormat(l, { style }), auto = new Intl.RelativeTimeFormat(l, { style, numeric: "auto" });
    const text = (n) => f.formatToParts(n, u).map((x) => (x.type === "integer" ? "{0}" : x.value)).join("");
    const byRule = {};
    const rules = new Intl.PluralRules(l);
    for (const n of [0, 1, 2, 3, 5, 6, 11, 21, 100]) { const r = rules.select(n); if (!byRule[r]) byRule[r] = [text(-n || -0), text(n)]; }
    const same = Object.values(byRule).every((x) => x[0] === byRule.other?.[0] && x[1] === byRule.other?.[1]);
    const words = {};
    for (const n of [-2, -1, 0, 1, 2]) { const w = auto.format(n, u); if (!/\d/.test(w)) words[n] = w; }
    return [same ? { other: byRule.other } : byRule, words];
  };
  return { long: Object.fromEntries(REL.map((u) => [u, one("long", u)])), short: Object.fromEntries(REL.map((u) => [u, one("short", u)])) };
}
const REGIONS = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET EU FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW".split(" ");
const LANGS = "af am ar az be bg bn bs ca cs cy da de el en es et eu fa fi fil fr ga gl gu he hi hr hu hy id is it ja ka kk km kn ko ky lo lt lv mk ml mn mr ms my nb ne nl no pa pl ps pt pt-BR pt-PT ro ru si sk sl sq sr sv sw ta te th tl tr uk ur uz vi yue zh zh-CN zh-TW zh-HK zh-Hans zh-Hant zu en-US en-GB es-ES es-419 fr-CA".split(" ");
function names(l) {
  const n = (type, codes) => { const d = new Intl.DisplayNames([l], { type, fallback: "none" }); return Object.fromEntries(codes.map((c) => [c, d.of(c)]).filter((x) => x[1] !== undefined)); };
  return { region: n("region", REGIONS), language: n("language", LANGS), currency: n("currency", CURRENCIES) };
}
const NAMED = new Set(["en-US", "zh-CN", "zh-TW", "ja-JP", "ko-KR", "de-DE", "fr-FR", "es-ES", "ru-RU"]);
for (const l of LOCALES) {
  console.log(l + "\td\t" + JSON.stringify(dates(l)));
  console.log(l + "\tn\t" + JSON.stringify(numbers(l)));
  console.log(l + "\tr\t" + JSON.stringify(relative(l)));
  if (NAMED.has(l)) console.log(l + "\tw\t" + JSON.stringify(names(l)));
}
