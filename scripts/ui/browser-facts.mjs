// Makes src/edge/check/facts.tsv, the table of web features the human check asks a few of (see src/edge/check/facts.rs):
// which version of Chrome, Firefox and Safari first had each, from MDN's browser-compat-data (CC0).
// usage: node browser-facts.mjs <dir with node_modules/@mdn/browser-compat-data> > ../../src/edge/check/facts.tsv
import { createRequire } from "node:module";
const bcd = createRequire(process.argv[2] + "/x.js")("@mdn/browser-compat-data");

const num = v => { const [a, b = "0"] = v.split("."); return Number(a) * 100 + Number(b); };
// one plain statement: a version, no flag, prefix, other name, note or removal; or never
function since(support, browser) {
  const s = support[browser];
  if (!s || Array.isArray(s)) return null;
  if (s.flags || s.prefix || s.alternative_name || s.partial_implementation || s.version_removed || s.notes) return null;
  if (s.version_added === false) return 0;
  if (typeof s.version_added !== "string" || !/^\d+(\.\d+)?$/.test(s.version_added)) return null;
  return num(s.version_added);
}
function row(compat) {
  if (!compat || !compat.status || compat.status.deprecated || compat.status.experimental) return null;
  const at = b => since(compat.support, b);
  const [c, ca, e, f, fa, s, si] = ["chrome", "chrome_android", "edge", "firefox", "firefox_android", "safari", "safari_ios"].map(at);
  if ([c, ca, e, f, fa, s, si].includes(null) || c !== ca || c !== e || f !== fa || s !== si || !c) return null;
  // worth asking: news to at least one of them in the last years
  return Math.max(c / 100, f / 100, (s / 100) * 6.5) >= 98 ? [c, f, s] : null;
}
const secure = o => o && o.secure_context_required;
const out = [];
for (const [name, api] of Object.entries(bcd.api)) {
  if (secure(api) || /Worker|^Extendable|^FetchEvent|^Client|Test$|^WEBGL|^EXT_|^OES_|^RTC|^GPU|^XR/.test(name)) continue;
  const own = row(api.__compat);
  if (own && !api.worker_support) out.push([name, ...own]);
  if (!["Element", "HTMLElement", "Document", "Node", "Range", "URL", "Blob", "AbortSignal", "HTMLInputElement", "HTMLDialogElement", "HTMLButtonElement", "HTMLImageElement", "Selection", "ShadowRoot", "CanvasRenderingContext2D", "CSSStyleSheet", "Animation", "Performance", "Response", "DataTransfer", "UIEvent", "PointerEvent", "KeyboardEvent", "HTMLVideoElement", "HTMLSelectElement", "HTMLTextAreaElement", "HTMLLinkElement", "HTMLScriptElement", "HTMLTemplateElement", "HTMLIFrameElement", "Window", "Navigator", "IntersectionObserver", "Text", "DOMRect", "Headers", "Request", "FormData", "MediaQueryList", "Notification", "ToggleEvent"].includes(name)) continue;
  for (const [m, v] of Object.entries(api)) {
    if (m.startsWith("__") || /_static$|_event$|_/.test(m) || m === name || secure(v)) continue;
    const r = row(v.__compat);
    if (r) out.push([`${name}.${m}`, ...r]);
  }
}
for (const [name, b] of Object.entries(bcd.javascript.builtins)) {
  for (const [m, v] of Object.entries(b)) {
    if (m.startsWith("__") || m === name || /_|@@/.test(m) || ["Atomics", "Intl", "Reflect"].includes(name)) continue;
    const r = row(v.__compat);
    // (a static is looked for on the constructor itself, the rest on its prototype)
    const stat = v.__compat && /\/(from\w*|try|withResolvers|any|allSettled|groupBy|hasOwn|escape|sumPrecise|f16round|isError|raw|zip\w*|concat)$/i.test(v.__compat.mdn_url || "");
    if (r) out.push([`${name}${stat ? ":" : "."}${m}`, ...r]);
  }
}
// asked in a blank frame of any page, plain http too: not what needs a secure or an isolated page, nor what lives on instances alone
const LEAVE = /^(SharedArrayBuffer|SuppressedError|TypedArray|Symbol|CookieStore\w*|CookieChangeEvent|WebTransport\w*|DigitalCredential|NavigatorLogin|Navigator\.\w+|Video\w+|Image(Decoder|Track\w*)|CSSFunctionDescriptors|CSSPositionTryDescriptors|Window\.(cookieStore)|PointerEvent\.persistentDeviceId)([.:]|$)/;
const newest = Object.fromEntries(["chrome", "firefox", "safari"].map(b => [b, Math.max(...Object.entries(bcd.browsers[b].releases).filter(([, r]) => r.status === "current").map(([v]) => num(v)))]));
console.log(`# name\tChrome\tFirefox\tSafari (version * 100 + minor; 0: not yet). MDN browser-compat-data ${bcd.__meta.version}, CC0. Made by scripts/ui/browser-facts.mjs`);
console.log(`=\t${newest.chrome}\t${newest.firefox}\t${newest.safari}`);
for (const r of out.sort((a, b) => (a[0] < b[0] ? -1 : 1))) if (!LEAVE.test(r[0])) console.log([r[0].replace(/^Window\./, ""), ...r.slice(1)].join("\t"));
