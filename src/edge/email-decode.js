// Puts back the e-mail addresses the edge hid in a page (zone setting
// email_obfuscation): served as /cdn-cgi/scripts/email-decode.js. An address
// is hex, a key byte first, then every byte of the address XOR the key.
(function () {
  "use strict";
  var LINK = "/cdn-cgi/l/email-protection#";
  function decode(hex) {
    if (typeof hex !== "string" || hex.length < 4 || hex.length % 2 || !/^[0-9a-f]+$/.test(hex)) return null;
    var key = parseInt(hex.substr(0, 2), 16), out = "";
    for (var i = 2; i < hex.length; i += 2) out += String.fromCharCode(parseInt(hex.substr(i, 2), 16) ^ key);
    return out;
  }
  function run() {
    var links = document.querySelectorAll('a[href^="' + LINK + '"]'), i;
    for (i = 0; i < links.length; i++) {
      var to = decode(links[i].getAttribute("href").slice(LINK.length));
      if (to !== null) links[i].setAttribute("href", "mailto:" + to);
    }
    var spans = document.querySelectorAll("span.__cf_email__[data-cfemail]");
    for (i = 0; i < spans.length; i++) {
      var el = spans[i], text = decode(el.getAttribute("data-cfemail"));
      if (text !== null && el.parentNode) el.parentNode.replaceChild(document.createTextNode(text), el);
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", run);
  else run();
})();
