// fucf Web Analytics (crate::edge::webanalytics): one beacon per page load,
// to /cdn-cgi/rum on this same host. No cookies, no storage, no identifier:
// the page's path (never its query or fragment), the referrer's host name
// and how long the page took to load. Nothing is sent when the browser asks
// sites not to track (Do Not Track, Global Privacy Control).
(function () {
  var w = window, n = navigator, d = document;
  if (n.doNotTrack === "1" || w.doNotTrack === "1" || n.msDoNotTrack === "1" || n.globalPrivacyControl === true) return;
  if (!n.sendBeacon || !w.JSON) return;
  var sent = false;
  function loadTime() {
    try {
      var p = w.performance;
      var e = p && p.getEntriesByType && p.getEntriesByType("navigation")[0];
      if (e && e.loadEventEnd > 0) return Math.round(e.loadEventEnd - e.startTime);
      var t = p && p.timing;
      if (t && t.loadEventEnd > 0 && t.navigationStart > 0) return t.loadEventEnd - t.navigationStart;
    } catch (x) {}
    return null;
  }
  function send() {
    if (sent) return;
    sent = true;
    var r = "", t = loadTime();
    try { if (d.referrer) r = new URL(d.referrer).hostname; } catch (x) {}
    if (t !== null && (t < 0 || t > 3600000)) t = null;
    try {
      n.sendBeacon("/cdn-cgi/rum", JSON.stringify({ h: location.hostname, p: location.pathname, r: r, t: t }));
    } catch (x) {}
  }
  // after the load event has ended, so that its end is known
  function later() { setTimeout(send, 0); }
  if (d.readyState === "complete") later(); else w.addEventListener("load", later);
  // a visitor who leaves before the page has loaded is counted, without a load time
  w.addEventListener("pagehide", send);
})();
