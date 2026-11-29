/* Migdalor service worker: keeps the app shell on the phone so it opens without a network.
   Live feeds (CISA, CVE, NVD) are cross-origin and always go to the network. */
var CACHE = "migdalor-1.4.0";
var SHELL = ["./", "index.html", "styles.css", "app.js", "engine.js", "store.js", "catalog.js", "manifest.webmanifest",
  "icons/icon-180.png", "icons/icon-192.png", "icons/icon-512.png", "icons/icon-maskable-512.png"];

self.addEventListener("install", function (e) {
  e.waitUntil(caches.open(CACHE).then(function (c) { return c.addAll(SHELL) }).then(function () { return self.skipWaiting() }));
});

self.addEventListener("activate", function (e) {
  e.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function (k) { return k.indexOf("migdalor-") === 0 && k !== CACHE }).map(function (k) { return caches.delete(k) }));
  }).then(function () { return self.clients.claim() }));
});

self.addEventListener("fetch", function (e) {
  var req = e.request, url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== self.location.origin) return;
  /* the newspaper changes every hour: always ask the network first, the saved copy only when offline */
  if (url.pathname.indexOf("/news/") >= 0) {
    e.respondWith(fetch(req).then(function (res) {
      if (res && res.ok) { var copy = res.clone(); caches.open(CACHE).then(function (c) { c.put(url.pathname, copy) }) }
      return res;
    }).catch(function () { return caches.match(url.pathname) }));
    return;
  }
  if (req.mode === "navigate") {
    /* the saved copy wins whenever the site is unreachable or answers with an error page */
    e.respondWith(fetch(req).then(function (res) {
      if (!res || !res.ok) return caches.match("index.html").then(function (hit) { return hit || res });
      var copy = res.clone(); caches.open(CACHE).then(function (c) { c.put("index.html", copy) });
      return res;
    }).catch(function () { return caches.match("index.html") }));
    return;
  }
  /* cache first, refresh in the background so the next launch gets the new version */
  e.respondWith(caches.match(req).then(function (hit) {
    var net = fetch(req).then(function (res) {
      if (res && res.ok) { var copy = res.clone(); caches.open(CACHE).then(function (c) { c.put(req, copy) }) }
      return res;
    }).catch(function () { return hit });
    return hit || net;
  }));
});
