// Minimal offline shell so Basyrix Shield installs to the home screen and opens without a network.
// API calls (/spyshield/*, /auth/*) always go to the network -- a cached verdict is never served.
// Downloads (/downloads/*: the Android app and the preview agents) are left to the browser entirely,
// so a large or signed-in-only file is never streamed through, or replaced by, the offline shell.
const CACHE = "spyshield-shell-v2";
const SHELL = ["/", "/spyshield-web/parsers.js", "/spyshield-web/manifest.webmanifest", "/spyshield-web/basyrix-emblem.svg", "/spyshield-web/icon-192.png"];

self.addEventListener("install", (e) => e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting())));
self.addEventListener("activate", (e) =>
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()))
);
self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== location.origin || url.pathname.startsWith("/spyshield/") || url.pathname.startsWith("/auth/") || url.pathname.startsWith("/downloads/")) return;
  e.respondWith(fetch(e.request).then((res) => {
    if (res.ok && SHELL.includes(url.pathname)) caches.open(CACHE).then((c) => c.put(e.request, res.clone()));
    return res;
  }).catch(() => caches.match(e.request).then((hit) => hit || caches.match("/"))));
});
