const CACHE = "mastercoin-pwa-v3";
const ASSETS = [
  "./",
  "./index.html",
  "./styles.css",
  "./app.js",
  "./manifest.webmanifest",
  "./mastercoin_wasm.wasm",
];

self.addEventListener("install", (ev) => {
  // Take over immediately: no waiting for old tabs to close.
  self.skipWaiting();
  ev.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)));
});

self.addEventListener("activate", (ev) => {
  // Purge superseded cache generations and control open pages at once,
  // so a fresh deploy reaches users with zero manual intervention.
  ev.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (ev) => {
  // Only handle same-origin GET requests; never cache arbitrary
  // API/POST/cross-origin traffic.
  if (ev.request.method !== "GET") return;
  const reqUrl = new URL(ev.request.url);
  if (reqUrl.origin !== self.location.origin) return;
  // Network-first for the app shell and code (navigations, index.html,
  // app.js, styles.css, the WASM module): users always get the freshest
  // deploy, and the cache is only an offline fallback.
  ev.respondWith(
    fetch(ev.request)
      .then((resp) => {
        const copy = resp.clone();
        caches.open(CACHE).then((c) => c.put(ev.request, copy));
        return resp;
      })
      .catch(() => caches.match(ev.request))
  );
});
