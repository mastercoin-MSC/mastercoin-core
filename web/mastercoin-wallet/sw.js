const CACHE = "mastercoin-pwa-v2";
const ASSETS = [
  "./",
  "./index.html",
  "./styles.css",
  "./app.js",
  "./rollover.js",
  "./manifest.webmanifest",
  "./mastercoin_wasm.wasm",
];

self.addEventListener("install", (ev) => {
  ev.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)));
});

self.addEventListener("activate", (ev) => {
  // Purge superseded cache generations on service-worker activation.
  ev.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))
    )
  );
});

self.addEventListener("fetch", (ev) => {
  // Only serve cached static assets for same-origin GET requests; never cache
  // arbitrary API/POST/cross-origin traffic.
  if (ev.request.method !== "GET") return;
  const reqUrl = new URL(ev.request.url);
  if (reqUrl.origin !== self.location.origin) return;
  ev.respondWith(
    caches.match(ev.request).then((cached) => cached || fetch(ev.request))
  );
});
