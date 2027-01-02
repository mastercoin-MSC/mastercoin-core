const CACHE = "mastercoin-pwa-v3";
const ASSETS = [
  "./",
  "./index.html",
  "./lookup.html",
  "./styles.css",
  "./app.js",
  "./lookup.js",
  "./rollover.js",
  "./hw_wallet.js",
  "./hw_panel.js",
  "./manifest.webmanifest",
  "./favicon.svg",
  "./mastercoin_wasm.wasm",
];

self.addEventListener("install", (ev) => {
  // Atomic per-build precache: build.sh stamps CACHE with a content
  // fingerprint of this exact bundle, whose index.html pins SHA-384 SRI
  // for app.js/styles.css and a SHA-256 for the WASM. Every asset in one
  // cache generation must therefore come from the same deploy, so fetch
  // with cache:"reload" to bypass the host's HTTP cache (GitHub Pages
  // serves max-age=600), and let addAll fail the whole install if any
  // asset is missing or non-OK. Do NOT skipWaiting() here: activation is
  // requested by the page only when no vault session / shown-once backup
  // phrase would be destroyed by the resulting reload (see "message").
  ev.waitUntil(
    caches
      .open(CACHE)
      .then((c) => c.addAll(ASSETS.map((url) => new Request(url, { cache: "reload" }))))
  );
});

self.addEventListener("message", (ev) => {
  // The page sends this only once it is safe to swap workers (vault
  // locked, no backup phrase on screen, not a first visit).
  if (ev.data && ev.data.type === "SKIP_WAITING") {
    ev.waitUntil ? ev.waitUntil(self.skipWaiting()) : self.skipWaiting();
  }
});

self.addEventListener("activate", (ev) => {
  // Purge superseded cache generations and control open pages. By the
  // time we activate, the page has either approved the update (it sent
  // SKIP_WAITING) or there was no previous worker to disrupt.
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
  // Cache-first from THIS build's cache only, and never write live
  // network responses back into it: fetch() resolves on 404/5xx, so an
  // unconditional put would poison the offline bundle with error pages,
  // and any in-place update would tear the SRI/WASM-pinned bundle
  // across deploys. Updates arrive solely as a whole new cache
  // generation installed by a new service worker.
  ev.respondWith(
    caches.open(CACHE).then(async (cache) => {
      const cached = await cache.match(ev.request);
      if (cached) return cached;
      try {
        return await fetch(ev.request);
      } catch (_) {
        if (ev.request.mode === "navigate") {
          const path = reqUrl.pathname.replace(/\/+$/, "");
          if (path.endsWith("/lookup.html") || path.endsWith("/lookup")) {
            const lookup = await cache.match(new Request("./lookup.html"));
            if (lookup) return lookup;
          }
          const index = await cache.match(new Request("./index.html"));
          if (index) return index;
        }
        return Response.error();
      }
    })
  );
});
