import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

// Attack / regression tests for PR #993 red-team blockers B-1..B-3:
//   B-1  build.sh must stamp whatever CACHE name sw.js declares.
//   B-2  a service-worker update must never reload (or activate) over an
//        unlocked vault session or the shown-once backup phrase, and must
//        not reload on first visit.
//   B-3  the fetch handler must never write network responses (least of
//        all HTTP error pages) into the atomic per-build cache; precached
//        assets are served cache-first from one build generation only.

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");
const swJs = fs.readFileSync(path.join(webDir, "sw.js"), "utf8");
const buildSh = fs.readFileSync(path.join(webDir, "build.sh"), "utf8");
const appJs = fs.readFileSync(path.join(webDir, "app.js"), "utf8");

const ORIGIN = "https://wallet.example";
const CACHE_NAME = swJs.match(/const CACHE = "([^"]+)";/)?.[1];
assert.ok(CACHE_NAME, "sw.js must declare const CACHE");

class FakeRequest {
  constructor(input, init = {}) {
    this.url =
      typeof input === "string" ? new URL(input, ORIGIN + "/").href : input.url;
    this.method = init.method || "GET";
    this.mode = init.mode || "cors";
    this.cache = init.cache || "default";
  }
}

class FakeResponse {
  constructor(body, status = 200) {
    this.body = body;
    this.status = status;
    this.ok = status >= 200 && status < 300;
    this.type = "basic";
  }
  clone() {
    return new FakeResponse(this.body, this.status);
  }
  static error() {
    return new FakeResponse("", 0);
  }
}

function loadSw(fetchImpl) {
  const handlers = {};
  const calls = { skipWaiting: 0, claim: 0, put: [], addAll: [], fetch: [] };
  const stores = new Map(); // cache name -> Map(url -> FakeResponse)
  const storeFor = (name) => {
    if (!stores.has(name)) stores.set(name, new Map());
    return stores.get(name);
  };
  const cacheObj = (name) => ({
    async addAll(requests) {
      calls.addAll.push(requests);
      for (const r of requests) {
        const url = typeof r === "string" ? new URL(r, ORIGIN + "/").href : r.url;
        storeFor(name).set(url, new FakeResponse("GOOD:" + url, 200));
      }
    },
    async put(req, resp) {
      calls.put.push({ url: req.url ?? req, status: resp.status });
      storeFor(name).set(req.url ?? req, resp);
    },
    async match(req) {
      return storeFor(name).get(req.url ?? req);
    },
  });
  const caches = {
    open: async (name) => cacheObj(name),
    keys: async () => [...stores.keys()],
    delete: async (name) => stores.delete(name),
    match: async (req) => {
      for (const s of stores.values()) {
        const hit = s.get(req.url ?? req);
        if (hit) return hit;
      }
      return undefined;
    },
  };
  const self = {
    location: { origin: ORIGIN },
    addEventListener: (type, fn) => {
      handlers[type] = fn;
    },
    skipWaiting: async () => {
      calls.skipWaiting++;
    },
    clients: {
      claim: async () => {
        calls.claim++;
      },
    },
  };
  const ctx = vm.createContext({
    self,
    caches,
    fetch: async (req) => {
      calls.fetch.push(req.url ?? req);
      return fetchImpl(req);
    },
    Request: FakeRequest,
    Response: FakeResponse,
    URL,
    console,
  });
  vm.runInContext(swJs, ctx, { filename: "sw.js" });
  const seed = (url, resp) =>
    storeFor(CACHE_NAME).set(new URL(url, ORIGIN + "/").href, resp);
  return { handlers, calls, stores, seed };
}

function lifecycleEvent() {
  const waits = [];
  return { waits, waitUntil(p) { waits.push(Promise.resolve(p)); } };
}

async function fireFetch(handlers, request) {
  let responsePromise;
  const waits = [];
  handlers.fetch({
    request,
    respondWith(p) { responsePromise = Promise.resolve(p); },
    waitUntil(p) { waits.push(Promise.resolve(p)); },
  });
  const resp = await responsePromise;
  await Promise.allSettled(waits);
  return resp;
}

// --- B-1: build.sh stamping must match the CACHE name sw.js declares ---

test("B-1: build.sh stamps the exact CACHE declaration present in sw.js", () => {
  const m = buildSh.match(/re\.subn\(\s*r'([^']+)'/);
  assert.ok(m, "build.sh must stamp sw.js CACHE via re.subn with a regex, not a hardcoded name");
  const pattern = new RegExp(m[1], "m");
  let count = 0;
  const stamped = swJs.replace(pattern, () => {
    count++;
    return 'const CACHE = "mastercoin-pwa-0123456789ab";';
  });
  assert.equal(count, 1, "build.sh pattern must replace exactly one CACHE declaration in sw.js");
  assert.match(stamped, /const CACHE = "mastercoin-pwa-[0-9a-f]{12}";/);
  assert.ok(!stamped.includes(`"${CACHE_NAME}"`), "stamped sw.js must not keep the source CACHE name");
});

// --- B-3 (install/atomicity) + B-2 (no forced activation) ---

test("B-3/B-2: install precaches atomically with cache:reload and never skipWaiting()s on its own", async () => {
  const { handlers, calls } = loadSw(async () => new FakeResponse("NET", 200));
  const ev = lifecycleEvent();
  handlers.install(ev);
  await Promise.all(ev.waits);
  assert.equal(calls.skipWaiting, 0, "install must not call skipWaiting() unconditionally");
  assert.equal(calls.addAll.length, 1, "install must precache exactly once (atomic addAll)");
  const requests = calls.addAll[0];
  assert.ok(requests.length >= 5);
  for (const r of requests) {
    assert.equal(typeof r, "object", "precache entries must be Request objects (to carry cache mode)");
    assert.equal(r.cache, "reload", "precache must bypass the HTTP cache so one generation is one deploy");
  }
  const urls = requests.map((r) => r.url);
  for (const asset of ["index.html", "app.js", "styles.css", "mastercoin_wasm.wasm"]) {
    assert.ok(urls.some((u) => u.endsWith("/" + asset)), `precache must include ${asset}`);
  }
});

test("B-2: service worker activates only on an explicit SKIP_WAITING message from the page", async () => {
  const { handlers, calls } = loadSw(async () => new FakeResponse("NET", 200));
  assert.equal(typeof handlers.message, "function", "sw.js must listen for page messages");
  handlers.message({ data: { type: "SOMETHING_ELSE" } });
  assert.equal(calls.skipWaiting, 0);
  handlers.message({ data: { type: "SKIP_WAITING" } });
  assert.equal(calls.skipWaiting, 1);
});

test("B-3 attack: an HTTP 500 error page cannot poison or replace a precached asset", async () => {
  const { handlers, calls, seed } = loadSw(async () => new FakeResponse("ERROR PAGE", 500));
  seed("./app.js", new FakeResponse("GOOD-APP", 200));
  const resp = await fireFetch(
    handlers,
    new FakeRequest("./app.js")
  );
  assert.equal(resp.body, "GOOD-APP", "precached asset must be served cache-first, not the network 500");
  assert.equal(calls.put.length, 0, "fetch handler must never write network responses into the build cache");
});

test("B-3 attack: a 404 for an uncached path is returned but never cached", async () => {
  const { handlers, calls } = loadSw(async () => new FakeResponse("NOT FOUND", 404));
  const resp = await fireFetch(handlers, new FakeRequest("./missing.txt"));
  assert.equal(resp.status, 404);
  assert.equal(calls.put.length, 0, "non-OK responses must not be cached");
});

test("B-3: offline navigation falls back to the precached index.html instead of undefined", async () => {
  const { handlers, seed } = loadSw(async () => {
    throw new TypeError("offline");
  });
  seed("./index.html", new FakeResponse("GOOD-INDEX", 200));
  const req = new FakeRequest(ORIGIN + "/some/route", { mode: "navigate" });
  const resp = await fireFetch(handlers, req);
  assert.ok(resp, "offline navigation must not respondWith(undefined)");
  assert.equal(resp.body, "GOOD-INDEX");
});

// --- B-2: page-side update decision (app.js) ---

test("B-2: app.js defers updates while unlocked/backup is shown and ignores first visit", async () => {
  const mod = await import("../app.js");
  assert.equal(typeof mod.swUpdateDecision, "function", "app.js must export swUpdateDecision");
  const d = mod.swUpdateDecision;
  // First visit: no prior controller -> never reload/activate spuriously.
  assert.equal(d({ hadController: false, sessionActive: false, backupVisible: false }), "ignore");
  // Attack: update lands mid-backup of the shown-once 24-word phrase.
  assert.equal(d({ hadController: true, sessionActive: true, backupVisible: true }), "defer");
  // Active unlocked session, phrase already dismissed: still defer.
  assert.equal(d({ hadController: true, sessionActive: true, backupVisible: false }), "defer");
  // Backup visible is enough on its own.
  assert.equal(d({ hadController: true, sessionActive: false, backupVisible: true }), "defer");
  // Locked and nothing shown: safe to apply.
  assert.equal(d({ hadController: true, sessionActive: false, backupVisible: false }), "apply");
  // Reload exactly once.
  assert.equal(
    d({ hadController: true, sessionActive: false, backupVisible: false, alreadyReloading: true }),
    "ignore"
  );
});

test("B-2: app.js captures hadController before register() and defers via SKIP_WAITING", () => {
  const hadIdx = appJs.indexOf("hadController");
  const regIdx = appJs.indexOf(".register(");
  assert.ok(hadIdx !== -1 && regIdx !== -1 && hadIdx < regIdx,
    "hadController must be captured before navigator.serviceWorker.register()");
  assert.ok(appJs.includes('"SKIP_WAITING"'), "app.js must ask the waiting worker to activate only when safe");
  assert.ok((appJs.match(/swUpdateDecision/g) || []).length >= 3,
    "controllerchange and waiting-worker paths must both consult swUpdateDecision");
  assert.ok(appJs.includes("pendingUpdate"), "app.js must remember a deferred update and apply it after lock");
});
