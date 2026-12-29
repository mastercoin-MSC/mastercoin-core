import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  sha256,
  ripemd160,
  inspectLookupInput,
  validateMainnetAddress,
  parseIntegerString,
  formatBaseUnits,
  parseOmniExplorerBalance,
  parseEsploraAddress,
  createPublicBalanceProvider,
  createLookupSession,
} from "../lookup.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");

function hex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

const EXODUS = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
const BECH32_V0 = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";

test("hash implementations match published empty and abc vectors", () => {
  assert.equal(hex(sha256(new Uint8Array())), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(hex(ripemd160(new Uint8Array())), "9c1185a5c5e9fc54612808977ee8f548b2258d31");
  assert.equal(
    hex(sha256(new TextEncoder().encode("abc"))),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );
});

test("mainnet address checksums accept known addresses and reject mutations", () => {
  assert.equal(validateMainnetAddress(EXODUS).ok, true);
  assert.equal(validateMainnetAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").ok, true);
  assert.equal(validateMainnetAddress("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy").ok, true);
  assert.equal(validateMainnetAddress(BECH32_V0).ok, true);
  assert.equal(validateMainnetAddress("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4Q").ok, false);
  assert.equal(validateMainnetAddress("not-an-address").ok, false);
  assert.equal(validateMainnetAddress("tb1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq").reason, "network");
});

test("secrets, recovery material, and private addresses are refused before any request", () => {
  const secret = inspectLookupInput(
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
  );
  assert.equal(secret.ok, false);
  assert.equal(secret.reason, "secret");
  assert.equal(secret.clear, true);

  const seed = inspectLookupInput("mscseed1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq");
  assert.equal(seed.reason, "secret");
  assert.equal(seed.clear, true);

  const wif = inspectLookupInput("5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ");
  assert.equal(wif.reason, "secret");

  const hexKey = inspectLookupInput("11".repeat(32));
  assert.equal(hexKey.reason, "secret");
  assert.equal(hexKey.clear, true);

  const commaPhrase = inspectLookupInput(
    "abandon, abandon, abandon, abandon, abandon, abandon, abandon, abandon, abandon, abandon, abandon, about"
  );
  assert.equal(commaPhrase.reason, "secret");
  assert.equal(commaPhrase.clear, true);

  const numbered = inspectLookupInput(
    "1. abandon 2. abandon 3. abandon 4. abandon 5. abandon 6. abandon 7. abandon 8. abandon 9. abandon 10. abandon 11. abandon 12. about"
  );
  assert.equal(numbered.reason, "secret");
  assert.equal(numbered.clear, true);

  const punctuated = inspectLookupInput(
    "abandon; abandon; abandon; abandon; abandon; abandon; abandon; abandon; abandon; abandon; abandon; about"
  );
  assert.equal(punctuated.reason, "secret");

  const oxHex = inspectLookupInput("0x" + "11".repeat(32));
  assert.equal(oxHex.reason, "secret");
  assert.equal(oxHex.clear, true);

  const spacedHex = inspectLookupInput(("11 ".repeat(32)).trim());
  assert.equal(spacedHex.reason, "secret");
  assert.equal(spacedHex.clear, true);

  const vaultJson = inspectLookupInput('{"mcw_base64":"AAAA","v":1}');
  assert.equal(vaultJson.reason, "secret");
  assert.equal(vaultJson.clear, true);

  const bip38 = inspectLookupInput("6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg");
  assert.equal(bip38.reason, "secret");
  assert.equal(bip38.clear, true);

  const hyphenPhrase = inspectLookupInput(
    "abandon-abandon-abandon-abandon-abandon-abandon-abandon-abandon-abandon-abandon-abandon-about"
  );
  assert.equal(hyphenPhrase.reason, "secret");
  assert.equal(hyphenPhrase.clear, true);

  const underscorePhrase = inspectLookupInput(
    "abandon_abandon_abandon_abandon_abandon_abandon_abandon_abandon_abandon_abandon_abandon_about"
  );
  assert.equal(underscorePhrase.reason, "secret");
  assert.equal(underscorePhrase.clear, true);

  const dottedHex = inspectLookupInput(("11.".repeat(32)).slice(0, -1));
  assert.equal(dottedHex.reason, "secret");
  assert.equal(dottedHex.clear, true);

  const mixed = inspectLookupInput(
    "abandon-abandon_abandon.abandon,abandon;abandon/abandon|abandon abandon:abandon+abandon=about"
  );
  assert.equal(mixed.reason, "secret");
  assert.equal(mixed.clear, true);

  const splitWif = inspectLookupInput("5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvh TVqvbTLvyTJ");
  assert.equal(splitWif.reason, "secret");
  assert.equal(splitWif.clear, true);

  const splitSeed = inspectLookupInput("mscseed1-qqqq-qqqq-qqqq-qqqq-qqqq-qqqq-qqqq");
  assert.equal(splitSeed.reason, "secret");
  assert.equal(splitSeed.clear, true);

  const splitXprv = inspectLookupInput("xprv-9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi");
  assert.equal(splitXprv.reason, "secret");
  assert.equal(splitXprv.clear, true);

  const splitBip38 = inspectLookupInput("6PRVWUbkzzsbcVac2qwfssoUJAN1 Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg");
  assert.equal(splitBip38.reason, "secret");
  assert.equal(splitBip38.clear, true);

  const longRejected = inspectLookupInput("x".repeat(91));
  assert.equal(longRejected.ok, false);
  assert.equal(longRejected.clear, true);

  const priv = inspectLookupInput("msc1qqqqexample");
  assert.equal(priv.reason, "private");
  assert.match(priv.message, /no public balance/i);

  const empty = inspectLookupInput("   ");
  assert.equal(empty.reason, "empty");
});

test("integer formatting never uses floating point", () => {
  assert.equal(formatBaseUnits("168672416783", true), "1686.72416783");
  assert.equal(formatBaseUnits("100000000", true), "1");
  assert.equal(formatBaseUnits("1", true), "0.00000001");
  assert.equal(formatBaseUnits("0", true), "0");
  assert.equal(formatBaseUnits("42", false), "42");
  assert.equal(parseIntegerString("01"), null);
  assert.equal(parseIntegerString("1.5"), null);
  assert.equal(parseIntegerString("-1"), null);
  assert.equal(parseIntegerString("1e8"), null);
});

test("OmniExplorer parser labels MSC/TMSC, keeps property ids, and ignores BTC errors", () => {
  const parsed = parseOmniExplorerBalance({
    balance: [
      {
        id: "1",
        divisible: true,
        value: "168672416783",
        reserved: "0",
        frozen: "0",
        symbol: "OMNI",
      },
      {
        id: "2",
        divisible: true,
        value: "0",
        reserved: "100000000",
        frozen: "200000000",
        symbol: "T-OMNI",
      },
      {
        id: "31",
        divisible: false,
        value: "7",
        reserved: "0",
        frozen: "0",
        symbol: "MSC",
        propertyinfo: { name: "MSC" },
      },
      {
        id: "0",
        error: true,
        errormsg: "temporarily unavailable",
        value: "0",
        symbol: "BTC",
        divisible: true,
      },
    ],
  });
  assert.equal(parsed.ok, true);
  assert.equal(parsed.tokens[0].label, "MSC");
  assert.equal(parsed.tokens[0].formatted, "1686.72416783");
  assert.equal(parsed.tokens[1].label, "TMSC");
  assert.equal(parsed.tokens[1].reservedFormatted, "1");
  assert.equal(parsed.tokens[1].frozenFormatted, "2");
  assert.equal(parsed.tokens[2].label, "MSC (property 31)");
  assert.equal(parsed.tokens[2].formatted, "7");
  assert.equal(parsed.tokens.some((t) => t.id === 0), false);
});

test("OmniExplorer errors and malformed payloads are unavailable, never zero", () => {
  assert.equal(parseOmniExplorerBalance(null).status, "unavailable");
  assert.equal(parseOmniExplorerBalance({ error: true }).status, "unavailable");
  assert.equal(parseOmniExplorerBalance({ balance: "nope" }).status, "unavailable");
  assert.equal(
    parseOmniExplorerBalance({
      balance: [{ id: "1", divisible: true, value: "1.5", reserved: "0", frozen: "0" }],
    }).status,
    "unavailable"
  );
  const oneBad = parseOmniExplorerBalance({
    balance: [
      { id: "1", error: true, errormsg: "temporarily unavailable", value: "0", divisible: true },
      { id: "2", divisible: true, value: "5", reserved: "0", frozen: "0" },
    ],
  });
  assert.equal(oneBad.ok, true);
  assert.equal(oneBad.tokens.find((t) => t.id === 1).status, "unavailable");
  assert.equal(oneBad.tokens.find((t) => t.id === 2).formatted, "0.00000005");
});

test("Esplora parser uses integer sats and rejects malformed stats", () => {
  const ok = parseEsploraAddress(
    {
      address: EXODUS,
      chain_stats: { funded_txo_sum: 667436801372, spent_txo_sum: 667220333598 },
      mempool_stats: { funded_txo_sum: 0, spent_txo_sum: 0 },
    },
    EXODUS
  );
  assert.equal(ok.ok, true);
  assert.equal(ok.confirmedSats, "216467774");
  assert.equal(ok.confirmedFormatted, "2.16467774");

  assert.equal(parseEsploraAddress({ chain_stats: {} }, EXODUS).status, "unavailable");
  assert.equal(
    parseEsploraAddress(
      { chain_stats: { funded_txo_sum: 10, spent_txo_sum: 1 }, mempool_stats: { funded_txo_sum: 0, spent_txo_sum: 0 } },
      EXODUS
    ).status,
    "unavailable"
  );
  assert.equal(
    parseEsploraAddress(
      {
        address: "",
        chain_stats: { funded_txo_sum: 10, spent_txo_sum: 1 },
        mempool_stats: { funded_txo_sum: 0, spent_txo_sum: 0 },
      },
      EXODUS
    ).status,
    "unavailable"
  );
  assert.equal(
    parseEsploraAddress(
      { address: EXODUS, chain_stats: { funded_txo_sum: 1, spent_txo_sum: 2 } },
      EXODUS
    ).status,
    "unavailable"
  );
  assert.equal(
    parseEsploraAddress(
      { address: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", chain_stats: { funded_txo_sum: 1, spent_txo_sum: 0 } },
      EXODUS
    ).status,
    "unavailable"
  );
});

test("provider keeps token and BTC results independent and never fetches refused input", async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), method: init.method || "GET", credentials: init.credentials, referrerPolicy: init.referrerPolicy });
    if (String(url).includes("omniexplorer")) {
      return {
        ok: true,
        async text() {
          return JSON.stringify({
            balance: [
              { id: "1", divisible: true, value: "100000000", reserved: "0", frozen: "0" },
              { id: "0", error: true, value: "0", symbol: "BTC", divisible: true },
            ],
          });
        },
      };
    }
    throw new Error("btc down");
  };
  const provider = createPublicBalanceProvider({ fetchImpl, timeoutMs: 1000 });
  const refused = await provider.lookup("mscseed1deadbeef");
  assert.equal(calls.length, 0);
  assert.equal(refused.refused.reason, "secret");

  const mixed = await provider.lookup(EXODUS);
  assert.equal(mixed.tokens.ok, true);
  assert.equal(mixed.tokens.tokens[0].formatted, "1");
  assert.equal(mixed.btc.ok, false);
  assert.equal(mixed.btc.status, "unavailable");
  assert.equal(calls.length, 2);
  for (const call of calls) {
    assert.equal(call.credentials, "omit");
    assert.equal(call.referrerPolicy, "no-referrer");
  }
});

test("provider timeout and non-JSON bodies become unavailable", async () => {
  const fetchImpl = async () => {
    const err = new Error("aborted");
    err.name = "AbortError";
    throw err;
  };
  const provider = createPublicBalanceProvider({ fetchImpl, timeoutMs: 20 });
  const out = await provider.lookup(EXODUS);
  assert.equal(out.tokens.status, "unavailable");
  assert.equal(out.btc.status, "unavailable");

  const badJson = createPublicBalanceProvider({
    fetchImpl: async () => ({
      ok: true,
      async text() {
        return "<html>nope</html>";
      },
    }),
  });
  const bad = await badJson.lookup(EXODUS);
  assert.equal(bad.tokens.status, "unavailable");
  assert.equal(bad.btc.status, "unavailable");
});

test("lookup page is isolated from the key-handling wallet page", () => {
  const index = fs.readFileSync(path.join(webDir, "index.html"), "utf8");
  const lookup = fs.readFileSync(path.join(webDir, "lookup.html"), "utf8");
  const js = fs.readFileSync(path.join(webDir, "lookup.js"), "utf8");
  const sw = fs.readFileSync(path.join(webDir, "sw.js"), "utf8");
  const buildSh = fs.readFileSync(path.join(webDir, "build.sh"), "utf8");
  const headers = fs.readFileSync(path.join(webDir, "_headers"), "utf8");

  assert.ok(index.includes("connect-src 'self'"));
  assert.ok(!index.includes("api.omniexplorer.info"));
  assert.ok(!index.includes("mempool.space"));
  assert.ok(index.includes('href="./lookup.html"'));
  assert.ok(lookup.includes("connect-src https://api.omniexplorer.info https://mempool.space"));
  assert.ok(!lookup.includes("wasm-unsafe-eval"));
  assert.ok(!lookup.includes("app.js"));
  assert.ok(!lookup.includes("mastercoin_wasm"));
  assert.ok(lookup.includes('name="referrer" content="no-referrer"'));
  assert.ok(!/<script(?![^>]*src=)/i.test(lookup), "lookup.html must not contain inline scripts");

  for (const forbidden of [
    "innerHTML",
    "outerHTML",
    "document.write",
    "eval(",
    "new Function",
    "localStorage",
    "sessionStorage",
    "indexedDB",
    "mastercoin_web_vault",
  ]) {
    assert.ok(!js.includes(forbidden), `lookup.js must not use '${forbidden}'`);
  }
  assert.ok(js.includes('credentials: "omit"'));
  assert.ok(js.includes('referrerPolicy: "no-referrer"'));
  assert.ok(js.includes("createPublicBalanceProvider"));

  assert.ok(sw.includes("./lookup.html"));
  assert.ok(sw.includes("./lookup.js"));
  assert.ok(sw.includes('ev.request.method !== "GET"'));
  assert.ok(sw.includes("reqUrl.origin !== self.location.origin"));
  assert.ok(buildSh.includes("lookup.html"));
  assert.ok(buildSh.includes("lookup.js"));
  assert.ok(buildSh.includes("404.html"), "build.sh must copy 404.html");
  const notFound = fs.readFileSync(path.join(webDir, "404.html"), "utf8");
  assert.ok(notFound.includes("connect-src 'self'"), "404.html must carry the wallet CSP");
  assert.ok(!notFound.includes("api.omniexplorer.info"));
  assert.ok(!/<script/i.test(notFound), "404.html must stay static");
  assert.ok(!notFound.includes("stylesheet"), "404.html must not load an external stylesheet");
  assert.ok(!notFound.includes("favicon"), "404.html must not load a favicon");
  assert.ok(notFound.includes('href="/"'), "404.html must link back to /");
  assert.ok(!notFound.includes("./"), "404.html must not use relative links");
  assert.ok(headers.includes("/lookup.html"));
  assert.ok(headers.includes("https://api.omniexplorer.info"));
});

test("stale lookup generations cannot overwrite a later lookup", () => {
  const session = createLookupSession();
  const first = session.start();
  const second = session.start();
  assert.equal(session.isCurrent(first), false);
  assert.equal(session.isCurrent(second), true);
  const third = session.start();
  assert.equal(session.isCurrent(second), false);
  assert.equal(session.isCurrent(third), true);
});

test("_headers gives every path the wallet CSP and lookup paths only the lookup CSP", () => {
  const headers = fs.readFileSync(path.join(webDir, "_headers"), "utf8");
  const star = headers.split("/lookup")[0];
  assert.match(star, /^\/\*/m);
  assert.ok(star.includes("connect-src 'self'"));
  assert.ok(star.includes("wasm-unsafe-eval"));
  assert.ok(!star.includes("api.omniexplorer.info"));
  for (const pathRule of ["/lookup\n", "/lookup.html\n", "/lookup.html/\n", "/lookup/\n"]) {
    const idx = headers.indexOf(pathRule);
    assert.ok(idx !== -1, `_headers missing ${pathRule.trim()} rule`);
    const block = headers.slice(idx, idx + 500);
    assert.ok(block.includes("! Content-Security-Policy"), `${pathRule.trim()} must detach the default CSP`);
    assert.ok(block.includes("connect-src https://api.omniexplorer.info https://mempool.space"));
    assert.ok(!block.includes("connect-src 'self'"));
    assert.ok(!block.includes("wasm-unsafe-eval"));
  }
});
