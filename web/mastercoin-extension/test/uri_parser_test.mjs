import test from "node:test";
import assert from "node:assert/strict";
import {
  MAINNET_EXODUS_ADDRESS,
  TESTNET_EXODUS_ADDRESS,
  parseExactWillets,
  parseMastercoinUri,
} from "../uri_parser.js";

test("parses valid mainnet mastercoin URI with exact BigInt willets", () => {
  const parsed = parseMastercoinUri(
    "mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?property=31&amount=123.45678901&label=Alice%20Shop&message=Invoice+42",
    { expectedNetwork: "mainnet" }
  );
  assert.equal(parsed.scheme, "mastercoin");
  assert.equal(parsed.address, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
  assert.equal(parsed.inferred_network, "mainnet");
  assert.equal(parsed.property_id, 31);
  assert.equal(parsed.amount_atomic, "12345678901");
  assert.equal(parsed.label, "Alice Shop");
  assert.equal(parsed.message, "Invoice 42");
});

test("rejects duplicate query params, unknown req-*, and Exodus recipients", () => {
  assert.throws(
    () =>
      parseMastercoinUri(
        "mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=1.0&amount=999.0"
      ),
    /Duplicate query parameter/
  );
  assert.throws(
    () =>
      parseMastercoinUri(
        "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?req-future=1"
      ),
    /required BIP-21/
  );
  assert.throws(
    () => parseMastercoinUri(`mastercoin:${MAINNET_EXODUS_ADDRESS}?property=1&amount=1`),
    /Exodus/
  );
  assert.throws(
    () => parseMastercoinUri(`mastercoin:${TESTNET_EXODUS_ADDRESS}?property=1&amount=1`),
    /Exodus/
  );
});

test("rejects network mismatch, authority prefix, control chars, mixed-case bech32, and bad decimals", () => {
  assert.throws(
    () =>
      parseMastercoinUri(
        "mastercoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx?property=1&amount=1",
        { expectedNetwork: "mainnet" }
      ),
    /mismatches expected/
  );
  assert.throws(
    () => parseMastercoinUri("mastercoin://bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
    /Authority prefix/
  );
  assert.throws(
    () =>
      parseMastercoinUri(
        "mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?label=bad%0Aline"
      ),
    /control character/
  );
  assert.throws(
    () => parseMastercoinUri("mastercoin:Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
    /Mixed-case/
  );
  assert.throws(() => parseExactWillets("1.000000001"), /Invalid positive/);
  assert.throws(() => parseExactWillets("1e5"), /Invalid positive/);
  assert.throws(() => parseExactWillets("0.00000000"), /greater than zero/);
});
