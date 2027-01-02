import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "../public");
const require = createRequire(import.meta.url);
const sim = require(path.join(PUBLIC_DIR, "vault-sim.js"));

const MSC = sim.WILLETS_PER_MSC;

test("vault starts at #982700 with 100 MSC spendable and active Savings + RL marks", () => {
  const s = sim.createInitialState();
  assert.equal(s.height, 982700);
  assert.equal(s.propertyId, 1);
  assert.equal(s.spendable, 100 * MSC);
  assert.equal(s.reserve, 0);
  assert.equal(s.recipient, 0);
  assert.equal(s.recovery, 0);
  assert.equal(s.savingsActive, true);
  assert.equal(s.savingsWindow, 144);
  assert.equal(s.guardian, "COLD_GUARDIAN");
  assert.equal(s.rlActive, true);
  assert.equal(s.rlCap, 20 * MSC);
  assert.equal(s.rlWindow, 144);
  assert.equal(s.rlRemovalDelay, 1008);
  assert.equal(s.retired, false);
  assert.equal(s.pendingChange, null);
  assert.equal(s.pendingSends.length, 0);
  assert.equal(s.rlEvents.length, 0);
});

test("100 MSC send and Type 4 Send All are rejected when marks are active", () => {
  let s = sim.createInitialState();

  const r100 = sim.attemptSimpleSend(s, 100 * MSC);
  assert.equal(r100.ok, false);
  assert.equal(r100.code, "PKT_ERROR_RATE_LIMIT");
  assert.equal(r100.state.spendable, 100 * MSC);
  assert.equal(r100.state.recipient, 0);

  const rAll = sim.attemptSendAll(r100.state);
  assert.equal(rAll.ok, false);
  assert.equal(rAll.code, "PKT_ERROR_SAVINGS");
  assert.equal(rAll.entry.payloadHex, "0000000401");
  assert.equal(rAll.entry.classCHex, "6a096f6d6e690000000401");
  assert.equal(rAll.state.spendable, 100 * MSC);
  assert.equal(rAll.state.reserve, 0);

  const rMdex = sim.attemptMetaDexTrade(rAll.state, 100 * MSC);
  assert.equal(rMdex.ok, false);
  assert.equal(rMdex.code, "PKT_ERROR_SAVINGS");
});

test("15 MSC send enters SAVINGS_RESERVE and finalizes only after 144 blocks", () => {
  let s = sim.createInitialState();
  const r = sim.attemptSimpleSend(s, 15 * MSC);
  assert.equal(r.ok, true);
  assert.equal(r.pending, true);
  s = r.state;
  assert.equal(s.spendable, 85 * MSC);
  assert.equal(s.reserve, 15 * MSC);
  assert.equal(s.recipient, 0);
  assert.equal(s.pendingSends.length, 1);
  assert.equal(s.pendingSends[0].finalizesAt, 982700 + 144);
  assert.equal(sim.getRateLimitSpent(s), 15 * MSC);

  // Advance 143 blocks: still trapped in SAVINGS_RESERVE.
  s = sim.advanceBlocks(s, 143).state;
  assert.equal(s.height, 982700 + 143);
  assert.equal(s.reserve, 15 * MSC);
  assert.equal(s.recipient, 0);
  assert.equal(s.pendingSends.length, 1);
  // Still inside rolling window (H - 144, H]: 982700 > 982843 - 144 (= 982699).
  assert.equal(sim.getRateLimitSpent(s), 15 * MSC);

  // Advance 1 more block (H = 982844): finalized AND rolling RL window pruned.
  s = sim.advanceBlocks(s, 1).state;
  assert.equal(s.height, 982700 + 144);
  assert.equal(s.reserve, 0);
  assert.equal(s.recipient, 15 * MSC);
  assert.equal(s.pendingSends.length, 0);
  assert.equal(sim.getRateLimitSpent(s), 0);
});

test("Guardian Type 11.1 clawback returns pending SAVINGS_RESERVE to S without refunding RL budget", () => {
  let s = sim.createInitialState();
  s = sim.attemptSimpleSend(s, 15 * MSC).state;
  assert.equal(s.reserve, 15 * MSC);
  assert.equal(sim.getRateLimitSpent(s), 15 * MSC);

  const cb = sim.guardianClawback(s);
  assert.equal(cb.ok, true);
  assert.equal(cb.state.spendable, 100 * MSC);
  assert.equal(cb.state.reserve, 0);
  assert.equal(cb.state.recipient, 0);
  assert.equal(cb.state.pendingSends.length, 0);
  // Clawback must NOT refund rate-limit budget.
  assert.equal(sim.getRateLimitSpent(cb.state), 15 * MSC);
  // Wire payload must be 37 bytes starting with 0000000b01.
  assert.match(cb.entry.payloadHex, /^0000000b01[0-9a-f]{64}$/);
  // Reversed internal byte order check.
  const sentTxid = s.pendingSends[0].txid;
  assert.equal(cb.entry.payloadHex, "0000000b01" + sim.txidToInternalHex(sentTxid));
});

test("Type 10.2 loosen and Type 14 remove RL obey first-announcement-wins", () => {
  let s = sim.createInitialState();
  const r1 = sim.requestLoosen(s, 6);
  assert.equal(r1.ok, true);
  s = r1.state;
  const origEffective = s.pendingChange.effectiveAt;
  assert.equal(origEffective, 982700 + 144);
  assert.equal(r1.entry.payloadHex, "0000000a020000000600");

  // Advance 20 blocks and repeat loosen request: must reject and keep origEffective.
  s = sim.advanceBlocks(s, 20).state;
  const r2 = sim.requestLoosen(s, 1);
  assert.equal(r2.ok, false);
  assert.equal(r2.code, "PKT_ERROR_SAVINGS");
  assert.equal(r2.state.pendingChange.effectiveAt, origEffective);

  // Trying Type 14 while pendingChange is active must also reject without moving clock.
  const r3 = sim.requestRemoveRateLimit(r2.state);
  assert.equal(r3.ok, false);
  assert.equal(r3.code, "PKT_ERROR_RATE_LIMIT");
  assert.equal(r3.state.pendingChange.effectiveAt, origEffective);

  // Guardian cancels loosening.
  const cancel = sim.cancelPendingChange(r3.state);
  assert.equal(cancel.ok, true);
  assert.equal(cancel.entry.payloadHex, "0000000a030000000000");
  assert.equal(cancel.state.pendingChange, null);

  // Now Type 14 schedules 1008-block delayed removal and blocks clock reset.
  const rl1 = sim.requestRemoveRateLimit(cancel.state);
  assert.equal(rl1.ok, true);
  assert.equal(rl1.entry.payloadHex, "0000000e00000001");
  const rlEffective = rl1.state.pendingChange.effectiveAt;
  assert.equal(rlEffective, cancel.state.height + 1008);

  const rlAdv = sim.advanceBlocks(rl1.state, 50).state;
  const rl2 = sim.requestRemoveRateLimit(rlAdv);
  assert.equal(rl2.ok, false);
  assert.equal(rl2.code, "PKT_ERROR_RATE_LIMIT");
  assert.equal(rl2.state.pendingChange.effectiveAt, rlEffective);
});

test("Guardian Type 11.2 emergency sweep bypasses exhausted RL cap, evacuates all MSC, and retires S", () => {
  let s = sim.createInitialState();
  // Burn 100% of the 20 MSC rate-limit cap.
  s = sim.attemptSimpleSend(s, 20 * MSC).state;
  assert.equal(sim.getRateLimitSpent(s), 20 * MSC);
  assert.equal(s.spendable, 80 * MSC);
  assert.equal(s.reserve, 20 * MSC);

  // Confirm ordinary send is now blocked by exhausted rate limit.
  const blocked = sim.attemptSimpleSend(s, 1 * MSC);
  assert.equal(blocked.ok, false);
  assert.equal(blocked.code, "PKT_ERROR_RATE_LIMIT");

  // Also queue a pending loosening to prove sweep clears it.
  s = sim.requestLoosen(blocked.state, 6).state;
  assert.ok(s.pendingChange !== null);

  // Fire Guardian Emergency Sweep.
  const sw = sim.guardianEmergencySweep(s);
  assert.equal(sw.ok, true);
  assert.equal(sw.bypassedRl, true);
  assert.equal(sw.swept, 100 * MSC);
  assert.match(sw.entry.payloadHex, /^0000000b02[0-9a-f]{42}$/);

  const after = sw.state;
  assert.equal(after.spendable, 0);
  assert.equal(after.reserve, 0);
  assert.equal(after.recovery, 100 * MSC);
  assert.equal(after.pendingSends.length, 0);
  assert.equal(after.pendingChange, null);
  assert.equal(after.retired, true);

  // Subsequent attacker sends & loosening requests fail permanently.
  assert.equal(sim.attemptSimpleSend(after, 1 * MSC).ok, false);
  assert.equal(sim.attemptSendAll(after).ok, false);
  assert.equal(sim.requestLoosen(after, 6).ok, false);
  assert.equal(sim.requestRemoveRateLimit(after).ok, false);
});

test("Golden Class C wire encodings match mastercoin-wire::payload byte-for-byte", () => {
  // Type 10 subaction 1 SET_OR_TIGHTEN, window 1008, flags 0
  assert.equal(sim.encodeSavingsMark(1, 1008), "0000000a01000003f000");
  // Type 10 subaction 2 REQUEST_CHANGE_OR_REMOVE, window 0 and window 144
  assert.equal(sim.encodeSavingsMark(2, 0), "0000000a020000000000");
  assert.equal(sim.encodeSavingsMark(2, 144), "0000000a020000009000");
  // Type 10 subaction 3 CANCEL_PENDING_CHANGE
  assert.equal(sim.encodeSavingsMark(3, 0), "0000000a030000000000");
  // Type 14 property 31
  assert.equal(sim.encodeRateLimitRemove(31), "0000000e0000001f");
  // Type 12 property 31, cap 1e8, window 144, removal_delay 1008
  assert.equal(
    sim.encodeRateLimitMark(31, 100000000, 144, 1008),
    "0000000c0000001f0000000005f5e10000000090000003f0"
  );
  // Type 11 subaction 2 Exodus P2PKH golden vector (payload.rs:2141)
  assert.equal(
    sim.encodeSavingsCompromisedSweep("00946cb2e08075bcbaf157e47bcb67eb2b2339d242"),
    "0000000b0200946cb2e08075bcbaf157e47bcb67eb2b2339d242"
  );
  // Type 11 subaction 2 witness v1 32-byte program golden vector (payload.rs:2152)
  assert.equal(
    sim.encodeSavingsCompromisedSweep("fe" + "22".repeat(32)),
    "0000000b02fe" + "22".repeat(32)
  );
  // Type 0 v1 reversible send: property 1, amount 5e7, window 6 (payload.rs:2176)
  assert.equal(
    sim.encodeSimpleSendReversible(1, 50000000, 6),
    "00010000000000010000000002faf08000000006"
  );
  // Class C OP_RETURN framing ("omni" = 6f6d6e69)
  assert.equal(
    sim.encodeClassC("00000000000000010000000005f5e100"),
    "6a146f6d6e6900000000000000010000000005f5e100"
  );
});

test("Strict CSP, zero inline/unsafe DOM sinks, and SEO/OG/Twitter metadata", () => {
  const html = fs.readFileSync(path.join(PUBLIC_DIR, "vault-sim.html"), "utf8");
  const css = fs.readFileSync(path.join(PUBLIC_DIR, "vault-sim.css"), "utf8");
  const js = fs.readFileSync(path.join(PUBLIC_DIR, "vault-sim.js"), "utf8");

  // Exact strict CSP meta
  assert.match(
    html,
    /http-equiv="Content-Security-Policy"\s+content="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'"/
  );

  // Zero <style>, style="...", on*=, inline <script> bodies
  assert.doesNotMatch(html, /<style[\s>]/i);
  assert.doesNotMatch(html, /\sstyle\s*=/i);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
  const scriptMatches = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  assert.ok(scriptMatches.length >= 4, "expected Sapphire + vault-sim script tags");
  for (const m of scriptMatches) {
    assert.match(m[1], /\bsrc="/i, "script tag must have external src");
    assert.equal(m[2].trim(), "", "script tag must have empty inline body");
  }

  // Required assets and deferred vault-sim.js
  assert.match(html, /src="\/theme-init\.js"/);
  assert.match(html, /href="\/styles\.css\?v=20270102e"/);
  assert.match(html, /href="\/vault-sim\.css\?v=20270102a"/);
  assert.match(html, /src="\/updates\/theme\.js\?v=20270102c"/);
  assert.match(html, /src="\/ux\.js\?v=20270102e"/);
  assert.match(html, /src="\/vault-sim\.js\?v=20270102a"[^>]*defer/);

  // Footer social links kept; no premature links to /swarm.html or /lab.html
  assert.match(html, /class="footer-social"/);
  assert.doesNotMatch(html, /\/swarm\.html|\/lab\.html/);

  // Canonical + OG + Twitter tags
  assert.match(html, /<link rel="canonical" href="https:\/\/mastercoin\.org\/vault-sim\.html"\s*\/>/);
  assert.match(html, /property="og:title"/);
  assert.match(html, /property="og:description"/);
  assert.match(html, /property="og:url" content="https:\/\/mastercoin\.org\/vault-sim\.html"/);
  assert.match(html, /property="og:image" content="https:\/\/mastercoin\.org\/og\/default\.png"/);
  assert.match(html, /name="twitter:card" content="summary_large_image"/);

  // JS safety: zero innerHTML/outerHTML/insertAdjacentHTML/document.write/eval/new Function/.style./network
  assert.doesNotMatch(js, /\.innerHTML\b|\.outerHTML\b|insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function\b/);
  assert.doesNotMatch(js, /\.style\./);
  assert.doesNotMatch(js, /\bfetch\s*\(|XMLHttpRequest|WebSocket|https?:\/\//);

  // CSS safety: zero external URLs
  assert.doesNotMatch(css, /https?:\/\//);
});
