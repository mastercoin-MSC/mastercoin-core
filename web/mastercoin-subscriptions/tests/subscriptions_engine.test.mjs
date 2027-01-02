import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  EXODUS_ADDRESSES,
  MAX_DRAFT_URI_LEN,
  MAX_INT_8_BYTES,
  MAX_INTERVAL_BLOCKS,
  MAX_SETTLED_PERIODS_PER_SUBSCRIPTION,
  MAX_SUBSCRIPTION_LABEL_LEN,
  MAX_SUBSCRIPTION_PERIOD_SECONDS,
  MAX_TRACKED_SUBSCRIPTIONS,
  MIN_SUBSCRIPTION_PERIOD_SECONDS,
  PROTOCOL_FEE_BPS,
  RETIRED_ADDRESS_PREFIXES,
  SECONDS_PER_BLOCK,
  SECONDS_PER_DAY,
  SubscriptionBook,
  authorizeRenewalCharge,
  buildMandateDraftUri,
  calculateProRataRefund,
  computeCreatorMrrSummary,
  computeSpendCapSummary,
  createSubscriberMandate,
  createSubscriptionPlan,
  exportMandatesCsv,
  formatAtomic,
  generateRenewalSchedule,
  parseDecimalToAtomic,
  parseMandateDraftUri,
  pauseMandate,
  resumeMandate,
  revokeMandateWithReceipt,
  sanitizeCsvCell,
  sha256Hex,
  validateAddress,
  validateSubscriptionPlan,
  verifyCancellationReceipt,
} from "../subscriptions_engine.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_DIR = path.resolve(__dirname, "..");

const MAINNET_CREATOR = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
const MAINNET_SUBSCRIBER = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
const MAINNET_P2SH = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";
const MAINNET_UNIFIED = "msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
const SIGNET_UNIFIED = "smsc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
const BASE_UNIX = 1767312000n;

function samplePlan(overrides = {}) {
  return createSubscriptionPlan({
    planId: "creator-pro-monthly",
    merchantLabel: "Sapphire Research Collective",
    tierName: "Patron Pro",
    creatorAddress: MAINNET_CREATOR,
    network: "mainnet",
    propertyId: 31n,
    perCycleAtomic: 2500000000n, // 25.00000000 USDT
    intervalMode: "days",
    intervalValue: 30n,
    maxRenewals: 12n,
    graceWindowSeconds: 259200n, // 3 days
    protocolFeeBps: 0n,
    cancellationPolicy: "pro_rata",
    autoApproveDefault: true,
    ...overrides,
  });
}

function sampleMandate(overrides = {}) {
  return createSubscriberMandate({
    planId: "creator-pro-monthly",
    subscriberAddress: MAINNET_SUBSCRIBER,
    creatorAddress: MAINNET_CREATOR,
    network: "mainnet",
    propertyId: 31n,
    maxPerPeriodAtomic: 2500000000n,
    maxLifetimeAtomic: 30000000000n,
    periodSeconds: 30n * SECONDS_PER_DAY,
    graceWindowSeconds: 259200n,
    maxRenewals: 12n,
    startUnix: BASE_UNIX,
    merchantLabel: "Sapphire Research Collective",
    autoApproveUnderCap: true,
    cancellationPolicy: "pro_rata",
    ...overrides,
  });
}

// ============================================================================
// 1. Cryptographic & Formatting Primitives
// ============================================================================

test("sha256Hex matches standard FIPS 180-4 test vectors", () => {
  assert.equal(
    sha256Hex(""),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  );
  assert.equal(
    sha256Hex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );
});

test("formatAtomic and parseDecimalToAtomic preserve exact BigInt precision", () => {
  assert.equal(formatAtomic(2500000000n), "25.00000000");
  assert.equal(formatAtomic(1n), "0.00000001");
  assert.equal(parseDecimalToAtomic("25.00000001"), 2500000001n);
  assert.equal(parseDecimalToAtomic("92233720368.54775807"), MAX_INT_8_BYTES);
  assert.throws(() => parseDecimalToAtomic("92233720368.54775808"), RangeError);
  assert.throws(() => parseDecimalToAtomic("-1.0"), RangeError);
  assert.throws(() => parseDecimalToAtomic("1.000000001"), RangeError);
});

// ============================================================================
// 2. Plan Builder & Protocol Bounds Parity (subscriptions.rs)
// ============================================================================

test("createSubscriptionPlan builds valid plans across days, blocks, and seconds with 0% protocol fee", () => {
  const daysPlan = samplePlan();
  assert.equal(validateSubscriptionPlan(daysPlan), true);
  assert.equal(daysPlan.periodSeconds, 30n * SECONDS_PER_DAY);
  assert.equal(daysPlan.maxLifetimeAtomic, 30000000000n);
  assert.equal(daysPlan.protocolFeeBps, PROTOCOL_FEE_BPS);
  assert.equal(daysPlan.protocolFeeAtomic, 0n);
  assert.equal(daysPlan.creatorNetPerCycleAtomic, daysPlan.perCycleAtomic);

  const blocksPlan = samplePlan({
    planId: "blocks-weekly",
    intervalMode: "blocks",
    intervalValue: 1008n,
    creatorAddress: MAINNET_P2SH,
  });
  assert.equal(blocksPlan.periodSeconds, 1008n * SECONDS_PER_BLOCK);

  const minSecPlan = samplePlan({
    planId: "min-sec",
    intervalMode: "seconds",
    intervalValue: MIN_SUBSCRIPTION_PERIOD_SECONDS,
    graceWindowSeconds: 0n,
    creatorAddress: MAINNET_UNIFIED,
  });
  assert.equal(minSecPlan.periodSeconds, 60n);

  const signetPlan = samplePlan({
    planId: "signet-patron",
    network: "signet",
    creatorAddress: SIGNET_UNIFIED,
  });
  assert.equal(signetPlan.network, "signet");
});

test("createSubscriptionPlan enforces 0% protocol fee invariant and Rust subscriptions.rs bounds", () => {
  // Non-zero protocol fee rejected
  assert.throws(() => samplePlan({ protocolFeeBps: 1n }), /0% protocol fee/);
  assert.throws(() => samplePlan({ protocolFeeBps: 250n }), /0% protocol fee/);

  // Interval out of bounds (< 60s, > 365d, negative, zero, overflow blocks)
  assert.throws(() => samplePlan({ intervalMode: "seconds", intervalValue: 59n }), RangeError);
  assert.throws(() => samplePlan({ intervalMode: "seconds", intervalValue: 0n }), RangeError);
  assert.throws(() => samplePlan({ intervalMode: "seconds", intervalValue: -60n }), RangeError);
  assert.throws(
    () => samplePlan({ intervalMode: "seconds", intervalValue: MAX_SUBSCRIPTION_PERIOD_SECONDS + 1n }),
    RangeError
  );
  assert.throws(() => samplePlan({ intervalMode: "days", intervalValue: 366n }), RangeError);
  assert.throws(
    () => samplePlan({ intervalMode: "blocks", intervalValue: MAX_INTERVAL_BLOCKS + 1n }),
    RangeError
  );

  // Amounts out of Omni consensus bounds
  assert.throws(() => samplePlan({ perCycleAtomic: 0n }), RangeError);
  assert.throws(() => samplePlan({ perCycleAtomic: -100n }), RangeError);
  assert.throws(() => samplePlan({ perCycleAtomic: MAX_INT_8_BYTES + 1n }), RangeError);
  // Overflow when perCycleAtomic * maxRenewals > MAX_INT_8_BYTES
  assert.throws(
    () => samplePlan({ perCycleAtomic: MAX_INT_8_BYTES / 2n + 1n, maxRenewals: 2n }),
    /MAX_INT_8_BYTES/
  );

  // Max renewals > MAX_SETTLED_PERIODS_PER_SUBSCRIPTION (4096)
  assert.throws(
    () => samplePlan({ maxRenewals: BigInt(MAX_SETTLED_PERIODS_PER_SUBSCRIPTION) + 1n }),
    RangeError
  );
  assert.throws(() => samplePlan({ maxRenewals: 0n }), RangeError);

  // Grace window exceeding periodSeconds or MAX_GRACE_WINDOW_SECONDS
  assert.throws(
    () => samplePlan({ intervalMode: "seconds", intervalValue: 120n, graceWindowSeconds: 121n }),
    RangeError
  );

  // Label bounds (empty, whitespace-only, control chars, > 80 UTF-8 bytes)
  assert.throws(() => samplePlan({ merchantLabel: "" }), RangeError);
  assert.throws(() => samplePlan({ merchantLabel: "   " }), RangeError);
  assert.throws(() => samplePlan({ merchantLabel: "Bad\nLabel" }), RangeError);
  assert.throws(() => samplePlan({ merchantLabel: "A".repeat(MAX_SUBSCRIPTION_LABEL_LEN + 1) }), RangeError);
  // 4-byte emoji * 21 = 84 UTF-8 bytes > 80
  assert.throws(() => samplePlan({ merchantLabel: "🚀".repeat(21) }), RangeError);

  // ExodusAddress and mainnet native SegWit/Taproot rejected
  for (const exodus of EXODUS_ADDRESSES) {
    assert.throws(() => validateAddress(exodus, "mainnet"), /ExodusAddress/);
  }
  assert.throws(
    () => samplePlan({ creatorAddress: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" }),
    /native SegWit/
  );
});

// ============================================================================
// 3. Subscriber Mandate, Spend-Cap, Renewal & Adversarial Bypass Tests
// ============================================================================

test("mandate validation rejects self-address, cap inversion, zero mandateId, and inverted timestamps", () => {
  assert.throws(
    () => sampleMandate({ subscriberAddress: MAINNET_CREATOR, creatorAddress: MAINNET_CREATOR }),
    /distinct/
  );
  assert.throws(
    () => sampleMandate({ maxPerPeriodAtomic: 500n, maxLifetimeAtomic: 499n }),
    /maxLifetimeAtomic/
  );
  assert.throws(() => sampleMandate({ mandateId: "0".repeat(64) }), /all zeros/);
  assert.throws(() => sampleMandate({ startUnix: 1000n, expiresAtUnix: 1000n }), /strictly greater/);
  assert.throws(() => sampleMandate({ startUnix: 1000n, expiresAtUnix: 999n }), /strictly greater/);
});

test("authorizeRenewalCharge enforces per-period cap, lifetime cap, anti-replay, timing, and manual tap", () => {
  let mandate = sampleMandate({
    maxPerPeriodAtomic: 1000n,
    maxLifetimeAtomic: 2500n,
    periodSeconds: 3600n,
    graceWindowSeconds: 600n,
    maxRenewals: 5n,
    startUnix: 10000n,
    expiresAtUnix: 30000n,
    autoApproveUnderCap: true,
  });

  // Premature charge before period 0 starts
  assert.throws(
    () =>
      authorizeRenewalCharge(
        mandate,
        { mandateId: mandate.mandateId, periodIndex: 0n, amountAtomic: 1000n, billedAtUnix: 9999n, dueByUnix: 12000n },
        { nowUnix: 9999n }
      ),
    /has not started/
  );

  // Spend-cap bypass: surprise price hike > maxPerPeriodAtomic
  assert.throws(
    () =>
      authorizeRenewalCharge(
        mandate,
        { mandateId: mandate.mandateId, periodIndex: 0n, amountAtomic: 1001n, billedAtUnix: 10000n, dueByUnix: 12000n },
        { nowUnix: 10010n }
      ),
    /price hike blocked/
  );

  // Valid period 0 charge
  const r0 = authorizeRenewalCharge(
    mandate,
    { mandateId: mandate.mandateId, periodIndex: 0n, amountAtomic: 1000n, billedAtUnix: 10000n, dueByUnix: 12000n },
    { nowUnix: 10010n }
  );
  mandate = r0.mandate;
  assert.equal(r0.payment.protocolFeeAtomic, 0n);
  assert.equal(r0.payment.creatorNetAtomic, 1000n);
  assert.equal(r0.payment.remainingLifetimeCapAtomic, 1500n);

  // Double-renewal / replay of period 0 blocked without mutating state
  assert.throws(
    () =>
      authorizeRenewalCharge(
        mandate,
        { mandateId: mandate.mandateId, periodIndex: 0n, amountAtomic: 1000n, billedAtUnix: 10010n, dueByUnix: 12000n },
        { nowUnix: 10020n }
      ),
    /duplicate replay blocked/
  );
  assert.equal(mandate.cumulativePaidAtomic, 1000n);

  // Premature charge for period 1 before startUnix + periodSeconds (13600)
  assert.throws(
    () =>
      authorizeRenewalCharge(
        mandate,
        { mandateId: mandate.mandateId, periodIndex: 1n, amountAtomic: 1000n, billedAtUnix: 13500n, dueByUnix: 15000n },
        { nowUnix: 13599n }
      ),
    /premature charge/
  );

  // Valid period 1 charge
  const r1 = authorizeRenewalCharge(
    mandate,
    { mandateId: mandate.mandateId, periodIndex: 1n, amountAtomic: 1000n, billedAtUnix: 13600n, dueByUnix: 15000n },
    { nowUnix: 13600n }
  );
  mandate = r1.mandate;
  assert.equal(mandate.cumulativePaidAtomic, 2000n);

  // Lifetime spend-cap bypass: period 2 asks for 600n (2000 + 600 > 2500)
  assert.throws(
    () =>
      authorizeRenewalCharge(
        mandate,
        { mandateId: mandate.mandateId, periodIndex: 2n, amountAtomic: 600n, billedAtUnix: 17200n, dueByUnix: 19000n },
        { nowUnix: 17200n }
      ),
    /maxLifetimeAtomic/
  );

  // Valid partial charge within remaining lifetime cap (500n)
  const r2 = authorizeRenewalCharge(
    mandate,
    { mandateId: mandate.mandateId, periodIndex: 2n, amountAtomic: 500n, billedAtUnix: 17200n, dueByUnix: 19000n },
    { nowUnix: 17200n }
  );
  mandate = r2.mandate;
  const capSummary = computeSpendCapSummary(mandate);
  assert.equal(capSummary.remainingLifetimeAtomic, 0n);
  assert.equal(capSummary.utilizationBps, 10000n);
  assert.equal(capSummary.remainingMaxCycles, 0n);

  // Manual tap gate when autoApproveUnderCap === false
  const manualMandate = sampleMandate({ autoApproveUnderCap: false, startUnix: 10000n, expiresAtUnix: 50000n });
  assert.throws(
    () =>
      authorizeRenewalCharge(
        manualMandate,
        { mandateId: manualMandate.mandateId, periodIndex: 0n, amountAtomic: 100n, billedAtUnix: 10000n, dueByUnix: 12000n },
        { nowUnix: 10005n, explicitUserTap: false }
      ),
    /explicitUserTap required/
  );
  const manualOk = authorizeRenewalCharge(
    manualMandate,
    { mandateId: manualMandate.mandateId, periodIndex: 0n, amountAtomic: 100n, billedAtUnix: 10000n, dueByUnix: 12000n },
    { nowUnix: 10005n, explicitUserTap: true }
  );
  assert.equal(manualOk.payment.amountAtomic, 100n);
});

// ============================================================================
// 4. Pro-Rata Refund Conservation & 1-Click Irrevocable Revocation
// ============================================================================

test("calculateProRataRefund guarantees exact BigInt conservation across prime/odd amounts", () => {
  const periodStart = 1000000n;
  const periodEnd = 1000000n + 3n * SECONDS_PER_DAY; // 259200s
  const cycleAmount = 100000001n; // odd atomic amount

  // Mid-cycle cancel at odd second offset
  const mid = calculateProRataRefund(cycleAmount, periodStart, periodEnd, periodStart + 99991n);
  assert.equal(mid.conserved, true);
  assert.equal(mid.creatorEarnedAtomic + mid.subscriberRefundAtomic, cycleAmount);
  assert.equal(mid.protocolFeeAtomic, 0n);
  assert.ok(mid.subscriberRefundAtomic > 0n && mid.creatorEarnedAtomic > 0n);

  // Cancel at or before start -> 100% refund
  const atStart = calculateProRataRefund(cycleAmount, periodStart, periodEnd, periodStart);
  assert.equal(atStart.subscriberRefundAtomic, cycleAmount);
  assert.equal(atStart.creatorEarnedAtomic, 0n);

  // Cancel at or after end -> 0% refund
  const atEnd = calculateProRataRefund(cycleAmount, periodStart, periodEnd, periodEnd);
  assert.equal(atEnd.subscriberRefundAtomic, 0n);
  assert.equal(atEnd.creatorEarnedAtomic, cycleAmount);

  // Invalid period bounds rejected
  assert.throws(() => calculateProRataRefund(cycleAmount, periodEnd, periodStart, periodStart), RangeError);
});

test("pause, resume, and 1-click irrevocable revoke block reactivation and verify receipt offline", () => {
  let mandate = sampleMandate({
    startUnix: BASE_UNIX,
    periodSeconds: 30n * SECONDS_PER_DAY,
    maxPerPeriodAtomic: 3000000000n,
    maxLifetimeAtomic: 36000000000n,
  });

  // Settle period 0
  mandate = authorizeRenewalCharge(
    mandate,
    { mandateId: mandate.mandateId, periodIndex: 0n, amountAtomic: 3000000000n, billedAtUnix: BASE_UNIX, dueByUnix: BASE_UNIX + 1000n },
    { nowUnix: BASE_UNIX + 10n }
  ).mandate;

  // Pause blocks charges
  mandate = pauseMandate(mandate, BASE_UNIX + 500n);
  assert.equal(mandate.status, "paused");
  assert.throws(
    () =>
      authorizeRenewalCharge(
        mandate,
        { mandateId: mandate.mandateId, periodIndex: 1n, amountAtomic: 3000000000n, billedAtUnix: BASE_UNIX + 30n * SECONDS_PER_DAY, dueByUnix: BASE_UNIX + 31n * SECONDS_PER_DAY },
        { nowUnix: BASE_UNIX + 30n * SECONDS_PER_DAY }
      ),
    /paused/
  );

  // Resume works before expiry, fails after expiry
  assert.throws(() => resumeMandate(mandate, mandate.expiresAtUnix), /expired/);
  mandate = resumeMandate(mandate, BASE_UNIX + 600n);
  assert.equal(mandate.status, "active");

  // 1-click irrevocable revoke mid-cycle (day 10 of 30 -> 2/3 refund = 20.00000000)
  const cancelAt = BASE_UNIX + 10n * SECONDS_PER_DAY;
  const { mandate: revoked, receipt } = revokeMandateWithReceipt(mandate, cancelAt, "user_clicked_revoke");
  assert.equal(revoked.status, "cancelled");
  assert.equal(receipt.irrevocable, true);
  assert.equal(receipt.proRataRefund.subscriberRefundAtomic, 2000000000n);
  assert.equal(receipt.proRataRefund.creatorEarnedAtomic, 1000000000n);
  assert.equal(verifyCancellationReceipt(receipt, revoked), true);

  // Tampered receipt fails offline verification
  assert.equal(
    verifyCancellationReceipt({ ...receipt, cumulativePaidAtomic: 0n }, revoked),
    false
  );

  // Revoked mandate cannot be reactivated, paused, double-revoked, or charged
  assert.throws(() => resumeMandate(revoked, cancelAt + 10n), /permanently cancelled/);
  assert.throws(() => pauseMandate(revoked, cancelAt + 10n), /permanently cancelled/);
  assert.throws(() => revokeMandateWithReceipt(revoked, cancelAt + 10n), /already permanently cancelled/);
  assert.throws(
    () =>
      authorizeRenewalCharge(
        revoked,
        { mandateId: revoked.mandateId, periodIndex: 1n, amountAtomic: 3000000000n, billedAtUnix: BASE_UNIX + 30n * SECONDS_PER_DAY, dueByUnix: BASE_UNIX + 31n * SECONDS_PER_DAY },
        { nowUnix: BASE_UNIX + 30n * SECONDS_PER_DAY }
      ),
    /permanently cancelled/
  );

  // Schedule reflects revoked state
  const schedule = generateRenewalSchedule(revoked, { nowUnix: cancelAt, maxItems: 3 });
  assert.equal(schedule[0].state, "settled");
  assert.equal(schedule[1].state, "revoked");
});

// ============================================================================
// 5. Canonical `mastercoin-draft://pay?` URI Generator & Strict Parser
// ============================================================================

test("buildMandateDraftUri and parseMandateDraftUri round-trip cleanly", () => {
  const plan = samplePlan();
  const uri = buildMandateDraftUri(plan);
  assert.ok(uri.startsWith("mastercoin-draft://pay?mode=subscription&"));
  assert.ok(uri.length <= MAX_DRAFT_URI_LEN);

  const parsed = parseMandateDraftUri(uri);
  assert.equal(parsed.creatorAddress, plan.creatorAddress);
  assert.equal(parsed.network, plan.network);
  assert.equal(parsed.propertyId, plan.propertyId);
  assert.equal(parsed.maxPerPeriodAtomic, plan.perCycleAtomic);
  assert.equal(parsed.maxLifetimeAtomic, plan.maxLifetimeAtomic);
  assert.equal(parsed.periodSeconds, plan.periodSeconds);
  assert.equal(parsed.graceWindowSeconds, plan.graceWindowSeconds);
  assert.equal(parsed.maxRenewals, plan.maxRenewals);
  assert.equal(parsed.protocolFeeBps, 0n);
  assert.equal(parsed.merchantLabel, plan.merchantLabel);
});

test("parseMandateDraftUri rejects retired prefixes (mscp1/tmscp1/mscq1/mscpool1), non-zero fees, and malformed inputs", () => {
  const baseUri = buildMandateDraftUri(samplePlan());

  // Every retired prefix must be rejected
  for (const prefix of RETIRED_ADDRESS_PREFIXES) {
    const retiredAddr = `${prefix}qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq`;
    const badUri = baseUri.replace(MAINNET_CREATOR, retiredAddr);
    assert.throws(() => parseMandateDraftUri(badUri), /retired/);
  }

  // Wrong scheme
  assert.throws(() => parseMandateDraftUri(baseUri.replace("mastercoin-draft://", "bitcoin://")), /canonical prefix/);
  // Non-zero protocol fee
  assert.throws(() => parseMandateDraftUri(baseUri.replace("fee_bps=0", "fee_bps=10")), /fee_bps/);
  // Duplicate key
  assert.throws(() => parseMandateDraftUri(`${baseUri}&prop=31`), /duplicate parameter/);
  // Unknown key
  assert.throws(() => parseMandateDraftUri(`${baseUri}&evil=1`), /unknown parameter/);
  // Leading-zero integer
  assert.throws(() => parseMandateDraftUri(baseUri.replace("prop=31", "prop=031")), /canonical non-negative/);
  // Fragment injection
  assert.throws(() => parseMandateDraftUri(`${baseUri}#frag`), /fragment/);
  // Oversized URI
  assert.throws(() => parseMandateDraftUri(`${baseUri}${"a".repeat(MAX_DRAFT_URI_LEN)}`), /length/);
});

// ============================================================================
// 6. Creator MRR Summary, SubscriptionBook Bounds & CSV Formula Neutralization
// ============================================================================

test("computeCreatorMrrSummary computes exact BigInt MRR/ARR and excludes paused/cancelled/expired", () => {
  const book = new SubscriptionBook();
  const m1 = sampleMandate({
    planId: "monthly-30d",
    maxPerPeriodAtomic: 3000000000n, // 30 USDT / 30d -> 30 USDT MRR
    maxLifetimeAtomic: 36000000000n,
    periodSeconds: 30n * SECONDS_PER_DAY,
    startUnix: BASE_UNIX,
  });
  const m2 = sampleMandate({
    planId: "daily-1d",
    subscriberAddress: MAINNET_P2SH,
    maxPerPeriodAtomic: 100000000n, // 1 USDT / 1d -> 30 USDT MRR
    maxLifetimeAtomic: 36500000000n,
    periodSeconds: SECONDS_PER_DAY,
    graceWindowSeconds: 3600n,
    startUnix: BASE_UNIX,
  });
  const m3 = sampleMandate({
    planId: "paused-plan",
    subscriberAddress: MAINNET_UNIFIED,
    maxPerPeriodAtomic: 9900000000n,
    maxLifetimeAtomic: 99000000000n,
    periodSeconds: 30n * SECONDS_PER_DAY,
    startUnix: BASE_UNIX,
  });
  const m4 = sampleMandate({
    planId: "revoked-plan",
    subscriberAddress: MAINNET_SUBSCRIBER,
    maxPerPeriodAtomic: 5000000000n,
    maxLifetimeAtomic: 50000000000n,
    periodSeconds: 30n * SECONDS_PER_DAY,
    startUnix: BASE_UNIX + 1n,
  });
  const m5 = sampleMandate({
    planId: "expired-plan",
    subscriberAddress: MAINNET_SUBSCRIBER,
    maxPerPeriodAtomic: 4000000000n,
    maxLifetimeAtomic: 40000000000n,
    periodSeconds: 30n * SECONDS_PER_DAY,
    startUnix: BASE_UNIX,
    expiresAtUnix: BASE_UNIX + 50n,
  });

  book.registerMandate(m1);
  book.registerMandate(m2);
  book.registerMandate(m3);
  book.registerMandate(m4);
  book.registerMandate(m5);
  book.pause(m3.mandateId, BASE_UNIX + 10n);
  book.revokeWithReceipt(m4.mandateId, BASE_UNIX + 20n);

  // Duplicate registration blocked
  assert.throws(() => book.registerMandate(m1), /duplicate mandateId/);

  const summary = book.mrrSummary({ nowUnix: BASE_UNIX + 100n });
  assert.equal(summary.activeCount, 2);
  assert.equal(summary.pausedCount, 1);
  assert.equal(summary.cancelledCount, 1);
  assert.equal(summary.expiredCount, 1);
  assert.equal(summary.totalMrrAtomic, 6000000000n);
  assert.equal(summary.protocolFeesAtomic, 0n);
});

test("SubscriptionBook enforces MAX_TRACKED_SUBSCRIPTIONS (256) capacity limit", () => {
  const book = new SubscriptionBook();
  for (let i = 0; i < MAX_TRACKED_SUBSCRIPTIONS; i++) {
    book.registerMandate(
      sampleMandate({
        planId: `plan-${i}`,
        startUnix: BASE_UNIX + BigInt(i),
      })
    );
  }
  assert.equal(book.size, MAX_TRACKED_SUBSCRIPTIONS);
  assert.throws(
    () => book.registerMandate(sampleMandate({ planId: "overflow-plan", startUnix: BASE_UNIX + 9999n })),
    /capacity limit/
  );
});

test("CSV export neutralizes spreadsheet formula injection (=, +, -, @, tab, CR/LF)", () => {
  assert.equal(sanitizeCsvCell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
  assert.equal(sanitizeCsvCell("+1+1"), "'+1+1");
  assert.equal(sanitizeCsvCell("-2+3"), "'-2+3");
  assert.equal(sanitizeCsvCell("@SUM(1+1)"), "'@SUM(1+1)");
  assert.equal(sanitizeCsvCell("  =HYPERLINK(\"http://evil\")"), "\"'  =HYPERLINK(\"\"http://evil\"\")\"");
  assert.equal(sanitizeCsvCell("safe, \"quoted\"\nline2"), "\"safe, \"\"quoted\"\" line2\"");

  const hostileMandate = sampleMandate({ merchantLabel: "=HYPERLINK(\"http://evil\",\"Click\")" });
  const csv = exportMandatesCsv([hostileMandate]);
  const dataRow = csv.split("\n")[1];
  assert.ok(dataRow.includes("\"'=HYPERLINK("), "hostile merchantLabel must be neutralized with leading quote");
});

// ============================================================================
// 7. Static HTML/CSS/JS Security Hygiene (Strict CSP, Zero innerHTML, Zero Inline)
// ============================================================================

test("static security hygiene: strict CSP, zero innerHTML, zero inline scripts/styles, zero external CDNs", () => {
  const html = fs.readFileSync(path.join(APP_DIR, "index.html"), "utf8");
  const css = fs.readFileSync(path.join(APP_DIR, "styles.css"), "utf8");
  const appJs = fs.readFileSync(path.join(APP_DIR, "app.js"), "utf8");
  const engineJs = fs.readFileSync(path.join(APP_DIR, "subscriptions_engine.mjs"), "utf8");

  // Exact strict CSP meta tag
  assert.ok(
    html.includes(
      "content=\"default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'\""
    ),
    "index.html must declare the exact strict Content-Security-Policy"
  );

  // Zero inline scripts, inline styles, or inline event handlers
  assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), "no inline <script> blocks allowed");
  assert.ok(!/<style[\s>]/i.test(html), "no inline <style> blocks allowed");
  assert.ok(!/\sstyle\s*=/i.test(html), "no inline style= attributes allowed");
  assert.ok(!/\son[a-z]+\s*=/i.test(html), "no inline on*= event handlers allowed");

  // Zero external CDN URLs in HTML/CSS
  assert.ok(!/https?:\/\//i.test(html), "index.html must have zero external http/https dependencies");
  assert.ok(!/https?:\/\//i.test(css), "styles.css must have zero external http/https dependencies");

  // Zero innerHTML / dangerous sinks in JS
  for (const [name, src] of [
    ["app.js", appJs],
    ["subscriptions_engine.mjs", engineJs],
  ]) {
    assert.ok(!/\binnerHTML\b/.test(src), `${name} must not use innerHTML`);
    assert.ok(!/\bouterHTML\b/.test(src), `${name} must not use outerHTML`);
    assert.ok(!/\binsertAdjacentHTML\b/.test(src), `${name} must not use insertAdjacentHTML`);
    assert.ok(!/\bdocument\.write\b/.test(src), `${name} must not use document.write`);
    assert.ok(!/\beval\s*\(/.test(src), `${name} must not use eval()`);
    assert.ok(!/\bnew\s+Function\b/.test(src), `${name} must not use new Function()`);
    assert.ok(!/\.style\./.test(src), `${name} must not mutate inline .style properties`);
  }
});
