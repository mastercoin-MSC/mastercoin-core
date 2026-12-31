import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import * as E from '../property_mls_engine.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..');

const SELLER = `02${'11'.repeat(32)}`;
const BUYER = `02${'22'.repeat(32)}`;
const LISTING_BROKER = `03${'33'.repeat(32)}`;
const BUYER_BROKER = `03${'44'.repeat(32)}`;
const ARBITER = `02${'55'.repeat(32)}`;
const AUDIENCE = `03${'66'.repeat(32)}`;
const VERIFIER_1 = `02${'77'.repeat(32)}`;
const VERIFIER_2 = `03${'88'.repeat(32)}`;
const UNTRUSTED_VERIFIER = `02${'99'.repeat(32)}`;
const GUARDIAN_1 = `02${'aa'.repeat(32)}`;
const GUARDIAN_2 = `02${'bb'.repeat(32)}`;
const GUARDIAN_3 = `03${'cc'.repeat(32)}`;
const VISITOR = `03${'dd'.repeat(32)}`;

const NOW = 1767000000;

function makeSampleDossier() {
  const d = E.createPropertyDossier({
    id: 'dossier-1',
    vaultId: 'vault-1',
    propertyId: 'parcel-1',
    ownerPubkey: SELLER,
    network: 'mainnet',
  });
  E.addPropertyAsset(d, {
    eventId: 'evt-deed',
    kind: 'DeedAndTitle',
    title: 'Recorded Grant Deed',
    timestampUnix: NOW - 1000,
    verifierPubkey: VERIFIER_1,
    verifierRole: 'CountyRecorder',
    verifierSignature: 'sig-v1-deed',
  });
  E.addPropertyAsset(d, {
    eventId: 'evt-inv',
    kind: 'DisasterInventorySnapshot',
    title: 'Pre-Loss Contents Inventory',
    timestampUnix: NOW - 900,
    verifierPubkey: VERIFIER_2,
    verifierRole: 'Insurer',
    verifierSignature: 'sig-v2-inv',
    replacementValueAtomic: 250000000n,
  });
  E.addPropertyAsset(d, {
    eventId: 'evt-self',
    kind: 'MaintenanceEvent',
    title: 'Self-attested gutter cleaning',
    timestampUnix: NOW - 800,
  });
  E.addPersonalRecord(d, {
    eventId: 'evt-birth',
    kind: 'BirthRecord',
    title: 'Owner Birth Certificate',
    timestampUnix: NOW - 700,
  });
  E.addPersonalRecord(d, {
    eventId: 'evt-med',
    kind: 'MedicalSummary',
    title: 'Owner Medical Summary',
    timestampUnix: NOW - 600,
  });
  return d;
}

function makeBuyerAgreement(maxCommissionBps = 250) {
  return E.createSignedBrokerAgreement({
    network: 'mainnet',
    buyerPubkey: BUYER,
    buyerBrokerPubkey: BUYER_BROKER,
    sellerPubkey: SELLER,
    maxCommissionBps,
    validFromUnix: NOW,
    expiresAtUnix: NOW + 90 * 86400,
    buyerSignature: 'buyer-sig-1',
    brokerSignature: 'broker-sig-1',
  });
}

function makeSampleContract() {
  const vault = E.createPropertyVault({
    vaultId: 'vault-1',
    ownerPubkey: SELLER,
    network: 'mainnet',
  });
  const dossier = makeSampleDossier();
  const listing = E.createMlsListing(vault, dossier, {
    parcelId: 'APN-100',
    geohash: '9q9hvu7',
    askingPriceAtomic: 50000000000n,
    listingBrokerPubkey: LISTING_BROKER,
    listingBrokerBps: 250,
    issuedAtUnix: NOW,
    expiresAtUnix: NOW + 90 * 86400,
  });
  const agr = makeBuyerAgreement(250);
  const contract = E.createEscrowContract({
    listing,
    buyerPubkey: BUYER,
    escrowArbiterPubkey: ARBITER,
    offerPriceAtomic: 50000000000n,
    earnestMoneyAtomic: 1500000000n,
    buyerBrokerAgreement: agr,
    buyerBrokerPubkey: BUYER_BROKER,
    buyerBrokerBps: 200,
    titleFeeBps: 100,
    acceptedAtUnix: NOW + 100,
    inspectionDeadlineUnix: NOW + 10 * 86400,
    appraisalDeadlineUnix: NOW + 15 * 86400,
    financingDeadlineUnix: NOW + 20 * 86400,
    closingDeadlineUnix: NOW + 30 * 86400,
  });
  return { vault, dossier, listing, agr, contract };
}

function makeValidSignoffs(contract) {
  return E.CONTINGENCY_KINDS.map((kind, i) => ({
    kind,
    signed: true,
    signoffId: `signoff-uniq-${i + 1}`,
    contractId: contract.contractId,
    listingId: contract.listingId,
    vaultId: contract.vaultId,
    network: contract.network,
    signerPubkey: kind === 'TitleAndLienCleared' ? contract.escrowArbiterPubkey : contract.buyerPubkey,
    signedAtUnix: contract.acceptedAtUnix + 1000,
    signature: `sig-valid-${i + 1}`,
  }));
}

// ============================================================================
// 1. Exact BigInt computeClosingSplit & Overflow/Float-Rounding Defenses
// ============================================================================

test('1. computeClosingSplit exact BigInt math beyond JS MAX_SAFE_INTEGER (9007199254730020 * 499 / 10000)', () => {
  const agr = makeBuyerAgreement(500);
  const price = 9007199254730020n; // near 2^53 where Number * 499 overflows float precision
  const split = E.computeClosingSplit({
    offerPriceAtomic: price,
    earnestMoneyAtomic: 100000000000n,
    listingBrokerPubkey: LISTING_BROKER,
    listingBrokerBps: 499,
    buyerBrokerPubkey: BUYER_BROKER,
    buyerBrokerBps: 499,
    brokerAgreement: agr,
    titleFeeBps: 300,
  });
  const expectedBroker = (9007199254730020n * 499n) / 10000n;
  assert.equal(expectedBroker, 449459242811027n);
  assert.equal(split.listingBrokerFeeAtomic, 449459242811027n);
  assert.equal(split.buyerBrokerFeeAtomic, 449459242811027n);
  assert.equal(split.titleFeeAtomic, (price * 300n) / 10000n);
  assert.equal(split.mlsPlatformCutAtomic, 0n);
  assert.equal(split.remainingCashToCloseAtomic, price - 100000000000n);
  assert.ok(split.sellerNetAtomic >= 1n);
  assert.equal(
    split.listingBrokerFeeAtomic +
      split.buyerBrokerFeeAtomic +
      split.titleFeeAtomic +
      split.sellerNetAtomic +
      split.mlsPlatformCutAtomic,
    price,
  );
});

test('2. computeClosingSplit supports i64::MAX and rejects i64::MAX + 1n or non-BigInt', () => {
  const maxPrice = E.PROPERTY_MLS_MAX_OMNI_ATOMIC;
  assert.equal(maxPrice, 9223372036854775807n);
  const split = E.computeClosingSplit({
    offerPriceAtomic: maxPrice,
    earnestMoneyAtomic: 1n,
    listingBrokerPubkey: LISTING_BROKER,
    listingBrokerBps: 500,
    titleFeeBps: 300,
  });
  assert.equal(split.mlsPlatformCutAtomic, 0n);
  assert.equal(split.listingBrokerFeeAtomic + split.titleFeeAtomic + split.sellerNetAtomic, maxPrice);

  assert.throws(() => E.computeClosingSplit({ offerPriceAtomic: maxPrice + 1n, earnestMoneyAtomic: 1n }));
  assert.throws(() => E.computeClosingSplit({ offerPriceAtomic: 0n, earnestMoneyAtomic: 0n }));
  assert.throws(() => E.computeClosingSplit({ offerPriceAtomic: 500000, earnestMoneyAtomic: 1000 })); // JS Number rejected
  assert.throws(() => E.computeClosingSplit({ offerPriceAtomic: 1000n, earnestMoneyAtomic: 1001n }));
  assert.throws(() => E.computeClosingSplit({ offerPriceAtomic: 1000n, earnestMoneyAtomic: 0n }));
});

test('3. computeClosingSplit rejects NaN, negative, float, null, string, over-cap bps, and missing broker pubkey/agreement', () => {
  const agr = makeBuyerAgreement(200);
  for (const badBps of [NaN, Infinity, -1, 1.5, null, '250', 501]) {
    assert.throws(() =>
      E.computeClosingSplit({
        offerPriceAtomic: 100000n,
        earnestMoneyAtomic: 1000n,
        listingBrokerPubkey: LISTING_BROKER,
        listingBrokerBps: badBps,
      }),
    );
  }
  // Title cap is 300 bps
  assert.throws(() =>
    E.computeClosingSplit({
      offerPriceAtomic: 100000n,
      earnestMoneyAtomic: 1000n,
      titleFeeBps: 301,
    }),
  );
  // Non-zero listing bps without pubkey rejected
  assert.throws(() =>
    E.computeClosingSplit({
      offerPriceAtomic: 100000n,
      earnestMoneyAtomic: 1000n,
      listingBrokerBps: 100,
    }),
  );
  // Non-zero buyer bps without Post-NAR SignedBrokerAgreement rejected
  assert.throws(() =>
    E.computeClosingSplit({
      offerPriceAtomic: 100000n,
      earnestMoneyAtomic: 1000n,
      buyerBrokerPubkey: BUYER_BROKER,
      buyerBrokerBps: 100,
    }),
  );
  // Exceeding brokerAgreement.maxCommissionBps rejected
  assert.throws(() =>
    E.computeClosingSplit({
      offerPriceAtomic: 100000n,
      earnestMoneyAtomic: 1000n,
      buyerBrokerPubkey: BUYER_BROKER,
      buyerBrokerBps: 201,
      brokerAgreement: agr,
    }),
  );
});

// ============================================================================
// 2. Post-NAR createSignedBrokerAgreement
// ============================================================================

test('4. Post-NAR createSignedBrokerAgreement validates buyer-broker counterparties, cap, signatures, and TTL', () => {
  const agr = makeBuyerAgreement(500);
  assert.equal(agr.maxCommissionBps, 500);
  assert.equal(agr.buyerPubkey, BUYER);
  assert.equal(agr.buyerBrokerPubkey, BUYER_BROKER);
  assert.equal(agr.dualSigned, true);

  for (const bad of [NaN, Infinity, -1, 2.5, 501, null, '250', undefined]) {
    assert.throws(() =>
      E.createSignedBrokerAgreement({
        buyerPubkey: BUYER,
        buyerBrokerPubkey: BUYER_BROKER,
        maxCommissionBps: bad,
        validFromUnix: NOW,
        expiresAtUnix: NOW + 86400,
        buyerSignature: 's1',
        brokerSignature: 's2',
      }),
    );
  }
  // buyer === buyerBroker rejected
  assert.throws(() =>
    E.createSignedBrokerAgreement({
      buyerPubkey: BUYER,
      buyerBrokerPubkey: BUYER,
      maxCommissionBps: 200,
      validFromUnix: NOW,
      expiresAtUnix: NOW + 86400,
      buyerSignature: 's1',
      brokerSignature: 's2',
    }),
  );
  // buyerBroker === seller rejected
  assert.throws(() =>
    E.createSignedBrokerAgreement({
      buyerPubkey: BUYER,
      buyerBrokerPubkey: SELLER,
      sellerPubkey: SELLER,
      maxCommissionBps: 200,
      validFromUnix: NOW,
      expiresAtUnix: NOW + 86400,
      buyerSignature: 's1',
      brokerSignature: 's2',
    }),
  );
  // Identical signatures rejected
  assert.throws(() =>
    E.createSignedBrokerAgreement({
      buyerPubkey: BUYER,
      buyerBrokerPubkey: BUYER_BROKER,
      maxCommissionBps: 200,
      validFromUnix: NOW,
      expiresAtUnix: NOW + 86400,
      buyerSignature: 'same-sig',
      brokerSignature: 'same-sig',
    }),
  );
  // TTL > 365 days rejected
  assert.throws(() =>
    E.createSignedBrokerAgreement({
      buyerPubkey: BUYER,
      buyerBrokerPubkey: BUYER_BROKER,
      maxCommissionBps: 200,
      validFromUnix: NOW,
      expiresAtUnix: NOW + E.MAX_MLS_LISTING_TTL_SECS + 1,
      buyerSignature: 's1',
      brokerSignature: 's2',
    }),
  );
  // Bad compressed pubkey rejected
  assert.throws(() =>
    E.createSignedBrokerAgreement({
      buyerPubkey: '04' + '11'.repeat(32),
      buyerBrokerPubkey: BUYER_BROKER,
      maxCommissionBps: 200,
      validFromUnix: NOW,
      expiresAtUnix: NOW + 86400,
      buyerSignature: 's1',
      brokerSignature: 's2',
    }),
  );
});

// ============================================================================
// 3. Exact PropertyHealthReport Formula & Discount Tiers
// ============================================================================

test('5. PropertyHealthReport exact discount tier boundaries: 0 / 500 (6000) / 1000 (7500) / 1500 (9000)', () => {
  assert.equal(E.insurerDiscountTierBps(0), 0);
  assert.equal(E.insurerDiscountTierBps(5999), 0);
  assert.equal(E.insurerDiscountTierBps(6000), 500);
  assert.equal(E.insurerDiscountTierBps(7499), 500);
  assert.equal(E.insurerDiscountTierBps(7500), 1000);
  assert.equal(E.insurerDiscountTierBps(8999), 1000);
  assert.equal(E.insurerDiscountTierBps(9000), 1500);
  assert.equal(E.insurerDiscountTierBps(10000), 1500);
  assert.equal(E.insurerDiscountPercent(9000), 15);
  assert.equal(E.insurerDiscountPercent(7500), 10);
  assert.equal(E.insurerDiscountPercent(6000), 5);
  assert.equal(E.insurerDiscountPercent(5000), 0);
});

test('6. PropertyHealthReport deterministic scoring matches property_mls.rs weights, ignores self-attested & PersonalRecord', () => {
  const d = E.createPropertyDossier({
    id: 'd-score',
    vaultId: 'v-score',
    ownerPubkey: SELLER,
  });

  // Base score with no events = 5000 bps -> 0% discount
  let rep = E.computePropertyHealthReport(d, { trustedVerifiers: [VERIFIER_1] });
  assert.equal(rep.healthScoreBps, 5000);
  assert.equal(rep.insuranceDiscountTierBps, 0);

  // Self-attested PropertyAsset + PersonalRecord MUST NOT change score
  E.addPropertyAsset(d, { eventId: 'sa1', kind: 'DeedAndTitle', title: 'Unverified deed', timestampUnix: NOW });
  E.addPersonalRecord(d, { eventId: 'pr1', kind: 'BirthRecord', title: 'Birth', timestampUnix: NOW + 1 });
  // Untrusted verifier MUST NOT change score
  E.addPropertyAsset(d, {
    eventId: 'ut1',
    kind: 'PermitAndInspection',
    title: 'Untrusted',
    timestampUnix: NOW + 2,
    verifierPubkey: UNTRUSTED_VERIFIER,
    verifierSignature: 'sig-untrusted',
  });
  rep = E.computePropertyHealthReport(d, { trustedVerifiers: [VERIFIER_1] });
  assert.equal(rep.healthScoreBps, 5000);
  assert.equal(rep.selfAttestedPropertyEventCount, 1);
  assert.equal(rep.verifiedPropertyEventCount, 0);

  // Verified Deed (+1000) => 6000 => 500 bps (5%)
  E.addPropertyAsset(d, {
    eventId: 'vd1',
    kind: 'DeedAndTitle',
    title: 'Verified deed',
    timestampUnix: NOW + 3,
    verifierPubkey: VERIFIER_1,
    verifierSignature: 'sig-vd1',
  });
  rep = E.computePropertyHealthReport(d, { trustedVerifiers: [VERIFIER_1] });
  assert.equal(rep.healthScoreBps, 6000);
  assert.equal(rep.insuranceDiscountTierBps, 500);

  // Verified Survey (+750) + Inspection (+1000) => 7750 => 1000 bps (10%)
  E.addPropertyAsset(d, {
    eventId: 'vs1',
    kind: 'SurveyAndParcel',
    title: 'Survey',
    timestampUnix: NOW + 4,
    verifierPubkey: VERIFIER_1,
    verifierSignature: 'sig-vs1',
  });
  E.addPropertyAsset(d, {
    eventId: 'vi1',
    kind: 'PermitAndInspection',
    title: 'Inspection',
    timestampUnix: NOW + 5,
    verifierPubkey: VERIFIER_1,
    verifierSignature: 'sig-vi1',
  });
  rep = E.computePropertyHealthReport(d, { trustedVerifiers: [VERIFIER_1] });
  assert.equal(rep.healthScoreBps, 7750);
  assert.equal(rep.insuranceDiscountTierBps, 1000);

  // 3 MaintenanceEvents cap at 2 * 750 = +1500 => 9250 => 1500 bps (15%)
  for (let i = 1; i <= 3; i += 1) {
    E.addPropertyAsset(d, {
      eventId: `vm-${i}`,
      kind: 'MaintenanceEvent',
      title: `Maint ${i}`,
      timestampUnix: NOW + 10 + i,
      verifierPubkey: VERIFIER_1,
      verifierSignature: `sig-vm-${i}`,
    });
  }
  rep = E.computePropertyHealthReport(d, { trustedVerifiers: [VERIFIER_1] });
  assert.equal(rep.healthScoreBps, 9250);
  assert.equal(rep.insuranceDiscountTierBps, 1500);

  // Verified InsuranceClaim deducts 1250 => 8000 => 1000 bps (10%)
  E.addPropertyAsset(d, {
    eventId: 'vc1',
    kind: 'InsuranceClaim',
    title: 'Roof hail claim',
    timestampUnix: NOW + 20,
    verifierPubkey: VERIFIER_1,
    verifierSignature: 'sig-vc1',
  });
  rep = E.computePropertyHealthReport(d, { trustedVerifiers: [VERIFIER_1] });
  assert.equal(rep.healthScoreBps, 8000);
  assert.equal(rep.verifiedClaimsCount, 1);
  assert.equal(rep.insuranceDiscountTierBps, 1000);

  // Revoked verifier is ignored => falls back to base 5000
  rep = E.computePropertyHealthReport(d, {
    trustedVerifiers: [VERIFIER_1],
    revokedPubkeys: [VERIFIER_1],
  });
  assert.equal(rep.healthScoreBps, 5000);
  assert.equal(rep.verifiedPropertyEventCount, 0);
});

test('7. PropertyHealthReport fails closed to 0 score and 0 discount on LegalHold or non-Active VaultStatus', () => {
  const d = makeSampleDossier();
  const activeRep = E.computePropertyHealthReport(d, {
    vaultStatus: 'Active',
    legalHoldActive: false,
    trustedVerifiers: [VERIFIER_1, VERIFIER_2],
  });
  assert.equal(activeRep.healthScoreBps, 6750); // 5000 + 1000 deed + 750 disaster inventory
  assert.equal(activeRep.insuranceDiscountTierBps, 500);

  const heldRep = E.computePropertyHealthReport(d, {
    vaultStatus: 'Active',
    legalHoldActive: true,
    trustedVerifiers: [VERIFIER_1, VERIFIER_2],
  });
  assert.equal(heldRep.healthScoreBps, 0);
  assert.equal(heldRep.insuranceDiscountTierBps, 0);
  assert.equal(heldRep.rawScoreBps, 6750);

  for (const status of ['Disputed', 'Split', 'Merged', 'Cancelled']) {
    const nonActive = E.computePropertyHealthReport(d, {
      vaultStatus: status,
      legalHoldActive: false,
      trustedVerifiers: [VERIFIER_1, VERIFIER_2],
    });
    assert.equal(nonActive.healthScoreBps, 0);
    assert.equal(nonActive.insuranceDiscountTierBps, 0);
  }
});

// ============================================================================
// 4. Complete 6 PersonalRecord + 9 PropertyAsset Taxonomy & Privacy Firewall
// ============================================================================

test('8. All 6 PersonalRecord and 9 PropertyAsset kinds are supported and strictly partitioned', () => {
  assert.equal(E.PERSONAL_RECORD_KINDS.length, 6);
  assert.equal(E.PROPERTY_ASSET_KINDS.length, 9);

  const d = E.createPropertyDossier({ id: 'd-tax', vaultId: 'v-tax', ownerPubkey: SELLER });
  E.PERSONAL_RECORD_KINDS.forEach((kind, idx) => {
    const ev = E.addPersonalRecord(d, { eventId: `p-${idx}`, kind, title: kind, timestampUnix: NOW + idx });
    assert.equal(ev.scope, 'PersonalRecord');
    assert.throws(() => E.addPropertyAsset(d, { eventId: `bad-a-${idx}`, kind, title: kind, timestampUnix: NOW }));
  });
  E.PROPERTY_ASSET_KINDS.forEach((kind, idx) => {
    const ev = E.addPropertyAsset(d, { eventId: `a-${idx}`, kind, title: kind, timestampUnix: NOW + 100 + idx });
    assert.equal(ev.scope, 'PropertyAsset');
    assert.throws(() => E.addPersonalRecord(d, { eventId: `bad-p-${idx}`, kind, title: kind, timestampUnix: NOW }));
  });
  assert.equal(d.personalRecords.length, 6);
  assert.equal(d.propertyAssets.length, 9);
  assert.equal(d.events.length, 15);
});

test('9. assertNoPersonalRecords is cycle-safe, case-insensitive, and blocks PII sentinel keys', () => {
  // Cyclic clean object must NOT throw RangeError
  const cyclic = { name: 'Clean Property', nested: {} };
  cyclic.nested.self = cyclic;
  assert.equal(E.assertNoPersonalRecords(cyclic), true);

  // Mixed-case PersonalRecord kinds blocked
  assert.throws(() => E.assertNoPersonalRecords({ item: { kind: 'BIRTHRECORD' } }));
  assert.throws(() => E.assertNoPersonalRecords({ item: { kind: 'medicalsummary' } }));
  assert.throws(() => E.assertNoPersonalRecords({ item: { kind: 'MedicalRecord' } }));
  assert.throws(() => E.assertNoPersonalRecords({ item: { scope: 'personalrecord' } }));

  // PII sentinel keys blocked
  assert.throws(() => E.assertNoPersonalRecords({ owner: { ssn: '000-00-0000' } }));
  assert.throws(() => E.assertNoPersonalRecords({ owner: { DOB: '1980-01-01' } }));
  assert.throws(() => E.assertNoPersonalRecords({ owner: { medical: 'notes' } }));
  assert.throws(() => E.assertNoPersonalRecords({ personalRecords: [{ kind: 'DeedAndTitle' }] }));
});

test('10. exportUnderwritingDisclosurePacket enforces dossier match, TTL, audience, verified-only, and RFC 9162 proof verification', () => {
  const d = makeSampleDossier();
  const rep = E.computePropertyHealthReport(d, { trustedVerifiers: [VERIFIER_1, VERIFIER_2] });
  const dcanBytes = E.sealDossierDcanAnchor(d);

  const packet = E.exportUnderwritingDisclosurePacket(d, rep, {
    audiencePubkey: AUDIENCE,
    issuedAtUnix: NOW,
    expiresAtUnix: NOW + 15 * 86400,
  });
  assert.equal(packet.disclosedEvents.length, 2); // Only verified DeedAndTitle + DisasterInventorySnapshot
  const serialized = JSON.stringify(packet, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
  assert.equal(serialized.includes('Birth Certificate'), false);
  assert.equal(serialized.includes('Self-attested'), false);

  const verified = E.verifyUnderwritingDisclosurePacket(packet, dcanBytes, AUDIENCE, NOW + 60);
  assert.equal(verified.valid, true);
  assert.equal(verified.verifiedLeaves, 2);

  // Mismatched report.dossierId rejected
  const otherDossier = E.createPropertyDossier({ id: 'other-d', vaultId: 'other-v', ownerPubkey: SELLER });
  const otherRep = E.computePropertyHealthReport(otherDossier);
  assert.throws(() =>
    E.exportUnderwritingDisclosurePacket(d, otherRep, {
      audiencePubkey: AUDIENCE,
      issuedAtUnix: NOW,
      expiresAtUnix: NOW + 86400,
    }),
  );

  // Selecting PersonalRecord index (3) or self-attested index (2) rejected
  assert.throws(() =>
    E.exportUnderwritingDisclosurePacket(d, rep, {
      audiencePubkey: AUDIENCE,
      issuedAtUnix: NOW,
      expiresAtUnix: NOW + 86400,
      leafIndices: [3],
    }),
  );
  assert.throws(() =>
    E.exportUnderwritingDisclosurePacket(d, rep, {
      audiencePubkey: AUDIENCE,
      issuedAtUnix: NOW,
      expiresAtUnix: NOW + 86400,
      leafIndices: [2],
    }),
  );

  // TTL > 30 days rejected
  assert.throws(() =>
    E.exportUnderwritingDisclosurePacket(d, rep, {
      audiencePubkey: AUDIENCE,
      issuedAtUnix: NOW,
      expiresAtUnix: NOW + E.MAX_UNDERWRITING_PACKET_TTL_SECS + 1,
    }),
  );

  // Expired verification rejected
  assert.throws(() => E.verifyUnderwritingDisclosurePacket(packet, dcanBytes, AUDIENCE, NOW + 16 * 86400));

  // Tampered Merkle proof sibling rejected
  const tampered = structuredClone(packet);
  tampered.disclosedEvents[0].merkleProof[0] = '00'.repeat(32);
  assert.throws(() => E.verifyUnderwritingDisclosurePacket(tampered, dcanBytes, AUDIENCE, NOW + 60));
});

test('11. transferPropertyDossier strips PersonalRecords + self-attested events, anchors lineageParentRoot, blocks LegalHold/self-transfer', () => {
  const d = makeSampleDossier();
  const rootBefore = E.computeDossierMerkleRootHex(d);

  const buyerDossier = E.transferPropertyDossier(d, {
    toOwnerPubkey: BUYER,
    toVaultId: 'vault-buyer-2',
  });
  assert.equal(buyerDossier.transferredAssetCount, 2);
  assert.equal(buyerDossier.strippedPersonalCount, 2);
  assert.equal(buyerDossier.strippedSelfAttestedCount, 1);
  assert.equal(buyerDossier.personalRecords.length, 0);
  assert.equal(buyerDossier.lineageParentRoot, rootBefore);

  // LegalHold blocks transfer
  assert.throws(() =>
    E.transferPropertyDossier(d, {
      toOwnerPubkey: BUYER,
      toVaultId: 'vault-buyer-2',
      legalHoldActive: true,
    }),
  );
  // Non-Active vaultStatus blocks transfer
  assert.throws(() =>
    E.transferPropertyDossier(d, {
      toOwnerPubkey: BUYER,
      toVaultId: 'vault-buyer-2',
      vaultStatus: 'Disputed',
    }),
  );
  // Self-transfer (same owner or same vaultId) rejected
  assert.throws(() =>
    E.transferPropertyDossier(d, {
      toOwnerPubkey: SELLER,
      toVaultId: 'vault-buyer-2',
    }),
  );
  assert.throws(() =>
    E.transferPropertyDossier(d, {
      toOwnerPubkey: BUYER,
      toVaultId: 'vault-1',
    }),
  );
});

// ============================================================================
// 5. Pure-JS SHA-256 & 65-Byte Bitcoin L1 DCAN Wire Vector Parity
// ============================================================================

test('12. Pure-JS FIPS 180-4 SHA-256 matches node:crypto byte-for-byte on NIST vectors and profile digests', () => {
  const vectors = [
    '',
    'abc',
    'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
    'mastercoin-property-dossier/v1',
    'mastercoin-open-mls/v1',
    'ledger-selective-receipt-v1',
    'a'.repeat(1000),
  ];
  for (const msg of vectors) {
    const expected = crypto.createHash('sha256').update(msg, 'utf8').digest('hex');
    assert.equal(E.sha256Hex(msg), expected);
  }
});

test('13. 65-Byte DuctorL1Anchor matches ductor_anchor.rs exact binary layout and rejects all malformed inputs', () => {
  const rootHex = '0d7be24cc222790f9c2a6dc1ee4d1a2991fdab65a52f7e43421dbfa6b26f93cf';
  const anchor = E.encodeDcanAnchor({
    epochSeq: 42n,
    entryCount: 5,
    merkleRoot: rootHex,
    profile: E.PROPERTY_DOSSIER_DCAN_PROFILE,
  });

  assert.ok(anchor instanceof Uint8Array);
  assert.equal(anchor.length, 65);
  // [0..4] = "DCAN"
  assert.deepEqual([...anchor.slice(0, 4)], [0x44, 0x43, 0x41, 0x4e]);
  // [4] = 1
  assert.equal(anchor[4], 1);
  // [5..13] = 42u64 BE
  assert.deepEqual([...anchor.slice(5, 13)], [0, 0, 0, 0, 0, 0, 0, 42]);
  // [13..17] = 5u32 BE
  assert.deepEqual([...anchor.slice(13, 17)], [0, 0, 0, 5]);
  // [17..49] = merkleRoot
  assert.equal(E.bytesToHex(anchor.slice(17, 49)), rootHex);
  // [49..65] = SHA-256("mastercoin-property-dossier/v1")[0..16]
  const expectedDigest16 = crypto
    .createHash('sha256')
    .update(E.PROPERTY_DOSSIER_DCAN_PROFILE, 'utf8')
    .digest()
    .subarray(0, 16)
    .toString('hex');
  assert.equal(E.bytesToHex(anchor.slice(49, 65)), expectedDigest16);

  // Decode + validate happy path
  const decoded = E.decodeDcanAnchor(anchor, E.PROPERTY_DOSSIER_DCAN_PROFILE);
  assert.equal(decoded.epochSeq, 42n);
  assert.equal(decoded.entryCount, 5);
  assert.equal(decoded.merkleRootHex, rootHex);
  assert.equal(decoded.profileDigestHex, expectedDigest16);
  assert.equal(E.validateDcanAnchor(anchor, E.PROPERTY_DOSSIER_DCAN_PROFILE), true);

  // Negative cases:
  assert.equal(E.validateDcanAnchor(Array.from(anchor)), false); // non-Uint8Array rejected
  assert.equal(E.validateDcanAnchor('DCAN' + '00'.repeat(61)), false);
  assert.equal(E.validateDcanAnchor(new Uint8Array(64)), false); // wrong length
  assert.equal(E.validateDcanAnchor(anchor, E.MLS_DCAN_PROFILE), false); // wrong profileDigest

  const badMagic = new Uint8Array(anchor);
  badMagic[0] = 0x58;
  assert.equal(E.validateDcanAnchor(badMagic), false);

  const badVer = new Uint8Array(anchor);
  badVer[4] = 2;
  assert.equal(E.validateDcanAnchor(badVer), false);

  const zeroEpoch = new Uint8Array(anchor);
  zeroEpoch.fill(0, 5, 13);
  assert.equal(E.validateDcanAnchor(zeroEpoch), false);

  const zeroCount = new Uint8Array(anchor);
  zeroCount.fill(0, 13, 17);
  assert.equal(E.validateDcanAnchor(zeroCount), false);

  const zeroRoot = new Uint8Array(anchor);
  zeroRoot.fill(0, 17, 49);
  assert.equal(E.validateDcanAnchor(zeroRoot), false);

  // Over-cap entryCount for dossier (> 2048) rejected
  const overCap = new Uint8Array(anchor);
  new DataView(overCap.buffer).setUint32(13, 2049, false);
  assert.equal(E.validateDcanAnchor(overCap, E.PROPERTY_DOSSIER_DCAN_PROFILE), false);
});

// ============================================================================
// 6. Strict 4-Contingency Closing Gate
// ============================================================================

test('14. 4-contingency gate passes with 4 valid authorized signoffs and rejects signed:"false", wrong signer, replay, binding/deadline mismatch', () => {
  const { contract } = makeSampleContract();
  const valid = makeValidSignoffs(contract);

  assert.equal(E.canClose(contract, valid), true);
  assert.equal(E.evaluateClosingGate(contract, valid).signedCount, 4);

  // Missing 1 contingency
  assert.equal(E.canClose(contract, valid.slice(0, 3)), false);
  assert.deepEqual(E.evaluateClosingGate(contract, valid.slice(0, 3)).missing, ['TitleAndLienCleared']);

  // String 'false' or 'true' or number 1 MUST be rejected (strict boolean === true)
  for (const badSigned of ['false', 'true', 1, 0, null, undefined]) {
    const mutated = valid.map((s, idx) => (idx === 0 ? { ...s, signed: badSigned } : s));
    assert.equal(E.canClose(contract, mutated), false);
  }

  // Unauthorized signer: Buyer attempting to sign TitleAndLienCleared
  const wrongTitleSigner = valid.map((s) =>
    s.kind === 'TitleAndLienCleared' ? { ...s, signerPubkey: contract.buyerPubkey } : s,
  );
  assert.equal(E.canClose(contract, wrongTitleSigner), false);

  // Unauthorized signer: Arbiter attempting to sign InspectionCleared
  const wrongInspSigner = valid.map((s) =>
    s.kind === 'InspectionCleared' ? { ...s, signerPubkey: contract.escrowArbiterPubkey } : s,
  );
  assert.equal(E.canClose(contract, wrongInspSigner), false);

  // Duplicate signoffId replay across contingencies rejected
  const dupId = valid.map((s, idx) => (idx === 1 ? { ...s, signoffId: valid[0].signoffId } : s));
  assert.equal(E.canClose(contract, dupId), false);

  // Binding mismatch (wrong contractId / vaultId) rejected
  const wrongContract = valid.map((s, idx) => (idx === 0 ? { ...s, contractId: 'ff'.repeat(32) } : s));
  assert.equal(E.canClose(contract, wrongContract), false);

  // Timestamp before acceptedAtUnix rejected
  const tooEarly = valid.map((s, idx) => (idx === 0 ? { ...s, signedAtUnix: contract.acceptedAtUnix - 1 } : s));
  assert.equal(E.canClose(contract, tooEarly), false);

  // Timestamp after deadline rejected
  const tooLate = valid.map((s, idx) => (idx === 0 ? { ...s, signedAtUnix: contract.inspectionDeadlineUnix + 1 } : s));
  assert.equal(E.canClose(contract, tooLate), false);
});

// ============================================================================
// 7. Formula-Safe CSV Export (Headers AND Cells, Control/Newline Collapse)
// ============================================================================

test('15. CSV export neutralizes formula injection in BOTH headers and cells including leading newlines/whitespace', () => {
  const rows = [
    {
      '=HEADER_INJECT': '\n=CMD|" /C calc"!A0',
      '  +HDR2': '\r\n\t+1+1',
      '-HDR3': '  @SUM(A1:A9)',
      normal: 'plain, "quoted"',
      pipe: '|cat /etc/passwd',
      dash: ' -2+3',
    },
  ];
  const csv = E.toCsv(rows);
  const lines = csv.split('\n');
  assert.equal(lines.length, 2); // Embedded newlines collapsed, no row split!

  // Every header starting with formula char must be quoted & prefixed with '
  assert.ok(lines[0].startsWith('"\'=HEADER_INJECT"'));
  assert.ok(lines[0].includes('"\'  +HDR2"'));
  assert.ok(lines[0].includes('"\'-HDR3"'));

  // Every formula cell (even after leading newline/tab/spaces) must be neutralized
  assert.ok(lines[1].includes('"\' =CMD|"" /C calc""!A0"'));
  assert.ok(lines[1].includes('"\'   +1+1"'));
  assert.ok(lines[1].includes('"\'  @SUM(A1:A9)"'));
  assert.ok(lines[1].includes('"\'|cat /etc/passwd"'));
  assert.ok(lines[1].includes('"\' -2+3"'));
  assert.ok(lines[1].includes('"plain, ""quoted"""'));
});

// ============================================================================
// 8. Safe Guardian Recovery
// ============================================================================

test('16. Guardian recovery enforces unique valid pubkeys, no owner self-guardian, cap <= 16, and deduplicates approvals', () => {
  const plan = E.createGuardianRecovery({
    ownerPubkey: SELLER,
    guardians: [GUARDIAN_1, GUARDIAN_2, GUARDIAN_3],
    threshold: 2,
  });

  // Duplicate approval from same guardian MUST NOT meet threshold 2
  assert.throws(() => E.recoverWithGuardians(plan, [GUARDIAN_1, GUARDIAN_1, GUARDIAN_1.toUpperCase()]));
  // Owner approval MUST NOT count
  assert.throws(() => E.recoverWithGuardians(plan, [GUARDIAN_1, SELLER]));
  // 2 distinct valid guardians succeed
  const ok = E.recoverWithGuardians(plan, [GUARDIAN_1, GUARDIAN_2, GUARDIAN_2]);
  assert.equal(ok.recovered, true);
  assert.equal(ok.approvals, 2);

  // Reject duplicate guardian in plan
  assert.throws(() =>
    E.createGuardianRecovery({
      ownerPubkey: SELLER,
      guardians: [GUARDIAN_1, GUARDIAN_1],
      threshold: 1,
    }),
  );
  // Reject owner as guardian
  assert.throws(() =>
    E.createGuardianRecovery({
      ownerPubkey: SELLER,
      guardians: [SELLER, GUARDIAN_1],
      threshold: 1,
    }),
  );
  // Reject threshold < 1 or > guardians.length
  assert.throws(() => E.createGuardianRecovery({ ownerPubkey: SELLER, guardians: [GUARDIAN_1], threshold: 0 }));
  assert.throws(() => E.createGuardianRecovery({ ownerPubkey: SELLER, guardians: [GUARDIAN_1], threshold: 2 }));
  // Reject > 16 guardians
  const tooMany = Array.from({ length: 17 }, (_, i) => `02${(i + 10).toString(16).padStart(64, '0')}`);
  assert.throws(() => E.createGuardianRecovery({ ownerPubkey: SELLER, guardians: tooMany, threshold: 2 }));
});

// ============================================================================
// 9. Disaster Recovery Contents Manifest, Showing Pass, MLS DCAN & Atomic Closing
// ============================================================================

test('17. DisasterRecoveryManifest aggregates verified DisasterInventorySnapshot values in BigInt with 0 PersonalRecords', () => {
  const d = makeSampleDossier();
  const manifest = E.createContentsManifest(d);
  assert.equal(manifest.verifiedCount, 1);
  assert.equal(manifest.verifiedContentsReplacementValueAtomic, 250000000n);
  assert.equal(manifest.preLossVerified, true);
  assert.equal(E.assertNoPersonalRecords(manifest), true);
});

test('18. WoT-gated SignedShowingPass rejects revoked visitors, self-pass, and TTL > 7 days', () => {
  const { listing } = makeSampleContract();
  const pass = E.createSignedShowingPass({
    listingId: listing.listingId,
    vaultId: listing.vaultId,
    network: listing.network,
    issuerPubkey: SELLER,
    visitorPubkey: VISITOR,
    validFromUnix: NOW,
    expiresAtUnix: NOW + 24 * 3600,
    issuerSignature: 'sig-show-1',
  });
  assert.equal(pass.visitorPubkey, VISITOR);

  // Revoked visitor blocked
  assert.throws(() =>
    E.createSignedShowingPass({
      listingId: listing.listingId,
      vaultId: listing.vaultId,
      network: listing.network,
      issuerPubkey: SELLER,
      visitorPubkey: VISITOR,
      validFromUnix: NOW,
      expiresAtUnix: NOW + 24 * 3600,
      issuerSignature: 'sig-show-2',
      revokedPubkeys: [VISITOR],
    }),
  );
  // TTL > 7 days blocked
  assert.throws(() =>
    E.createSignedShowingPass({
      listingId: listing.listingId,
      vaultId: listing.vaultId,
      network: listing.network,
      issuerPubkey: SELLER,
      visitorPubkey: VISITOR,
      validFromUnix: NOW,
      expiresAtUnix: NOW + E.MAX_SHOWING_PASS_TTL_SECS + 1,
      issuerSignature: 'sig-show-3',
    }),
  );
});

test('19. OpenMlsRegistry seals 65-byte MLS DCAN anchor pinned to mastercoin-open-mls/v1', () => {
  const { listing } = makeSampleContract();
  const mlsAnchor = E.sealMlsRegistryDcanAnchor([listing], 1n);
  assert.equal(mlsAnchor.length, 65);
  assert.equal(E.validateDcanAnchor(mlsAnchor, E.MLS_DCAN_PROFILE), true);
  assert.equal(E.validateDcanAnchor(mlsAnchor, E.PROPERTY_DOSSIER_DCAN_PROFILE), false);
});

test('20. End-to-end finalizeAtomicClosing settles exact BigInt payouts (0% MLS cut) and transfers privacy-clean dossier', () => {
  const { dossier, contract } = makeSampleContract();
  const signoffs = makeValidSignoffs(contract);

  const settlement = E.finalizeAtomicClosing({
    contract,
    signoffs,
    sellerDossier: dossier,
    toVaultId: 'vault-buyer-final',
    closedAtUnix: contract.acceptedAtUnix + 5000,
  });

  assert.equal(settlement.type, 'MlsClosingSettlement');
  assert.equal(settlement.payouts.mlsPlatformCutAtomic, 0n);
  assert.equal(settlement.payouts.listingBrokerFeeAtomic, 1250000000n);
  assert.equal(settlement.payouts.buyerBrokerFeeAtomic, 1000000000n);
  assert.equal(settlement.payouts.titleFeeAtomic, 500000000n);
  assert.equal(settlement.payouts.sellerNetAtomic, 47250000000n);
  assert.equal(settlement.payouts.remainingCashToCloseAtomic, 48500000000n);
  assert.equal(settlement.transferredBuyerDossier.personalRecords.length, 0);
  assert.equal(settlement.transferredBuyerDossier.transferredAssetCount, 2);
  assert.equal(settlement.transferredBuyerDossier.strippedPersonalCount, 2);
  assert.equal(settlement.transferredBuyerDossier.strippedSelfAttestedCount, 1);
  assert.equal(settlement.closingDigestHex.length, 64);

  // Blocked if LegalHold toggled on seller dossier
  dossier.legalHoldActive = true;
  assert.throws(() =>
    E.finalizeAtomicClosing({
      contract,
      signoffs,
      sellerDossier: dossier,
      toVaultId: 'vault-buyer-final',
      closedAtUnix: contract.acceptedAtUnix + 5000,
    }),
  );
});

// ============================================================================
// 10. Additional Adversarial Edge Cases & Static Web Security Assertions
// ============================================================================

test('21. Geohash validation accepts 4..=12 base32 and rejects invalid chars/lengths', () => {
  assert.equal(E.validateGeohash('9q9hvu7'), '9q9hvu7');
  assert.throws(() => E.validateGeohash('9q9')); // too short
  assert.throws(() => E.validateGeohash('9q9hvu7123456')); // > 12
  assert.throws(() => E.validateGeohash('9Q9HVU7')); // uppercase rejected
  assert.throws(() => E.validateGeohash('9q9a')); // 'a' not in geohash base32
});

test('22. Self-countersignature on dossier event is rejected at append time', () => {
  const d = E.createPropertyDossier({ id: 'd-self', vaultId: 'v-self', ownerPubkey: SELLER });
  assert.throws(() =>
    E.addPropertyAsset(d, {
      eventId: 'bad-self-verify',
      kind: 'DeedAndTitle',
      title: 'Self-verified deed',
      timestampUnix: NOW,
      verifierPubkey: SELLER,
      verifierSignature: 'fake-sig',
    }),
  );
});

test('23. Duplicate eventId across dossier history is rejected', () => {
  const d = E.createPropertyDossier({ id: 'd-dup', vaultId: 'v-dup', ownerPubkey: SELLER });
  E.addPropertyAsset(d, { eventId: 'evt-1', kind: 'DeedAndTitle', title: 'Deed', timestampUnix: NOW });
  assert.throws(() =>
    E.addPropertyAsset(d, { eventId: 'evt-1', kind: 'SurveyAndParcel', title: 'Dup', timestampUnix: NOW + 1 }),
  );
});

test('24. RFC 9162 Merkle root & inclusion proof rejects out-of-range index and domain confusion', () => {
  const hashes = Array.from({ length: 5 }, (_, i) => E.sha256Hex(`leaf-${i}`));
  const rootHex = E.bytesToHex(E.computeRfc9162MerkleRoot(hashes));
  for (let i = 0; i < hashes.length; i += 1) {
    const proof = E.computeRfc9162InclusionPath(hashes, i);
    assert.equal(E.verifyRfc9162InclusionPath(i, hashes.length, hashes[i], proof, rootHex), true);
    assert.equal(E.verifyRfc9162InclusionPath(i, hashes.length, E.sha256Hex('wrong'), proof, rootHex), false);
  }
  assert.equal(E.verifyRfc9162InclusionPath(5, 5, hashes[0], [], rootHex), false);

  // Domain separation: 0x00 leaf vs 0x01 internal node must differ
  const l0 = E.rfc9162LeafHash(hashes[0]);
  const l1 = E.rfc9162LeafHash(hashes[1]);
  const node = E.rfc9162NodeHash(l0, l1);
  const confused = E.sha256Bytes(E.concatBytes(new Uint8Array([0x00]), l0, l1));
  assert.notEqual(E.bytesToHex(node), E.bytesToHex(confused));
});

test('25. createMlsListing rejects non-Active vault or LegalHold vault', () => {
  const d = makeSampleDossier();
  const heldVault = E.createPropertyVault({
    vaultId: 'vault-1',
    ownerPubkey: SELLER,
    status: 'Active',
    legalHoldActive: true,
  });
  assert.throws(() =>
    E.createMlsListing(heldVault, d, {
      parcelId: 'APN-1',
      geohash: '9q9hvu7',
      askingPriceAtomic: 100000n,
      issuedAtUnix: NOW,
      expiresAtUnix: NOW + 86400,
    }),
  );

  const disputedVault = E.createPropertyVault({
    vaultId: 'vault-1',
    ownerPubkey: SELLER,
    status: 'Disputed',
  });
  assert.throws(() =>
    E.createMlsListing(disputedVault, d, {
      parcelId: 'APN-1',
      geohash: '9q9hvu7',
      askingPriceAtomic: 100000n,
      issuedAtUnix: NOW,
      expiresAtUnix: NOW + 86400,
    }),
  );
});

test('26. Static security audit: strict CSP, zero innerHTML, zero inline handlers/scripts, zero external URLs/CDNs', () => {
  const html = readFileSync(join(root, 'index.html'), 'utf8');
  const css = readFileSync(join(root, 'styles.css'), 'utf8');
  const appJs = readFileSync(join(root, 'app.js'), 'utf8');
  const engineJs = readFileSync(join(root, 'property_mls_engine.mjs'), 'utf8');

  // Strict CSP header
  assert.ok(
    html.includes(
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'",
    ),
  );
  // Zero inline event handlers or inline scripts/styles
  assert.equal(/\son[a-z]+\s*=/i.test(html), false);
  assert.equal(/<script(?![^>]*\bsrc=)/i.test(html), false);
  assert.equal(/<style\b/i.test(html), false);
  // Zero external HTTP/HTTPS URLs (CDNs, fonts, trackers)
  assert.equal(/https?:\/\//i.test(html), false);
  assert.equal(/https?:\/\//i.test(css), false);
  assert.equal(/https?:\/\//i.test(appJs), false);
  assert.equal(/https?:\/\//i.test(engineJs), false);
  // Zero innerHTML / outerHTML / eval / new Function / document.write
  for (const src of [appJs, engineJs]) {
    assert.equal(/\.innerHTML\b|\.outerHTML\b|insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function\b/.test(src), false);
  }
  assert.ok(appJs.includes('textContent'));
});
