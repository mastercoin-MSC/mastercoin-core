import {
  PERSONAL_RECORD_KINDS,
  PROPERTY_ASSET_KINDS,
  DOSSIER_VERIFIER_ROLES,
  CONTINGENCY_KINDS,
  PROPERTY_DOSSIER_DCAN_PROFILE,
  createPropertyVault,
  createPropertyDossier,
  addDossierEvent,
  sealDossierDcanAnchor,
  decodeDcanAnchor,
  dcanAnchorBadge,
  computePropertyHealthReport,
  exportUnderwritingDisclosurePacket,
  verifyUnderwritingDisclosurePacket,
  createContentsManifest,
  createGuardianRecovery,
  recoverWithGuardians,
  transferPropertyDossier,
  createMlsListing,
  createSignedBrokerAgreement,
  createSignedShowingPass,
  createEscrowContract,
  evaluateClosingGate,
  computeClosingSplit,
  finalizeAtomicClosing,
  toCsv,
} from './property_mls_engine.mjs';

// Deterministic synthetic compressed secp256k1 pubkeys for local interactive demo
const KEYS = Object.freeze({
  seller: `02${'11'.repeat(32)}`,
  buyer: `02${'22'.repeat(32)}`,
  listingBroker: `03${'33'.repeat(32)}`,
  buyerBroker: `03${'44'.repeat(32)}`,
  escrowArbiter: `02${'55'.repeat(32)}`,
  insurerAudience: `03${'66'.repeat(32)}`,
  trustedInspector: `02${'77'.repeat(32)}`,
  trustedRecorder: `03${'88'.repeat(32)}`,
  guardian1: `02${'aa'.repeat(32)}`,
  guardian2: `02${'bb'.repeat(32)}`,
  guardian3: `03${'cc'.repeat(32)}`,
  visitor: `03${'dd'.repeat(32)}`,
});

const TRUSTED_VERIFIERS = [KEYS.trustedInspector, KEYS.trustedRecorder];
const BASE_UNIX = 1767000000;

const state = {
  vault: null,
  dossier: null,
  listing: null,
  brokerAgreement: null,
  contract: null,
  signoffs: new Map(),
  signoffSeq: 1,
};

function jsonPretty(obj) {
  return JSON.stringify(
    obj,
    (_k, v) => (typeof v === 'bigint' ? `${v.toString()}n` : v),
    2,
  );
}

function el(id) {
  return document.getElementById(id);
}

function clearChildren(node) {
  while (node && node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function renderKv(container, items) {
  clearChildren(container);
  for (const [label, value] of items) {
    const wrap = document.createElement('div');
    wrap.className = 'kv-item';
    const dt = document.createElement('dt');
    dt.textContent = label;
    const dd = document.createElement('dd');
    dd.textContent = String(value);
    wrap.appendChild(dt);
    wrap.appendChild(dd);
    container.appendChild(wrap);
  }
}

function showBanner(message, kind = 'ok') {
  const banner = el('globalBanner');
  if (!banner) return;
  banner.textContent = message;
  banner.className = `status-banner ${kind}`;
}

function parseAtomicInput(str, label) {
  const clean = String(str ?? '').trim();
  if (!/^[0-9]+$/.test(clean)) {
    throw new Error(`${label} must be a non-negative integer atomic string`);
  }
  return BigInt(clean);
}

function initDemoState() {
  state.vault = createPropertyVault({
    vaultId: 'vault-742-evergreen',
    ownerPubkey: KEYS.seller,
    network: 'mainnet',
    status: 'Active',
    legalHoldActive: false,
    recoveryRecipients: [KEYS.guardian1, KEYS.guardian2, KEYS.guardian3],
  });

  state.dossier = createPropertyDossier({
    id: 'dossier-742-evergreen',
    vaultId: state.vault.vaultId,
    propertyId: 'APN-408-221-09',
    ownerPubkey: KEYS.seller,
    network: 'mainnet',
    vaultStatus: state.vault.status,
    legalHoldActive: state.vault.legalHoldActive,
  });

  // Seed verified PropertyAsset events + PersonalRecord events to showcase hard firewall
  addDossierEvent(state.dossier, {
    eventId: 'evt-deed-001',
    kind: 'DeedAndTitle',
    title: 'County Recorded Grant Deed (Book 4419)',
    timestampUnix: BASE_UNIX - 86400 * 30,
    verifierPubkey: KEYS.trustedRecorder,
    verifierRole: 'CountyRecorder',
    verifierSignature: 'sig-recorder-deed-001',
  });
  addDossierEvent(state.dossier, {
    eventId: 'evt-survey-002',
    kind: 'SurveyAndParcel',
    title: 'ALTA/NSPS Parcel Boundary Survey',
    timestampUnix: BASE_UNIX - 86400 * 25,
    verifierPubkey: KEYS.trustedInspector,
    verifierRole: 'LicensedInspector',
    verifierSignature: 'sig-inspector-survey-002',
  });
  addDossierEvent(state.dossier, {
    eventId: 'evt-permit-003',
    kind: 'PermitAndInspection',
    title: 'Seismic Retrofit & Electrical Final Signoff',
    timestampUnix: BASE_UNIX - 86400 * 20,
    verifierPubkey: KEYS.trustedInspector,
    verifierRole: 'LicensedInspector',
    verifierSignature: 'sig-inspector-permit-003',
  });
  addDossierEvent(state.dossier, {
    eventId: 'evt-inv-004',
    kind: 'DisasterInventorySnapshot',
    title: 'Pre-Loss Contents Inventory Snapshot (2026)',
    timestampUnix: BASE_UNIX - 86400 * 10,
    verifierPubkey: KEYS.trustedInspector,
    verifierRole: 'Insurer',
    verifierSignature: 'sig-insurer-inv-004',
    replacementValueAtomic: 850000000n,
  });
  addDossierEvent(state.dossier, {
    eventId: 'evt-personal-birth-005',
    kind: 'BirthRecord',
    title: 'Owner Vital Birth Certificate (Personal Firewall Protected)',
    timestampUnix: BASE_UNIX - 86400 * 8,
  });
  addDossierEvent(state.dossier, {
    eventId: 'evt-personal-med-006',
    kind: 'MedicalSummary',
    title: 'Owner Private Medical Summary (Never Exported)',
    timestampUnix: BASE_UNIX - 86400 * 5,
  });

  // Seed default listing, Post-NAR buyer-broker agreement, and escrow contract
  state.listing = createMlsListing(state.vault, state.dossier, {
    parcelId: 'APN-408-221-09',
    geohash: '9q9hvu7',
    askingPriceAtomic: 50000000000n,
    listingBrokerPubkey: KEYS.listingBroker,
    listingBrokerBps: 250,
    issuedAtUnix: BASE_UNIX,
    expiresAtUnix: BASE_UNIX + 90 * 86400,
  });

  state.brokerAgreement = createSignedBrokerAgreement({
    network: 'mainnet',
    buyerPubkey: KEYS.buyer,
    buyerBrokerPubkey: KEYS.buyerBroker,
    sellerPubkey: KEYS.seller,
    maxCommissionBps: 250,
    validFromUnix: BASE_UNIX,
    expiresAtUnix: BASE_UNIX + 90 * 86400,
    buyerSignature: 'sig-buyer-agreement-001',
    brokerSignature: 'sig-broker-agreement-001',
  });

  state.contract = createEscrowContract({
    listing: state.listing,
    buyerPubkey: KEYS.buyer,
    escrowArbiterPubkey: KEYS.escrowArbiter,
    offerPriceAtomic: 50000000000n,
    earnestMoneyAtomic: 1500000000n,
    buyerBrokerAgreement: state.brokerAgreement,
    buyerBrokerPubkey: KEYS.buyerBroker,
    buyerBrokerBps: 200,
    titleFeeBps: 100,
    acceptedAtUnix: BASE_UNIX + 3600,
    inspectionDeadlineUnix: BASE_UNIX + 10 * 86400,
    appraisalDeadlineUnix: BASE_UNIX + 15 * 86400,
    financingDeadlineUnix: BASE_UNIX + 20 * 86400,
    closingDeadlineUnix: BASE_UNIX + 30 * 86400,
  });
}

function populateSelectOptions() {
  const kindSelect = el('eventKindSelect');
  clearChildren(kindSelect);

  const propGroup = document.createElement('optgroup');
  propGroup.label = 'PropertyAsset (9 transferable kinds)';
  for (const k of PROPERTY_ASSET_KINDS) {
    const opt = document.createElement('option');
    opt.value = k;
    opt.textContent = `[PropertyAsset] ${k}`;
    propGroup.appendChild(opt);
  }
  kindSelect.appendChild(propGroup);

  const persGroup = document.createElement('optgroup');
  persGroup.label = 'PersonalRecord (6 firewall-protected kinds)';
  for (const k of PERSONAL_RECORD_KINDS) {
    const opt = document.createElement('option');
    opt.value = k;
    opt.textContent = `[PersonalRecord] ${k}`;
    persGroup.appendChild(opt);
  }
  kindSelect.appendChild(persGroup);

  const roleSelect = el('verifierRoleSelect');
  clearChildren(roleSelect);
  for (const r of DOSSIER_VERIFIER_ROLES) {
    const opt = document.createElement('option');
    opt.value = r;
    opt.textContent = r;
    roleSelect.appendChild(opt);
  }

  const guardianList = el('guardianChecklist');
  clearChildren(guardianList);
  const guardians = [
    ['Guardian #1 (Executor)', KEYS.guardian1],
    ['Guardian #2 (Family Trust)', KEYS.guardian2],
    ['Guardian #3 (Attorney)', KEYS.guardian3],
  ];
  for (const [label, pk] of guardians) {
    const wrap = document.createElement('label');
    wrap.className = 'field checkbox-field';
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.value = pk;
    cb.checked = pk !== KEYS.guardian3;
    const span = document.createElement('span');
    span.textContent = `${label} (${pk.slice(0, 12)}…)`;
    wrap.appendChild(cb);
    wrap.appendChild(span);
    guardianList.appendChild(wrap);
  }
}

function renderDossierAndDcan() {
  const { dossier, vault } = state;
  el('dossierCounts').textContent = `${dossier.events.length} events (${dossier.propertyAssets.length} PropertyAsset · ${dossier.personalRecords.length} PersonalRecord)`;

  const tbody = el('dossierTableBody');
  clearChildren(tbody);
  for (const ev of dossier.events) {
    const tr = document.createElement('tr');
    const cells = [
      String(ev.seq),
      ev.eventId,
      ev.scope,
      ev.kind,
      ev.title,
      ev.verifierPubkey ? `Verified (${ev.verifierRole || 'Trusted'})` : 'Self-Attested',
      `${ev.eventChainHash.slice(0, 16)}…`,
    ];
    cells.forEach((val, idx) => {
      const td = document.createElement('td');
      if (idx === 2) {
        const pill = document.createElement('span');
        pill.className = ev.scope === 'PersonalRecord' ? 'scope-pill scope-personal' : 'scope-pill scope-property';
        pill.textContent = val;
        td.appendChild(pill);
      } else {
        td.textContent = val;
      }
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  }

  const dcanBytes = sealDossierDcanAnchor(dossier);
  const badge = dcanAnchorBadge(dcanBytes, PROPERTY_DOSSIER_DCAN_PROFILE);
  const decoded = decodeDcanAnchor(dcanBytes, PROPERTY_DOSSIER_DCAN_PROFILE);

  el('hdrDcanBadge').textContent = `DCAN ${badge.sizeBytes}B · Epoch #${badge.epochSeq}`;
  el('hdrVaultBadge').textContent = `Vault: ${vault.status}${vault.legalHoldActive ? ' · LEGAL HOLD' : ''}`;
  el('hdrVaultBadge').className = vault.status === 'Active' && !vault.legalHoldActive
    ? 'badge badge-ok'
    : 'badge badge-danger';

  renderKv(el('dcanSummary'), [
    ['Magic / Version', `${decoded.magic} v${decoded.version}`],
    ['Exact Byte Size', `${decoded.sizeBytes} bytes (OP_RETURN 75B <= 83B)`],
    ['Epoch Seq', decoded.epochSeq.toString()],
    ['Entry Count', String(decoded.entryCount)],
    ['RFC 9162 Root', `${decoded.merkleRootHex.slice(0, 20)}…`],
    ['Profile Digest', decoded.profileDigestHex],
  ]);
  el('dcanHexBox').textContent = badge.hex;
}

function renderHealthAndRecovery() {
  const { dossier, vault } = state;
  const report = computePropertyHealthReport(dossier, {
    vaultStatus: vault.status,
    legalHoldActive: vault.legalHoldActive,
    trustedVerifiers: TRUSTED_VERIFIERS,
  });

  el('hdrScoreBadge').textContent = `Health: ${report.healthScoreBps} bps (${report.insurerDiscountPercent}%)`;
  el('hdrScoreBadge').className = report.healthScoreBps >= 7500
    ? 'badge badge-ok'
    : (report.healthScoreBps === 0 ? 'badge badge-danger' : 'badge badge-warn');

  el('healthScoreBig').textContent = `${report.healthScoreBps} / 10000 bps (raw ${report.rawScoreBps})`;
  el('healthDiscountPill').textContent = `${report.insurerDiscountPercent}% Discount (${report.insuranceDiscountTierBps} bps)`;
  el('healthGaugeFill').style.width = `${Math.round((report.healthScoreBps / 10000) * 100)}%`;
  el('healthFreezeNote').textContent = report.vaultStatus !== 'Active' || report.legalHoldActive
    ? 'FAIL-CLOSED ZEROED: Vault status is non-Active or LegalHold is active.'
    : 'Active vault with zero legal holds; score reflects trusted-verifier PropertyAsset attestations only.';

  renderKv(el('healthBreakdown'), [
    ['Verified Property Events', String(report.verifiedPropertyEventCount)],
    ['Ignored Self-Attested', String(report.selfAttestedPropertyEventCount)],
    ['Verified Claims (-1250 ea)', String(report.verifiedClaimsCount)],
    ['Verified Deed (+1000)', report.hasVerifiedDeed ? 'Yes' : 'No'],
    ['Verified Survey (+750)', report.hasVerifiedSurvey ? 'Yes' : 'No'],
    ['Verified Inspection (+1000)', report.hasVerifiedInspection ? 'Yes' : 'No'],
    ['Maintenance Events (max 2x750)', String(report.verifiedMaintenanceCount)],
    ['Disaster Inventory (+750)', report.hasDisasterInventory ? 'Yes' : 'No'],
  ]);

  const manifest = createContentsManifest(dossier);
  renderKv(el('manifestSummary'), [
    ['Pre-Loss Verified Items', String(manifest.verifiedCount)],
    ['Replacement Value (atomic)', manifest.verifiedContentsReplacementValueAtomic.toString()],
    ['Pre-Loss Verified', manifest.preLossVerified ? 'Yes' : 'No'],
    ['Personal Records Exposed', '0 (Hard Firewall)'],
  ]);
}

function renderMlsSummary() {
  if (state.listing) {
    el('listingOut').textContent = jsonPretty(state.listing);
  }
  if (state.brokerAgreement) {
    el('brokerAgreementOut').textContent = jsonPretty(state.brokerAgreement);
  }
  if (state.contract) {
    el('offerOut').textContent = jsonPretty({
      contractId: state.contract.contractId,
      listingId: state.contract.listingId,
      offerPriceAtomic: state.contract.offerPriceAtomic,
      earnestMoneyAtomic: state.contract.earnestMoneyAtomic,
      listingBrokerBps: state.contract.listingBrokerBps,
      buyerBrokerBps: state.contract.buyerBrokerBps,
      titleFeeBps: state.contract.titleFeeBps,
      mlsPlatformCutAtomic: state.contract.payouts.mlsPlatformCutAtomic,
    });
  }
}

function renderClosingPanel() {
  const { contract } = state;
  if (!contract) return;

  const list = el('contingencyList');
  clearChildren(list);

  for (const kind of CONTINGENCY_KINDS) {
    const existing = state.signoffs.get(kind);
    const roleLabel = kind === 'TitleAndLienCleared' ? 'Escrow Arbiter' : 'Buyer';
    const row = document.createElement('div');
    row.className = 'contingency-row';

    const meta = document.createElement('div');
    meta.className = 'contingency-meta';
    const title = document.createElement('strong');
    title.textContent = kind;
    const sub = document.createElement('span');
    sub.textContent = existing
      ? `Signed (${existing.signoffId}) · Signer: ${existing.signerPubkey.slice(0, 12)}…`
      : `Required signer: ${roleLabel}`;
    meta.appendChild(title);
    meta.appendChild(sub);

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = existing ? 'btn btn-secondary' : 'btn btn-primary';
    btn.textContent = existing ? 'Clear Signoff' : `Sign as ${roleLabel}`;
    btn.addEventListener('click', () => {
      if (state.signoffs.has(kind)) {
        state.signoffs.delete(kind);
      } else {
        const signerPubkey = kind === 'TitleAndLienCleared'
          ? contract.escrowArbiterPubkey
          : contract.buyerPubkey;
        state.signoffs.set(kind, {
          kind,
          signed: true,
          signoffId: `signoff-${state.signoffSeq++}`,
          contractId: contract.contractId,
          listingId: contract.listingId,
          vaultId: contract.vaultId,
          network: contract.network,
          signerPubkey,
          signedAtUnix: contract.acceptedAtUnix + 3600,
          signature: `sig-${kind}-${state.signoffSeq}`,
        });
      }
      renderClosingPanel();
    });

    row.appendChild(meta);
    row.appendChild(btn);
    list.appendChild(row);
  }

  const gate = evaluateClosingGate(contract, [...state.signoffs.values()]);
  el('gateStatusOut').textContent = jsonPretty(gate);

  const split = computeClosingSplit({
    offerPriceAtomic: contract.offerPriceAtomic,
    earnestMoneyAtomic: contract.earnestMoneyAtomic,
    listingBrokerPubkey: contract.listingBrokerPubkey,
    listingBrokerBps: contract.listingBrokerBps,
    buyerBrokerPubkey: contract.buyerBrokerPubkey,
    buyerBrokerBps: contract.buyerBrokerBps,
    brokerAgreement: contract.brokerAgreement,
    titleFeeBps: contract.titleFeeBps,
  });

  renderKv(el('splitSummary'), [
    ['Offer Price (atomic)', split.offerPriceAtomic.toString()],
    ['Earnest Money Applied', split.earnestMoneyAtomic.toString()],
    ['Remaining Cash To Close', split.remainingCashToCloseAtomic.toString()],
    [`Listing Broker (${split.listingBrokerBps} bps)`, split.listingBrokerFeeAtomic.toString()],
    [`Buyer Broker (${split.buyerBrokerBps} bps)`, split.buyerBrokerFeeAtomic.toString()],
    [`Title / Escrow (${split.titleFeeBps} bps)`, split.titleFeeAtomic.toString()],
    ['MLS Platform Cut (0%)', split.mlsPlatformCutAtomic.toString()],
    ['Seller Net Payout', split.sellerNetAtomic.toString()],
  ]);
}

function renderAll() {
  renderDossierAndDcan();
  renderHealthAndRecovery();
  renderMlsSummary();
  renderClosingPanel();
}

function bindEvents() {
  // Tab navigation
  const tabs = document.querySelectorAll('.tab-btn');
  const panels = document.querySelectorAll('.tab-panel');
  tabs.forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetId = btn.dataset.tab;
      tabs.forEach((t) => {
        const active = t === btn;
        t.classList.toggle('active', active);
        t.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      panels.forEach((p) => {
        p.classList.toggle('active', p.id === targetId);
      });
    });
  });

  el('vaultStatusSelect').addEventListener('change', (e) => {
    state.vault.status = e.target.value;
    state.dossier.vaultStatus = e.target.value;
    showBanner(`VaultStatus updated to ${state.vault.status}.`, state.vault.status === 'Active' ? 'ok' : 'error');
    renderAll();
  });

  el('legalHoldToggle').addEventListener('change', (e) => {
    state.vault.legalHoldActive = e.target.checked;
    state.dossier.legalHoldActive = e.target.checked;
    showBanner(
      state.vault.legalHoldActive
        ? 'LegalHold ACTIVATED: Health score zeroed and transfers/listings blocked.'
        : 'LegalHold cleared.',
      state.vault.legalHoldActive ? 'error' : 'ok',
    );
    renderAll();
  });

  el('addEventForm').addEventListener('submit', (e) => {
    e.preventDefault();
    try {
      const kind = el('eventKindSelect').value;
      const title = el('eventTitleInput').value.trim();
      const verified = el('eventVerifiedCheck').checked;
      const role = el('verifierRoleSelect').value;
      const replacementValueAtomic = parseAtomicInput(el('replacementValueInput').value || '0', 'replacementValueAtomic');

      const ev = addDossierEvent(state.dossier, {
        kind,
        title,
        timestampUnix: BASE_UNIX + state.dossier.events.length * 60,
        verifierPubkey: verified ? KEYS.trustedInspector : null,
        verifierRole: verified ? role : null,
        verifierSignature: verified ? `sig-verifier-${state.dossier.events.length + 1}` : null,
        replacementValueAtomic,
      });

      el('eventTitleInput').value = '';
      showBanner(`Appended ${ev.scope} (${ev.kind}) event #${ev.seq}. L1 DCAN anchor re-sealed.`, 'ok');
      renderAll();
    } catch (err) {
      showBanner(`Event rejected: ${err.message}`, 'error');
    }
  });

  el('exportUnderwritingBtn').addEventListener('click', () => {
    try {
      const report = computePropertyHealthReport(state.dossier, {
        vaultStatus: state.vault.status,
        legalHoldActive: state.vault.legalHoldActive,
        trustedVerifiers: TRUSTED_VERIFIERS,
      });
      const packet = exportUnderwritingDisclosurePacket(state.dossier, report, {
        audiencePubkey: KEYS.insurerAudience,
        issuedAtUnix: BASE_UNIX,
        expiresAtUnix: BASE_UNIX + 14 * 86400,
      });
      const dcanBytes = sealDossierDcanAnchor(state.dossier);
      const verification = verifyUnderwritingDisclosurePacket(
        packet,
        dcanBytes,
        KEYS.insurerAudience,
        BASE_UNIX + 60,
      );
      el('underwritingOut').textContent = jsonPretty({ verification, packet });
      showBanner(`UnderwritingDisclosurePacket exported & verified (${verification.verifiedLeaves} RFC 9162 proofs, 0 PersonalRecords).`, 'ok');
    } catch (err) {
      el('underwritingOut').textContent = `ERROR: ${err.message}`;
      showBanner(`Underwriting export blocked: ${err.message}`, 'error');
    }
  });

  el('exportCsvBtn').addEventListener('click', () => {
    const rows = state.dossier.propertyAssets.map((ev) => ({
      seq: ev.seq,
      eventId: ev.eventId,
      kind: ev.kind,
      title: ev.title,
      verified: ev.verifierPubkey ? 'yes' : 'no',
      replacementValueAtomic: ev.replacementValueAtomic,
    }));
    const csv = toCsv(rows);
    el('csvOut').textContent = csv || '(no PropertyAsset rows)';
    showBanner(`Generated formula-safe RFC-4180 CSV (${rows.length} PropertyAsset rows, 0 PersonalRecords).`, 'ok');
  });

  el('testRecoveryBtn').addEventListener('click', () => {
    try {
      const threshold = Number(el('guardianThresholdSelect').value);
      const plan = createGuardianRecovery({
        ownerPubkey: KEYS.seller,
        guardians: [KEYS.guardian1, KEYS.guardian2, KEYS.guardian3],
        threshold,
      });
      const selected = [...document.querySelectorAll('#guardianChecklist input[type="checkbox"]:checked')]
        .map((cb) => cb.value);
      const res = recoverWithGuardians(plan, selected);
      el('recoveryOut').textContent = jsonPretty(res);
      showBanner(`Guardian recovery succeeded (${res.approvals}/${res.threshold} unique valid guardians).`, 'ok');
    } catch (err) {
      el('recoveryOut').textContent = `BLOCKED: ${err.message}`;
      showBanner(`Guardian recovery blocked: ${err.message}`, 'error');
    }
  });

  el('previewTransferBtn').addEventListener('click', () => {
    try {
      const toVaultId = el('transferVaultIdInput').value.trim();
      const transferred = transferPropertyDossier(state.dossier, {
        toOwnerPubkey: KEYS.buyer,
        toVaultId,
        vaultStatus: state.vault.status,
        legalHoldActive: state.vault.legalHoldActive,
      });
      el('transferPreviewOut').textContent = jsonPretty(transferred);
      showBanner(
        `Transfer preview verified: ${transferred.transferredAssetCount} verified assets transferred, ${transferred.strippedPersonalCount} PersonalRecords & ${transferred.strippedSelfAttestedCount} self-attested stripped.`,
        'ok',
      );
    } catch (err) {
      el('transferPreviewOut').textContent = `BLOCKED: ${err.message}`;
      showBanner(`Dossier transfer blocked: ${err.message}`, 'error');
    }
  });

  el('listingForm').addEventListener('submit', (e) => {
    e.preventDefault();
    try {
      const parcelId = el('parcelIdInput').value.trim();
      const geohash = el('geohashInput').value.trim();
      const askingPriceAtomic = parseAtomicInput(el('askingPriceInput').value, 'askingPriceAtomic');
      const listingBrokerBps = Number(el('listingBrokerBpsInput').value);

      state.listing = createMlsListing(state.vault, state.dossier, {
        parcelId,
        geohash,
        askingPriceAtomic,
        listingBrokerPubkey: listingBrokerBps > 0 ? KEYS.listingBroker : null,
        listingBrokerBps,
        issuedAtUnix: BASE_UNIX,
        expiresAtUnix: BASE_UNIX + 90 * 86400,
      });
      showBanner(`Published MLS listing ${state.listing.listingId.slice(0, 12)}… (0% platform cut).`, 'ok');
      renderMlsSummary();
    } catch (err) {
      showBanner(`Listing rejected: ${err.message}`, 'error');
    }
  });

  el('brokerAgreementForm').addEventListener('submit', (e) => {
    e.preventDefault();
    try {
      const maxCommissionBps = Number(el('maxBrokerCapInput').value);
      const days = Number(el('agreementDaysInput').value);
      state.brokerAgreement = createSignedBrokerAgreement({
        network: 'mainnet',
        buyerPubkey: KEYS.buyer,
        buyerBrokerPubkey: KEYS.buyerBroker,
        sellerPubkey: KEYS.seller,
        maxCommissionBps,
        validFromUnix: BASE_UNIX,
        expiresAtUnix: BASE_UNIX + days * 86400,
        buyerSignature: `sig-buyer-cap-${maxCommissionBps}`,
        brokerSignature: `sig-broker-cap-${maxCommissionBps}`,
      });
      showBanner(`Dual-signed Post-NAR Buyer-Broker Agreement locked at max ${maxCommissionBps} bps.`, 'ok');
      renderMlsSummary();
    } catch (err) {
      showBanner(`Broker agreement rejected: ${err.message}`, 'error');
    }
  });

  el('showingPassForm').addEventListener('submit', (e) => {
    e.preventDefault();
    try {
      if (!state.listing) {
        throw new Error('publish an MLS listing first');
      }
      const hours = Number(el('showingHoursInput').value);
      const revoked = el('visitorRevokedToggle').checked ? [KEYS.visitor] : [];
      const pass = createSignedShowingPass({
        listingId: state.listing.listingId,
        vaultId: state.listing.vaultId,
        network: state.listing.network,
        issuerPubkey: state.listing.sellerPubkey,
        visitorPubkey: KEYS.visitor,
        validFromUnix: BASE_UNIX,
        expiresAtUnix: BASE_UNIX + hours * 3600,
        issuerSignature: `sig-showing-${hours}h`,
        revokedPubkeys: revoked,
      });
      el('showingPassOut').textContent = jsonPretty(pass);
      showBanner(`Issued WoT-verified showing pass valid for ${hours} hours.`, 'ok');
    } catch (err) {
      el('showingPassOut').textContent = `BLOCKED: ${err.message}`;
      showBanner(`Showing pass rejected: ${err.message}`, 'error');
    }
  });

  el('offerForm').addEventListener('submit', (e) => {
    e.preventDefault();
    try {
      if (!state.listing) {
        throw new Error('publish an MLS listing first');
      }
      const offerPriceAtomic = parseAtomicInput(el('offerPriceInput').value, 'offerPriceAtomic');
      const earnestMoneyAtomic = parseAtomicInput(el('earnestMoneyInput').value, 'earnestMoneyAtomic');
      const buyerBrokerBps = Number(el('offerBuyerBrokerBpsInput').value);
      const titleFeeBps = Number(el('offerTitleBpsInput').value);

      state.contract = createEscrowContract({
        listing: state.listing,
        buyerPubkey: KEYS.buyer,
        escrowArbiterPubkey: KEYS.escrowArbiter,
        offerPriceAtomic,
        earnestMoneyAtomic,
        buyerBrokerAgreement: buyerBrokerBps > 0 ? state.brokerAgreement : null,
        buyerBrokerPubkey: buyerBrokerBps > 0 ? KEYS.buyerBroker : null,
        buyerBrokerBps,
        titleFeeBps,
        acceptedAtUnix: BASE_UNIX + 3600,
        inspectionDeadlineUnix: BASE_UNIX + 10 * 86400,
        appraisalDeadlineUnix: BASE_UNIX + 15 * 86400,
        financingDeadlineUnix: BASE_UNIX + 20 * 86400,
        closingDeadlineUnix: BASE_UNIX + 30 * 86400,
      });
      state.signoffs.clear();
      showBanner(`Escrow contract ${state.contract.contractId.slice(0, 12)}… locked with exact BigInt payouts.`, 'ok');
      renderAll();
    } catch (err) {
      showBanner(`Offer rejected: ${err.message}`, 'error');
    }
  });

  el('signAllValidBtn').addEventListener('click', () => {
    const { contract } = state;
    if (!contract) return;
    state.signoffs.clear();
    for (const kind of CONTINGENCY_KINDS) {
      const signerPubkey = kind === 'TitleAndLienCleared'
        ? contract.escrowArbiterPubkey
        : contract.buyerPubkey;
      state.signoffs.set(kind, {
        kind,
        signed: true,
        signoffId: `signoff-${state.signoffSeq++}`,
        contractId: contract.contractId,
        listingId: contract.listingId,
        vaultId: contract.vaultId,
        network: contract.network,
        signerPubkey,
        signedAtUnix: contract.acceptedAtUnix + 3600,
        signature: `sig-${kind}-${state.signoffSeq}`,
      });
    }
    showBanner('All 4 mandatory contingencies signed with authorized keys.', 'ok');
    renderClosingPanel();
  });

  el('testWrongSignerBtn').addEventListener('click', () => {
    const { contract } = state;
    if (!contract) return;
    state.signoffs.set('TitleAndLienCleared', {
      kind: 'TitleAndLienCleared',
      signed: true,
      signoffId: `signoff-bad-${state.signoffSeq++}`,
      contractId: contract.contractId,
      listingId: contract.listingId,
      vaultId: contract.vaultId,
      network: contract.network,
      signerPubkey: contract.buyerPubkey, // Unauthorized! Must be escrowArbiterPubkey
      signedAtUnix: contract.acceptedAtUnix + 3600,
      signature: 'sig-unauthorized-buyer',
    });
    showBanner('Simulated unauthorized Buyer signoff on TitleAndLienCleared — gate must fail closed.', 'error');
    renderClosingPanel();
  });

  el('finalizeClosingBtn').addEventListener('click', () => {
    try {
      const settlement = finalizeAtomicClosing({
        contract: state.contract,
        signoffs: [...state.signoffs.values()],
        sellerDossier: state.dossier,
        toVaultId: el('transferVaultIdInput').value.trim() || 'vault-buyer-2026',
        closedAtUnix: state.contract.acceptedAtUnix + 7200,
      });
      el('settlementOut').textContent = jsonPretty(settlement);
      showBanner(
        `Atomic MLS closing finalized! Digest ${settlement.closingDigestHex.slice(0, 16)}… · Seller net ${settlement.payouts.sellerNetAtomic} · MLS cut 0.`,
        'ok',
      );
    } catch (err) {
      el('settlementOut').textContent = `BLOCKED: ${err.message}`;
      showBanner(`Closing blocked: ${err.message}`, 'error');
    }
  });
}

initDemoState();
populateSelectOptions();
bindEvents();
renderAll();
