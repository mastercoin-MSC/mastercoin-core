import {
  SIGNET_REHEARSAL_CLTV_DELAY,
  auditVaultScript,
  balanceFinalitySummary,
  buildRehearsalVault,
  formatCliCommand,
  planRbfBump,
  planUnilateralExit,
} from "./exit_engine.mjs";

const DEMO_SEED = "1111111111111111111111111111111111111111111111111111111111111111";
const DEMO_QUORUM = [
  "03b989bb9cdd4e01742ff6f77a665dd7ebcaaa3cab308bfa3aa54e16ad8bcafad9",
  "030b1a1807f7b1cdb9de158d7154a38fd788da4d47aa4e416d1de45bca4fe44570",
  "03f7f9000e0494505748a114879b9b6d4aa7c120ac3ea23bfcfc9ecfc65069026d",
];

function fmtSats(n) {
  return `${Number(n).toLocaleString()} sats`;
}

function setText(id, txt) {
  const el = document.getElementById(id);
  if (el) el.textContent = txt;
}

function showError(id, msg) {
  const el = document.getElementById(id);
  if (!el) return;
  if (!msg) {
    el.textContent = "";
    el.classList.add("hidden");
  } else {
    el.textContent = msg;
    el.classList.remove("hidden");
  }
}

let currentVault = null;

function renderAudit(audit) {
  const badge = document.getElementById("ruling5-badge");
  const list = document.getElementById("out-audit-checks");
  if (badge) {
    badge.textContent = audit.passed ? "Ruling 5: PASS" : "Ruling 5: FAIL";
    badge.className = `pill ${audit.passed ? "pill-ok" : "pill-err"}`;
  }
  if (list) {
    const items = audit.checks.map((c) => {
      const li = document.createElement("li");
      li.className = c.ok ? "check-ok" : "check-bad";
      const strong = document.createElement("strong");
      strong.textContent = c.name;
      li.append(`${c.ok ? "\u2713" : "\u2717"} `, strong, ` \u2014 ${c.detail}`);
      return li;
    });
    list.replaceChildren(...items);
  }
}

function parseStrictUint(raw, label) {
  const s = String(raw ?? "").trim();
  if (!/^\d+$/.test(s)) {
    throw new Error(`${label} must be a non-negative integer`);
  }
  const n = Number(s);
  if (!Number.isSafeInteger(n)) {
    throw new Error(`${label} is out of range`);
  }
  return n;
}

function renderExitPlan() {
  if (!currentVault) return;
  const dest = document.getElementById("input-dest")?.value || "";
  try {
    const feeRate = parseStrictUint(document.getElementById("input-fee-rate")?.value, "Initial fee rate");
    const rbfRate = parseStrictUint(document.getElementById("input-rbf-rate")?.value, "BIP-125 RBF fee rate");
    const initial = planUnilateralExit({
      denominationSats: currentVault.denominationSats,
      feeRateSatPerVb: feeRate,
      destinationAddress: dest,
      network: "signet",
      cltvHeight: currentVault.cltvHeight,
    });
    setText(
      "out-init-payout",
      `${fmtSats(initial.payoutSats)} (fee ${fmtSats(initial.feeSats)} @ ${feeRate} sat/vB)`,
    );
    setText("out-seq", `${initial.sequenceHex} (BIP-125 RBF + CLTV)`);

    if (rbfRate > feeRate) {
      const rbf = planRbfBump({
        denominationSats: currentVault.denominationSats,
        previousFeeRate: feeRate,
        newFeeRate: rbfRate,
        destinationAddress: dest,
        network: "signet",
        cltvHeight: currentVault.cltvHeight,
      });
      setText(
        "out-rbf-payout",
        `${fmtSats(rbf.replacement.payoutSats)} (+${fmtSats(rbf.feeDeltaSats)} fee @ ${rbfRate} sat/vB)`,
      );
    } else {
      setText("out-rbf-payout", "Set RBF rate > initial rate");
    }
    setText(
      "out-cli",
      formatCliCommand({
        network: "signet",
        quorumHexList: DEMO_QUORUM,
        destinationAddress: initial.destinationAddress,
        atHeight: currentVault.cltvHeight,
        feeRate,
        rbfFeeRate: rbfRate,
        cltvDelayBlocks: currentVault.cltvDelayBlocks,
      }),
    );
    showError("exit-error", "");
  } catch (err) {
    showError("exit-error", err.message);
    setText("out-init-payout", "Refused");
    setText("out-rbf-payout", "Refused");
  }
}

function rebuildVault() {
  const seedHex = document.getElementById("input-seed")?.value || DEMO_SEED;
  try {
    const index = parseStrictUint(document.getElementById("input-index")?.value, "Vault index");
    const denom = parseStrictUint(document.getElementById("input-denom")?.value, "Denomination");
    const fundingHeight = parseStrictUint(document.getElementById("input-height")?.value, "Funding height");
    const cltvDelay = parseStrictUint(
      document.getElementById("input-cltv-delay")?.value ?? String(SIGNET_REHEARSAL_CLTV_DELAY),
      "CLTV delay",
    );
    currentVault = buildRehearsalVault({
      network: "signet",
      seedHex,
      index,
      operatorPubkeysHex: DEMO_QUORUM,
      denominationSats: denom,
      fundingHeight,
      cltvDelayBlocks: cltvDelay,
    });
    setText("out-p2wsh", currentVault.p2wshAddress);
    setText("out-cltv", `${currentVault.cltvHeight.toLocaleString()} (+${currentVault.cltvDelayBlocks})`);
    setText("out-ws-len", `${currentVault.witnessScriptBytes.length} bytes`);
    renderAudit(currentVault.audit);
    showError("vault-error", "");
    renderExitPlan();
  } catch (err) {
    showError("vault-error", err.message);
  }
}

function renderFinality(state) {
  const info = balanceFinalitySummary(state);
  const el = document.getElementById("finality-card");
  if (!el) return;

  const head = document.createElement("div");
  head.className = "finality-head";

  const pill = document.createElement("span");
  pill.className = `pill ${info.tone === "ok" ? "pill-ok" : "pill-warn"}`;
  pill.textContent = info.badge;

  const meta = document.createElement("span");
  meta.className = "mono finality-meta";
  meta.textContent = `Exit without operators: ${info.exitWithoutOperators ? "YES" : "NOT YET"}`;

  head.append(pill, meta);

  const summary = document.createElement("p");
  summary.className = "finality-summary";
  summary.textContent = info.summary;

  const c4 = document.createElement("p");
  c4.className = "finality-c4";
  const c4Label = document.createElement("strong");
  c4Label.textContent = "C4 status:";
  c4.append(c4Label, ` ${info.c4Exposure}`);

  el.replaceChildren(head, summary, c4);
  document.getElementById("btn-state-pending")?.classList.toggle("active", state !== "vault_backed");
  document.getElementById("btn-state-vault")?.classList.toggle("active", state === "vault_backed");
}

function init() {
  const seedEl = document.getElementById("input-seed");
  if (seedEl) seedEl.value = DEMO_SEED;

  document.getElementById("btn-theme")?.addEventListener("click", () => {
    const root = document.documentElement;
    root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
  });

  document.getElementById("btn-rebuild")?.addEventListener("click", rebuildVault);
  document.getElementById("btn-tamper-demo")?.addEventListener("click", () => {
    if (!currentVault) return;
    const tampered = currentVault.witnessScriptBytes.slice();
    // Corrupt OP_ELSE holder pubkey byte to simulate an injected operator-only path.
    tampered[tampered.length - 5] ^= 0xff;
    renderAudit(auditVaultScript(tampered));
  });

  document.getElementById("btn-state-pending")?.addEventListener("click", () => renderFinality("pending_rotation"));
  document.getElementById("btn-state-vault")?.addEventListener("click", () => renderFinality("vault_backed"));

  for (const id of ["input-dest", "input-fee-rate", "input-rbf-rate"]) {
    document.getElementById(id)?.addEventListener("input", renderExitPlan);
  }

  renderFinality("pending_rotation");
  rebuildVault();
}

init();
