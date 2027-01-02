import {
  SubscriptionBook,
  buildMandateDraftUri,
  calculateProRataRefund,
  computeSpendCapSummary,
  createSubscriberMandate,
  createSubscriptionPlan,
  formatAtomic,
  generateRenewalSchedule,
  parseMandateDraftUri,
  parseStrictBigInt,
  verifyCancellationReceipt,
} from "./subscriptions_engine.mjs";

const BASE_DEMO_UNIX = 1767312000n; // 2026-01-02T00:00:00Z

const book = new SubscriptionBook();
const plans = [];
let selectedMandateId = null;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function showBanner(message, isError = false) {
  const banner = document.getElementById("status-banner");
  banner.textContent = message;
  banner.classList.remove("hidden", "error");
  if (isError) {
    banner.classList.add("error");
  }
}

function switchTab(mode) {
  const creatorPanel = document.getElementById("panel-creator");
  const subscriberPanel = document.getElementById("panel-subscriber");
  const tabCreator = document.getElementById("tab-creator");
  const tabSubscriber = document.getElementById("tab-subscriber");

  const isCreator = mode === "creator";
  creatorPanel.classList.toggle("hidden", !isCreator);
  subscriberPanel.classList.toggle("hidden", isCreator);
  tabCreator.classList.toggle("active", isCreator);
  tabSubscriber.classList.toggle("active", !isCreator);
  tabCreator.setAttribute("aria-pressed", isCreator ? "true" : "false");
  tabSubscriber.setAttribute("aria-pressed", !isCreator ? "true" : "false");
}

function formatJsonWithBigInt(value) {
  return JSON.stringify(
    value,
    (_k, v) => (typeof v === "bigint" ? v.toString() : v),
    2
  );
}

function seedDemoData() {
  const starterPlan = createSubscriptionPlan({
    planId: "sapphire-research-monthly",
    merchantLabel: "Sapphire Research Collective",
    tierName: "Patron Pro",
    creatorAddress: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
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
  });

  const weeklyPatron = createSubscriptionPlan({
    planId: "node-ops-weekly",
    merchantLabel: "Core Relay Guild",
    tierName: "Weekly Supporter",
    creatorAddress: "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
    network: "mainnet",
    propertyId: 1n,
    perCycleAtomic: 500000000n, // 5.00000000 MSC
    intervalMode: "blocks",
    intervalValue: 1008n, // 7 days (1008 * 600s = 604800s)
    maxRenewals: 52n,
    graceWindowSeconds: 86400n,
    protocolFeeBps: 0n,
    cancellationPolicy: "pro_rata",
    autoApproveDefault: true,
  });

  plans.push(starterPlan, weeklyPatron);

  let demoMandate = createSubscriberMandate({
    planId: starterPlan.planId,
    subscriberAddress: "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
    creatorAddress: starterPlan.creatorAddress,
    network: starterPlan.network,
    propertyId: starterPlan.propertyId,
    maxPerPeriodAtomic: starterPlan.perCycleAtomic,
    maxLifetimeAtomic: starterPlan.maxLifetimeAtomic,
    periodSeconds: starterPlan.periodSeconds,
    graceWindowSeconds: starterPlan.graceWindowSeconds,
    maxRenewals: starterPlan.maxRenewals,
    startUnix: BASE_DEMO_UNIX,
    merchantLabel: starterPlan.merchantLabel,
    autoApproveUnderCap: true,
    cancellationPolicy: starterPlan.cancellationPolicy,
  });

  book.registerMandate(demoMandate);
  // Settle period 0 so the UI immediately demonstrates live MRR + pro-rata math.
  const firstCharge = book.authorizeCharge(
    {
      mandateId: demoMandate.mandateId,
      periodIndex: 0n,
      amountAtomic: starterPlan.perCycleAtomic,
      billedAtUnix: BASE_DEMO_UNIX,
      dueByUnix: BASE_DEMO_UNIX + starterPlan.graceWindowSeconds,
    },
    { nowUnix: BASE_DEMO_UNIX + 120n, explicitUserTap: true }
  );
  selectedMandateId = firstCharge.mandate.mandateId;

  const uriInput = document.getElementById("uri-input");
  uriInput.value = buildMandateDraftUri(starterPlan);
}

function renderCreatorKpis() {
  const summary = book.mrrSummary({ nowUnix: BASE_DEMO_UNIX + 3600n });
  document.getElementById("kpi-active").textContent = String(summary.activeCount);
  document.getElementById("kpi-breakdown").textContent =
    `${summary.pausedCount} paused · ${summary.cancelledCount} revoked · ${summary.expiredCount} expired`;
  document.getElementById("kpi-mrr").textContent = formatAtomic(summary.totalMrrAtomic);
  document.getElementById("kpi-arr").textContent = formatAtomic(summary.totalArrAtomic);
  document.getElementById("kpi-fee").textContent = "0%";
  document.getElementById("kpi-collected").textContent =
    `${formatAtomic(summary.totalCollectedAtomic)} collected`;
}

function renderPlansList() {
  const host = document.getElementById("plans-list");
  document.getElementById("plan-count").textContent = `${plans.length} plan${plans.length === 1 ? "" : "s"}`;
  clearNode(host);

  for (const plan of plans) {
    const uri = buildMandateDraftUri(plan);
    const item = el("article", "list-item");

    const head = el("div", "list-item-head");
    head.appendChild(el("strong", "", `${plan.merchantLabel} — ${plan.tierName}`));
    head.appendChild(el("span", "pill-tag", `Prop #${plan.propertyId} · ${plan.network}`));
    item.appendChild(head);

    item.appendChild(
      el(
        "div",
        "list-item-meta",
        `${formatAtomic(plan.perCycleAtomic)} / ${plan.periodSeconds}s · max ${plan.maxRenewals} cycles · cap ${formatAtomic(plan.maxLifetimeAtomic)} · ${plan.cancellationPolicy}`
      )
    );

    const code = el("pre", "code-box", uri);
    item.appendChild(code);

    const actions = el("div", "form-actions");
    const openBtn = el("button", "btn-secondary", "Load into Subscriber Vault");
    openBtn.type = "button";
    openBtn.addEventListener("click", () => {
      document.getElementById("uri-input").value = uri;
      document.getElementById("uri-inspect-out").textContent = formatJsonWithBigInt(
        parseMandateDraftUri(uri)
      );
      switchTab("subscriber");
      showBanner(`Loaded plan '${plan.planId}' draft URI into Subscriber Vault.`);
    });
    actions.appendChild(openBtn);
    item.appendChild(actions);

    host.appendChild(item);
  }
}

function renderCreatorMandatesTable() {
  const tbody = document.getElementById("creator-mandates-tbody");
  clearNode(tbody);
  const all = book.list();

  if (all.length === 0) {
    const tr = el("tr");
    const td = el("td", "empty-state", "No mandates tracked yet.");
    td.colSpan = 7;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const m of all) {
    const tr = el("tr");
    tr.appendChild(el("td", "", `${m.mandateId.slice(0, 12)}...`));
    tr.appendChild(el("td", "", m.planId));

    const statusTd = el("td");
    statusTd.appendChild(el("span", `pill-tag status-${m.status}`, m.status));
    tr.appendChild(statusTd);

    tr.appendChild(el("td", "", formatAtomic(m.maxPerPeriodAtomic)));
    tr.appendChild(
      el("td", "", `${formatAtomic(m.cumulativePaidAtomic)} / ${formatAtomic(m.maxLifetimeAtomic)}`)
    );
    tr.appendChild(el("td", "", `${m.settledPeriods.length} / ${m.maxRenewals}`));

    const actionTd = el("td");
    const inspectBtn = el("button", "btn-secondary", "Inspect");
    inspectBtn.type = "button";
    inspectBtn.addEventListener("click", () => {
      selectedMandateId = m.mandateId;
      switchTab("subscriber");
      renderAll();
    });
    actionTd.appendChild(inspectBtn);
    tr.appendChild(actionTd);

    tbody.appendChild(tr);
  }
}

function renderVaultList() {
  const host = document.getElementById("vault-list");
  const all = book.list();
  document.getElementById("vault-count").textContent = `${all.length} mandate${all.length === 1 ? "" : "s"}`;
  clearNode(host);

  for (const m of all) {
    const item = el(
      "article",
      `list-item${m.mandateId === selectedMandateId ? " selected" : ""}`
    );

    const head = el("div", "list-item-head");
    head.appendChild(el("strong", "", `${m.merchantLabel} (${m.planId})`));
    head.appendChild(el("span", `pill-tag status-${m.status}`, m.status));
    item.appendChild(head);

    item.appendChild(
      el(
        "div",
        "list-item-meta",
        `ID ${m.mandateId.slice(0, 16)}... · Paid ${formatAtomic(m.cumulativePaidAtomic)} / ${formatAtomic(m.maxLifetimeAtomic)}`
      )
    );

    const actions = el("div", "form-actions");
    const selectBtn = el("button", "btn-secondary", "Inspect Cap & Schedule");
    selectBtn.type = "button";
    selectBtn.addEventListener("click", () => {
      selectedMandateId = m.mandateId;
      renderAll();
    });
    actions.appendChild(selectBtn);
    item.appendChild(actions);

    host.appendChild(item);
  }
}

function renderInspector() {
  const empty = document.getElementById("inspector-empty");
  const body = document.getElementById("inspector-body");
  const statusTag = document.getElementById("inspector-status");

  const mandate = selectedMandateId ? book.get(selectedMandateId) : null;
  if (!mandate) {
    empty.classList.remove("hidden");
    body.classList.add("hidden");
    statusTag.textContent = "No mandate selected";
    statusTag.className = "pill-tag";
    return;
  }

  empty.classList.add("hidden");
  body.classList.remove("hidden");
  statusTag.textContent = `${mandate.status.toUpperCase()} · ${mandate.mandateId.slice(0, 12)}...`;
  statusTag.className = `pill-tag status-${mandate.status}`;

  const summary = computeSpendCapSummary(mandate);
  document.getElementById("ins-per-period").textContent = formatAtomic(summary.maxPerPeriodAtomic);
  document.getElementById("ins-interval").textContent =
    `${mandate.periodSeconds}s · grace ${mandate.graceWindowSeconds}s`;
  document.getElementById("ins-paid").textContent = formatAtomic(summary.cumulativePaidAtomic);
  document.getElementById("ins-util").textContent =
    `${(Number(summary.utilizationBps) / 100).toFixed(2)}% of lifetime cap`;
  document.getElementById("ins-remaining").textContent = formatAtomic(summary.remainingLifetimeAtomic);
  document.getElementById("ins-cycles-left").textContent = `${summary.remainingMaxCycles} cycles left`;
  document.getElementById("ins-policy").textContent = mandate.cancellationPolicy;

  const capBar = document.getElementById("ins-cap-bar");
  capBar.value = Number(summary.utilizationBps);

  const nextPeriod = BigInt(mandate.settledPeriods.length);
  const nextWindowStart = mandate.startUnix + nextPeriod * mandate.periodSeconds;
  document.getElementById("sim-period").value = nextPeriod.toString();
  document.getElementById("sim-amount").value = mandate.maxPerPeriodAtomic.toString();
  document.getElementById("sim-now").value = (nextWindowStart + 60n).toString();

  const lastPayment = mandate.settlementLog[mandate.settlementLog.length - 1];
  const defaultCancelAt = lastPayment
    ? lastPayment.windowStartUnix + mandate.periodSeconds / 2n
    : mandate.startUnix + mandate.periodSeconds / 2n;
  document.getElementById("prorata-at").value = defaultCancelAt.toString();

  const pauseBtn = document.getElementById("btn-pause-resume");
  if (mandate.status === "paused") {
    pauseBtn.textContent = "Resume Mandate";
    pauseBtn.disabled = false;
  } else if (mandate.status === "active") {
    pauseBtn.textContent = "Pause Mandate";
    pauseBtn.disabled = false;
  } else {
    pauseBtn.textContent = "Permanently Revoked";
    pauseBtn.disabled = true;
  }

  document.getElementById("btn-revoke-now").disabled = mandate.status === "cancelled";

  const schedule = generateRenewalSchedule(mandate, {
    nowUnix: nextWindowStart,
    maxItems: 12,
  });
  const tbody = document.getElementById("schedule-tbody");
  clearNode(tbody);
  for (const row of schedule) {
    const tr = el("tr");
    tr.appendChild(el("td", "", `#${row.periodIndex}`));
    tr.appendChild(el("td", "", row.windowStartUnix.toString()));
    tr.appendChild(el("td", "", row.graceDeadlineUnix.toString()));
    tr.appendChild(el("td", "", formatAtomic(row.maxChargeAtomic)));
    tr.appendChild(el("td", "", formatAtomic(row.projectedCumulativeAtomic)));
    tr.appendChild(el("td", "", row.state));
    tbody.appendChild(tr);
  }

  const receiptBox = document.getElementById("receipt-box");
  const receiptOut = document.getElementById("receipt-out");
  if (mandate.cancellationReceipt) {
    const verified = verifyCancellationReceipt(mandate.cancellationReceipt, mandate);
    receiptBox.classList.remove("hidden");
    receiptOut.textContent = formatJsonWithBigInt({
      offlineReceiptVerified: verified,
      receipt: mandate.cancellationReceipt,
    });
  } else {
    receiptBox.classList.add("hidden");
    receiptOut.textContent = "";
  }
}

function renderAll() {
  renderCreatorKpis();
  renderPlansList();
  renderCreatorMandatesTable();
  renderVaultList();
  renderInspector();
}

function bindEvents() {
  document.getElementById("tab-creator").addEventListener("click", () => switchTab("creator"));
  document.getElementById("tab-subscriber").addEventListener("click", () => switchTab("subscriber"));

  document.getElementById("plan-form").addEventListener("submit", (event) => {
    event.preventDefault();
    try {
      const plan = createSubscriptionPlan({
        planId: document.getElementById("plan-id").value.trim(),
        merchantLabel: document.getElementById("plan-label").value,
        tierName: document.getElementById("plan-tier").value,
        network: document.getElementById("plan-network").value,
        creatorAddress: document.getElementById("plan-address").value.trim(),
        propertyId: document.getElementById("plan-prop").value.trim(),
        perCycleAtomic: document.getElementById("plan-amount").value.trim(),
        intervalMode: document.getElementById("plan-interval-mode").value,
        intervalValue: document.getElementById("plan-interval-value").value.trim(),
        maxRenewals: document.getElementById("plan-max-renewals").value.trim(),
        graceWindowSeconds: document.getElementById("plan-grace").value.trim(),
        cancellationPolicy: document.getElementById("plan-cancel-policy").value,
        autoApproveDefault: document.getElementById("plan-auto").checked,
        protocolFeeBps: 0n,
      });
      plans.unshift(plan);
      renderAll();
      showBanner(`Created plan '${plan.planId}' (0% protocol fee, cap ${formatAtomic(plan.maxLifetimeAtomic)}).`);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById("btn-export-csv").addEventListener("click", () => {
    try {
      const csv = book.exportCsv();
      const preview = document.getElementById("csv-preview");
      preview.textContent = csv;
      preview.classList.remove("hidden");

      const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "mastercoin-subscriptions-mandates.csv";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showBanner("Exported formula-safe CSV for all tracked mandates.");
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById("btn-parse-uri").addEventListener("click", () => {
    try {
      const parsed = parseMandateDraftUri(document.getElementById("uri-input").value.trim());
      document.getElementById("uri-inspect-out").textContent = formatJsonWithBigInt(parsed);
      showBanner("Draft URI verified against canonical protocol bounds.");
    } catch (err) {
      document.getElementById("uri-inspect-out").textContent = `REJECTED: ${err.message}`;
      showBanner(err.message, true);
    }
  });

  document.getElementById("uri-form").addEventListener("submit", (event) => {
    event.preventDefault();
    try {
      const parsed = parseMandateDraftUri(document.getElementById("uri-input").value.trim());
      const startUnix = parsed.startUnix ?? BASE_DEMO_UNIX + BigInt(book.size * 60);
      const mandate = createSubscriberMandate({
        planId: parsed.planId,
        subscriberAddress: document.getElementById("sub-address").value.trim(),
        creatorAddress: parsed.creatorAddress,
        network: parsed.network,
        propertyId: parsed.propertyId,
        maxPerPeriodAtomic: parsed.maxPerPeriodAtomic,
        maxLifetimeAtomic: parsed.maxLifetimeAtomic,
        periodSeconds: parsed.periodSeconds,
        graceWindowSeconds: parsed.graceWindowSeconds,
        maxRenewals: parsed.maxRenewals,
        startUnix,
        expiresAtUnix: parsed.expiresAtUnix ?? undefined,
        merchantLabel: parsed.merchantLabel,
        autoApproveUnderCap: parsed.autoApproveUnderCap,
        cancellationPolicy: parsed.cancellationPolicy,
      });
      book.registerMandate(mandate);
      selectedMandateId = mandate.mandateId;
      renderAll();
      showBanner(`Registered non-custodial mandate ${mandate.mandateId.slice(0, 12)}...`);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById("charge-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!selectedMandateId) return;
    try {
      const nowUnix = parseStrictBigInt(document.getElementById("sim-now").value.trim(), "nowUnix");
      const result = book.authorizeCharge(
        {
          mandateId: selectedMandateId,
          periodIndex: document.getElementById("sim-period").value.trim(),
          amountAtomic: document.getElementById("sim-amount").value.trim(),
          billedAtUnix: nowUnix,
          dueByUnix: nowUnix + 86400n,
        },
        {
          nowUnix,
          explicitUserTap: document.getElementById("sim-tap").checked,
        }
      );
      renderAll();
      showBanner(
        `Authorized period #${result.payment.periodIndex} (${formatAtomic(result.payment.amountAtomic)}, 0% fee).`
      );
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById("btn-pause-resume").addEventListener("click", () => {
    if (!selectedMandateId) return;
    const mandate = book.get(selectedMandateId);
    if (!mandate) return;
    try {
      const nowUnix = parseStrictBigInt(document.getElementById("sim-now").value.trim(), "nowUnix");
      if (mandate.status === "active") {
        book.pause(selectedMandateId, nowUnix);
        showBanner("Mandate paused. Incoming charges are now blocked locally.");
      } else if (mandate.status === "paused") {
        book.resume(selectedMandateId, nowUnix);
        showBanner("Mandate resumed.");
      }
      renderAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById("btn-calc-prorata").addEventListener("click", () => {
    if (!selectedMandateId) return;
    const mandate = book.get(selectedMandateId);
    if (!mandate) return;
    try {
      const cancelAt = parseStrictBigInt(document.getElementById("prorata-at").value.trim(), "cancelAtUnix");
      const latest = mandate.settlementLog[mandate.settlementLog.length - 1];
      const periodStart = latest ? latest.windowStartUnix : mandate.startUnix;
      const periodEnd = latest ? latest.windowEndUnix : mandate.startUnix + mandate.periodSeconds;
      const cycleAmount = latest ? latest.amountAtomic : mandate.maxPerPeriodAtomic;
      const calc = calculateProRataRefund(cycleAmount, periodStart, periodEnd, cancelAt);
      document.getElementById("prorata-out").textContent = formatJsonWithBigInt(calc);
      showBanner("Computed exact BigInt pro-rata conservation preview.");
    } catch (err) {
      document.getElementById("prorata-out").textContent = `ERROR: ${err.message}`;
      showBanner(err.message, true);
    }
  });

  document.getElementById("btn-revoke-now").addEventListener("click", () => {
    if (!selectedMandateId) return;
    try {
      const cancelAt = parseStrictBigInt(document.getElementById("prorata-at").value.trim(), "cancelAtUnix");
      const reason = document.getElementById("revoke-reason").value.trim() || "subscriber_1click_revoke";
      const { receipt } = book.revokeWithReceipt(selectedMandateId, cancelAt, reason);
      document.getElementById("prorata-out").textContent = formatJsonWithBigInt(receipt);
      renderAll();
      showBanner(`Mandate permanently revoked. Receipt digest: ${receipt.receiptDigestHex.slice(0, 16)}...`);
    } catch (err) {
      showBanner(err.message, true);
    }
  });
}

seedDemoData();
bindEvents();
renderAll();
