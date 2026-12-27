import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
await import(pathToFileURL(path.join(__dirname, "app.js")).href);

const {
  parseDecimalToAtomic8,
  formatAtomic8,
  csvSafeCell,
  buildCommercialDeskPlan,
} = globalThis.__mastercoinCommercialDesk;

test("exact BigInt milestone retainage, supplier split conservation, and release gate", () => {
  const plan = buildCommercialDeskPlan({
    contractId: "job-2026-win-01",
    vaultId: "vault-oak-st-42",
    vendorName: "Apex Windows LLC",
    totalAmountStr: "10000.00",
    retainagePct: 10,
    milestonesCsv: "30,40,30",
    supplierName: "Acme Glass Supply",
    supplierAmountStr: "1500.00",
    blockingPunch: 0,
    minorPunch: 2,
    progressWaiversSigned: true,
    finalWaiverSigned: true,
    transferWarrantiesCsv: "25yr Window Seal, 20yr Solar",
    nonTransferWarrantiesCsv: "5yr Roof Labor",
    audience: "lender_draw",
    privateNote: "GATE-CODE-7741",
  });

  const p = plan.scopedPacket;
  assert.equal(p.total_gross_atomic, "1000000000000");
  assert.equal(p.total_retainage_atomic, "100000000000");
  assert.equal(p.retainage_release_ready, true);
  assert.equal(p.milestones.length, 3);
  assert.equal(p.milestones[0].splits.length, 2);
  assert.equal(p.milestones[0].splits[0].payee_label, "Acme Glass Supply");
  assert.equal(p.milestones[0].splits[0].amount_atomic, "150000000000");
  assert.equal(p.milestones[0].splits[1].amount_atomic, "120000000000");

  // Exact conservation: sum(all net milestone releases) + retainage === totalGross
  const netSum = p.milestones.reduce((acc, m) => acc + BigInt(m.net_release_atomic), 0n);
  assert.equal(netSum + BigInt(p.total_retainage_atomic), BigInt(p.total_gross_atomic));

  // Warranty home-sale transfer split
  assert.deepEqual(p.home_sale_warranty_passport.transfers_to_new_owner, [
    "25yr Window Seal",
    "20yr Solar",
  ]);
  assert.deepEqual(p.home_sale_warranty_passport.voided_on_sale, ["5yr Roof Labor"]);

  // Zero-PII check: private note never appears in packet or CSV
  assert.equal(plan.packetJson.includes("GATE-CODE-7741"), false);
  assert.equal(plan.csv.includes("GATE-CODE-7741"), false);
});

test("blocking punch items and missing lien waivers block retainage release", () => {
  const blocked = buildCommercialDeskPlan({
    contractId: "job-blocked-1",
    vaultId: "vault-1",
    vendorName: "Vendor Co",
    totalAmountStr: "5000.00",
    retainagePct: 10,
    milestonesCsv: "50,50",
    blockingPunch: 2,
    minorPunch: 1,
    progressWaiversSigned: false,
    finalWaiverSigned: false,
    audience: "home_buyer_passport",
  });
  assert.equal(blocked.scopedPacket.retainage_release_ready, false);
  assert.deepEqual(blocked.scopedPacket.release_blockers, [
    "missing_progress_lien_waivers",
    "open_blocking_punch_items:2",
    "missing_final_lien_waiver",
  ]);
  assert.ok(blocked.csv.includes(",blocked\n"));
});

test("CSV export neutralizes spreadsheet formula injection and rejects bad inputs", () => {
  assert.equal(csvSafeCell("=CMD|' /C calc'!A0"), "\"'=CMD|' /C calc'!A0\"");
  assert.equal(csvSafeCell("+1+1"), "\"'+1+1\"");
  assert.equal(csvSafeCell("-SUM(A1:A9)"), "\"'-SUM(A1:A9)\"");
  assert.equal(csvSafeCell("@HYPERLINK(x)"), "\"'@HYPERLINK(x)\"");
  assert.equal(formatAtomic8(parseDecimalToAtomic8("1234567890.00000001")), "1234567890.00000001");

  assert.throws(() => parseDecimalToAtomic8("1.123456789"));
  assert.throws(() =>
    buildCommercialDeskPlan({
      contractId: "j1",
      vaultId: "v1",
      vendorName: "V",
      totalAmountStr: "100.00",
      retainagePct: 10,
      milestonesCsv: "40,40",
    })
  );
  assert.throws(() =>
    buildCommercialDeskPlan({
      contractId: "j1",
      vaultId: "v1",
      vendorName: "V",
      totalAmountStr: "100.00",
      retainagePct: 10,
      milestonesCsv: "100",
      supplierName: "Sup",
      supplierAmountStr: "95.00", // exceeds 90.00 net after 10% retainage
    })
  );
});

test("app.js preserves zero-XSS and zero-parseFloat security invariants", () => {
  const src = fs.readFileSync(path.join(__dirname, "app.js"), "utf8");
  for (const forbidden of [
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "localStorage",
    "sessionStorage",
    "parseFloat(",
  ]) {
    assert.equal(src.includes(forbidden), false, `forbidden sink ${forbidden} in app.js`);
  }
});
