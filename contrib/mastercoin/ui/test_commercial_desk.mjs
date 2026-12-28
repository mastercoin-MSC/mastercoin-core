import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
await import(pathToFileURL(path.join(__dirname, "app.js")).href);

const {
  MAX_INT_8_BYTES,
  parseDecimalToAtomic8,
  formatAtomic8,
  parseStrictNonNegInt,
  csvSafeCell,
  buildCommercialDeskPlan,
} = globalThis.__mastercoinCommercialDesk;

function validBaseInput(overrides = {}) {
  return {
    contractId: "job-2026-win-01",
    vaultId: "vault-oak-st-42",
    vendorName: "Apex Windows LLC",
    totalAmountStr: "10000.00",
    retainagePct: 10,
    milestonesCsv: "30,40,30",
    blockingPunch: 0,
    minorPunch: 1,
    progressWaiversSigned: true,
    finalWaiverSigned: true,
    audience: "lender_draw",
    ...overrides,
  };
}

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

test("CSV export neutralizes spreadsheet formula injection including leading control whitespace and pipe", () => {
  assert.equal(csvSafeCell("=CMD|' /C calc'!A0"), "\"'=CMD|' /C calc'!A0\"");
  assert.equal(csvSafeCell("+1+1"), "\"'+1+1\"");
  assert.equal(csvSafeCell("-SUM(A1:A9)"), "\"'-SUM(A1:A9)\"");
  assert.equal(csvSafeCell("@HYPERLINK(x)"), "\"'@HYPERLINK(x)\"");
  assert.equal(csvSafeCell("|/bin/sh"), "\"'|/bin/sh\"");

  // Regression: leading newline / CR / tab / VT / FF / NUL cannot bypass formula neutralization
  assert.equal(csvSafeCell("\n=CMD|' /C calc'!A0"), "\"' =CMD|' /C calc'!A0\"");
  assert.equal(csvSafeCell("\r\n=SUM(A1:A2)"), "\"' =SUM(A1:A2)\"");
  assert.equal(csvSafeCell("\t+1+1"), "\"' +1+1\"");
  assert.equal(csvSafeCell("\v-SUM(A1:A2)"), "\"' -SUM(A1:A2)\"");
  assert.equal(csvSafeCell("\f@HYPERLINK(x)"), "\"' @HYPERLINK(x)\"");
  assert.equal(csvSafeCell(" \t\n|cmd"), "\"'  |cmd\"");
  assert.equal(csvSafeCell("\u0000=1+1"), "\"'=1+1\"");

  // Safe multiline cell collapses whitespace without spurious formula quote
  assert.equal(csvSafeCell("Line1\nLine2"), "Line1 Line2");

  // End-to-end CSV export neutralizes leading-newline payload in contract/vendor fields
  const plan = buildCommercialDeskPlan(
    validBaseInput({
      vendorName: "\n=CMD|' /C calc'!A0",
    })
  );
  // Note: parseBoundedText trims leading newline, so test inner newline + raw csvSafeCell
  assert.ok(plan.csv.includes("\"'=CMD|' /C calc'!A0\""));
  assert.equal(plan.csv.includes(",=CMD"), false);
  assert.equal(plan.csv.includes(",\" =CMD"), false);
});

test("retainagePct and punch-list fields fail closed on malformed or prefix-truncated inputs", () => {
  // Regression: malformed blockingPunch must throw instead of failing open to 0
  for (const badBlocking of ["two", "0.5", true, false, "-5", "", "   ", "01", "1e2", 0.5, -1, 10001, {}]) {
    assert.throws(
      () => buildCommercialDeskPlan(validBaseInput({ blockingPunch: badBlocking })),
      /blockingPunch/,
      `expected blockingPunch=${String(badBlocking)} to throw`
    );
  }

  // Regression: malformed minorPunch must throw
  for (const badMinor of ["two", "0.5", true, "-3", "", "01", "1e2", -1, 10001]) {
    assert.throws(
      () => buildCommercialDeskPlan(validBaseInput({ minorPunch: badMinor })),
      /minorPunch/,
      `expected minorPunch=${String(badMinor)} to throw`
    );
  }

  // Regression: retainagePct rejects prefix-truncation ("10.9", "1e2"), leading zeros, negatives, >50
  for (const badRetainage of ["10.9", "1e2", "51", 51, "-1", -1, "05", "ten", "", true, 10.5, NaN]) {
    assert.throws(
      () => buildCommercialDeskPlan(validBaseInput({ retainagePct: badRetainage })),
      /retainagePct/,
      `expected retainagePct=${String(badRetainage)} to throw`
    );
  }

  // Regression: non-boolean waiver flags must not fail open (e.g. Boolean("false") === true)
  assert.throws(
    () => buildCommercialDeskPlan(validBaseInput({ progressWaiversSigned: "false" })),
    /progressWaiversSigned/
  );
  assert.throws(
    () => buildCommercialDeskPlan(validBaseInput({ finalWaiverSigned: "false" })),
    /finalWaiverSigned/
  );

  // Valid boundary integer strings work cleanly
  assert.equal(parseStrictNonNegInt("0", "test", 50), 0);
  assert.equal(parseStrictNonNegInt("50", "test", 50), 50);
  const zeroRetainage = buildCommercialDeskPlan(validBaseInput({ retainagePct: "0", blockingPunch: "0", minorPunch: "0" }));
  assert.equal(zeroRetainage.scopedPacket.total_retainage_atomic, "0");
});

test("64-bit MAX_INT_8_BYTES ceiling, input length caps, and supplier amount validation", () => {
  assert.equal(MAX_INT_8_BYTES, 9223372036854775807n);
  assert.equal(formatAtomic8(parseDecimalToAtomic8("1234567890.00000001")), "1234567890.00000001");

  // Exact Mastercoin L1 64-bit max succeeds
  assert.equal(parseDecimalToAtomic8("92233720368.54775807"), MAX_INT_8_BYTES);

  // Above 64-bit max, arbitrary-length digit strings, >8 decimals, and non-decimals fail
  assert.throws(() => parseDecimalToAtomic8("92233720368.54775808"), /64-bit/);
  assert.throws(() => parseDecimalToAtomic8("99999999999"), /64-bit/);
  assert.throws(() => parseDecimalToAtomic8("100000000000"), /64-bit/);
  assert.throws(() => parseDecimalToAtomic8("9".repeat(1000)), /maximum length/);
  assert.throws(() => parseDecimalToAtomic8("1.123456789"));
  assert.throws(() => parseDecimalToAtomic8("-1.00"));
  assert.throws(() => parseDecimalToAtomic8("1e5"));
  assert.throws(() => parseDecimalToAtomic8(true));

  assert.throws(
    () => buildCommercialDeskPlan(validBaseInput({ totalAmountStr: "92233720368.54775808" })),
    /64-bit/
  );

  // Text & list length caps
  assert.throws(
    () => buildCommercialDeskPlan(validBaseInput({ contractId: "c".repeat(129) })),
    /maximum length/
  );
  assert.throws(
    () => buildCommercialDeskPlan(validBaseInput({ vaultId: "v".repeat(129) })),
    /maximum length/
  );
  assert.throws(
    () => buildCommercialDeskPlan(validBaseInput({ vendorName: "n".repeat(129) })),
    /maximum length/
  );
  assert.throws(
    () => buildCommercialDeskPlan(validBaseInput({ supplierName: "s".repeat(129), supplierAmountStr: "100.00" })),
    /maximum length/
  );
  assert.throws(
    () => buildCommercialDeskPlan(validBaseInput({ milestonesCsv: "1,".repeat(300) + "1" })),
    /maximum length/
  );
  assert.throws(
    () => buildCommercialDeskPlan(validBaseInput({ transferWarrantiesCsv: "w".repeat(2049) })),
    /maximum length/
  );
  assert.throws(
    () => buildCommercialDeskPlan(validBaseInput({ transferWarrantiesCsv: Array(33).fill("10yr").join(",") })),
    /maximum item count/
  );
  assert.throws(
    () => buildCommercialDeskPlan(validBaseInput({ privateNote: "p".repeat(513) })),
    /maximum length/
  );

  // Supplier amount required > 0 when supplierName is non-empty, and supplierName required when amount > 0
  for (const badSupAmt of [undefined, "", "0", "0.00", "0.00000000"]) {
    assert.throws(
      () =>
        buildCommercialDeskPlan(
          validBaseInput({
            supplierName: "Acme Glass Supply",
            supplierAmountStr: badSupAmt,
          })
        ),
      /Supplier direct payout amount/,
      `expected supplierName with supplierAmountStr=${String(badSupAmt)} to throw`
    );
  }
  assert.throws(
    () =>
      buildCommercialDeskPlan(
        validBaseInput({
          supplierName: "",
          supplierAmountStr: "500.00",
        })
      ),
    /supplierName is required/
  );
  // Empty supplierName with "0" or "" is allowed
  const noSupplier = buildCommercialDeskPlan(
    validBaseInput({ supplierName: "", supplierAmountStr: "0.00" })
  );
  assert.equal(noSupplier.scopedPacket.milestones[0].splits.length, 1);

  // Bad milestone sum, supplier > net release, and unsupported audience
  assert.throws(() => buildCommercialDeskPlan(validBaseInput({ milestonesCsv: "40,40" })));
  assert.throws(() =>
    buildCommercialDeskPlan(
      validBaseInput({
        totalAmountStr: "100.00",
        retainagePct: 10,
        milestonesCsv: "100",
        supplierName: "Sup",
        supplierAmountStr: "95.00", // exceeds 90.00 net after 10% retainage
      })
    )
  );
  assert.throws(
    () => buildCommercialDeskPlan(validBaseInput({ audience: "unknown_audience" })),
    /audience/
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
