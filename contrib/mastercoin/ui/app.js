(function () {
  "use strict";

  const PERPS_HALT_BLOCKS = 144n;
  const MAX_CLASS_C_SCRIPT_BYTES = 83;
  const MAX_DCAN_ENTRIES = 50000;

  function parseHexStrict(raw) {
    if (typeof raw !== "string") {
      throw new Error("Expected hex string");
    }
    const clean = raw.trim().replace(/^0x/i, "");
    if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
      throw new Error("Invalid even-length hex string");
    }
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i += 1) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function bytesToHex(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i += 1) {
      s += bytes[i].toString(16).padStart(2, "0");
    }
    return s;
  }

  function readU16BE(b, off) {
    return (b[off] << 8) | b[off + 1];
  }

  function readU32BE(b, off) {
    return (
      ((b[off] << 24) >>> 0) +
      (b[off + 1] << 16) +
      (b[off + 2] << 8) +
      b[off + 3]
    );
  }

  function readU48BE(b, off) {
    let v = 0n;
    for (let i = 0; i < 6; i += 1) {
      v = (v << 8n) | BigInt(b[off + i]);
    }
    return v;
  }

  function readU64BE(b, off) {
    let v = 0n;
    for (let i = 0; i < 8; i += 1) {
      v = (v << 8n) | BigInt(b[off + i]);
    }
    return v;
  }

  function asciiMatches(bytes, off, tag) {
    if (bytes.length < off + tag.length) return false;
    for (let i = 0; i < tag.length; i += 1) {
      if (bytes[off + i] !== tag.charCodeAt(i)) return false;
    }
    return true;
  }

  function unwrapClassCAnyData(bytes) {
    if (bytes.length < 2 || bytes[0] !== 0x6a) {
      return { framing: "raw_payload", payload: bytes, script_bytes: null };
    }
    if (bytes.length > MAX_CLASS_C_SCRIPT_BYTES) {
      throw new Error(
        "Class C OP_RETURN scriptPubKey exceeds Bitcoin Core 83-byte standardness limit"
      );
    }
    const pushOp = bytes[1];
    let dataStart;
    let pushLen;
    if (pushOp >= 1 && pushOp <= 75) {
      pushLen = pushOp;
      dataStart = 2;
    } else if (pushOp === 0x4c) {
      if (bytes.length < 3) {
        throw new Error("Truncated OP_PUSHDATA1 in Class C scriptPubKey");
      }
      pushLen = bytes[2];
      if (pushLen < 76) {
        throw new Error("Non-minimal OP_PUSHDATA1 encoding in Class C scriptPubKey");
      }
      dataStart = 3;
    } else {
      throw new Error("Unsupported or non-minimal push opcode in Class C OP_RETURN");
    }
    if (dataStart + pushLen !== bytes.length) {
      throw new Error("Trailing or truncated bytes in Class C OP_RETURN push");
    }
    const omni = bytes.subarray(dataStart);
    if (omni.length < 8 || !asciiMatches(omni, 0, "omni")) {
      throw new Error("Class C OP_RETURN missing 'omni' 4-byte prefix");
    }
    const ver = readU16BE(omni, 4);
    const txType = readU16BE(omni, 6);
    if (ver !== 0 || txType !== 200) {
      throw new Error(
        `Class C OP_RETURN is not AnyData (ver=0, type=200): got ver=${ver}, type=${txType}`
      );
    }
    return {
      framing: "class_c_anydata_type_200",
      payload: omni.subarray(8),
      script_bytes: bytes.length,
    };
  }

  function evaluatePerpsHalt(lastAnchorHeight, tipHeight, equivocationObserved) {
    const lastH = BigInt(lastAnchorHeight);
    const tipH = BigInt(tipHeight);
    if (lastH < 0n || tipH < 0n) {
      throw new Error("Block heights must be non-negative integers");
    }
    const blocksSince = tipH >= lastH ? tipH - lastH : 0n;
    const stale = blocksSince >= PERPS_HALT_BLOCKS;
    const equiv = Boolean(equivocationObserved);
    const halted = stale || equiv;
    const reason = equiv
      ? "equivocation_conflicting_state_root"
      : stale
        ? "stale_anchor_144_blocks"
        : "active";
    return {
      halted,
      unilateral_force_exit_open: halted,
      blocks_since_anchor: blocksSince.toString(),
      halt_threshold_blocks: PERPS_HALT_BLOCKS.toString(),
      reason,
    };
  }

  function verifyL1AnchorHex(rawHex, opts) {
    const options = opts || {};
    const rawBytes = parseHexStrict(rawHex);
    const { framing, payload, script_bytes } = unwrapClassCAnyData(rawBytes);

    if (asciiMatches(payload, 0, "MCPP1")) {
      if (payload.length !== 76) {
        throw new Error(`MCPP1 payload must be 76 bytes, got ${payload.length}`);
      }
      const version = payload[5];
      if (version !== 1) {
        throw new Error(`Unsupported MCPP1 version: ${version}`);
      }
      const epoch = readU64BE(payload, 6);
      const stateRootHex = bytesToHex(payload.subarray(14, 46));
      const markPrice = readU64BE(payload, 46);
      const vaultReserves = readU64BE(payload, 54);
      const insuranceFund = readU64BE(payload, 62);
      const accountCount = readU32BE(payload, 70);
      const protocolFeeBps = readU16BE(payload, 74);
      if (protocolFeeBps !== 0) {
        throw new Error(`MCPP1 protocol_fee_bps must be 0, got ${protocolFeeBps}`);
      }
      const result = {
        kind: "MCPP1",
        description: "Mastercoin Private Perps L1 Solvency Checkpoint",
        framing,
        payload_bytes: payload.length,
        script_bytes,
        version,
        epoch: epoch.toString(),
        state_root_hex: stateRootHex,
        mark_price_e8: markPrice.toString(),
        vault_reserves_atomic: vaultReserves.toString(),
        insurance_fund_atomic: insuranceFund.toString(),
        account_count: accountCount,
        protocol_fee_bps: protocolFeeBps,
      };
      if (
        options.lastAnchorHeight !== undefined &&
        options.lastAnchorHeight !== null &&
        options.lastAnchorHeight !== "" &&
        options.tipHeight !== undefined &&
        options.tipHeight !== null &&
        options.tipHeight !== ""
      ) {
        result.halt_status = evaluatePerpsHalt(
          options.lastAnchorHeight,
          options.tipHeight,
          options.equivocationObserved
        );
      } else if (options.equivocationObserved) {
        result.halt_status = evaluatePerpsHalt(0, 0, true);
      }
      return result;
    }

    if (asciiMatches(payload, 0, "MCPR1")) {
      if (payload.length !== 72) {
        throw new Error(`MCPR1 payload must be 72 bytes, got ${payload.length}`);
      }
      const version = payload[5];
      if (version !== 1) {
        throw new Error(`Unsupported MCPR1 version: ${version}`);
      }
      const propertyId = readU32BE(payload, 6);
      if (propertyId === 0) {
        throw new Error("MCPR1 property_id must be >= 1");
      }
      const epoch = readU64BE(payload, 10);
      if (epoch === 0n) {
        throw new Error("MCPR1 epoch must be >= 1");
      }
      const l1Circulating = readU64BE(payload, 18);
      const offchainReserves = readU64BE(payload, 26);
      if (offchainReserves < l1Circulating) {
        throw new Error("MCPR1 undercollateralized: offchain_reserves < l1_circulating");
      }
      const expiryUnix = readU48BE(payload, 34);
      if (expiryUnix === 0n) {
        throw new Error("MCPR1 expiry_unix must be >= 1");
      }
      const digest = payload.subarray(40, 72);
      if (digest.every((b) => b === 0)) {
        throw new Error("MCPR1 attestation_digest cannot be all-zero");
      }
      const result = {
        kind: "MCPR1",
        description: "Mastercoin Issuer Proof-of-Reserve L1 Anchor",
        framing,
        payload_bytes: payload.length,
        script_bytes,
        version,
        property_id: propertyId,
        epoch: epoch.toString(),
        l1_circulating_atomic: l1Circulating.toString(),
        offchain_reserves_atomic: offchainReserves.toString(),
        surplus_atomic: (offchainReserves - l1Circulating).toString(),
        expiry_unix: expiryUnix.toString(),
        attestation_digest_hex: bytesToHex(digest),
      };
      if (
        options.nowUnix !== undefined &&
        options.nowUnix !== null &&
        options.nowUnix !== ""
      ) {
        const now = BigInt(options.nowUnix);
        result.expired = now >= expiryUnix;
      }
      return result;
    }

    if (asciiMatches(payload, 0, "DCAN")) {
      if (payload.length !== 65) {
        throw new Error(`DCAN payload must be 65 bytes, got ${payload.length}`);
      }
      const version = payload[4];
      if (version !== 1) {
        throw new Error(`Unsupported DCAN version: ${version}`);
      }
      const epochSeq = readU64BE(payload, 5);
      if (epochSeq === 0n) {
        throw new Error("DCAN epoch_seq must be >= 1");
      }
      const entryCount = readU32BE(payload, 13);
      if (entryCount === 0 || entryCount > MAX_DCAN_ENTRIES) {
        throw new Error(`DCAN entry_count out of bounds (1..=${MAX_DCAN_ENTRIES}): ${entryCount}`);
      }
      const merkleRootHex = bytesToHex(payload.subarray(17, 49));
      const profileDigestHex = bytesToHex(payload.subarray(49, 65));
      return {
        kind: "DCAN",
        description: "Mastercoin Ductor RFC 9162 Transparency Anchor",
        framing,
        payload_bytes: payload.length,
        script_bytes,
        version,
        epoch_seq: epochSeq.toString(),
        entry_count: entryCount,
        merkle_root_hex: merkleRootHex,
        profile_digest_hex: profileDigestHex,
      };
    }

    throw new Error("Unrecognized Bitcoin L1 anchor magic (expected MCPP1, MCPR1, or DCAN)");
  }

  // =========================================================================
  // Vendor & Customer Commercial Desk (exact BigInt math, zero-XSS, CPA CSV)
  // =========================================================================

  const MAX_INT_8_BYTES = 9223372036854775807n;
  const MAX_DECIMAL_INPUT_LEN = 64;
  const MAX_TEXT_FIELD_LEN = 128;
  const MAX_MILESTONES_CSV_LEN = 512;
  const MAX_CSV_INPUT_LEN = 2048;
  const MAX_PRIVATE_NOTE_LEN = 512;
  const MAX_WARRANTY_ITEMS = 32;
  const MAX_PUNCH_ITEMS = 10000;

  function parseDecimalToAtomic8(raw) {
    if (
      typeof raw === "boolean" ||
      typeof raw === "object" ||
      typeof raw === "symbol" ||
      typeof raw === "function"
    ) {
      throw new Error("Amount must be a non-negative decimal with up to 8 decimal places");
    }
    const rawStr = String(raw ?? "");
    if (rawStr.length > MAX_DECIMAL_INPUT_LEN) {
      throw new Error(`Amount input exceeds maximum length (${MAX_DECIMAL_INPUT_LEN} chars)`);
    }
    const clean = rawStr.trim();
    if (clean.length > 20 || !/^(?:0|[1-9][0-9]{0,10})(?:\.[0-9]{1,8})?$/.test(clean)) {
      throw new Error("Amount must be a non-negative decimal with up to 8 decimal places within 64-bit bounds");
    }
    const [whole, frac = ""] = clean.split(".");
    const padded = frac.padEnd(8, "0");
    const atomic = BigInt(whole) * 100000000n + BigInt(padded);
    if (atomic > MAX_INT_8_BYTES) {
      throw new Error(`Amount exceeds Mastercoin 64-bit maximum (${formatAtomic8(MAX_INT_8_BYTES)})`);
    }
    return atomic;
  }

  function formatAtomic8(atomic) {
    const neg = atomic < 0n;
    const abs = neg ? -atomic : atomic;
    const whole = abs / 100000000n;
    const frac = (abs % 100000000n).toString(10).padStart(8, "0");
    return `${neg ? "-" : ""}${whole.toString(10)}.${frac}`;
  }

  function parseStrictNonNegInt(raw, fieldName, maxVal) {
    if (raw === undefined || raw === null) {
      return 0;
    }
    if (
      typeof raw === "boolean" ||
      typeof raw === "object" ||
      typeof raw === "symbol" ||
      typeof raw === "function"
    ) {
      throw new Error(`${fieldName} must be an integer between 0 and ${maxVal}`);
    }
    if (typeof raw === "number") {
      if (!Number.isInteger(raw) || raw < 0 || raw > maxVal) {
        throw new Error(`${fieldName} must be an integer between 0 and ${maxVal}`);
      }
      return raw === 0 ? 0 : raw;
    }
    const rawStr = String(raw);
    if (rawStr.length > MAX_DECIMAL_INPUT_LEN) {
      throw new Error(`${fieldName} exceeds maximum length (${MAX_DECIMAL_INPUT_LEN} chars)`);
    }
    const clean = rawStr.trim();
    if (clean.length > 16 || !/^(?:0|[1-9][0-9]*)$/.test(clean)) {
      throw new Error(`${fieldName} must be an integer between 0 and ${maxVal}`);
    }
    const parsed = Number(clean);
    if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > maxVal) {
      throw new Error(`${fieldName} must be an integer between 0 and ${maxVal}`);
    }
    return parsed;
  }

  function parseStrictBool(raw, fieldName) {
    if (raw === undefined || raw === null) {
      return false;
    }
    if (typeof raw !== "boolean") {
      throw new Error(`${fieldName} must be a boolean`);
    }
    return raw;
  }

  function parseBoundedText(raw, fieldName, maxLen, required) {
    if (raw !== undefined && raw !== null && typeof raw !== "string") {
      throw new Error(`${fieldName} must be a string`);
    }
    const rawStr = raw ?? "";
    if (rawStr.length > maxLen) {
      throw new Error(`${fieldName} exceeds maximum length (${maxLen} chars)`);
    }
    const clean = rawStr.trim();
    if (required && clean.length === 0) {
      throw new Error(`${fieldName} is required`);
    }
    return clean;
  }

  function parseWarrantyList(raw, fieldName) {
    const rawStr = parseBoundedText(raw, fieldName, MAX_CSV_INPUT_LEN, false);
    if (!rawStr) {
      return [];
    }
    const items = rawStr
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    if (items.length > MAX_WARRANTY_ITEMS) {
      throw new Error(`${fieldName} exceeds maximum item count (${MAX_WARRANTY_ITEMS})`);
    }
    for (const item of items) {
      if (item.length > MAX_TEXT_FIELD_LEN) {
        throw new Error(`${fieldName} item exceeds maximum length (${MAX_TEXT_FIELD_LEN} chars)`);
      }
    }
    return items;
  }

  function csvSafeCell(raw) {
    const singleLine = String(raw ?? "")
      .replace(/[\r\n\t\v\f\u2028\u2029]+/g, " ")
      .replace(/[\u0000-\u001f\u007f]/g, "");
    const first = singleLine.trimStart().charAt(0);
    const neutralized =
      first === "=" || first === "+" || first === "-" || first === "@" || first === "|"
        ? `'${singleLine}`
        : singleLine;
    if (neutralized.includes(",") || neutralized.includes('"') || neutralized.includes("'")) {
      return `"${neutralized.replace(/"/g, '""')}"`;
    }
    return neutralized;
  }

  function buildCommercialDeskPlan(input) {
    if (!input || typeof input !== "object") {
      throw new Error("Commercial desk input object is required");
    }
    const contractId = parseBoundedText(input.contractId, "contractId", MAX_TEXT_FIELD_LEN, true);
    const vaultId = parseBoundedText(input.vaultId, "vaultId", MAX_TEXT_FIELD_LEN, true);
    const vendorName = parseBoundedText(input.vendorName, "vendorName", MAX_TEXT_FIELD_LEN, true);
    const totalGross = parseDecimalToAtomic8(input.totalAmountStr);
    if (totalGross <= 0n) {
      throw new Error("Contract total must be > 0");
    }
    const retainagePctInt = parseStrictNonNegInt(input.retainagePct, "retainagePct", 50);
    const retainageBps = BigInt(retainagePctInt * 100);

    const milestonesRaw = parseBoundedText(
      input.milestonesCsv,
      "milestonesCsv",
      MAX_MILESTONES_CSV_LEN,
      true
    );
    const pctTokens = milestonesRaw
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    if (pctTokens.length === 0 || pctTokens.length > 64) {
      throw new Error("Provide 1..=64 milestone percentages");
    }
    const pcts = pctTokens.map((t) => {
      if (!/^[1-9][0-9]{0,2}$/.test(t)) {
        throw new Error(`Invalid milestone weight '${t}'`);
      }
      return BigInt(t);
    });
    const pctSum = pcts.reduce((a, b) => a + b, 0n);
    if (pctSum !== 100n) {
      throw new Error(`Milestone percentages must sum to 100 (got ${pctSum.toString(10)})`);
    }

    const supplierName = parseBoundedText(input.supplierName, "supplierName", MAX_TEXT_FIELD_LEN, false);
    const hasRawSupplierAmount =
      input.supplierAmountStr !== undefined && input.supplierAmountStr !== null;
    if (
      hasRawSupplierAmount &&
      typeof input.supplierAmountStr === "string" &&
      input.supplierAmountStr.length > MAX_DECIMAL_INPUT_LEN
    ) {
      throw new Error(`supplierAmountStr exceeds maximum length (${MAX_DECIMAL_INPUT_LEN} chars)`);
    }
    const supplierAmountPresent =
      hasRawSupplierAmount &&
      (typeof input.supplierAmountStr !== "string" || input.supplierAmountStr.trim().length > 0);
    let supplierAmt = 0n;
    if (supplierName) {
      if (!supplierAmountPresent) {
        throw new Error("Supplier direct payout amount is required and must be > 0 when supplierName is set");
      }
      supplierAmt = parseDecimalToAtomic8(input.supplierAmountStr);
      if (supplierAmt <= 0n) {
        throw new Error("Supplier direct payout amount must be > 0 when supplierName is set");
      }
    } else if (supplierAmountPresent) {
      const parsedSup = parseDecimalToAtomic8(input.supplierAmountStr);
      if (parsedSup > 0n) {
        throw new Error("supplierName is required when supplier direct payout amount is > 0");
      }
    }

    let allocatedGross = 0n;
    let totalRetainage = 0n;
    const milestones = [];
    for (let i = 0; i < pcts.length; i += 1) {
      const isLast = i === pcts.length - 1;
      const gross = isLast ? totalGross - allocatedGross : (totalGross * pcts[i]) / 100n;
      allocatedGross += gross;
      const retainageHeld = (gross * retainageBps) / 10000n;
      const netRelease = gross - retainageHeld;
      totalRetainage += retainageHeld;
      const splits = [];
      if (i === 0 && supplierAmt > 0n) {
        if (supplierAmt > netRelease) {
          throw new Error(
            `Supplier direct payout (${formatAtomic8(supplierAmt)}) exceeds Draw 1 net release (${formatAtomic8(netRelease)})`
          );
        }
        splits.push({
          payee_label: supplierName,
          role: "direct_supplier",
          amount_atomic: supplierAmt.toString(10),
          amount_display: formatAtomic8(supplierAmt),
        });
        const vendorRem = netRelease - supplierAmt;
        if (vendorRem > 0n) {
          splits.push({
            payee_label: vendorName,
            role: "general_contractor",
            amount_atomic: vendorRem.toString(10),
            amount_display: formatAtomic8(vendorRem),
          });
        }
      } else {
        splits.push({
          payee_label: vendorName,
          role: "general_contractor",
          amount_atomic: netRelease.toString(10),
          amount_display: formatAtomic8(netRelease),
        });
      }
      milestones.push({
        milestone_id: `ms-${i + 1}`,
        weight_pct: Number(pcts[i]),
        gross_atomic: gross.toString(10),
        gross_display: formatAtomic8(gross),
        retainage_atomic: retainageHeld.toString(10),
        retainage_display: formatAtomic8(retainageHeld),
        net_release_atomic: netRelease.toString(10),
        net_release_display: formatAtomic8(netRelease),
        splits,
      });
    }

    const blockingPunch = parseStrictNonNegInt(input.blockingPunch, "blockingPunch", MAX_PUNCH_ITEMS);
    const minorPunch = parseStrictNonNegInt(input.minorPunch, "minorPunch", MAX_PUNCH_ITEMS);
    const progressWaiversSigned = parseStrictBool(input.progressWaiversSigned, "progressWaiversSigned");
    const finalWaiverSigned = parseStrictBool(input.finalWaiverSigned, "finalWaiverSigned");

    const releaseBlockers = [];
    if (!progressWaiversSigned) {
      releaseBlockers.push("missing_progress_lien_waivers");
    }
    if (blockingPunch > 0) {
      releaseBlockers.push(`open_blocking_punch_items:${blockingPunch}`);
    }
    if (totalRetainage > 0n && !finalWaiverSigned) {
      releaseBlockers.push("missing_final_lien_waiver");
    }

    const transferable = parseWarrantyList(input.transferWarrantiesCsv, "transferWarrantiesCsv");
    const nonTransferable = parseWarrantyList(
      input.nonTransferWarrantiesCsv,
      "nonTransferWarrantiesCsv"
    );

    const allowedAudiences = new Set(["lender_draw", "insurer_warranty", "home_buyer_passport"]);
    let audience = "lender_draw";
    if (input.audience !== undefined && input.audience !== null && input.audience !== "") {
      if (typeof input.audience !== "string" || !allowedAudiences.has(input.audience)) {
        throw new Error("Unsupported scoped packet audience");
      }
      audience = input.audience;
    }
    const privateNote = parseBoundedText(input.privateNote, "privateNote", MAX_PRIVATE_NOTE_LEN, false);

    const scopedPacket = {
      schema: "mastercoin.scoped-packet/v1",
      audience,
      contract_id: contractId,
      property_vault_id: vaultId,
      vendor_name: vendorName,
      total_gross_atomic: totalGross.toString(10),
      total_gross_display: formatAtomic8(totalGross),
      total_retainage_atomic: totalRetainage.toString(10),
      total_retainage_display: formatAtomic8(totalRetainage),
      retainage_release_ready: releaseBlockers.length === 0,
      release_blockers: releaseBlockers,
      open_blocking_punch_items: blockingPunch,
      open_minor_punch_items: minorPunch,
      milestones,
      home_sale_warranty_passport: {
        transfers_to_new_owner: transferable,
        voided_on_sale: nonTransferable,
      },
    };
    const packetJson = JSON.stringify(scopedPacket, null, 2);
    if (privateNote && packetJson.includes(privateNote)) {
      throw new Error("Privacy leak detected: private note appeared in scoped proof packet");
    }

    const csvLines = [
      "contract_id,milestone_id,payee_label,role,gross_atomic,retainage_atomic,net_payout_atomic,release_gate",
    ];
    const gateLabel = releaseBlockers.length === 0 ? "ready" : "blocked";
    for (const ms of milestones) {
      for (let j = 0; j < ms.splits.length; j += 1) {
        const sp = ms.splits[j];
        csvLines.push(
          [
            csvSafeCell(contractId),
            csvSafeCell(ms.milestone_id),
            csvSafeCell(sp.payee_label),
            csvSafeCell(sp.role),
            j === 0 ? ms.gross_atomic : "0",
            j === 0 ? ms.retainage_atomic : "0",
            sp.amount_atomic,
            gateLabel,
          ].join(",")
        );
      }
    }
    if (totalRetainage > 0n) {
      csvLines.push(
        [
          csvSafeCell(contractId),
          "FINAL-RETAINAGE",
          csvSafeCell(vendorName),
          "retainage_release",
          "0",
          "0",
          totalRetainage.toString(10),
          gateLabel,
        ].join(",")
      );
    }

    const csv = csvLines.join("\n") + "\n";
    if (privateNote && csv.includes(privateNote)) {
      throw new Error("Privacy leak detected: private note appeared in CPA CSV");
    }

    return {
      scopedPacket,
      packetJson,
      csv,
      privacyVerified: true,
    };
  }

  if (typeof globalThis !== "undefined") {
    globalThis.__mastercoinUiL1Anchor = {
      verifyL1AnchorHex,
      evaluatePerpsHalt,
    };
    globalThis.__mastercoinCommercialDesk = {
      MAX_INT_8_BYTES,
      parseDecimalToAtomic8,
      formatAtomic8,
      parseStrictNonNegInt,
      csvSafeCell,
      buildCommercialDeskPlan,
    };
  }

  if (typeof document === "undefined") {
    return;
  }

  const tabs = [
    { btn: "tab-btn-gasless", panel: "panel-gasless" },
    { btn: "tab-btn-escrow", panel: "panel-escrow" },
    { btn: "tab-btn-treasury", panel: "panel-treasury" },
    { btn: "tab-btn-swap", panel: "panel-swap" },
    { btn: "tab-btn-shielded", panel: "panel-shielded" },
    { btn: "tab-btn-l1-anchor", panel: "panel-l1-anchor" },
    { btn: "tab-btn-commercial-desk", panel: "panel-commercial-desk" },
  ];

  tabs.forEach(({ btn, panel }) => {
    const el = document.getElementById(btn);
    if (!el) return;
    el.addEventListener("click", () => {
      tabs.forEach((t) => {
        const b = document.getElementById(t.btn);
        const p = document.getElementById(t.panel);
        const active = t.btn === btn;
        b.setAttribute("aria-selected", active ? "true" : "false");
        p.hidden = !active;
      });
    });
  });

  function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  }

  function parseWilletsExact(rawStr) {
    const s = String(rawStr || "").trim();
    if (!/^\d+(?:\.\d{1,8})?$/.test(s)) {
      throw new Error("Enter a positive decimal amount with up to 8 decimal places.");
    }
    const [whole, frac = ""] = s.split(".");
    const padded = frac.padEnd(8, "0");
    const bi = BigInt(whole) * 100000000n + BigInt(padded);
    if (bi <= 0n) {
      throw new Error("Amount must be greater than 0.");
    }
    if (bi > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error("Amount exceeds safe integer limit.");
    }
    return Number(bi);
  }

  function validateLoopbackWalletUrl(rawUrl) {
    const trimmed = String(rawUrl || "").trim();
    if (!trimmed) {
      throw new Error("Enter your local mastercoin-shielded-wallet URL.");
    }
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch (_e) {
      throw new Error("Invalid wallet daemon URL.");
    }
    if (parsed.protocol !== "http:") {
      throw new Error("Refused: Wallet daemon URL must use http:// on loopback only.");
    }
    const host = parsed.hostname.toLowerCase();
    if (host !== "127.0.0.1" && host !== "localhost" && host !== "::1" && host !== "[::1]") {
      throw new Error(
        "Refused: Wallet daemon URL must target loopback (127.0.0.1, localhost, or [::1]) so Bearer tokens never leave this machine."
      );
    }
    if (parsed.username || parsed.password || parsed.search || parsed.hash) {
      throw new Error(
        "Refused: Wallet daemon URL must not include credentials, query parameters, or fragments."
      );
    }
    if (parsed.pathname && parsed.pathname !== "/") {
      throw new Error(
        "Refused: Wallet daemon URL must be a clean loopback origin without a path."
      );
    }
    return parsed.origin;
  }

  async function refreshStatus() {
    const dot = document.getElementById("relay-status-dot");
    try {
      const resp = await fetch("/api/v1/status");
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      const data = await resp.json();
      dot.classList.remove("offline");
      setText(
        "relay-status-text",
        "Sponsor Relay Live · " +
          data.available_sats.toLocaleString() +
          " sats ready (" +
          data.available_utxos +
          " UTXOs)"
      );
      setText("tr-pool-sats", data.available_sats.toLocaleString() + " sats");
      setText(
        "tr-sponsored-count",
        data.total_sponsored_txs +
          " (" +
          data.total_sponsored_sats.toLocaleString() +
          " sats)"
      );
      setText(
        "tr-max-cost",
        data.max_sponsor_cost_sats.toLocaleString() + " sats"
      );
      setText(
        "tr-allowed-props",
        data.allowed_properties.map((p) => "#" + p).join(", ")
      );
      setText("tr-sponsor-addr", data.sponsor_address);
      setText(
        "tr-utxo-counts",
        data.available_utxos + " available / " + data.active_leases + " leased"
      );
      setText(
        "tr-quota",
        data.max_txs_per_sender + " txs / " + data.window_secs + "s"
      );
      if (data.live_property_total_tokens) {
        setText(
          "tr-live-supply",
          data.live_property_name +
            " (#" +
            data.live_property_id +
            "): " +
            data.live_property_total_tokens +
            " (" +
            data.live_property_holders +
            " holders)"
        );
      }
      if (typeof data.live_block_height === "number") {
        const backendLabel = data.live_backend_indexer
          ? "mastercoin-indexer (block #" +
            data.live_block_height +
            (data.live_state_hash ? " · state " + data.live_state_hash.slice(0, 12) + "…" : "") +
            ")"
          : "omnicored (block #" + data.live_block_height + ")";
        setText("tr-backend-info", backendLabel);
      } else {
        setText("tr-backend-info", "No upstream proxy configured");
      }
      if (typeof data.sponsor_msc_bond === "string") {
        setText(
          "tr-sponsor-bond",
          data.sponsor_msc_bonded
            ? "Bonded · " + data.sponsor_msc_bond + " MSC (#1)"
            : "Unbonded (0 MSC · opt-in)"
        );
      } else {
        setText("tr-sponsor-bond", "Unbonded (no upstream proxy)");
      }
    } catch (_e) {
      dot.classList.add("offline");
      setText("relay-status-text", "Offline preview mode");
    }
  }

  // Panel 2: Opt-In On-Chain Operator MSC (#1) Bond Verification
  const obForm = document.getElementById("operator-bond-form");
  if (obForm) {
    obForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const errBox = document.getElementById("ob-error");
      const outBox = document.getElementById("ob-result");
      errBox.hidden = true;
      outBox.hidden = true;
      const addr = (document.getElementById("ob-address").value || "").trim();
      const capPct = parseInt(document.getElementById("ob-cap-bps").value, 10);
      if (!addr || !Number.isFinite(capPct) || capPct < 1 || capPct > 100) {
        errBox.textContent = "Enter a valid address and trade cap percentage (1–100).";
        errBox.hidden = false;
        return;
      }
      try {
        const resp = await fetch(
          "/api/v1/operator/bond?address=" +
            encodeURIComponent(addr) +
            "&capacity_bps=" +
            encodeURIComponent(String(capPct * 100))
        );
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || "HTTP " + resp.status);
        const tierLabel = data.bonded ? "BONDED OPERATOR" : "UNBONDED (0 MSC · opt-in)";
        outBox.textContent =
          tierLabel +
          " · " +
          data.address +
          "\nAvailable Bond: " +
          data.bond_msc +
          " MSC (#1) | Reserved: " +
          data.reserved_msc +
          " | Frozen: " +
          data.frozen_msc +
          "\nRecommended Max Escrow (" +
          Math.round(data.capacity_bps / 100) +
          "%): " +
          data.recommended_max_trade_msc +
          " MSC\nNote: " +
          data.disclosure;
        outBox.hidden = false;
      } catch (e) {
        errBox.textContent = "Bond verification failed: " + e.message;
        errBox.hidden = false;
      }
    });
  }

  // Panel 3: Live Address Balance Lookup
  const blForm = document.getElementById("balance-lookup-form");
  if (blForm) {
    blForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const errBox = document.getElementById("bl-error");
      const outBox = document.getElementById("bl-result");
      errBox.hidden = true;
      outBox.hidden = true;
      const addr = (document.getElementById("bl-address").value || "").trim();
      const prop = parseInt(document.getElementById("bl-property").value, 10);
      if (!addr || !Number.isFinite(prop) || prop < 1) {
        errBox.textContent = "Enter a valid address and property ID (>= 1).";
        errBox.hidden = false;
        return;
      }
      try {
        const resp = await fetch(
          "/api/v1/balance?address=" +
            encodeURIComponent(addr) +
            "&property=" +
            encodeURIComponent(String(prop))
        );
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || "HTTP " + resp.status);
        outBox.textContent =
          "Property #" +
          data.property_id +
          " · " +
          data.address +
          "\nAvailable: " +
          data.balance +
          " | Reserved (MetaDEx): " +
          data.reserved +
          " | Frozen: " +
          data.frozen;
        outBox.hidden = false;
      } catch (e) {
        errBox.textContent = "Balance lookup failed: " + e.message;
        errBox.hidden = false;
      }
    });
  }

  // Panel 1: Gasless Prepare (Single Type 0 or Batch Type 7 Send-to-Many)
  const glMode = document.getElementById("gl-mode");
  const glSingleFields = document.getElementById("gl-single-fields");
  const glBatchFields = document.getElementById("gl-batch-fields");
  const glRecipientInput = document.getElementById("gl-recipient");
  const glAmountInput = document.getElementById("gl-amount");
  const glSubmitBtn = document.getElementById("btn-prepare-gasless");
  if (glMode && glSingleFields && glBatchFields) {
    glMode.addEventListener("change", () => {
      const isBatch = glMode.value === "batch";
      glSingleFields.hidden = isBatch;
      glBatchFields.hidden = !isBatch;
      if (glRecipientInput) glRecipientInput.required = !isBatch;
      if (glAmountInput) glAmountInput.required = !isBatch;
      if (glSubmitBtn) {
        glSubmitBtn.textContent = isBatch
          ? "Prepare Sponsored Batch Payout (Type 7)"
          : "Prepare Sponsored Transfer";
      }
    });
  }

  const glForm = document.getElementById("gasless-form");
  if (glForm) {
    glForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const errBox = document.getElementById("gl-error");
      errBox.hidden = true;

      const isBatch = glMode && glMode.value === "batch";
      const propId = parseInt(document.getElementById("gl-property").value, 10);
      const sender = document.getElementById("gl-sender").value.trim();
      const kind = document.getElementById("gl-sender-kind").value;
      const txid = document.getElementById("gl-utxo-txid").value.trim();
      const voutParts = document
        .getElementById("gl-utxo-vout")
        .value.trim()
        .split(":");
      const vout = parseInt(voutParts[0] || "1", 10);
      const sats = parseInt(voutParts[1] || "1620", 10);

      try {
        let endpoint = "/api/v1/sponsor/prepare";
        let payloadBody;
        if (isBatch) {
          endpoint = "/api/v1/sponsor/prepare-batch";
          const rawLines = (
            document.getElementById("gl-batch-recipients").value || ""
          )
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter(Boolean);
          if (rawLines.length === 0 || rawLines.length > 7) {
            throw new Error("Batch payout requires 1 to 7 recipient lines (address:whole_units)");
          }
          const recipients = rawLines.map((line, idx) => {
            const sep = line.indexOf(":");
            if (sep <= 0) {
              throw new Error("Invalid recipient line #" + (idx + 1) + " (expected address:amount)");
            }
            const addr = line.slice(0, sep).trim();
            let willets;
            try {
              willets = parseWilletsExact(line.slice(sep + 1).trim());
            } catch (_e) {
              throw new Error("Invalid amount on line #" + (idx + 1) + " (expected positive decimal with <= 8 decimals)");
            }
            return { address: addr, amount: willets };
          });
          payloadBody = {
            sender_address: sender,
            sender_txid: txid,
            sender_vout: vout,
            sender_value_sats: sats,
            sender_kind: kind,
            property_id: propId,
            recipients,
          };
        } else {
          const willets = parseWilletsExact(document.getElementById("gl-amount").value);
          const recipient = document.getElementById("gl-recipient").value.trim();
          payloadBody = {
            sender_address: sender,
            sender_txid: txid,
            sender_vout: vout,
            sender_value_sats: sats,
            sender_kind: kind,
            property_id: propId,
            amount: willets,
            recipient_address: recipient,
          };
        }

        const resp = await fetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payloadBody),
        });
        const data = await resp.json();
        if (!resp.ok || data.error) {
          throw new Error(data.error || "Failed to lease sponsor UTXO");
        }
        setText("gl-st-state", "Sponsor UTXO Leased — Ready for vin[0] signature");
        setText("gl-st-lease", data.lease_id);
        setText(
          "gl-st-payload",
          isBatch
            ? data.payload_hex + " (Type 7 Send-to-Many · " + data.recipients + " recipients)"
            : data.payload_hex + " (Type 0 SimpleSend)"
        );
        setText("gl-st-fee", data.fee_sats + " sats ($0.00 to sender)");
        setText("gl-st-cost", data.sponsor_cost_sats + " sats");
        setText(
          "gl-st-exp",
          new Date(data.expires_at_unix * 1000).toLocaleTimeString()
        );
        setText("gl-raw-hex", data.unsigned_tx_hex);
        refreshStatus();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.hidden = false;
      }
    });
  }

  // Panel 2: Protected Escrow
  const slider = document.getElementById("es-split-slider");
  if (slider) {
    slider.addEventListener("input", () => {
      const sellerPct = parseInt(slider.value, 10);
      const buyerPct = 100 - sellerPct;
      setText("es-buyer-pct", "Buyer Refund: " + buyerPct + "%");
      setText("es-seller-pct", "Seller Payout: " + sellerPct + "%");
    });
  }

  async function requestEscrowDraft(modeOverride) {
    const errBox = document.getElementById("es-error");
    errBox.hidden = true;

    try {
      const topology = document.getElementById("es-topology").value;
      const willets = parseWilletsExact(document.getElementById("es-amount").value);
      const buyerPk = document.getElementById("es-buyer-pk").value.trim();
      const sellerPk = document.getElementById("es-seller-pk").value.trim();
      const agentPk = document.getElementById("es-agent-pk").value.trim();
      const feeBps = parseInt(document.getElementById("es-fee-bps").value, 10);
      const locktime = parseInt(document.getElementById("es-locktime").value, 10);
      const sellerPct = parseInt(slider.value, 10);

      const mode =
        modeOverride ||
        (sellerPct === 100 ? "release" : sellerPct === 0 ? "dispute_refund" : "split");

      const resp = await fetch("/api/v1/escrow/draft", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          topology,
          property_id: 3,
          amount: willets,
          buyer_pubkey: buyerPk,
          seller_pubkey: sellerPk,
          agent_pubkey: agentPk,
          fee_bps: feeBps,
          refund_locktime: locktime,
          mode,
          seller_pct: sellerPct,
        }),
      });
      const data = await resp.json();
      if (!resp.ok || data.error) {
        throw new Error(data.error || "Escrow derivation failed");
      }
      setText("es-out-addr", data.escrow_address);
      setText(
        "es-out-quorum",
        data.quorum + " (" + data.redeem_script_bytes + "B BIP-67 redeemScript)"
      );
      setText("es-out-mode", data.settlement_summary);
      setText("es-out-payload", data.payload_type + " · " + data.payload_hex);
      setText("es-out-lock", data.locktime_summary);
      setText(
        "es-out-hex",
        "redeemScript: " +
          data.redeem_script_hex +
          "\n\nunsignedTx: " +
          data.unsigned_tx_hex
      );
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    }
  }

  const esForm = document.getElementById("escrow-form");
  if (esForm) {
    esForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      requestEscrowDraft(null);
    });
  }

  const btnTimeout = document.getElementById("btn-timeout-refund");
  if (btnTimeout) {
    btnTimeout.addEventListener("click", () => {
      requestEscrowDraft("timeout_refund");
    });
  }

  const btnRefresh = document.getElementById("btn-refresh-treasury");
  if (btnRefresh) {
    btnRefresh.addEventListener("click", refreshStatus);
  }

  // Panel 4: MetaDEx Quote & Gasless Swap / Cancel
  async function fetchSwapQuote() {
    const errBox = document.getElementById("sw-error");
    errBox.hidden = true;
    try {
      const sellProp = parseInt(document.getElementById("sw-sell-prop").value, 10);
      const buyProp = parseInt(document.getElementById("sw-buy-prop").value, 10);
      if (!Number.isInteger(sellProp) || sellProp < 1 || !Number.isInteger(buyProp) || buyProp < 1) {
        throw new Error("Enter valid positive property IDs.");
      }
      const sellWillets = parseWilletsExact(document.getElementById("sw-sell-amt").value);
      const buyWillets = parseWilletsExact(document.getElementById("sw-buy-amt").value);
      const url =
        "/api/v1/dex/quote?sell_property=" +
        encodeURIComponent(String(sellProp)) +
        "&buy_property=" +
        encodeURIComponent(String(buyProp)) +
        "&sell_amount=" +
        encodeURIComponent(String(sellWillets)) +
        "&min_buy_amount=" +
        encodeURIComponent(String(buyWillets));
      const resp = await fetch(url);
      const q = await resp.json();
      if (!resp.ok || q.error) {
        throw new Error(q.error || "Quote failed");
      }
      setText(
        "sw-out-avail",
        (q.book_available_desired / 1e8).toFixed(4) +
          " (#" +
          q.property_desired +
          (q.live_orderbook ? " · live" : " · empty/offline") +
          ")"
      );
      setText(
        "sw-out-fill",
        (q.estimated_fill_desired / 1e8).toFixed(4) +
          " (" +
          q.matched_orders +
          " orders crossed)"
      );
      setText(
        "sw-out-rest",
        (q.resting_remainder_for_sale / 1e8).toFixed(4) +
          " (#" +
          q.property_for_sale +
          ")"
      );
      setText(
        "sw-out-impact",
        (q.price_impact_bps / 100).toFixed(2) + "% (" + q.price_impact_bps + " bps)"
      );
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    }
  }

  async function prepareGaslessSwap(cancelPair) {
    const errBox = document.getElementById("sw-error");
    errBox.hidden = true;
    if (!cancelPair) {
      await fetchSwapQuote();
    }

    try {
      const sellProp = parseInt(document.getElementById("sw-sell-prop").value, 10);
      const buyProp = parseInt(document.getElementById("sw-buy-prop").value, 10);
      if (!Number.isInteger(sellProp) || sellProp < 1 || !Number.isInteger(buyProp) || buyProp < 1) {
        throw new Error("Enter valid positive property IDs.");
      }
      const sellWillets = cancelPair ? 0 : parseWilletsExact(document.getElementById("sw-sell-amt").value);
      const buyWillets = cancelPair ? 0 : parseWilletsExact(document.getElementById("sw-buy-amt").value);
      const sender = document.getElementById("sw-sender").value.trim();
      const kindEl = document.getElementById("sw-sender-kind");
      const senderKind = kindEl ? kindEl.value : "p2pkh";
      const utxoParts = document.getElementById("sw-utxo").value.trim().split(":");
      const txid = utxoParts[0] || "";
      const vout = parseInt(utxoParts[1] || "2", 10);
      const sats = parseInt(utxoParts[2] || "1638", 10);

      const resp = await fetch("/api/v1/sponsor/prepare-swap", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sender_address: sender,
          sender_txid: txid,
          sender_vout: vout,
          sender_value_sats: sats,
          sender_kind: senderKind,
          property_for_sale: sellProp,
          amount_for_sale: cancelPair ? 0 : sellWillets,
          property_desired: buyProp,
          amount_desired: cancelPair ? 0 : buyWillets,
          cancel_pair: cancelPair,
        }),
      });
      const data = await resp.json();
      if (!resp.ok || data.error) {
        throw new Error(data.error || "Swap sponsorship failed");
      }
      setText(
        "sw-out-lease",
        data.lease_id + " (" + data.sponsor_cost_sats + " sats covered)"
      );
      setText(
        "sw-out-hex",
        (cancelPair ? "Type 27 MetaDexCancelPair" : "Type 25 MetaDexTrade") +
          " payload: " +
          data.payload_hex +
          "\n\nunsignedTx: " +
          data.unsigned_tx_hex
      );
      refreshStatus();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    }
  }

  const btnQuote = document.getElementById("btn-quote-swap");
  if (btnQuote) btnQuote.addEventListener("click", fetchSwapQuote);

  const swForm = document.getElementById("swap-form");
  if (swForm) {
    swForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      prepareGaslessSwap(false);
    });
  }

  const btnCancelPair = document.getElementById("btn-cancel-pair");
  if (btnCancelPair) {
    btnCancelPair.addEventListener("click", () => prepareGaslessSwap(true));
  }

  // Panel 5: Shielded Privacy (Local Hybrid PQ Wallet Daemon)
  function getShieldedConfig() {
    const baseUrl = validateLoopbackWalletUrl(
      document.getElementById("sh-wallet-url").value
    );
    const token = (document.getElementById("sh-wallet-token").value || "").trim();
    if (!/^[0-9a-fA-F]{64}$/.test(token)) {
      throw new Error("Enter a valid 64-character hex Bearer auth token.");
    }
    return { baseUrl, token };
  }

  async function walletDaemonFetch(path, method, payload) {
    const { baseUrl, token } = getShieldedConfig();
    const opts = {
      method: method || "GET",
      headers: {
        Authorization: "Bearer " + token,
        "Content-Type": "application/json",
      },
    };
    if (payload !== undefined) {
      opts.body = JSON.stringify(payload);
    }
    const resp = await fetch(baseUrl + path, opts);
    const text = await resp.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_e) {
      if (!resp.ok) {
        throw new Error("Wallet daemon HTTP " + resp.status + ": " + text.slice(0, 120));
      }
      throw new Error("Invalid JSON from wallet daemon");
    }
    if (!resp.ok || data.error) {
      throw new Error(data.error || "Wallet daemon HTTP " + resp.status);
    }
    return data;
  }

  function formatShieldedBalances(balancesObj) {
    const entries = Object.entries(balancesObj || {});
    if (entries.length === 0) return "0.00000000 (empty)";
    return entries
      .map(([aid, willets]) => "#" + aid + ": " + (Number(willets) / 1e8).toFixed(8))
      .join(" · ");
  }

  async function syncShieldedWallet() {
    const errBox = document.getElementById("sh-error");
    errBox.hidden = true;
    try {
      setText("sh-st-status", "Syncing with shielded pool…");
      const addr = await walletDaemonFetch("/wallet/address", "GET");
      const sync = await walletDaemonFetch("/wallet/sync", "POST", {});
      const bal = await walletDaemonFetch("/wallet/balance", "GET");
      setText("sh-st-status", "Connected · +" + (sync.new_notes || 0) + " new notes");
      setText("sh-st-notes", String(bal.owned_note_count || 0));
      setText("sh-st-balances", formatShieldedBalances(bal.balances));
      setText("sh-st-spend", addr.spend_pk.slice(0, 22) + "…");
      setText("sh-st-x25519", addr.x25519_pk.slice(0, 22) + "…");
      setText(
        "sh-out-json",
        "Hybrid PQ Shielded Address (share with senders):\n" +
          JSON.stringify(addr, null, 2)
      );
    } catch (err) {
      setText("sh-st-status", "Connection error");
      errBox.textContent = err.message;
      errBox.hidden = false;
    }
  }

  const btnShSync = document.getElementById("btn-sh-sync");
  if (btnShSync) btnShSync.addEventListener("click", syncShieldedWallet);

  const btnShAudit = document.getElementById("btn-sh-audit");
  if (btnShAudit) {
    btnShAudit.addEventListener("click", async () => {
      const errBox = document.getElementById("sh-error");
      errBox.hidden = true;
      try {
        const ak = await walletDaemonFetch("/wallet/audit-key", "GET");
        setText(
          "sh-out-json",
          "Read-Only Hybrid PQ Auditor View Key (cannot spend funds):\n" +
            JSON.stringify(ak, null, 2)
        );
      } catch (err) {
        errBox.textContent = err.message;
        errBox.hidden = false;
      }
    });
  }

  const shSendForm = document.getElementById("shielded-send-form");
  if (shSendForm) {
    shSendForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const errBox = document.getElementById("sh-error");
      errBox.hidden = true;
      try {
        const assetId = parseInt(document.getElementById("sh-asset-id").value, 10);
        const willets = parseWilletsExact(document.getElementById("sh-amount").value);
        const spendPk = document.getElementById("sh-recip-spend").value.trim();
        const x25519Pk = document.getElementById("sh-recip-x25519").value.trim();
        const mlkemEk = document.getElementById("sh-recip-mlkem").value.trim();
        const memo = document.getElementById("sh-memo").value.trim();
        const batched = document.getElementById("sh-batched").checked;

        setText("sh-st-status", "Generating Triptych + Bulletproofs proof locally…");
        const res = await walletDaemonFetch("/wallet/send", "POST", {
          spend_pk: spendPk,
          x25519_pk: x25519Pk,
          mlkem768_ek: mlkemEk,
          asset_id: assetId,
          amount: willets,
          memo,
          batched,
        });
        setText(
          "sh-st-status",
          res.batched ? "Queued in Shuffled Epoch Batch" : "Confirmed in Shielded Pool"
        );
        setText("sh-st-digest", res.tx_digest);
        setText(
          "sh-out-json",
          "Shielded Transfer Receipt:\n" + JSON.stringify(res, null, 2)
        );
      } catch (err) {
        setText("sh-st-status", "Send failed");
        errBox.textContent = err.message;
        errBox.hidden = false;
      }
    });
  }

  const laForm = document.getElementById("l1-anchor-form");
  if (laForm) {
    laForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const errBox = document.getElementById("la-error");
      errBox.hidden = true;
      try {
        const hexInput = document.getElementById("la-payload-hex").value.trim();
        const nowUnix = document.getElementById("la-now-unix").value.trim();
        const lastHeight = document.getElementById("la-last-height").value.trim();
        const tipHeight = document.getElementById("la-tip-height").value.trim();
        const equiv = document.getElementById("la-equivocation").checked;
        const parsed = verifyL1AnchorHex(hexInput, {
          nowUnix: nowUnix || undefined,
          lastAnchorHeight: lastHeight || undefined,
          tipHeight: tipHeight || undefined,
          equivocationObserved: equiv,
        });
        setText("la-st-kind", `${parsed.kind} — ${parsed.description}`);
        setText(
          "la-st-framing",
          parsed.script_bytes
            ? `${parsed.framing} (${parsed.script_bytes} B script / ${parsed.payload_bytes} B payload)`
            : `${parsed.framing} (${parsed.payload_bytes} B payload)`
        );
        if (parsed.kind === "MCPP1") {
          const status = parsed.halt_status
            ? parsed.halt_status.halted
              ? `HALTED (${parsed.halt_status.reason}) · Force-Exit OPEN`
              : `ACTIVE (${parsed.halt_status.blocks_since_anchor}/144 blocks) · 0 bps protocol fee`
            : "VALID · 0 bps protocol fee";
          setText("la-st-status", status);
          setText("la-st-digest", parsed.state_root_hex);
        } else if (parsed.kind === "MCPR1") {
          const expLabel =
            parsed.expired === undefined
              ? "Expiry not checked"
              : parsed.expired
                ? "EXPIRED"
                : "CURRENT";
          setText(
            "la-st-status",
            `Property #${parsed.property_id} · Surplus ${parsed.surplus_atomic} atomic · ${expLabel}`
          );
          setText("la-st-digest", parsed.attestation_digest_hex);
        } else {
          setText(
            "la-st-status",
            `Epoch ${parsed.epoch_seq} · ${parsed.entry_count} entries`
          );
          setText("la-st-digest", parsed.merkle_root_hex);
        }
        setText("la-out-json", JSON.stringify(parsed, null, 2));
      } catch (err) {
        setText("la-st-kind", "Invalid anchor");
        setText("la-st-status", "Verification rejected");
        errBox.textContent = err.message;
        errBox.hidden = false;
      }
    });
  }

  const cdForm = document.getElementById("commercial-desk-form");
  if (cdForm) {
    cdForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const errBox = document.getElementById("cd-error");
      errBox.hidden = true;
      try {
        const plan = buildCommercialDeskPlan({
          contractId: document.getElementById("cd-contract-id").value,
          vaultId: document.getElementById("cd-vault-id").value,
          vendorName: document.getElementById("cd-vendor-name").value,
          totalAmountStr: document.getElementById("cd-total-amount").value,
          retainagePct: document.getElementById("cd-retainage-pct").value,
          milestonesCsv: document.getElementById("cd-milestones-csv").value,
          supplierName: document.getElementById("cd-supplier-name").value,
          supplierAmountStr: document.getElementById("cd-supplier-amount").value,
          blockingPunch: document.getElementById("cd-blocking-punch").value,
          minorPunch: document.getElementById("cd-minor-punch").value,
          progressWaiversSigned: document.getElementById("cd-progress-waivers").checked,
          finalWaiverSigned: document.getElementById("cd-final-waiver").checked,
          transferWarrantiesCsv: document.getElementById("cd-transfer-warranties").value,
          nonTransferWarrantiesCsv: document.getElementById("cd-nontransfer-warranties").value,
          audience: document.getElementById("cd-audience").value,
          privateNote: document.getElementById("cd-private-note").value,
        });
        const p = plan.scopedPacket;
        setText("cd-st-retainage", `${p.total_retainage_display} (${p.total_retainage_atomic} atomic)`);
        setText(
          "cd-st-gate",
          p.retainage_release_ready
            ? "READY TO RELEASE (0 blocking punch · waivers signed)"
            : `BLOCKED (${p.release_blockers.join(", ")})`
        );
        setText(
          "cd-st-warranty",
          `${p.home_sale_warranty_passport.transfers_to_new_owner.length} transfer on sale · ${p.home_sale_warranty_passport.voided_on_sale.length} void on sale`
        );
        setText("cd-st-privacy", "PASS (0 private fields leaked)");
        setText("cd-out-json", plan.packetJson);
        setText("cd-out-csv", plan.csv);
      } catch (err) {
        setText("cd-st-gate", "Validation failed");
        errBox.textContent = err.message;
        errBox.hidden = false;
      }
    });
  }

  refreshStatus();
})();
