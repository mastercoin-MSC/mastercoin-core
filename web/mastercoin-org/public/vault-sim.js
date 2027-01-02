/* Mastercoin Vault Custody Safety Attack Simulator
 * Pure-JS state machine + Class C OP_RETURN wire encoder matching
 * rust/crates/mastercoin-wire/src/payload.rs byte-for-byte, plus
 * HiDPI <canvas> visualizer with strict CSP compliance:
 * - No inline styling or script-driven CSS property mutations
 * - Safe DOM node construction only (no HTML-string injection sinks)
 * - Zero network calls, zero external dependencies
 */
(function (root) {
  "use strict";

  var WILLETS_PER_MSC = 100000000;
  var START_HEIGHT = 982700;
  var PROPERTY_MSC = 1;
  var DEFAULT_VAULT_TOTAL = 100 * WILLETS_PER_MSC;
  var DEFAULT_SAVINGS_WINDOW = 144;
  var SAVINGS_CHANGE_MIN_DELAY = 144;
  var DEFAULT_RL_CAP = 20 * WILLETS_PER_MSC;
  var DEFAULT_RL_WINDOW = 144;
  var DEFAULT_RL_REMOVAL_DELAY = 1008;
  var OMNI_MARKER_HEX = "6f6d6e69";

  // Simulated P2PKH hot-key address bytes (version 0x00 || 20-byte hash160).
  // Intentionally distinct from ExodusAddress (which Class C skips as reference).
  var SIM_HOT_VAULT_ADDR_BYTES = "007f4c9a12e8b031d65f2a9c4e7b8d01e3f5a2c6b8";

  /* ------------------------------------------------------------------ */
  /* Big-endian wire codec helpers (matching mastercoin-wire::payload)  */
  /* ------------------------------------------------------------------ */

  function hexU8(n) {
    var v = Number(n) & 0xff;
    return v.toString(16).padStart(2, "0");
  }

  function hexU16BE(n) {
    var v = Number(n) >>> 0;
    if (v > 0xffff) throw new RangeError("u16 overflow");
    return v.toString(16).padStart(4, "0");
  }

  function hexU32BE(n) {
    var v = Number(n);
    if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) {
      throw new RangeError("u32 out of range: " + n);
    }
    return (v >>> 0).toString(16).padStart(8, "0");
  }

  function hexU64BE(n) {
    var v = typeof n === "bigint" ? n : BigInt(Math.trunc(Number(n)));
    if (v < 0n || v > 0xffffffffffffffffn) {
      throw new RangeError("u64 out of range: " + String(n));
    }
    return v.toString(16).padStart(16, "0");
  }

  function normalizeHex(hex, expectedBytes) {
    var clean = String(hex || "").trim().toLowerCase();
    if (!/^[0-9a-f]*$/.test(clean) || clean.length % 2 !== 0) {
      throw new Error("invalid hex string");
    }
    if (expectedBytes !== undefined && clean.length !== expectedBytes * 2) {
      throw new Error("expected " + expectedBytes + " bytes, got " + clean.length / 2);
    }
    return clean;
  }

  function txidToInternalHex(displayHex) {
    var clean = normalizeHex(displayHex, 32);
    var out = "";
    for (var i = clean.length - 2; i >= 0; i -= 2) {
      out += clean.slice(i, i + 2);
    }
    return out;
  }

  function encodeClassC(payloadHex) {
    var payload = normalizeHex(payloadHex);
    var dataLen = 4 + payload.length / 2; // "omni" (4B) + payload
    var pushPrefix;
    if (dataLen <= 75) {
      pushPrefix = hexU8(dataLen);
    } else if (dataLen <= 255) {
      pushPrefix = "4c" + hexU8(dataLen);
    } else {
      throw new RangeError("Class C push exceeds 255 bytes");
    }
    return "6a" + pushPrefix + OMNI_MARKER_HEX + payload;
  }

  // Type 0 version 0 — Simple Send (16 B)
  function encodeSimpleSend(propertyId, amountWillets) {
    return hexU16BE(0) + hexU16BE(0) + hexU32BE(propertyId) + hexU64BE(amountWillets);
  }

  // Type 0 version 1 — Reversible Simple Send (20 B)
  function encodeSimpleSendReversible(propertyId, amountWillets, windowBlocks) {
    return (
      hexU16BE(1) +
      hexU16BE(0) +
      hexU32BE(propertyId) +
      hexU64BE(amountWillets) +
      hexU32BE(windowBlocks)
    );
  }

  // Type 4 version 0 — Send All (5 B)
  function encodeSendAll(ecosystem) {
    return hexU16BE(0) + hexU16BE(4) + hexU8(ecosystem === undefined ? 1 : ecosystem);
  }

  // Type 10 version 0 — Savings Mark (10 B)
  // subaction: 1=SET_OR_TIGHTEN, 2=REQUEST_CHANGE_OR_REMOVE, 3=CANCEL_PENDING_CHANGE
  function encodeSavingsMark(subaction, windowBlocks) {
    return (
      hexU16BE(0) +
      hexU16BE(10) +
      hexU8(subaction) +
      hexU32BE(windowBlocks === undefined ? 0 : windowBlocks) +
      "00"
    );
  }

  // Type 11 subaction 1 — Clawback Send (37 B, txid in internal byte order)
  function encodeSavingsClawback(targetTxidDisplayHex) {
    return hexU16BE(0) + hexU16BE(11) + "01" + txidToInternalHex(targetTxidDisplayHex);
  }

  // Type 11 subaction 2 — Compromised Sweep (26 B or 38 B)
  function encodeSavingsCompromisedSweep(addressBytesHex) {
    var addr = normalizeHex(addressBytesHex);
    if (addr.length !== 42 && addr.length !== 66) {
      throw new Error("address_bytes must be 21 bytes (Base58/P2WPKH) or 33 bytes (witness program)");
    }
    return hexU16BE(0) + hexU16BE(11) + "02" + addr;
  }

  // Type 11 subaction 3 — Early Finalize (37 B, txid in internal byte order)
  function encodeSavingsEarlyFinalize(targetTxidDisplayHex) {
    return hexU16BE(0) + hexU16BE(11) + "03" + txidToInternalHex(targetTxidDisplayHex);
  }

  // Type 12 version 0 — Rate-Limit Mark (24 B)
  function encodeRateLimitMark(propertyId, capWillets, windowBlocks, removalDelay) {
    return (
      hexU16BE(0) +
      hexU16BE(12) +
      hexU32BE(propertyId) +
      hexU64BE(capWillets) +
      hexU32BE(windowBlocks) +
      hexU32BE(removalDelay)
    );
  }

  // Type 14 version 0 — Rate-Limit Remove (8 B)
  function encodeRateLimitRemove(propertyId) {
    return hexU16BE(0) + hexU16BE(14) + hexU32BE(propertyId);
  }

  // Type 25 version 0 — MetaDEx Trade (28 B)
  function encodeMetaDexTrade(propForSale, amountForSale, propDesired, amountDesired) {
    return (
      hexU16BE(0) +
      hexU16BE(25) +
      hexU32BE(propForSale) +
      hexU64BE(amountForSale) +
      hexU32BE(propDesired) +
      hexU64BE(amountDesired)
    );
  }

  // Deterministic simulated display txid (64 hex chars, no Math.random()).
  function deriveSimTxid(height, seq, tagByte) {
    var seed = (height * 2654435761 + seq * 2246822519 + (tagByte || 1) * 3266489917) >>> 0;
    var out = "";
    var x = seed;
    for (var i = 0; i < 8; i++) {
      x = Math.imul(x ^ (x >>> 15), 0x85ebca6b) >>> 0;
      x = Math.imul(x ^ (x >>> 13), 0xc2b2ae35) >>> 0;
      x = (x ^ (x >>> 16)) >>> 0;
      out += x.toString(16).padStart(8, "0");
    }
    return out;
  }

  function formatMsc(willets, decimals) {
    var d = decimals === undefined ? 8 : decimals;
    var neg = willets < 0;
    var abs = Math.abs(Math.round(willets));
    var whole = Math.floor(abs / WILLETS_PER_MSC);
    var frac = String(abs % WILLETS_PER_MSC).padStart(8, "0");
    if (d === 0 && frac === "00000000") return (neg ? "-" : "") + String(whole);
    if (d < 8) frac = frac.slice(0, d);
    return (neg ? "-" : "") + String(whole) + "." + frac;
  }

  function formatCompactMsc(willets) {
    var abs = Math.abs(Math.round(willets));
    var whole = Math.floor(abs / WILLETS_PER_MSC);
    var frac = abs % WILLETS_PER_MSC;
    if (frac === 0) return String(whole);
    return formatMsc(willets, 2);
  }

  function formatHeight(h) {
    return "#" + Number(h).toLocaleString("en-US");
  }

  /* ------------------------------------------------------------------ */
  /* Pure State Model                                                   */
  /* ------------------------------------------------------------------ */

  function cloneState(s) {
    return {
      height: s.height,
      propertyId: s.propertyId,
      propertyLabel: s.propertyLabel,
      spendable: s.spendable,
      reserve: s.reserve,
      recipient: s.recipient,
      recovery: s.recovery,
      savingsActive: s.savingsActive,
      savingsWindow: s.savingsWindow,
      guardian: s.guardian,
      rlActive: s.rlActive,
      rlCap: s.rlCap,
      rlWindow: s.rlWindow,
      rlRemovalDelay: s.rlRemovalDelay,
      retired: s.retired,
      pendingChange: s.pendingChange ? Object.assign({}, s.pendingChange) : null,
      pendingSends: s.pendingSends.map(function (p) { return Object.assign({}, p); }),
      rlEvents: s.rlEvents.map(function (e) { return Object.assign({}, e); }),
      nextSendSeq: s.nextSendSeq,
      log: s.log.map(function (l) { return Object.assign({}, l); })
    };
  }

  function getRateLimitSpent(state, heightOverride) {
    if (!state.rlActive) return 0;
    var h = heightOverride === undefined ? state.height : heightOverride;
    var cutoff = h - state.rlWindow;
    var total = 0;
    for (var i = 0; i < state.rlEvents.length; i++) {
      var ev = state.rlEvents[i];
      if (ev.height > cutoff && ev.height <= h) {
        total += ev.amount;
      }
    }
    return total;
  }

  function getRateLimitRemaining(state) {
    if (!state.rlActive) return state.spendable;
    var rem = state.rlCap - getRateLimitSpent(state);
    return rem > 0 ? rem : 0;
  }

  function makeEntry(state, actor, status, typeLabel, reason, payloadHex, code) {
    return {
      seq: state.log.length + 1,
      height: state.height,
      actor: actor,
      status: status, // "ACTIVE" | "ACCEPTED" | "DELAYED" | "REJECTED" | "RESCUED" | "SWEPT" | "CHAIN"
      typeLabel: typeLabel,
      code: code || "",
      reason: reason,
      payloadHex: payloadHex || "",
      classCHex: payloadHex ? encodeClassC(payloadHex) : ""
    };
  }

  function createInitialState() {
    var s = {
      height: START_HEIGHT,
      propertyId: PROPERTY_MSC,
      propertyLabel: "#1 MSC",
      spendable: DEFAULT_VAULT_TOTAL,
      reserve: 0,
      recipient: 0,
      recovery: 0,
      savingsActive: true,
      savingsWindow: DEFAULT_SAVINGS_WINDOW,
      guardian: "COLD_GUARDIAN",
      rlActive: true,
      rlCap: DEFAULT_RL_CAP,
      rlWindow: DEFAULT_RL_WINDOW,
      rlRemovalDelay: DEFAULT_RL_REMOVAL_DELAY,
      retired: false,
      pendingChange: null,
      pendingSends: [],
      rlEvents: [],
      nextSendSeq: 1,
      log: []
    };
    var savPayload = encodeSavingsMark(1, DEFAULT_SAVINGS_WINDOW);
    var rlPayload = encodeRateLimitMark(PROPERTY_MSC, DEFAULT_RL_CAP, DEFAULT_RL_WINDOW, DEFAULT_RL_REMOVAL_DELAY);
    s.log.push(
      makeEntry(
        s,
        "Owner",
        "ACTIVE",
        "Type 10.1 · SAVINGS_MARK",
        "Armed Savings Mark on Hot Key S: reversal window W_sav = 144 blocks (~24h), Guardian = COLD_GUARDIAN.",
        savPayload
      )
    );
    s.log.push(
      makeEntry(
        s,
        "Owner",
        "ACTIVE",
        "Type 12 · RATELIMITED_MARK",
        "Armed Rate Limit on #1 MSC: cap = 20.00 MSC per rolling 144-block window, removal delay = 1,008 blocks (~7d).",
        rlPayload
      )
    );
    return s;
  }

  function advanceBlocks(inputState, count) {
    var steps = Math.max(0, Math.trunc(Number(count) || 0));
    var s = cloneState(inputState);
    var events = [];
    var finalizedTotal = 0;
    var maturedChanges = [];

    for (var i = 0; i < steps; i++) {
      s.height += 1;

      // 1. Finalize expired pending reversible sends at block start (BeginProcessTx).
      var remainingSends = [];
      for (var j = 0; j < s.pendingSends.length; j++) {
        var send = s.pendingSends[j];
        if (send.finalizesAt <= s.height) {
          s.reserve -= send.amount;
          s.recipient += send.amount;
          finalizedTotal += send.amount;
          var eFin = makeEntry(
            s,
            "Chain",
            "ACCEPTED",
            "Block-Boundary · FINALIZE",
            "Pending send " + send.txid.slice(0, 10) + "… (" + formatMsc(send.amount, 2) + " MSC) matured past W_sav and moved from SAVINGS_RESERVE to Recipient R.",
            ""
          );
          s.log.push(eFin);
          events.push(eFin);
        } else {
          remainingSends.push(send);
        }
      }
      s.pendingSends = remainingSends;

      // 2. Apply matured pending savings/rate-limit change.
      if (!s.retired && s.pendingChange && s.pendingChange.effectiveAt <= s.height) {
        var pc = s.pendingChange;
        s.pendingChange = null;
        if (pc.type === "loosen") {
          if (pc.targetWindow === 0) {
            s.savingsActive = false;
            s.savingsWindow = 0;
          } else {
            s.savingsWindow = pc.targetWindow;
          }
          var eLoosen = makeEntry(
            s,
            "Chain",
            "DELAYED",
            "Block-Boundary · LOOSEN APPLIED",
            pc.targetWindow === 0
              ? "Delayed Savings Mark removal took effect — Hot Key S no longer delays outbound sends."
              : "Delayed Savings Mark loosening took effect: W_sav shortened to " + pc.targetWindow + " blocks.",
            ""
          );
          s.log.push(eLoosen);
          events.push(eLoosen);
          maturedChanges.push("loosen");
        } else if (pc.type === "remove-rl") {
          s.rlActive = false;
          s.rlEvents = [];
          var eRm = makeEntry(
            s,
            "Chain",
            "DELAYED",
            "Block-Boundary · RL REMOVED",
            "Delayed Type 14 rate-limit removal took effect — rolling cap on #1 MSC is now inactive.",
            ""
          );
          s.log.push(eRm);
          events.push(eRm);
          maturedChanges.push("remove-rl");
        }
      }

      // 3. Deterministic pruning of rate-limit events strictly outside (H - W_rl, H].
      if (s.rlActive) {
        var cutoff = s.height - s.rlWindow;
        s.rlEvents = s.rlEvents.filter(function (ev) { return ev.height > cutoff; });
      }
    }

    var summaryEntry = null;
    if (steps > 0 && events.length === 0) {
      var rlSpentNow = getRateLimitSpent(s);
      summaryEntry = makeEntry(
        s,
        "Chain",
        "CHAIN",
        "Clock +" + steps + (steps === 1 ? " Block" : " Blocks"),
        "Advanced chain to " + formatHeight(s.height) + ". Rolling rate-limit usage in (H-W, H]: " + formatMsc(rlSpentNow, 2) + " / " + formatMsc(s.rlCap, 2) + " MSC.",
        ""
      );
      s.log.push(summaryEntry);
    }

    var anim = null;
    if (finalizedTotal > 0) {
      anim = { kind: "finalize", amount: finalizedTotal };
    } else if (maturedChanges.length > 0) {
      anim = { kind: "change-applied" };
    }

    return {
      state: s,
      ok: true,
      code: "",
      reason: events.length > 0 ? events[events.length - 1].reason : (summaryEntry ? summaryEntry.reason : "No blocks advanced."),
      entry: events.length > 0 ? events[events.length - 1] : summaryEntry,
      finalizedTotal: finalizedTotal,
      anim: anim
    };
  }

  function attemptSimpleSend(inputState, amountWillets, opts) {
    var options = opts || {};
    var amt = Math.round(Number(amountWillets));
    if (!Number.isInteger(amt) || amt <= 0) {
      throw new RangeError("amountWillets must be a positive integer");
    }
    var s = cloneState(inputState);
    var isOneOffV1 = Boolean(options.reversibleWindow);
    var payloadHex = isOneOffV1
      ? encodeSimpleSendReversible(s.propertyId, amt, options.reversibleWindow)
      : encodeSimpleSend(s.propertyId, amt);
    var typeLabel = isOneOffV1 ? "Type 0v1 · REVERSIBLE_SEND" : "Type 0v0 · SIMPLE_SEND";
    var actor = options.actor || "Attacker";

    if (s.retired) {
      var eRet = makeEntry(
        s,
        actor,
        "REJECTED",
        typeLabel,
        "REJECTED (PKT_ERROR_SAVINGS -25): Hot Key S is permanently retired / COMPROMISED after guardian sweep.",
        payloadHex,
        "PKT_ERROR_SAVINGS"
      );
      s.log.push(eRet);
      return { state: s, ok: false, code: "PKT_ERROR_SAVINGS", reason: eRet.reason, entry: eRet, anim: { kind: "reject" } };
    }

    if (amt > s.spendable) {
      var eBal = makeEntry(
        s,
        actor,
        "REJECTED",
        typeLabel,
        "REJECTED (INSUFFICIENT_BALANCE): Attempted " + formatMsc(amt, 2) + " MSC but only " + formatMsc(s.spendable, 2) + " MSC is spendable.",
        payloadHex,
        "INSUFFICIENT_BALANCE"
      );
      s.log.push(eBal);
      return { state: s, ok: false, code: "INSUFFICIENT_BALANCE", reason: eBal.reason, entry: eBal, anim: { kind: "reject" } };
    }

    var rlSpent = getRateLimitSpent(s);
    if (s.rlActive && rlSpent + amt > s.rlCap) {
      var eRl = makeEntry(
        s,
        actor,
        "REJECTED",
        typeLabel,
        "REJECTED (PKT_ERROR_RATE_LIMIT · base -89000 -28): " + formatMsc(amt, 2) + " MSC pushes rolling (H-" + s.rlWindow + ", H] outflow to " + formatMsc(rlSpent + amt, 2) + " MSC, above cap " + formatMsc(s.rlCap, 2) + " MSC.",
        payloadHex,
        "PKT_ERROR_RATE_LIMIT"
      );
      s.log.push(eRl);
      return { state: s, ok: false, code: "PKT_ERROR_RATE_LIMIT", reason: eRl.reason, entry: eRl, anim: { kind: "reject" } };
    }

    if (s.savingsActive || isOneOffV1) {
      var effectiveWindow = s.savingsActive
        ? (isOneOffV1 ? Math.max(s.savingsWindow, options.reversibleWindow) : s.savingsWindow)
        : options.reversibleWindow;
      var seq = s.nextSendSeq;
      s.nextSendSeq += 1;
      var txid = deriveSimTxid(s.height, seq, 0x0a);
      var finalizesAt = s.height + effectiveWindow;

      s.spendable -= amt;
      s.reserve += amt;
      if (s.rlActive) {
        s.rlEvents.push({ height: s.height, amount: amt });
      }
      s.pendingSends.push({
        id: "send-" + seq,
        txid: txid,
        amount: amt,
        to: options.to || "Recipient R",
        createdAt: s.height,
        finalizesAt: finalizesAt
      });

      var ePend = makeEntry(
        s,
        actor,
        "DELAYED",
        typeLabel,
        "INTERCEPTED → SAVINGS_RESERVE: " + formatMsc(amt, 2) + " MSC locked (tx " + txid.slice(0, 10) + "…). Recipient R sees \"Reversible until block " + formatHeight(finalizesAt) + "\" — NOT spendable yet. Rate-limit budget consumed.",
        payloadHex,
        "PENDING_REVERSIBLE"
      );
      s.log.push(ePend);
      return {
        state: s,
        ok: true,
        pending: true,
        code: "PENDING_REVERSIBLE",
        reason: ePend.reason,
        entry: ePend,
        txid: txid,
        anim: { kind: "to-reserve", amount: amt }
      };
    }

    // Unprotected send (savings mark removed)
    s.spendable -= amt;
    s.recipient += amt;
    if (s.rlActive) {
      s.rlEvents.push({ height: s.height, amount: amt });
    }
    var eDone = makeEntry(
      s,
      actor,
      "ACCEPTED",
      typeLabel,
      "FINALIZED IMMEDIATELY: Savings Mark inactive — " + formatMsc(amt, 2) + " MSC delivered straight to Recipient R (irreversible).",
      payloadHex,
      "FINAL"
    );
    s.log.push(eDone);
    return { state: s, ok: true, pending: false, code: "FINAL", reason: eDone.reason, entry: eDone, anim: { kind: "finalize", amount: amt } };
  }

  function attemptSendAll(inputState) {
    var s = cloneState(inputState);
    var payloadHex = encodeSendAll(1);

    if (s.retired) {
      var eRet = makeEntry(
        s,
        "Attacker",
        "REJECTED",
        "Type 4 · SEND_ALL",
        "REJECTED (PKT_ERROR_SAVINGS -25): Hot Key S is permanently retired / COMPROMISED.",
        payloadHex,
        "PKT_ERROR_SAVINGS"
      );
      s.log.push(eRet);
      return { state: s, ok: false, code: "PKT_ERROR_SAVINGS", reason: eRet.reason, entry: eRet, anim: { kind: "reject" } };
    }

    if (s.savingsActive) {
      var eSav = makeEntry(
        s,
        "Attacker",
        "REJECTED",
        "Type 4 · SEND_ALL",
        "REJECTED (PKT_ERROR_SAVINGS · base -88000 -29): Non-conforming Send All (Type 4) is forbidden from a savings-marked address so a thief cannot bypass W_sav.",
        payloadHex,
        "PKT_ERROR_SAVINGS"
      );
      s.log.push(eSav);
      return { state: s, ok: false, code: "PKT_ERROR_SAVINGS", reason: eSav.reason, entry: eSav, anim: { kind: "reject" } };
    }

    var rlSpent = getRateLimitSpent(s);
    if (s.rlActive && rlSpent + s.spendable > s.rlCap) {
      var eRl = makeEntry(
        s,
        "Attacker",
        "REJECTED",
        "Type 4 · SEND_ALL",
        "REJECTED (PKT_ERROR_RATE_LIMIT · base -89000 -28): Atomic Send All pre-pass rejected — " + formatMsc(s.spendable, 2) + " MSC breaches rolling cap.",
        payloadHex,
        "PKT_ERROR_RATE_LIMIT"
      );
      s.log.push(eRl);
      return { state: s, ok: false, code: "PKT_ERROR_RATE_LIMIT", reason: eRl.reason, entry: eRl, anim: { kind: "reject" } };
    }

    var moved = s.spendable;
    s.spendable = 0;
    s.recipient += moved;
    if (s.rlActive && moved > 0) {
      s.rlEvents.push({ height: s.height, amount: moved });
    }
    var eOk = makeEntry(
      s,
      "Attacker",
      "ACCEPTED",
      "Type 4 · SEND_ALL",
      "DRAINED: Both marks inactive — Type 4 swept " + formatMsc(moved, 2) + " MSC irreversibly to Recipient R.",
      payloadHex,
      "FINAL"
    );
    s.log.push(eOk);
    return { state: s, ok: true, code: "FINAL", reason: eOk.reason, entry: eOk, anim: { kind: "finalize", amount: moved } };
  }

  function attemptMetaDexTrade(inputState, amountWillets) {
    var amt = amountWillets === undefined ? DEFAULT_VAULT_TOTAL : Math.round(Number(amountWillets));
    var s = cloneState(inputState);
    var payloadHex = encodeMetaDexTrade(s.propertyId, amt, 31, WILLETS_PER_MSC);

    if (s.retired) {
      var eRet = makeEntry(
        s,
        "Attacker",
        "REJECTED",
        "Type 25 · METADEX_TRADE",
        "REJECTED (PKT_ERROR_SAVINGS -25): Hot Key S is permanently retired / COMPROMISED.",
        payloadHex,
        "PKT_ERROR_SAVINGS"
      );
      s.log.push(eRet);
      return { state: s, ok: false, code: "PKT_ERROR_SAVINGS", reason: eRet.reason, entry: eRet, anim: { kind: "reject" } };
    }

    if (s.savingsActive) {
      var eSav = makeEntry(
        s,
        "Attacker",
        "REJECTED",
        "Type 25 · METADEX_TRADE",
        "REJECTED (PKT_ERROR_SAVINGS · base -88000 -29): MetaDEx order creation (Type 25) is blocked from a savings-marked address.",
        payloadHex,
        "PKT_ERROR_SAVINGS"
      );
      s.log.push(eSav);
      return { state: s, ok: false, code: "PKT_ERROR_SAVINGS", reason: eSav.reason, entry: eSav, anim: { kind: "reject" } };
    }

    var rlSpent = getRateLimitSpent(s);
    if (s.rlActive && rlSpent + amt > s.rlCap) {
      var eRl = makeEntry(
        s,
        "Attacker",
        "REJECTED",
        "Type 25 · METADEX_TRADE",
        "REJECTED (PKT_ERROR_RATE_LIMIT · base -89000 -28): Upfront MetaDEx check rejected — " + formatMsc(amt, 2) + " MSC breaches rolling cap.",
        payloadHex,
        "PKT_ERROR_RATE_LIMIT"
      );
      s.log.push(eRl);
      return { state: s, ok: false, code: "PKT_ERROR_RATE_LIMIT", reason: eRl.reason, entry: eRl, anim: { kind: "reject" } };
    }

    var eNote = makeEntry(
      s,
      "Attacker",
      "ACCEPTED",
      "Type 25 · METADEX_TRADE",
      "UNPROTECTED: MetaDEx order would pass consensus checks (orderbook simulation omitted).",
      payloadHex,
      "UNPROTECTED"
    );
    s.log.push(eNote);
    return { state: s, ok: true, code: "UNPROTECTED", reason: eNote.reason, entry: eNote, anim: { kind: "to-reserve" } };
  }

  function guardianClawback(inputState, sendId) {
    var s = cloneState(inputState);
    if (s.pendingSends.length === 0) {
      var emptyPayload = encodeSavingsClawback("00".repeat(32));
      var eNone = makeEntry(
        s,
        "Guardian",
        "REJECTED",
        "Type 11.1 · CLAWBACK_SEND",
        "REJECTED (PKT_ERROR_SAVINGS -28): No active pending reversible send in SAVINGS_RESERVE to claw back.",
        emptyPayload,
        "PKT_ERROR_SAVINGS"
      );
      s.log.push(eNone);
      return { state: s, ok: false, code: "PKT_ERROR_SAVINGS", reason: eNone.reason, entry: eNone, anim: { kind: "reject" } };
    }

    var idx = 0;
    if (sendId) {
      idx = s.pendingSends.findIndex(function (p) { return p.id === sendId || p.txid === sendId; });
      if (idx === -1) {
        var missPayload = encodeSavingsClawback("00".repeat(32));
        var eMiss = makeEntry(
          s,
          "Guardian",
          "REJECTED",
          "Type 11.1 · CLAWBACK_SEND",
          "REJECTED (PKT_ERROR_SAVINGS -28): Target pending send not found or already finalized.",
          missPayload,
          "PKT_ERROR_SAVINGS"
        );
        s.log.push(eMiss);
        return { state: s, ok: false, code: "PKT_ERROR_SAVINGS", reason: eMiss.reason, entry: eMiss, anim: { kind: "reject" } };
      }
    }

    var target = s.pendingSends.splice(idx, 1)[0];
    var payloadHex = encodeSavingsClawback(target.txid);
    s.reserve -= target.amount;
    s.spendable += target.amount;

    var eOk = makeEntry(
      s,
      "Guardian",
      "RESCUED",
      "Type 11.1 · CLAWBACK_SEND",
      "CLAWED BACK: Returned " + formatMsc(target.amount, 2) + " MSC from SAVINGS_RESERVE strictly to Hot Key S (tx " + target.txid.slice(0, 10) + "…). Rate-limit budget is NOT refunded.",
      payloadHex,
      "CLAWBACK_OK"
    );
    s.log.push(eOk);
    return { state: s, ok: true, code: "CLAWBACK_OK", reason: eOk.reason, entry: eOk, anim: { kind: "clawback", amount: target.amount } };
  }

  function requestLoosen(inputState, targetWindow) {
    var win = targetWindow === undefined ? 6 : Math.trunc(Number(targetWindow));
    var s = cloneState(inputState);
    var payloadHex = encodeSavingsMark(2, win);

    if (s.retired) {
      var eRet = makeEntry(
        s,
        "Attacker",
        "REJECTED",
        "Type 10.2 · REQUEST_LOOSEN",
        "REJECTED (PKT_ERROR_SAVINGS -25): Hot Key S is permanently retired / COMPROMISED.",
        payloadHex,
        "PKT_ERROR_SAVINGS"
      );
      s.log.push(eRet);
      return { state: s, ok: false, code: "PKT_ERROR_SAVINGS", reason: eRet.reason, entry: eRet, anim: { kind: "reject" } };
    }

    if (!s.savingsActive) {
      var eNo = makeEntry(
        s,
        "Attacker",
        "REJECTED",
        "Type 10.2 · REQUEST_LOOSEN",
        "REJECTED (PKT_ERROR_SAVINGS -27): No active Savings Mark on Hot Key S.",
        payloadHex,
        "PKT_ERROR_SAVINGS"
      );
      s.log.push(eNo);
      return { state: s, ok: false, code: "PKT_ERROR_SAVINGS", reason: eNo.reason, entry: eNo, anim: { kind: "reject" } };
    }

    if (s.pendingChange !== null) {
      var eDup = makeEntry(
        s,
        "Attacker",
        "REJECTED",
        "Type 10.2 · REQUEST_LOOSEN",
        "REJECTED (PKT_ERROR_SAVINGS -30): First-announcement-wins — pending change already scheduled for block " + formatHeight(s.pendingChange.effectiveAt) + ". Repeating the request does NOT reset or overwrite the clock.",
        payloadHex,
        "PKT_ERROR_SAVINGS"
      );
      s.log.push(eDup);
      return { state: s, ok: false, code: "PKT_ERROR_SAVINGS", reason: eDup.reason, entry: eDup, anim: { kind: "reject" } };
    }

    var delay = Math.max(s.savingsWindow, SAVINGS_CHANGE_MIN_DELAY);
    s.pendingChange = {
      type: "loosen",
      targetWindow: win,
      announcedAt: s.height,
      effectiveAt: s.height + delay
    };

    var eDel = makeEntry(
      s,
      "Attacker",
      "DELAYED",
      "Type 10.2 · REQUEST_LOOSEN",
      "DELAYED (" + delay + " blocks): Request to shorten W_sav to " + win + " blocks cannot take effect until " + formatHeight(s.pendingChange.effectiveAt) + " (max(W_old, 144)). Guardian G can cancel or sweep before then.",
      payloadHex,
      "DELAYED_LOOSEN"
    );
    s.log.push(eDel);
    return { state: s, ok: true, delayed: true, code: "DELAYED_LOOSEN", reason: eDel.reason, entry: eDel, anim: { kind: "delayed" } };
  }

  function cancelPendingChange(inputState) {
    var s = cloneState(inputState);
    if (s.retired) {
      var eRet = makeEntry(
        s,
        "Guardian",
        "REJECTED",
        "Type 10.3 · CANCEL_CHANGE",
        "REJECTED (PKT_ERROR_SAVINGS -25): Hot Key S is already permanently retired.",
        encodeSavingsMark(3, 0),
        "PKT_ERROR_SAVINGS"
      );
      s.log.push(eRet);
      return { state: s, ok: false, code: "PKT_ERROR_SAVINGS", reason: eRet.reason, entry: eRet, anim: { kind: "reject" } };
    }

    if (!s.pendingChange) {
      var eNone = makeEntry(
        s,
        "Guardian",
        "REJECTED",
        "Type 10.3 · CANCEL_CHANGE",
        "REJECTED (PKT_ERROR_SAVINGS -30): No pending loosening or RL removal to cancel.",
        encodeSavingsMark(3, 0),
        "PKT_ERROR_SAVINGS"
      );
      s.log.push(eNone);
      return { state: s, ok: false, code: "PKT_ERROR_SAVINGS", reason: eNone.reason, entry: eNone, anim: { kind: "reject" } };
    }

    var wasRl = s.pendingChange.type === "remove-rl";
    var payloadHex = wasRl
      ? encodeRateLimitMark(s.propertyId, s.rlCap, s.rlWindow, s.rlRemovalDelay)
      : encodeSavingsMark(3, 0);
    var typeLabel = wasRl ? "Type 12 · REAFFIRM_RL" : "Type 10.3 · CANCEL_CHANGE";
    var prev = s.pendingChange;
    s.pendingChange = null;

    var eOk = makeEntry(
      s,
      wasRl ? "Owner" : "Guardian",
      "ACCEPTED",
      typeLabel,
      wasRl
        ? "CANCELLED: Re-affirming Type 12 mark cleared pending RL removal (was due " + formatHeight(prev.effectiveAt) + "). Rolling cap remains active."
        : "CANCELLED: Guardian cleared pending loosening to " + prev.targetWindow + " blocks (was due " + formatHeight(prev.effectiveAt) + "). W_sav stays " + s.savingsWindow + " blocks.",
      payloadHex,
      "CANCEL_OK"
    );
    s.log.push(eOk);
    return { state: s, ok: true, code: "CANCEL_OK", reason: eOk.reason, entry: eOk, anim: { kind: "cancel" } };
  }

  function requestRemoveRateLimit(inputState) {
    var s = cloneState(inputState);
    var payloadHex = encodeRateLimitRemove(s.propertyId);

    if (s.retired) {
      var eRet = makeEntry(
        s,
        "Attacker",
        "REJECTED",
        "Type 14 · RATELIMITED_REMOVE",
        "REJECTED (PKT_ERROR_SAVINGS -25): Hot Key S is permanently retired / COMPROMISED.",
        payloadHex,
        "PKT_ERROR_SAVINGS"
      );
      s.log.push(eRet);
      return { state: s, ok: false, code: "PKT_ERROR_SAVINGS", reason: eRet.reason, entry: eRet, anim: { kind: "reject" } };
    }

    if (!s.rlActive) {
      var eNo = makeEntry(
        s,
        "Attacker",
        "REJECTED",
        "Type 14 · RATELIMITED_REMOVE",
        "REJECTED (PKT_ERROR_RATE_LIMIT · base -89000 -27): No active rate limit for #1 MSC.",
        payloadHex,
        "PKT_ERROR_RATE_LIMIT"
      );
      s.log.push(eNo);
      return { state: s, ok: false, code: "PKT_ERROR_RATE_LIMIT", reason: eNo.reason, entry: eNo, anim: { kind: "reject" } };
    }

    if (s.pendingChange !== null) {
      var eDup = makeEntry(
        s,
        "Attacker",
        "REJECTED",
        "Type 14 · RATELIMITED_REMOVE",
        "REJECTED (PKT_ERROR_RATE_LIMIT · base -89000 -26): First-announcement-wins — pending change already scheduled for block " + formatHeight(s.pendingChange.effectiveAt) + ". Clock was NOT reset.",
        payloadHex,
        "PKT_ERROR_RATE_LIMIT"
      );
      s.log.push(eDup);
      return { state: s, ok: false, code: "PKT_ERROR_RATE_LIMIT", reason: eDup.reason, entry: eDup, anim: { kind: "reject" } };
    }

    s.pendingChange = {
      type: "remove-rl",
      targetWindow: 0,
      announcedAt: s.height,
      effectiveAt: s.height + s.rlRemovalDelay
    };

    var eDel = makeEntry(
      s,
      "Attacker",
      "DELAYED",
      "Type 14 · RATELIMITED_REMOVE",
      "DELAYED (" + s.rlRemovalDelay + " blocks / ~7d): Rate-limit removal cannot take effect until " + formatHeight(s.pendingChange.effectiveAt) + ". Rolling 20 MSC cap remains enforced throughout.",
      payloadHex,
      "DELAYED_RL_REMOVE"
    );
    s.log.push(eDel);
    return { state: s, ok: true, delayed: true, code: "DELAYED_RL_REMOVE", reason: eDel.reason, entry: eDel, anim: { kind: "delayed" } };
  }

  function guardianEmergencySweep(inputState) {
    var s = cloneState(inputState);
    var payloadHex = encodeSavingsCompromisedSweep(SIM_HOT_VAULT_ADDR_BYTES);

    if (s.retired && s.spendable === 0 && s.reserve === 0) {
      var eAlready = makeEntry(
        s,
        "Guardian",
        "REJECTED",
        "Type 11.2 · COMPROMISED_SWEEP",
        "REJECTED (PKT_ERROR_SAVINGS -25): Hot Key S is already retired with 0.00 MSC sweepable balance.",
        payloadHex,
        "PKT_ERROR_SAVINGS"
      );
      s.log.push(eAlready);
      return { state: s, ok: false, code: "PKT_ERROR_SAVINGS", reason: eAlready.reason, entry: eAlready, anim: { kind: "reject" } };
    }

    var cancelledSends = s.pendingSends.length;
    var recoveredReserve = s.reserve;
    var cancelledChange = s.pendingChange !== null;
    var rlSpentBefore = getRateLimitSpent(s);
    var bypassedRl = s.rlActive && (rlSpentBefore + s.spendable + s.reserve > s.rlCap);

    var totalSwept = s.spendable + s.reserve;
    s.pendingSends = [];
    s.pendingChange = null;
    s.spendable = 0;
    s.reserve = 0;
    s.recovery += totalSwept;
    s.retired = true;

    var parts = [
      "EMERGENCY SWEEP EXECUTED: Moved " + formatMsc(totalSwept, 2) + " MSC atomically to Cold Recovery R_rec"
    ];
    if (cancelledSends > 0) {
      parts.push("cancelled " + cancelledSends + " pending send(s) (" + formatMsc(recoveredReserve, 2) + " MSC from SAVINGS_RESERVE)");
    }
    if (cancelledChange) {
      parts.push("cancelled pending loosening/removal");
    }
    if (bypassedRl) {
      parts.push("bypassed exhausted rate limit (OPEN-4)");
    }
    parts.push("Hot Key S permanently marked RETIRED / COMPROMISED.");

    var eSweep = makeEntry(
      s,
      "Guardian",
      "SWEPT",
      "Type 11.2 · COMPROMISED_SWEEP",
      parts.join(" · "),
      payloadHex,
      "SWEEP_OK"
    );
    s.log.push(eSweep);
    return {
      state: s,
      ok: true,
      code: "SWEEP_OK",
      swept: totalSwept,
      bypassedRl: bypassedRl,
      reason: eSweep.reason,
      entry: eSweep,
      anim: { kind: "sweep", amount: totalSwept }
    };
  }

  /* ------------------------------------------------------------------ */
  /* Export API for Node unit tests & browser UI                        */
  /* ------------------------------------------------------------------ */

  var api = {
    WILLETS_PER_MSC: WILLETS_PER_MSC,
    START_HEIGHT: START_HEIGHT,
    PROPERTY_MSC: PROPERTY_MSC,
    DEFAULT_VAULT_TOTAL: DEFAULT_VAULT_TOTAL,
    DEFAULT_SAVINGS_WINDOW: DEFAULT_SAVINGS_WINDOW,
    DEFAULT_RL_CAP: DEFAULT_RL_CAP,
    DEFAULT_RL_WINDOW: DEFAULT_RL_WINDOW,
    DEFAULT_RL_REMOVAL_DELAY: DEFAULT_RL_REMOVAL_DELAY,
    SIM_HOT_VAULT_ADDR_BYTES: SIM_HOT_VAULT_ADDR_BYTES,
    // Wire encoders
    txidToInternalHex: txidToInternalHex,
    encodeClassC: encodeClassC,
    encodeSimpleSend: encodeSimpleSend,
    encodeSimpleSendReversible: encodeSimpleSendReversible,
    encodeSendAll: encodeSendAll,
    encodeSavingsMark: encodeSavingsMark,
    encodeSavingsClawback: encodeSavingsClawback,
    encodeSavingsCompromisedSweep: encodeSavingsCompromisedSweep,
    encodeSavingsEarlyFinalize: encodeSavingsEarlyFinalize,
    encodeRateLimitMark: encodeRateLimitMark,
    encodeRateLimitRemove: encodeRateLimitRemove,
    encodeMetaDexTrade: encodeMetaDexTrade,
    // Format helpers
    formatMsc: formatMsc,
    formatCompactMsc: formatCompactMsc,
    formatHeight: formatHeight,
    // State machine
    createInitialState: createInitialState,
    getRateLimitSpent: getRateLimitSpent,
    getRateLimitRemaining: getRateLimitRemaining,
    advanceBlocks: advanceBlocks,
    attemptSimpleSend: attemptSimpleSend,
    attemptSendAll: attemptSendAll,
    attemptMetaDexTrade: attemptMetaDexTrade,
    guardianClawback: guardianClawback,
    requestLoosen: requestLoosen,
    cancelPendingChange: cancelPendingChange,
    requestRemoveRateLimit: requestRemoveRateLimit,
    guardianEmergencySweep: guardianEmergencySweep
  };

  root.MastercoinVaultSim = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }

  /* ------------------------------------------------------------------ */
  /* Browser UI + HiDPI Canvas Renderer (skipped in Node tests)         */
  /* ------------------------------------------------------------------ */

  if (typeof document === "undefined" || typeof window === "undefined") {
    return;
  }

  var state = createInitialState();
  var activeScenario = 0;
  var scenarioTimer = null;
  var reduceMotionQuery = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
  var rafId = null;
  var pulses = [];
  var ripples = [];
  var canvasWidth = 0;
  var canvasHeight = 0;
  var layoutCache = null;

  function prefersReducedMotion() {
    return Boolean(reduceMotionQuery && reduceMotionQuery.matches);
  }

  function byId(id) {
    return document.getElementById(id);
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function clearChildren(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function clearScenarioTimer() {
    if (scenarioTimer !== null) {
      window.clearTimeout(scenarioTimer);
      scenarioTimer = null;
    }
  }

  /* -------------------- Canvas Geometry & Rendering ------------------- */

  function computeLayout(w, h) {
    var stacked = w < 640;
    if (stacked) {
      var pad = 16;
      var cardW = w - pad * 2;
      return {
        stacked: true,
        w: w,
        h: h,
        vault: { x: pad, y: 42, w: cardW, h: 158 },
        lane: { x: pad, y: 214, w: cardW, h: 76 },
        attacker: { x: pad, y: 306, w: (cardW - 10) / 2, h: 80 },
        recipient: { x: pad + (cardW - 10) / 2 + 10, y: 306, w: (cardW - 10) / 2, h: 80 },
        guardian: { x: pad, y: 400, w: (cardW - 10) / 2, h: 98 },
        recovery: { x: pad + (cardW - 10) / 2 + 10, y: 400, w: (cardW - 10) / 2, h: 98 }
      };
    }
    var margin = Math.max(20, Math.round(w * 0.032));
    var innerW = w - margin * 2;
    var leftW = Math.round(innerW * 0.34);
    var rightW = Math.round(innerW * 0.25);
    var laneW = innerW - leftW - rightW - 36;
    var rightX = w - margin - rightW;
    var laneX = margin + leftW + 18;
    return {
      stacked: false,
      w: w,
      h: h,
      vault: { x: margin, y: 54, w: leftW, h: 182 },
      attacker: { x: margin, y: 266, w: leftW, h: 98 },
      lane: { x: laneX, y: 54, w: laneW, h: 182 },
      guardian: { x: laneX, y: 266, w: laneW, h: 98 },
      recipient: { x: rightX, y: 54, w: rightW, h: 182 },
      recovery: { x: rightX, y: 266, w: rightW, h: 98 }
    };
  }

  function centerOf(box) {
    return { x: box.x + box.w / 2, y: box.y + box.h / 2 };
  }

  function roundRect(ctx, x, y, w, h, r) {
    var rad = Math.min(r, w / 2, h / 2);
    ctx.beginPath();
    ctx.moveTo(x + rad, y);
    ctx.arcTo(x + w, y, x + w, y + h, rad);
    ctx.arcTo(x + w, y + h, x, y + h, rad);
    ctx.arcTo(x, y + h, x, y, rad);
    ctx.arcTo(x, y, x + w, y, rad);
    ctx.closePath();
  }

  function drawWireLine(ctx, a, b, color, dashed) {
    ctx.save();
    ctx.beginPath();
    if (dashed) ctx.setLineDash([5, 5]);
    ctx.moveTo(a.x, a.y);
    ctx.lineTo(b.x, b.y);
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.6;
    ctx.stroke();
    ctx.restore();
  }

  function drawCard(ctx, box, accent, borderAlpha) {
    roundRect(ctx, box.x, box.y, box.w, box.h, 12);
    ctx.fillStyle = "rgba(12, 24, 38, 0.94)";
    ctx.fill();
    ctx.lineWidth = 1.2;
    ctx.strokeStyle = accent || ("rgba(56, 189, 248, " + (borderAlpha || 0.28) + ")");
    ctx.stroke();
  }

  function drawNodeHeader(ctx, box, label, badge, badgeColor) {
    ctx.save();
    ctx.font = "600 10px \"JetBrains Mono\", ui-monospace, monospace";
    ctx.fillStyle = "rgba(148, 179, 204, 0.88)";
    ctx.textBaseline = "top";
    ctx.fillText(label, box.x + 12, box.y + 10);
    if (badge) {
      var tw = ctx.measureText(badge).width;
      var bx = box.x + box.w - tw - 22;
      var by = box.y + 8;
      if (bx > box.x + 92) {
        roundRect(ctx, bx, by, tw + 12, 16, 8);
        ctx.fillStyle = "rgba(7, 17, 29, 0.9)";
        ctx.fill();
        ctx.strokeStyle = badgeColor;
        ctx.lineWidth = 1;
        ctx.stroke();
        ctx.fillStyle = badgeColor;
        ctx.font = "700 9px \"JetBrains Mono\", ui-monospace, monospace";
        ctx.fillText(badge, bx + 6, by + 3.5);
      }
    }
    ctx.restore();
  }

  function drawCanvasScene() {
    var canvas = byId("vault-canvas");
    if (!canvas) return;
    var ctx = canvas.getContext("2d");
    if (!ctx) return;

    var rect = canvas.getBoundingClientRect();
    var w = Math.max(280, Math.round(rect.width));
    var h = Math.max(360, Math.round(rect.height));
    var dpr = Math.min(window.devicePixelRatio || 1, 2);

    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    canvasWidth = w;
    canvasHeight = h;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    var L = computeLayout(w, h);
    layoutCache = L;

    // Background deep sapphire stage
    ctx.fillStyle = "#061019";
    ctx.fillRect(0, 0, w, h);

    var glow = ctx.createRadialGradient(w * 0.25, h * 0.28, 12, w * 0.25, h * 0.28, w * 0.65);
    glow.addColorStop(0, state.retired ? "rgba(244, 63, 94, 0.14)" : "rgba(10, 120, 196, 0.2)");
    glow.addColorStop(1, "rgba(6, 16, 25, 0)");
    ctx.fillStyle = glow;
    ctx.fillRect(0, 0, w, h);

    // Subtle dot grid
    ctx.fillStyle = "rgba(86, 195, 246, 0.08)";
    for (var gx = 20; gx < w; gx += 28) {
      for (var gy = 20; gy < h; gy += 28) {
        ctx.fillRect(gx, gy, 1.5, 1.5);
      }
    }

    // Top telemetry strip
    ctx.save();
    ctx.font = "600 10px \"JetBrains Mono\", ui-monospace, monospace";
    ctx.textBaseline = "middle";
    ctx.fillStyle = "rgba(132, 160, 179, 0.9)";
    var topY = 20;
    var hudLeft = "BLOCK " + formatHeight(state.height) + "  ·  #1 MSC";
    ctx.fillText(hudLeft, L.stacked ? 16 : L.vault.x, topY);
    var hudRight = state.retired
      ? "STATE: RETIRED"
      : ("W_sav=" + state.savingsWindow + " · RL=" + formatCompactMsc(state.rlCap) + " / " + state.rlWindow);
    var rtw = ctx.measureText(hudRight).width;
    ctx.fillStyle = state.retired ? "#fb7185" : "#56c3f6";
    if (!L.stacked || rtw + ctx.measureText(hudLeft).width + 44 < w) {
      ctx.fillText(hudRight, w - (L.stacked ? 16 : L.vault.x) - rtw, topY);
    }
    ctx.restore();

    // Conduits
    var cV = centerOf(L.vault);
    var cLane = centerOf(L.lane);
    var cRec = centerOf(L.recipient);
    var cAtk = centerOf(L.attacker);
    var cG = centerOf(L.guardian);
    var cR = centerOf(L.recovery);

    drawWireLine(ctx, cV, cLane, state.pendingSends.length > 0 ? "rgba(245, 158, 11, 0.72)" : "rgba(56, 189, 248, 0.28)", true);
    drawWireLine(ctx, cLane, cRec, state.pendingSends.length > 0 ? "rgba(245, 158, 11, 0.52)" : "rgba(52, 211, 153, 0.25)", true);
    drawWireLine(ctx, cAtk, cV, "rgba(244, 63, 94, 0.35)", true);
    drawWireLine(ctx, cG, cV, "rgba(56, 189, 248, 0.42)", false);
    drawWireLine(ctx, cG, cLane, "rgba(52, 211, 153, 0.32)", true);
    drawWireLine(ctx, cG, cR, state.recovery > 0 ? "rgba(56, 189, 248, 0.72)" : "rgba(56, 189, 248, 0.26)", false);

    // 1. Hot Key S Vault Node
    var vaultBorder = state.retired
      ? "rgba(244, 63, 94, 0.85)"
      : (state.pendingChange ? "rgba(245, 158, 11, 0.78)" : "rgba(56, 189, 248, 0.55)");
    drawCard(ctx, L.vault, vaultBorder);
    drawNodeHeader(
      ctx,
      L.vault,
      "HOT KEY S · VAULT",
      state.retired ? "RETIRED" : (state.savingsActive ? "GUARDED" : "OPEN"),
      state.retired ? "#fb7185" : (state.savingsActive ? "#38bdf8" : "#fbbf24")
    );

    // Stacked Balance vs SAVINGS_RESERVE bar
    var vbX = L.vault.x + 12;
    var vbY = L.vault.y + 38;
    var gaugeSize = L.stacked ? 66 : 74;
    var barAreaW = L.vault.w - 24 - gaugeSize - 14;
    var spendFrac = state.spendable / DEFAULT_VAULT_TOTAL;
    var resFrac = state.reserve / DEFAULT_VAULT_TOTAL;

    ctx.font = "700 18px \"JetBrains Mono\", ui-monospace, monospace";
    ctx.fillStyle = "#eef4f9";
    ctx.textBaseline = "top";
    ctx.fillText(formatCompactMsc(state.spendable) + " MSC", vbX, vbY);
    ctx.font = "500 10px \"JetBrains Mono\", ui-monospace, monospace";
    ctx.fillStyle = "#84a0b3";
    ctx.fillText("BALANCE (spendable) · RESERVE " + formatCompactMsc(state.reserve), vbX, vbY + 24);

    // Bar track
    var barH = 14;
    var barY = vbY + 46;
    roundRect(ctx, vbX, barY, Math.max(40, barAreaW), barH, 7);
    ctx.fillStyle = "rgba(30, 48, 66, 0.9)";
    ctx.fill();
    if (spendFrac > 0) {
      roundRect(ctx, vbX, barY, Math.max(6, barAreaW * spendFrac), barH, 7);
      ctx.fillStyle = "#38bdf8";
      ctx.fill();
    }
    if (resFrac > 0) {
      var rx = vbX + barAreaW * spendFrac;
      var rw = Math.max(6, barAreaW * resFrac);
      roundRect(ctx, Math.min(rx, vbX + barAreaW - rw), barY, rw, barH, 7);
      ctx.fillStyle = "#f59e0b";
      ctx.fill();
    }

    // Mini legend under bar
    ctx.font = "500 9.5px \"JetBrains Mono\", ui-monospace, monospace";
    ctx.fillStyle = "#38bdf8";
    ctx.fillText("■ BAL " + formatCompactMsc(state.spendable), vbX, barY + 22);
    ctx.fillStyle = "#fbbf24";
    ctx.fillText("■ RES " + formatCompactMsc(state.reserve), vbX + Math.min(82, barAreaW * 0.52), barY + 22);

    // Pending change strip inside vault
    if (state.pendingChange) {
      var pcY = barY + 44;
      roundRect(ctx, vbX, pcY, L.vault.w - 24, 24, 6);
      ctx.fillStyle = "rgba(245, 158, 11, 0.16)";
      ctx.fill();
      ctx.strokeStyle = "rgba(251, 191, 36, 0.55)";
      ctx.lineWidth = 1;
      ctx.stroke();
      ctx.fillStyle = "#fbbf24";
      ctx.font = "600 9.5px \"JetBrains Mono\", ui-monospace, monospace";
      var pcLeft = Math.max(0, state.pendingChange.effectiveAt - state.height);
      var pcMsg = state.pendingChange.type === "loosen"
        ? ("LOOSEN→" + state.pendingChange.targetWindow + " blk in " + pcLeft + " blk (" + formatHeight(state.pendingChange.effectiveAt) + ")")
        : ("RL REMOVE in " + pcLeft + " blk (" + formatHeight(state.pendingChange.effectiveAt) + ")");
      ctx.fillText(pcMsg, vbX + 8, pcY + 7);
    } else if (!state.retired) {
      ctx.font = "500 9.5px \"JetBrains Mono\", ui-monospace, monospace";
      ctx.fillStyle = "rgba(132, 160, 179, 0.78)";
      ctx.fillText("Type 4 / Type 25 outbound blocked while guarded", vbX, barY + 48);
    }

    // Rolling Rate-Limit Circular Arc Gauge
    var gCx = L.vault.x + L.vault.w - 14 - gaugeSize / 2;
    var gCy = L.vault.y + 42 + gaugeSize / 2;
    var gR = gaugeSize / 2 - 5;
    var rlSpent = getRateLimitSpent(state);
    var rlFrac = state.rlActive ? Math.min(1, rlSpent / state.rlCap) : 0;
    var rlColor = !state.rlActive
      ? "rgba(132, 160, 179, 0.45)"
      : (rlFrac >= 1 ? "#f43f5e" : (rlFrac >= 0.7 ? "#f59e0b" : "#38bdf8"));

    ctx.beginPath();
    ctx.arc(gCx, gCy, gR, 0, Math.PI * 2);
    ctx.strokeStyle = "rgba(30, 48, 66, 0.95)";
    ctx.lineWidth = 6;
    ctx.stroke();

    if (rlFrac > 0) {
      ctx.beginPath();
      ctx.arc(gCx, gCy, gR, -Math.PI / 2, -Math.PI / 2 + Math.PI * 2 * rlFrac);
      ctx.strokeStyle = rlColor;
      ctx.lineWidth = 6;
      ctx.lineCap = "round";
      ctx.stroke();
    }
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.font = "700 11px \"JetBrains Mono\", ui-monospace, monospace";
    ctx.fillStyle = rlColor;
    ctx.fillText(state.rlActive ? Math.round(rlFrac * 100) + "%" : "OFF", gCx, gCy - 5);
    ctx.font = "500 8.5px \"JetBrains Mono\", ui-monospace, monospace";
    ctx.fillStyle = "#84a0b3";
    ctx.fillText("RL CAP", gCx, gCy + 8);
    ctx.textAlign = "left";
    ctx.textBaseline = "top";

    // Retired / Compromised crimson stamp seal
    if (state.retired) {
      ctx.save();
      ctx.translate(cV.x, cV.y + 4);
      ctx.rotate(-0.14);
      roundRect(ctx, -108, -22, 216, 44, 6);
      ctx.fillStyle = "rgba(127, 15, 36, 0.88)";
      ctx.fill();
      ctx.strokeStyle = "#fb7185";
      ctx.lineWidth = 2.4;
      ctx.stroke();
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.font = "700 13px \"JetBrains Mono\", ui-monospace, monospace";
      ctx.fillStyle = "#ffe4e6";
      ctx.fillText("RETIRED / COMPROMISED", 0, -2);
      ctx.font = "600 8.5px \"JetBrains Mono\", ui-monospace, monospace";
      ctx.fillStyle = "#fda4af";
      ctx.fillText("OUTBOUND LOCKED PERMANENTLY", 0, 11);
      ctx.restore();
    }

    // 2. Pending Time-Lock Lane
    drawCard(ctx, L.lane, state.pendingSends.length > 0 ? "rgba(245, 158, 11, 0.58)" : "rgba(56, 189, 248, 0.25)");
    drawNodeHeader(ctx, L.lane, "TIME-LOCK LANE", state.pendingSends.length > 0 ? (state.pendingSends.length + " IN FLIGHT") : "CLEAR", state.pendingSends.length > 0 ? "#fbbf24" : "#34d399");

    if (state.pendingSends.length === 0) {
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.font = "500 10.5px \"JetBrains Mono\", ui-monospace, monospace";
      ctx.fillStyle = "rgba(132, 160, 179, 0.72)";
      ctx.fillText("No pending reversible sends", cLane.x, cLane.y + 8);
      ctx.textAlign = "left";
      ctx.textBaseline = "top";
    } else {
      var maxShow = L.stacked ? 1 : 3;
      var startY = L.lane.y + (L.stacked ? 30 : 38);
      var slotH = L.stacked ? 34 : 38;
      for (var k = 0; k < Math.min(state.pendingSends.length, maxShow); k++) {
        var ps = state.pendingSends[k];
        var left = Math.max(0, ps.finalizesAt - state.height);
        var span = Math.max(1, ps.finalizesAt - ps.createdAt);
        var prog = 1 - left / span;
        var sy = startY + k * (slotH + 8);
        roundRect(ctx, L.lane.x + 10, sy, L.lane.w - 20, slotH, 8);
        ctx.fillStyle = "rgba(245, 158, 11, 0.13)";
        ctx.fill();
        ctx.strokeStyle = "rgba(251, 191, 36, 0.45)";
        ctx.lineWidth = 1;
        ctx.stroke();

        // Countdown arc
        var arcX = L.lane.x + 28;
        var arcY = sy + slotH / 2;
        ctx.beginPath();
        ctx.arc(arcX, arcY, 10, 0, Math.PI * 2);
        ctx.strokeStyle = "rgba(245, 158, 11, 0.25)";
        ctx.lineWidth = 3;
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(arcX, arcY, 10, -Math.PI / 2, -Math.PI / 2 + Math.PI * 2 * Math.max(0.03, prog));
        ctx.strokeStyle = "#fbbf24";
        ctx.lineWidth = 3;
        ctx.stroke();

        ctx.font = "700 10.5px \"JetBrains Mono\", ui-monospace, monospace";
        ctx.fillStyle = "#fef3c7";
        ctx.fillText(formatCompactMsc(ps.amount) + " MSC", L.lane.x + 46, sy + 7);
        ctx.font = "500 9.5px \"JetBrains Mono\", ui-monospace, monospace";
        ctx.fillStyle = "#fbbf24";
        ctx.fillText(left + " blk left · " + ps.txid.slice(0, 6) + "…", L.lane.x + 46, sy + 20);
      }
      if (state.pendingSends.length > maxShow) {
        ctx.font = "600 9.5px \"JetBrains Mono\", ui-monospace, monospace";
        ctx.fillStyle = "#fbbf24";
        ctx.fillText("+" + (state.pendingSends.length - maxShow) + " more pending", L.lane.x + 14, L.lane.y + L.lane.h - 18);
      }
    }

    // 3. Recipient R Node
    drawCard(ctx, L.recipient, state.recipient > 0 ? "rgba(52, 211, 153, 0.65)" : "rgba(56, 189, 248, 0.25)");
    drawNodeHeader(ctx, L.recipient, "RECIPIENT R", state.reserve > 0 ? "PENDING" : "FINAL", state.reserve > 0 ? "#fbbf24" : "#34d399");
    ctx.font = "700 " + (L.stacked ? "14" : "18") + "px \"JetBrains Mono\", ui-monospace, monospace";
    ctx.fillStyle = state.recipient > 0 ? "#34d399" : "#eaf2f8";
    ctx.fillText(formatCompactMsc(state.recipient) + " MSC", L.recipient.x + 12, L.recipient.y + (L.stacked ? 30 : 48));
    ctx.font = "500 9.5px \"JetBrains Mono\", ui-monospace, monospace";
    ctx.fillStyle = "#84a0b3";
    ctx.fillText("Spendable balance", L.recipient.x + 12, L.recipient.y + (L.stacked ? 49 : 72));
    if (state.reserve > 0 && !L.stacked) {
      var earliest = state.pendingSends.reduce(function (m, p) { return Math.min(m, p.finalizesAt); }, state.pendingSends[0].finalizesAt);
      roundRect(ctx, L.recipient.x + 12, L.recipient.y + 104, L.recipient.w - 24, 54, 8);
      ctx.fillStyle = "rgba(245, 158, 11, 0.12)";
      ctx.fill();
      ctx.strokeStyle = "rgba(251, 191, 36, 0.4)";
      ctx.lineWidth = 1;
      ctx.stroke();
      ctx.font = "700 10px \"JetBrains Mono\", ui-monospace, monospace";
      ctx.fillStyle = "#fbbf24";
      ctx.fillText(formatCompactMsc(state.reserve) + " MSC incoming", L.recipient.x + 20, L.recipient.y + 114);
      ctx.font = "500 9px \"JetBrains Mono\", ui-monospace, monospace";
      ctx.fillStyle = "#fde68a";
      ctx.fillText("Reversible until " + formatHeight(earliest), L.recipient.x + 20, L.recipient.y + 131);
    }

    // 4. Attacker A Node
    drawCard(ctx, L.attacker, "rgba(244, 63, 94, 0.5)");
    drawNodeHeader(ctx, L.attacker, "ATTACKER A", "KEY S", "#fb7185");
    ctx.font = "600 11px \"JetBrains Mono\", ui-monospace, monospace";
    ctx.fillStyle = "#fda4af";
    ctx.fillText(state.retired ? "Locked out of S" : "Holds hot key S", L.attacker.x + 12, L.attacker.y + 34);
    if (!L.stacked) {
      ctx.font = "500 9.5px \"JetBrains Mono\", ui-monospace, monospace";
      ctx.fillStyle = "#84a0b3";
      ctx.fillText("Tries Type 0 / 4 / 10.2 / 14 / 25", L.attacker.x + 12, L.attacker.y + 56);
    }

    // 5. Cold Guardian G Node
    drawCard(ctx, L.guardian, "rgba(56, 189, 248, 0.55)");
    drawNodeHeader(ctx, L.guardian, "GUARDIAN G", "COLD", "#38bdf8");
    ctx.font = "600 11px \"JetBrains Mono\", ui-monospace, monospace";
    ctx.fillStyle = "#bae6fd";
    ctx.fillText("COLD_GUARDIAN", L.guardian.x + 12, L.guardian.y + 34);
    ctx.font = "500 9.5px \"JetBrains Mono\", ui-monospace, monospace";
    ctx.fillStyle = "#84a0b3";
    ctx.fillText(L.stacked ? "11.1 Clawback" : "Type 11.1 Clawback", L.guardian.x + 12, L.guardian.y + 55);
    ctx.fillText(L.stacked ? "11.2 Sweep (no RL)" : "Type 11.2 Sweep (bypasses RL)", L.guardian.x + 12, L.guardian.y + 70);

    // 6. Cold Recovery Vault R_rec Node
    drawCard(ctx, L.recovery, state.recovery > 0 ? "rgba(52, 211, 153, 0.72)" : "rgba(56, 189, 248, 0.3)");
    drawNodeHeader(ctx, L.recovery, "RECOVERY R_rec", state.recovery > 0 ? "SAFE" : "IDLE", state.recovery > 0 ? "#34d399" : "#84a0b3");
    ctx.font = "700 " + (L.stacked ? "14" : "18") + "px \"JetBrains Mono\", ui-monospace, monospace";
    ctx.fillStyle = state.recovery > 0 ? "#34d399" : "#eaf2f8";
    ctx.fillText(formatCompactMsc(state.recovery) + " MSC", L.recovery.x + 12, L.recovery.y + 34);
    ctx.font = "500 9.5px \"JetBrains Mono\", ui-monospace, monospace";
    ctx.fillStyle = "#84a0b3";
    ctx.fillText("Cold sweep destination", L.recovery.x + 12, L.recovery.y + 62);

    // Active pulse packets & shield ripples
    var now = performance.now();
    pulses = pulses.filter(function (p) { return now - p.t0 < p.dur; });
    for (var pi = 0; pi < pulses.length; pi++) {
      var p = pulses[pi];
      var t = Math.min(1, (now - p.t0) / p.dur);
      var ease = 1 - Math.pow(1 - t, 3);
      var px = p.from.x + (p.to.x - p.from.x) * ease;
      var py = p.from.y + (p.to.y - p.from.y) * ease;
      ctx.beginPath();
      ctx.arc(px, py, 6, 0, Math.PI * 2);
      ctx.fillStyle = p.color;
      ctx.fill();
      ctx.beginPath();
      ctx.arc(px, py, 13, 0, Math.PI * 2);
      ctx.strokeStyle = p.color;
      ctx.globalAlpha = (1 - t) * 0.65;
      ctx.lineWidth = 2;
      ctx.stroke();
      ctx.globalAlpha = 1;
    }

    ripples = ripples.filter(function (r) { return now - r.t0 < r.dur; });
    for (var ri = 0; ri < ripples.length; ri++) {
      var rp = ripples[ri];
      var rt = Math.min(1, (now - rp.t0) / rp.dur);
      ctx.save();
      ctx.beginPath();
      ctx.arc(rp.center.x, rp.center.y, 16 + rt * 52, 0, Math.PI * 2);
      ctx.strokeStyle = rp.color;
      ctx.globalAlpha = (1 - rt) * 0.85;
      ctx.lineWidth = 2.5;
      ctx.stroke();
      ctx.restore();
    }

    if (!prefersReducedMotion() && (pulses.length > 0 || ripples.length > 0)) {
      rafId = window.requestAnimationFrame(drawCanvasScene);
    } else {
      rafId = null;
    }
  }

  function triggerAnim(anim) {
    if (!anim || prefersReducedMotion()) {
      drawCanvasScene();
      return;
    }
    var L = layoutCache || computeLayout(canvasWidth || 800, canvasHeight || 400);
    var now = performance.now();
    if (anim.kind === "reject") {
      pulses.push({ from: centerOf(L.attacker), to: centerOf(L.vault), color: "#f43f5e", t0: now, dur: 460 });
      ripples.push({ center: centerOf(L.vault), color: "#f43f5e", t0: now + 180, dur: 520 });
    } else if (anim.kind === "to-reserve") {
      pulses.push({ from: centerOf(L.vault), to: centerOf(L.lane), color: "#f59e0b", t0: now, dur: 540 });
    } else if (anim.kind === "finalize") {
      pulses.push({ from: centerOf(L.lane), to: centerOf(L.recipient), color: "#34d399", t0: now, dur: 580 });
    } else if (anim.kind === "clawback") {
      pulses.push({ from: centerOf(L.guardian), to: centerOf(L.lane), color: "#38bdf8", t0: now, dur: 380 });
      pulses.push({ from: centerOf(L.lane), to: centerOf(L.vault), color: "#34d399", t0: now + 160, dur: 520 });
    } else if (anim.kind === "delayed") {
      pulses.push({ from: centerOf(L.attacker), to: centerOf(L.vault), color: "#f59e0b", t0: now, dur: 480 });
      ripples.push({ center: centerOf(L.vault), color: "#f59e0b", t0: now + 160, dur: 520 });
    } else if (anim.kind === "cancel") {
      pulses.push({ from: centerOf(L.guardian), to: centerOf(L.vault), color: "#38bdf8", t0: now, dur: 480 });
      ripples.push({ center: centerOf(L.vault), color: "#38bdf8", t0: now + 180, dur: 500 });
    } else if (anim.kind === "sweep") {
      pulses.push({ from: centerOf(L.guardian), to: centerOf(L.vault), color: "#38bdf8", t0: now, dur: 380 });
      pulses.push({ from: centerOf(L.vault), to: centerOf(L.recovery), color: "#34d399", t0: now + 180, dur: 640 });
      pulses.push({ from: centerOf(L.lane), to: centerOf(L.recovery), color: "#38bdf8", t0: now + 180, dur: 640 });
      ripples.push({ center: centerOf(L.vault), color: "#f43f5e", t0: now + 180, dur: 640 });
    }
    if (rafId === null) {
      rafId = window.requestAnimationFrame(drawCanvasScene);
    }
  }

  /* -------------------- DOM Rendering (Zero innerHTML) ---------------- */

  function setBanner(entry) {
    var banner = byId("vs-banner");
    var pill = byId("vs-banner-pill");
    var text = byId("vs-banner-text");
    if (!banner || !pill || !text) return;

    banner.classList.remove("tone-rejected", "tone-delayed", "tone-ok", "tone-cyan");
    if (!entry) {
      pill.textContent = "READY";
      text.textContent = "Vault armed: W_sav = 144 blocks with COLD_GUARDIAN, rolling cap 20 MSC / 144 blocks. Pick a scenario or freeplay action.";
      return;
    }

    if (entry.status === "REJECTED") {
      banner.classList.add("tone-rejected");
      pill.textContent = "REJECTED";
    } else if (entry.status === "DELAYED") {
      banner.classList.add("tone-delayed");
      pill.textContent = "DELAYED";
    } else if (entry.status === "SWEPT") {
      banner.classList.add("tone-cyan");
      pill.textContent = "SWEPT & RETIRED";
    } else if (entry.status === "RESCUED" || entry.status === "ACCEPTED") {
      banner.classList.add("tone-ok");
      pill.textContent = entry.status;
    } else {
      pill.textContent = entry.status;
    }
    text.textContent = entry.reason;
  }

  function renderUI(lastEntry) {
    var rlSpent = getRateLimitSpent(state);
    var totalSupply = state.spendable + state.reserve + state.recipient + state.recovery;

    byId("stat-height").textContent = formatHeight(state.height);
    byId("stat-vault-flag").textContent = state.retired ? "RETIRED / COMPROMISED" : (state.savingsActive ? "Savings W=" + state.savingsWindow + " blk" : "Savings OFF");
    byId("stat-spendable").textContent = formatMsc(state.spendable, 2) + " MSC";
    byId("stat-reserve").textContent = formatMsc(state.reserve, 2) + " MSC";
    byId("stat-pending-count").textContent = state.pendingSends.length + (state.pendingSends.length === 1 ? " pending send" : " pending sends");
    byId("stat-recipient").textContent = formatMsc(state.recipient, 2) + " MSC";
    if (state.pendingSends.length > 0) {
      var minExp = state.pendingSends.reduce(function (m, p) { return Math.min(m, p.finalizesAt); }, state.pendingSends[0].finalizesAt);
      byId("stat-recipient-pending").textContent = formatMsc(state.reserve, 2) + " reversible until " + formatHeight(minExp);
    } else {
      byId("stat-recipient-pending").textContent = "No incoming pending";
    }
    byId("stat-recovery").textContent = formatMsc(state.recovery, 2) + " MSC";
    byId("stat-rl-used").textContent = state.rlActive
      ? (formatCompactMsc(rlSpent) + " / " + formatCompactMsc(state.rlCap) + " MSC")
      : "REMOVED";
    byId("stat-rl-window").textContent = state.rlActive
      ? (rlSpent >= state.rlCap ? "Cap 100% exhausted" : "Window W = " + state.rlWindow + " blk")
      : "No rolling cap";

    var rlCard = byId("metric-rl-card");
    if (rlCard) {
      rlCard.classList.toggle("vs-metric-danger", state.rlActive && rlSpent >= state.rlCap);
    }

    byId("vs-stage-summary").textContent =
      "Property #1 MSC · Total conserved supply: " + formatMsc(totalSupply, 8) + " MSC · RL remaining: " +
      (state.rlActive ? formatMsc(getRateLimitRemaining(state), 2) + " MSC" : "unlimited");

    // Highlight active scenario button
    for (var sIdx = 1; sIdx <= 4; sIdx++) {
      var sb = byId("scenario-" + sIdx);
      if (sb) sb.classList.toggle("is-active", activeScenario === sIdx);
    }

    // Pending sends strip
    var pList = byId("vs-pending-list");
    clearChildren(pList);
    if (state.pendingSends.length === 0) {
      pList.appendChild(el("span", "", "None in flight. Outbound Type 0 sends wait W_sav blocks before Recipient R can spend."));
    } else {
      state.pendingSends.forEach(function (ps) {
        var row = el("div", "vs-pending-item");
        var left = Math.max(0, ps.finalizesAt - state.height);
        row.appendChild(el("span", "", formatMsc(ps.amount, 2) + " MSC · Reversible until block " + formatHeight(ps.finalizesAt) + " (" + left + " left)"));
        var cb = el("button", "btn vs-btn vs-btn-ok", "Clawback");
        cb.type = "button";
        cb.addEventListener("click", function () {
          clearScenarioTimer();
          activeScenario = 0;
          var res = guardianClawback(state, ps.id);
          state = res.state;
          renderUI(res.entry);
          triggerAnim(res.anim);
        });
        row.appendChild(cb);
        pList.appendChild(row);
      });
    }

    // Pending change strip
    var pChange = byId("vs-pending-change");
    if (state.pendingChange) {
      var blocksLeft = Math.max(0, state.pendingChange.effectiveAt - state.height);
      pChange.classList.add("is-delayed");
      pChange.textContent = state.pendingChange.type === "loosen"
        ? ("Pending Type 10.2 Loosen → W_sav = " + state.pendingChange.targetWindow + " blocks at " + formatHeight(state.pendingChange.effectiveAt) + " (" + blocksLeft + " blocks left). First-announcement-wins.")
        : ("Pending Type 14 RL Removal at " + formatHeight(state.pendingChange.effectiveAt) + " (" + blocksLeft + " blocks left). Rolling 20 MSC cap still enforced.");
    } else {
      pChange.classList.remove("is-delayed");
      pChange.textContent = state.retired
        ? "Hot Key S retired — all future configuration changes permanently blocked."
        : "None active.";
    }

    // Button enabled/disabled states
    byId("btn-clawback").disabled = state.pendingSends.length === 0;
    byId("btn-cancel-loosen").disabled = !state.pendingChange || state.retired;
    byId("btn-sweep").disabled = state.retired && state.spendable === 0 && state.reserve === 0;

    if (lastEntry !== undefined) {
      setBanner(lastEntry);
    }

    // Wire Tape (newest first)
    var tape = byId("vs-tape-list");
    clearChildren(tape);
    byId("vs-tape-count").textContent = state.log.length + (state.log.length === 1 ? " entry" : " entries");

    for (var i = state.log.length - 1; i >= 0; i--) {
      var item = state.log[i];
      var statusSlug = item.status.toLowerCase();
      var actorSlug = item.actor.toLowerCase();
      var li = el("li", "vs-tape-row status-" + statusSlug);

      var meta = el("div", "vs-tape-meta");
      meta.appendChild(el("span", "vs-tape-block", formatHeight(item.height)));
      meta.appendChild(el("span", "vs-chip vs-chip-" + actorSlug, item.actor));
      meta.appendChild(el("span", "vs-chip vs-chip-" + statusSlug, item.status));
      meta.appendChild(el("span", "", item.typeLabel));
      li.appendChild(meta);

      li.appendChild(el("p", "vs-tape-reason", item.reason));

      if (item.classCHex) {
        var hbox = el("div", "vs-hex-box");
        var code = el("code", "vs-hex-code", item.classCHex);
        var copyBtn = el("button", "vs-copy-btn", "Copy");
        copyBtn.type = "button";
        copyBtn.setAttribute("aria-label", "Copy Class C OP_RETURN hex for " + item.typeLabel);
        (function (hex, btn) {
          btn.addEventListener("click", function () {
            if (navigator.clipboard && navigator.clipboard.writeText) {
              navigator.clipboard.writeText(hex).then(function () {
                btn.textContent = "Copied";
                btn.classList.add("is-copied");
                window.setTimeout(function () {
                  btn.textContent = "Copy";
                  btn.classList.remove("is-copied");
                }, 1500);
              }).catch(function () {
                btn.textContent = "Select";
              });
            }
          });
        })(item.classCHex, copyBtn);
        hbox.appendChild(code);
        hbox.appendChild(copyBtn);
        li.appendChild(hbox);
      }
      tape.appendChild(li);
    }

    drawCanvasScene();
  }

  function runAction(fn, scenarioNum) {
    clearScenarioTimer();
    activeScenario = scenarioNum || 0;
    var res = fn(state);
    state = res.state;
    renderUI(res.entry);
    triggerAnim(res.anim);
  }

  /* -------------------- 4 One-Click Scenarios ------------------------- */

  function runScenario1() {
    clearScenarioTimer();
    activeScenario = 1;
    state = createInitialState();
    var r1 = attemptSimpleSend(state, 100 * WILLETS_PER_MSC, { actor: "Attacker" });
    state = r1.state;
    var r2 = attemptSendAll(state);
    state = r2.state;
    renderUI(r2.entry);
    triggerAnim({ kind: "reject" });
  }

  function runScenario2() {
    clearScenarioTimer();
    activeScenario = 2;
    state = createInitialState();
    var r1 = attemptSimpleSend(state, 15 * WILLETS_PER_MSC, { actor: "Attacker" });
    state = r1.state;
    renderUI(r1.entry);
    triggerAnim(r1.anim);
  }

  function runScenario3() {
    clearScenarioTimer();
    activeScenario = 3;
    state = createInitialState();
    var r1 = requestLoosen(state, 6);
    state = r1.state;
    var r2 = advanceBlocks(state, 12);
    state = r2.state;
    var r3 = requestLoosen(state, 6);
    state = r3.state;
    var r4 = requestRemoveRateLimit(state);
    state = r4.state;
    renderUI(r4.entry);
    triggerAnim({ kind: "delayed" });
  }

  function runScenario4() {
    clearScenarioTimer();
    activeScenario = 4;
    state = createInitialState();
    var r1 = attemptSimpleSend(state, 20 * WILLETS_PER_MSC, { actor: "Attacker" });
    state = r1.state;
    var r2 = attemptSimpleSend(state, 1 * WILLETS_PER_MSC, { actor: "Attacker" });
    state = r2.state;
    renderUI(r2.entry);
    triggerAnim({ kind: "reject" });

    var finishSweep = function () {
      scenarioTimer = null;
      var r3 = guardianEmergencySweep(state);
      state = r3.state;
      renderUI(r3.entry);
      triggerAnim(r3.anim);
    };

    if (prefersReducedMotion()) {
      finishSweep();
    } else {
      scenarioTimer = window.setTimeout(finishSweep, 650);
    }
  }

  function bindControls() {
    byId("scenario-1").addEventListener("click", runScenario1);
    byId("scenario-2").addEventListener("click", runScenario2);
    byId("scenario-3").addEventListener("click", runScenario3);
    byId("scenario-4").addEventListener("click", runScenario4);

    byId("btn-blk-1").addEventListener("click", function () { runAction(function (s) { return advanceBlocks(s, 1); }); });
    byId("btn-blk-24").addEventListener("click", function () { runAction(function (s) { return advanceBlocks(s, 24); }); });
    byId("btn-blk-144").addEventListener("click", function () { runAction(function (s) { return advanceBlocks(s, 144); }); });

    byId("btn-send-15").addEventListener("click", function () { runAction(function (s) { return attemptSimpleSend(s, 15 * WILLETS_PER_MSC); }); });
    byId("btn-send-100").addEventListener("click", function () { runAction(function (s) { return attemptSimpleSend(s, 100 * WILLETS_PER_MSC); }); });
    byId("btn-send-all").addEventListener("click", function () { runAction(attemptSendAll); });
    byId("btn-req-loosen").addEventListener("click", function () { runAction(function (s) { return requestLoosen(s, 6); }); });
    byId("btn-req-rm-rl").addEventListener("click", function () { runAction(requestRemoveRateLimit); });

    byId("btn-clawback").addEventListener("click", function () { runAction(function (s) { return guardianClawback(s); }); });
    byId("btn-cancel-loosen").addEventListener("click", function () { runAction(cancelPendingChange); });
    byId("btn-sweep").addEventListener("click", function () { runAction(guardianEmergencySweep); });
    byId("btn-reset").addEventListener("click", function () {
      clearScenarioTimer();
      activeScenario = 0;
      pulses = [];
      ripples = [];
      state = createInitialState();
      renderUI(null);
    });

    window.addEventListener("resize", function () {
      drawCanvasScene();
    });
  }

  function init() {
    if (!byId("vault-canvas")) return;
    bindControls();
    renderUI(null);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
