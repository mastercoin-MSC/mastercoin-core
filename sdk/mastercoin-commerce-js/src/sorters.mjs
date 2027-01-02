/**
 * Federated Sorter Registry, Honesty Scorecard, and Local Web-of-Trust Re-Ranker.
 *
 * Implements the wallet-side competition layer for Mastercoin Federated Commerce:
 * - Zero platform lock-in: users subscribe to, pin, mute, or portably export up to
 *   `MAX_SUBSCRIBED_SORTERS` independent sorters/indexers (HTTPS public hosts or Tor v3 `.onion`).
 * - Pure-integer honesty scoring (`0..=100`, zero floats): rewards quorum agreement,
 *   verified coverage, and honored tombstones; penalizes censorship omissions and
 *   revoked-seller exposure; auto-quarantines provably dishonest sorters.
 * - Zero paid ad placement: local WoT overlay hard-blocks `revokedSellers` regardless
 *   of sorter popularity/quorum and ignores any untrusted `sponsored`/`promoted`/`ad_boost`
 *   /`indexer_rank` fields.
 */

import {
  MAX_U64,
  hasControlChars,
  isValidCompressedPubkeyHex,
  parseExactBigInt,
} from "./crypto.mjs";
import { validateOriginUrl } from "./origin.mjs";

export const MAX_SUBSCRIBED_SORTERS = 32;
export const AUTO_QUARANTINE_STRIKES = 3;
export const SEVERE_STRIKE_REASONS = Object.freeze([
  "invalid_signature",
  "equivocation",
  "resurrection_attempt",
  "legal_hold_suppression",
  "invalid_dcan_anchor",
]);

function lookupRecordState(recordStates, key) {
  if (!recordStates || typeof key !== "string") return null;
  if (recordStates instanceof Map) return recordStates.get(key) || null;
  if (typeof recordStates === "object" && Object.prototype.hasOwnProperty.call(recordStates, key)) {
    return recordStates[key] || null;
  }
  return null;
}

const SEVERE_STRIKE_SET = new Set(SEVERE_STRIKE_REASONS);
const SORTER_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const VALID_SORT_MODES = new Set([
  "trust_first",
  "quorum_first",
  "price_asc",
  "price_desc",
  "newest",
]);

function normalizePubkeySet(input) {
  const out = new Set();
  if (!input) return out;
  if (input instanceof Set) {
    for (const v of input) {
      if (typeof v === "string" && isValidCompressedPubkeyHex(v)) out.add(v);
    }
    return out;
  }
  if (Array.isArray(input)) {
    for (const v of input) {
      if (typeof v === "string" && isValidCompressedPubkeyHex(v)) out.add(v);
    }
    return out;
  }
  if (typeof input === "object") {
    for (const k of Object.keys(input)) {
      if (input[k] === true && isValidCompressedPubkeyHex(k)) out.add(k);
    }
  }
  return out;
}

function clampScore(n) {
  if (!Number.isFinite(n)) return 0;
  const i = Math.trunc(n);
  if (i < 0) return 0;
  if (i > 100) return 100;
  return i;
}

function computeHonestyScore({ strikeCount, severeStrikes, revokedSellerExposure, omissionCount }) {
  if (severeStrikes > 0) return 0;
  const penalty =
    strikeCount * 15 + revokedSellerExposure * 10 + Math.min(15, omissionCount * 5);
  return clampScore(100 - penalty);
}

function cloneSorter(rec) {
  return {
    id: rec.id,
    name: rec.name,
    url: rec.url,
    specialty: rec.specialty,
    pinned: rec.pinned,
    muted: rec.muted,
    quarantined: rec.quarantined,
    honestyScore: rec.honestyScore,
    strikeCount: rec.strikeCount,
    severeStrikes: rec.severeStrikes,
    strikeReasons: [...rec.strikeReasons],
  };
}

function validateSorterMeta({ id, name, url, specialty = "general", pinned = false }) {
  if (typeof id !== "string" || !SORTER_ID_RE.test(id)) {
    throw new Error("Sorter id must match /^[a-z0-9][a-z0-9._-]{0,63}$/");
  }
  if (
    typeof name !== "string" ||
    name.trim().length < 1 ||
    name.trim().length > 80 ||
    hasControlChars(name)
  ) {
    throw new Error("Sorter name must be 1..80 printable characters");
  }
  const normalizedUrl = validateOriginUrl(url, { allowOnion: true }).origin;
  if (
    typeof specialty !== "string" ||
    specialty.trim().length < 1 ||
    specialty.trim().length > 40 ||
    hasControlChars(specialty)
  ) {
    throw new Error("Sorter specialty must be 1..40 printable characters");
  }
  return {
    id,
    name: name.trim(),
    url: normalizedUrl,
    specialty: specialty.trim(),
    pinned: Boolean(pinned),
  };
}

export class SorterRegistry {
  constructor(options = {}) {
    const maxSorters = options.maxSorters ?? MAX_SUBSCRIBED_SORTERS;
    const autoQuarantineStrikes = options.autoQuarantineStrikes ?? AUTO_QUARANTINE_STRIKES;
    if (!Number.isInteger(maxSorters) || maxSorters < 1 || maxSorters > MAX_SUBSCRIBED_SORTERS) {
      throw new RangeError(`maxSorters must be an integer in 1..=${MAX_SUBSCRIBED_SORTERS}`);
    }
    if (!Number.isInteger(autoQuarantineStrikes) || autoQuarantineStrikes < 1) {
      throw new RangeError("autoQuarantineStrikes must be a positive integer");
    }
    this.maxSorters = maxSorters;
    this.autoQuarantineStrikes = autoQuarantineStrikes;
    this._sorters = new Map();
  }

  subscribe(entry) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      throw new TypeError("Sorter entry must be a plain object");
    }
    const meta = validateSorterMeta(entry);
    if (!this._sorters.has(meta.id) && this._sorters.size >= this.maxSorters) {
      throw new Error(`Sorter registry capacity reached (max ${this.maxSorters})`);
    }
    const existing = this._sorters.get(meta.id);
    const rec = {
      ...meta,
      muted: existing ? existing.muted : false,
      quarantined: existing ? existing.quarantined : false,
      honestyScore: existing ? existing.honestyScore : 100,
      strikeCount: existing ? existing.strikeCount : 0,
      severeStrikes: existing ? existing.severeStrikes : 0,
      strikeReasons: existing ? [...existing.strikeReasons] : [],
    };
    this._sorters.set(rec.id, rec);
    return cloneSorter(rec);
  }

  unsubscribe(id) {
    return this._sorters.delete(id);
  }

  setPinned(id, pinned) {
    const rec = this._sorters.get(id);
    if (!rec) throw new Error(`Unknown sorter id '${String(id)}'`);
    rec.pinned = Boolean(pinned);
    return cloneSorter(rec);
  }

  setMuted(id, muted) {
    const rec = this._sorters.get(id);
    if (!rec) throw new Error(`Unknown sorter id '${String(id)}'`);
    rec.muted = Boolean(muted);
    return cloneSorter(rec);
  }

  get(id) {
    const rec = this._sorters.get(id);
    return rec ? cloneSorter(rec) : null;
  }

  list({ includeMuted = true, includeQuarantined = true } = {}) {
    const items = [];
    for (const rec of this._sorters.values()) {
      if (!includeMuted && rec.muted) continue;
      if (!includeQuarantined && rec.quarantined) continue;
      items.push(cloneSorter(rec));
    }
    items.sort((a, b) => {
      const aHealthy = !a.muted && !a.quarantined ? 1 : 0;
      const bHealthy = !b.muted && !b.quarantined ? 1 : 0;
      if (bHealthy !== aHealthy) return bHealthy - aHealthy;
      if (aHealthy === 1) {
        if (b.pinned !== a.pinned) return b.pinned ? 1 : -1;
        if (b.honestyScore !== a.honestyScore) return b.honestyScore - a.honestyScore;
        if (a.strikeCount !== b.strikeCount) return a.strikeCount - b.strikeCount;
      } else {
        if (a.quarantined !== b.quarantined) return a.quarantined ? 1 : -1;
        if (a.muted !== b.muted) return a.muted ? 1 : -1;
      }
      return a.id.localeCompare(b.id);
    });
    return items;
  }

  recordStrikes(strikesMap) {
    if (!strikesMap || typeof strikesMap !== "object") return;
    for (const id of Object.keys(strikesMap)) {
      const rec = this._sorters.get(id);
      if (!rec) continue;
      const list = Array.isArray(strikesMap[id]) ? strikesMap[id] : [];
      for (const strike of list) {
        const reason = strike && typeof strike.reason === "string" ? strike.reason : "unknown";
        rec.strikeCount += 1;
        if (SEVERE_STRIKE_SET.has(reason)) {
          rec.severeStrikes += 1;
        }
        if (!rec.strikeReasons.includes(reason)) {
          rec.strikeReasons.push(reason);
        }
      }
      if (rec.severeStrikes > 0 || rec.strikeCount >= this.autoQuarantineStrikes) {
        rec.quarantined = true;
      }
      rec.honestyScore = computeHonestyScore({
        strikeCount: rec.strikeCount,
        severeStrikes: rec.severeStrikes,
        revokedSellerExposure: 0,
        omissionCount: 0,
      });
    }
  }

  applyScorecard(scorecard) {
    if (!scorecard || !Array.isArray(scorecard.rankings)) return;
    for (const row of scorecard.rankings) {
      if (!row || typeof row.indexerId !== "string") continue;
      const rec = this._sorters.get(row.indexerId);
      if (!rec) continue;
      rec.honestyScore = clampScore(row.honestyScore);
      rec.strikeCount = Number.isInteger(row.strikeCount) && row.strikeCount >= 0 ? row.strikeCount : 0;
      rec.severeStrikes =
        Number.isInteger(row.severeStrikes) && row.severeStrikes >= 0 ? row.severeStrikes : 0;
      rec.quarantined = Boolean(
        row.quarantined ||
          rec.severeStrikes > 0 ||
          rec.strikeCount >= this.autoQuarantineStrikes
      );
      if (Array.isArray(row.strikeReasons)) {
        for (const reason of row.strikeReasons) {
          if (typeof reason === "string" && !rec.strikeReasons.includes(reason)) {
            rec.strikeReasons.push(reason);
          }
        }
      }
    }
  }

  exportProfile() {
    return {
      schema: "mastercoin-sorter-profile-v1",
      maxSorters: this.maxSorters,
      autoQuarantineStrikes: this.autoQuarantineStrikes,
      sorters: this.list({ includeMuted: true, includeQuarantined: true }).map((s) => ({
        id: s.id,
        name: s.name,
        url: s.url,
        specialty: s.specialty,
        pinned: s.pinned,
        muted: s.muted,
        quarantined: s.quarantined,
        honestyScore: s.honestyScore,
        strikeCount: s.strikeCount,
        severeStrikes: s.severeStrikes,
        strikeReasons: [...s.strikeReasons],
      })),
    };
  }

  static fromProfile(rawJsonOrObj) {
    const obj = typeof rawJsonOrObj === "string" ? JSON.parse(rawJsonOrObj) : rawJsonOrObj;
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
      throw new Error("Sorter profile must be a JSON object");
    }
    if (obj.schema !== "mastercoin-sorter-profile-v1") {
      throw new Error(`Unsupported sorter profile schema '${String(obj.schema)}'`);
    }
    if (!Array.isArray(obj.sorters)) {
      throw new Error("Sorter profile 'sorters' must be an array");
    }
    if (obj.sorters.length > MAX_SUBSCRIBED_SORTERS) {
      throw new Error(`Sorter profile exceeds max ${MAX_SUBSCRIBED_SORTERS} sorters`);
    }
    const registry = new SorterRegistry({
      maxSorters: obj.maxSorters ?? MAX_SUBSCRIBED_SORTERS,
      autoQuarantineStrikes: obj.autoQuarantineStrikes ?? AUTO_QUARANTINE_STRIKES,
    });
    for (const s of obj.sorters) {
      const saved = registry.subscribe({
        id: s.id,
        name: s.name,
        url: s.url,
        specialty: s.specialty ?? "general",
        pinned: Boolean(s.pinned),
      });
      const rec = registry._sorters.get(saved.id);
      rec.muted = Boolean(s.muted);
      rec.strikeCount =
        Number.isInteger(s.strikeCount) && s.strikeCount >= 0 ? s.strikeCount : 0;
      rec.severeStrikes =
        Number.isInteger(s.severeStrikes) && s.severeStrikes >= 0 ? s.severeStrikes : 0;
      rec.strikeReasons = Array.isArray(s.strikeReasons)
        ? s.strikeReasons.filter((r) => typeof r === "string" && !hasControlChars(r))
        : [];
      rec.quarantined = Boolean(
        s.quarantined ||
          rec.severeStrikes > 0 ||
          rec.strikeCount >= registry.autoQuarantineStrikes
      );
      rec.honestyScore =
        typeof s.honestyScore === "number" ? clampScore(s.honestyScore) : 100;
    }
    return registry;
  }
}

/**
 * Evaluate independent sorters/indexers using pure integer honesty scoring (`0..=100`).
 */
export function evaluateSorters(responses, mergedResult, wotGraph = {}, options = {}) {
  if (!Array.isArray(responses)) {
    throw new TypeError("responses must be an array");
  }
  const autoQuarantineStrikes = options.autoQuarantineStrikes ?? AUTO_QUARANTINE_STRIKES;
  const revoked = normalizePubkeySet(wotGraph && wotGraph.revokedSellers);
  const activeItems = Array.isArray(mergedResult && mergedResult.active)
    ? mergedResult.active
    : [];
  const unconfirmedItems = Array.isArray(mergedResult && mergedResult.unconfirmed)
    ? mergedResult.unconfirmed
    : [];
  const tombstonedItems = Array.isArray(mergedResult && mergedResult.tombstoned)
    ? mergedResult.tombstoned
    : [];
  const strikesMap =
    mergedResult && mergedResult.strikes && typeof mergedResult.strikes === "object"
      ? mergedResult.strikes
      : {};

  const nonRevokedActive = activeItems.filter(
    (item) => item && item.listing && !revoked.has(item.listing.seller_pubkey)
  );
  const nonRevokedUnconfirmed = unconfirmedItems.filter(
    (item) => item && item.listing && !revoked.has(item.listing.seller_pubkey)
  );

  const ids = new Set();
  const responseById = new Map();
  for (const resp of responses) {
    if (!resp || typeof resp.indexerId !== "string" || resp.indexerId.length === 0) continue;
    ids.add(resp.indexerId);
    if (!responseById.has(resp.indexerId)) responseById.set(resp.indexerId, resp);
  }
  for (const k of Object.keys(strikesMap)) {
    if (k.length > 0) ids.add(k);
  }

  const rankings = [];
  for (const indexerId of ids) {
    let quorumAgreed = 0;
    let verifiedListings = 0;
    let omissionCount = 0;
    for (const item of nonRevokedActive) {
      if (Array.isArray(item.indexers) && item.indexers.includes(indexerId)) {
        quorumAgreed += 1;
        verifiedListings += 1;
      } else {
        omissionCount += 1;
      }
    }
    for (const item of nonRevokedUnconfirmed) {
      if (Array.isArray(item.indexers) && item.indexers.includes(indexerId)) {
        verifiedListings += 1;
      }
    }

    let tombstonesHonored = 0;
    for (const t of tombstonedItems) {
      if (Array.isArray(t.reportedBy) && t.reportedBy.includes(indexerId)) {
        tombstonesHonored += 1;
      }
    }

    const resp = responseById.get(indexerId);
    let revokedSellerExposure = 0;
    let legalHoldSuppression = 0;
    if (resp && Array.isArray(resp.listings)) {
      const seenRevokedKeys = new Set();
      const seenHeldKeys = new Set();
      for (const l of resp.listings) {
        if (l && typeof l.seller_pubkey === "string") {
          const rk = `${l.seller_pubkey}::${String(l.listing_id ?? "")}`;
          if (revoked.has(l.seller_pubkey) && !seenRevokedKeys.has(rk)) {
            seenRevokedKeys.add(rk);
            revokedSellerExposure += 1;
          }
          const recState = lookupRecordState(options.recordStates, rk);
          if (recState && recState.legalHoldActive === true && !seenHeldKeys.has(rk)) {
            seenHeldKeys.add(rk);
            legalHoldSuppression += 1;
          }
        }
      }
    }

    const strikeList = Array.isArray(strikesMap[indexerId]) ? strikesMap[indexerId] : [];
    let strikeCount = strikeList.length;
    let severeStrikes = 0;
    const strikeReasons = [];
    for (const s of strikeList) {
      const reason = s && typeof s.reason === "string" ? s.reason : "unknown";
      if (SEVERE_STRIKE_SET.has(reason)) severeStrikes += 1;
      if (!strikeReasons.includes(reason)) strikeReasons.push(reason);
    }
    if (legalHoldSuppression > 0) {
      strikeCount += legalHoldSuppression;
      severeStrikes += legalHoldSuppression;
      if (!strikeReasons.includes("legal_hold_suppression")) {
        strikeReasons.push("legal_hold_suppression");
      }
    }

    const quarantined = severeStrikes > 0 || strikeCount >= autoQuarantineStrikes;
    const honestyScore = computeHonestyScore({
      strikeCount,
      severeStrikes,
      revokedSellerExposure,
      omissionCount,
    });

    rankings.push({
      indexerId,
      verifiedListings,
      quorumAgreed,
      tombstonesHonored,
      revokedSellerExposure,
      legalHoldSuppression,
      omissionCount,
      strikeCount,
      severeStrikes,
      strikeReasons,
      quarantined,
      honestyScore,
    });
  }

  rankings.sort((a, b) => {
    if (a.quarantined !== b.quarantined) return a.quarantined ? 1 : -1;
    if (b.honestyScore !== a.honestyScore) return b.honestyScore - a.honestyScore;
    if (b.quorumAgreed !== a.quorumAgreed) return b.quorumAgreed - a.quorumAgreed;
    if (b.verifiedListings !== a.verifiedListings) return b.verifiedListings - a.verifiedListings;
    if (b.tombstonesHonored !== a.tombstonesHonored) return b.tombstonesHonored - a.tombstonesHonored;
    return a.indexerId.localeCompare(b.indexerId);
  });

  return {
    rankings,
    recommendedIds: rankings.filter((r) => !r.quarantined).map((r) => r.indexerId),
    quarantinedIds: rankings.filter((r) => r.quarantined).map((r) => r.indexerId),
    zeroPaidPlacement: true,
  };
}

/**
 * Overlay local buyer Web-of-Trust onto merged multi-indexer results.
 * Hard-blocks revoked sellers and ignores untrusted ad/promotion fields.
 */
export function rankListingsWithWoT(mergedResult, wotGraph = {}, options = {}) {
  const includeUnconfirmed = Boolean(options.includeUnconfirmed);
  const sortBy = options.sortBy ?? "trust_first";
  if (!VALID_SORT_MODES.has(sortBy)) {
    throw new RangeError(`Unsupported sortBy mode '${String(sortBy)}'`);
  }

  const directVouches = normalizePubkeySet(wotGraph && wotGraph.directVouches);
  const hop2Vouches = normalizePubkeySet(wotGraph && wotGraph.hop2Vouches);
  const revokedSellers = normalizePubkeySet(wotGraph && wotGraph.revokedSellers);

  const scoreLookup = new Map();
  if (options.scorecard && Array.isArray(options.scorecard.rankings)) {
    for (const r of options.scorecard.rankings) {
      if (r && typeof r.indexerId === "string") {
        scoreLookup.set(r.indexerId, {
          honestyScore: clampScore(r.honestyScore),
          quarantined: Boolean(r.quarantined),
        });
      }
    }
  } else if (options.registry && typeof options.registry.list === "function") {
    for (const s of options.registry.list({ includeMuted: true, includeQuarantined: true })) {
      scoreLookup.set(s.id, {
        honestyScore: clampScore(s.honestyScore),
        quarantined: Boolean(s.quarantined),
      });
    }
  }

  const pool = [
    ...(Array.isArray(mergedResult && mergedResult.active) ? mergedResult.active : []),
    ...(includeUnconfirmed && Array.isArray(mergedResult && mergedResult.unconfirmed)
      ? mergedResult.unconfirmed
      : []),
  ];

  const ranked = [];
  const blockedRevoked = [];
  const blockedLegalHold = [];
  const requireRecordVerified = Boolean(options.requireRecordVerified);

  for (const item of pool) {
    if (!item || !item.listing || typeof item.listing !== "object") continue;
    const sellerPk = item.listing.seller_pubkey;
    if (revokedSellers.has(sellerPk)) {
      blockedRevoked.push({
        key: item.key,
        seller_pubkey: sellerPk,
        listing_id: item.listing.listing_id,
        reason: "revoked_in_local_wot",
      });
      continue;
    }

    const recState = lookupRecordState(options.recordStates, item.key);
    if (recState && recState.legalHoldActive === true) {
      blockedLegalHold.push({
        key: item.key,
        seller_pubkey: sellerPk,
        listing_id: item.listing.listing_id,
        reason: "legal_hold_active",
      });
      continue;
    }
    const recordVerified = Boolean(recState && recState.recordVerified === true);
    if (requireRecordVerified && !recordVerified) {
      continue;
    }

    // Explicitly strip any untrusted ad/paid-boost fields from ranking influence.
    let trustTier = 1;
    let trustLabel = "unvouched";
    if (directVouches.has(sellerPk)) {
      trustTier = 3;
      trustLabel = "direct_vouch";
    } else if (hop2Vouches.has(sellerPk)) {
      trustTier = 2;
      trustLabel = "hop2_vouch";
    }

    const indexers = Array.isArray(item.indexers) ? item.indexers : [];
    let sorterHonestySum = 0;
    for (const id of indexers) {
      const info = scoreLookup.get(id);
      if (!info) {
        sorterHonestySum += 100;
      } else if (!info.quarantined) {
        sorterHonestySum += info.honestyScore;
      }
    }

    const priceAtomic = parseExactBigInt(item.listing.price_atomic, {
      min: 1n,
      max: MAX_U64,
      name: "price_atomic",
    });
    const createdAtBig = parseExactBigInt(item.listing.created_at_unix, {
      min: 1n,
      max: MAX_U64,
      name: "created_at_unix",
    });

    ranked.push({
      key: item.key,
      listing: item.listing,
      digest: item.digest,
      quorumCount: Number.isInteger(item.quorumCount) ? item.quorumCount : indexers.length,
      indexers: [...indexers],
      trustTier,
      trustLabel,
      recordVerified,
      sorterHonestySum,
      priceAtomic,
      createdAtBig,
    });
  }

  ranked.sort((a, b) => {
    if (sortBy === "quorum_first") {
      if (b.quorumCount !== a.quorumCount) return b.quorumCount - a.quorumCount;
      if (b.sorterHonestySum !== a.sorterHonestySum) return b.sorterHonestySum - a.sorterHonestySum;
      if (b.trustTier !== a.trustTier) return b.trustTier - a.trustTier;
      return a.key.localeCompare(b.key);
    }
    if (sortBy === "price_asc") {
      if (a.priceAtomic !== b.priceAtomic) return a.priceAtomic < b.priceAtomic ? -1 : 1;
      if (b.trustTier !== a.trustTier) return b.trustTier - a.trustTier;
      return a.key.localeCompare(b.key);
    }
    if (sortBy === "price_desc") {
      if (a.priceAtomic !== b.priceAtomic) return a.priceAtomic > b.priceAtomic ? -1 : 1;
      if (b.trustTier !== a.trustTier) return b.trustTier - a.trustTier;
      return a.key.localeCompare(b.key);
    }
    if (sortBy === "newest") {
      if (a.createdAtBig !== b.createdAtBig) return a.createdAtBig > b.createdAtBig ? -1 : 1;
      if (b.trustTier !== a.trustTier) return b.trustTier - a.trustTier;
      return a.key.localeCompare(b.key);
    }
    // Default: "trust_first"
    if (b.trustTier !== a.trustTier) return b.trustTier - a.trustTier;
    if (b.recordVerified !== a.recordVerified) return b.recordVerified ? 1 : -1;
    if (b.quorumCount !== a.quorumCount) return b.quorumCount - a.quorumCount;
    if (b.sorterHonestySum !== a.sorterHonestySum) return b.sorterHonestySum - a.sorterHonestySum;
    if (a.createdAtBig !== b.createdAtBig) return a.createdAtBig > b.createdAtBig ? -1 : 1;
    return a.key.localeCompare(b.key);
  });

  return {
    ranked,
    blockedRevoked,
    blockedLegalHold,
    zeroPaidPlacement: true,
  };
}
