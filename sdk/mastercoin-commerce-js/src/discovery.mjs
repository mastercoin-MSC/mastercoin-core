/**
 * Untrusted multi-indexer scatter-gather discovery merger and origin/SSRF guard.
 *
 * Implements `doc/mastercoin/FEDERATED-COMMERCE-DISCOVERY.md` §2.1 & §§4.1–4.4:
 * - Cross-seller composite keying `(sellerPubkey, listingId)` — NEVER by `listingId` alone
 * - Monotonic irrevocable tombstone suppression: a single honest indexer carrying a
 *   verified terminal tombstone (`SoldOut`, `Delisted`, `Closed`, `Withdrawn`, `Expired`)
 *   permanently suppresses stale `Active` copies and rejects any resurrection attempts
 * - Quorum verification across distinct indexers over identical canonical listing digests
 * - Provable misbehavior strikes (`tombstone_suppression`, `invalid_listing`,
 *   `invalid_state_update`, `equivocation`, `resurrection_attempt`)
 * - Strict SSRF / origin URL validation (`https://` public hosts only)
 */

import {
  MAX_U64,
  hasControlChars,
  isValidCompressedPubkeyHex,
  parseExactBigInt,
} from "./crypto.mjs";
import { computeCatalogDigest, validateListing } from "./catalog.mjs";
export {
  isPrivateOrReservedIp,
  validateCatalogUrl,
  validateOriginUrl,
  validateRedirectTarget,
} from "./origin.mjs";

export const TERMINAL_STATES = Object.freeze([
  "SoldOut",
  "Delisted",
  "Closed",
  "Withdrawn",
  "Expired",
]);

const TERMINAL_STATE_SET = new Set(TERMINAL_STATES);
const VALID_STATES = new Set(["Active", ...TERMINAL_STATES]);

/**
 * Construct the canonical cross-seller composite listing key `(sellerPubkey, listingId)`.
 * @param {string} sellerPubkey
 * @param {string} listingId
 * @returns {string}
 */
export function makeListingKey(sellerPubkey, listingId) {
  if (!isValidCompressedPubkeyHex(sellerPubkey)) {
    throw new Error("Invalid seller_pubkey for composite listing key");
  }
  if (typeof listingId !== "string" || listingId.length === 0 || hasControlChars(listingId)) {
    throw new Error("Invalid listing_id for composite listing key");
  }
  return `${sellerPubkey}::${listingId}`;
}

/**
 * Return true iff `state` is a terminal tombstone lifecycle state.
 * @param {unknown} state
 * @returns {boolean}
 */
export function isTerminalState(state) {
  return typeof state === "string" && TERMINAL_STATE_SET.has(state);
}

/**
 * Validate a seller-signed lifecycle state update (`Active` or terminal tombstone).
 * @param {object} update
 * @returns {{ valid: true, key: string, seq: bigint, updatedAt: bigint, state: string } | { valid: false, error: string }}
 */
function validateStateUpdate(update) {
  if (!update || typeof update !== "object" || Array.isArray(update)) {
    return { valid: false, error: "State update must be a plain object" };
  }
  if (!isValidCompressedPubkeyHex(update.seller_pubkey)) {
    return { valid: false, error: "State update seller_pubkey is invalid" };
  }
  if (
    typeof update.listing_id !== "string" ||
    update.listing_id.length === 0 ||
    update.listing_id.length > 128 ||
    hasControlChars(update.listing_id)
  ) {
    return { valid: false, error: "State update listing_id is invalid" };
  }
  if (typeof update.state !== "string" || !VALID_STATES.has(update.state)) {
    return { valid: false, error: `Unsupported lifecycle state: ${update.state}` };
  }
  let seq;
  let updatedAt;
  try {
    seq = parseExactBigInt(update.seq, { min: 1n, max: MAX_U64, name: "seq" });
    updatedAt = parseExactBigInt(update.updated_at_unix, {
      min: 1n,
      max: MAX_U64,
      name: "updated_at_unix",
    });
  } catch (err) {
    return { valid: false, error: err.message };
  }

  return {
    valid: true,
    key: makeListingKey(update.seller_pubkey, update.listing_id),
    seq,
    updatedAt,
    state: update.state,
  };
}

/**
 * Merge untrusted multi-indexer scatter-gather responses.
 *
 * @param {Array<{
 *   indexerId: string,
 *   listings?: object[],
 *   stateUpdates?: object[],
 * }>} responses
 * @param {{
 *   minQuorum?: number,
 *   nowUnix?: bigint | number | string,
 *   expectedNetwork?: "mainnet" | "signet" | "regtest",
 *   verifyListingSignature?: (listing: object) => boolean,
 *   verifyStateUpdateSignature?: (update: object) => boolean,
 * }} [options]
 * @returns {{
 *   active: Array<{ key: string, listing: object, digest: string, quorumCount: number, indexers: string[], seq: bigint }>,
 *   unconfirmed: Array<{ key: string, listing: object, digest: string, quorumCount: number, indexers: string[], seq: bigint }>,
 *   tombstoned: Array<{ key: string, seller_pubkey: string, listing_id: string, state: string, seq: bigint, reportedBy: string[] }>,
 *   rejected: Array<{ indexerId: string, kind: string, key?: string, reason: string }>,
 *   strikes: Record<string, Array<{ reason: string, key?: string, detail?: string }>>,
 * }}
 */
export function mergeIndexerResponses(responses, options = {}) {
  if (!Array.isArray(responses)) {
    throw new TypeError("responses must be an array");
  }
  const minQuorum = options.minQuorum ?? 2;
  if (!Number.isInteger(minQuorum) || minQuorum < 1) {
    throw new RangeError("minQuorum must be a positive integer");
  }

  const seenIndexers = new Set();
  const rejected = [];
  const strikes = Object.create(null);

  function addStrike(indexerId, reason, key, detail) {
    if (!strikes[indexerId]) strikes[indexerId] = [];
    strikes[indexerId].push({ reason, ...(key ? { key } : {}), ...(detail ? { detail } : {}) });
  }

  // Group state updates by composite key `(seller_pubkey, listing_id)`
  // Map<key, { updates: Array<{ indexerId, seq, updatedAt, state, raw }> }>
  const stateByKey = new Map();

  // Group validated listings by composite key `(seller_pubkey, listing_id)`
  // Map<key, Map<digest, { listing, indexers: Set<string>, createdAt: bigint }>>
  const listingsByKey = new Map();
  // Track which indexers served a listing as active (without supplying a tombstone for it)
  // Map<key, Set<string>>
  const activeClaimIndexersByKey = new Map();
  // Track which indexers supplied a tombstone for a key
  // Map<key, Set<string>>
  const tombstoneIndexersByKey = new Map();

  for (const resp of responses) {
    if (!resp || typeof resp !== "object") {
      rejected.push({ indexerId: "unknown", kind: "response", reason: "Malformed indexer response" });
      continue;
    }
    const indexerId = resp.indexerId;
    if (typeof indexerId !== "string" || indexerId.length === 0 || hasControlChars(indexerId)) {
      rejected.push({ indexerId: String(indexerId), kind: "response", reason: "Invalid indexerId" });
      continue;
    }
    if (seenIndexers.has(indexerId)) {
      rejected.push({
        indexerId,
        kind: "response",
        reason: "Duplicate indexerId rejected (quorum inflation attempt)",
      });
      addStrike(indexerId, "duplicate_indexer_response");
      continue;
    }
    seenIndexers.add(indexerId);

    // 1. Validate and collect listings from this indexer
    const listings = Array.isArray(resp.listings) ? resp.listings : [];
    const seenKeysInThisIndexer = new Set();

    for (const listing of listings) {
      const check = validateListing(listing, {
        nowUnix: options.nowUnix,
        expectedNetwork: options.expectedNetwork,
      });
      if (!check.valid) {
        const reason = check.errors.join("; ");
        rejected.push({ indexerId, kind: "listing", reason });
        addStrike(indexerId, "invalid_listing", undefined, reason);
        continue;
      }

      if (typeof options.verifyListingSignature === "function") {
        if (!options.verifyListingSignature(listing)) {
          const key = makeListingKey(listing.seller_pubkey, listing.listing_id);
          rejected.push({ indexerId, kind: "listing", key, reason: "Invalid listing signature" });
          addStrike(indexerId, "invalid_signature", key);
          continue;
        }
      }

      const key = makeListingKey(listing.seller_pubkey, listing.listing_id);
      if (seenKeysInThisIndexer.has(key)) {
        rejected.push({
          indexerId,
          kind: "listing",
          key,
          reason: "Duplicate listing key within same indexer response",
        });
        addStrike(indexerId, "duplicate_listing_in_response", key);
        continue;
      }
      seenKeysInThisIndexer.add(key);

      const digest = computeCatalogDigest(listing);
      if (!listingsByKey.has(key)) {
        listingsByKey.set(key, new Map());
      }
      const variants = listingsByKey.get(key);
      if (!variants.has(digest)) {
        variants.set(digest, {
          listing,
          digest,
          indexers: new Set(),
          createdAt: parseExactBigInt(listing.created_at_unix, { min: 1n, max: MAX_U64 }),
        });
      }
      variants.get(digest).indexers.add(indexerId);

      if (!activeClaimIndexersByKey.has(key)) {
        activeClaimIndexersByKey.set(key, new Set());
      }
      activeClaimIndexersByKey.get(key).add(indexerId);
    }

    // 2. Validate and collect state updates / tombstones from this indexer
    const stateUpdates = Array.isArray(resp.stateUpdates) ? resp.stateUpdates : [];
    for (const update of stateUpdates) {
      const check = validateStateUpdate(update);
      if (!check.valid) {
        rejected.push({ indexerId, kind: "state_update", reason: check.error });
        addStrike(indexerId, "invalid_state_update", undefined, check.error);
        continue;
      }

      if (typeof options.verifyStateUpdateSignature === "function") {
        if (!options.verifyStateUpdateSignature(update)) {
          rejected.push({
            indexerId,
            kind: "state_update",
            key: check.key,
            reason: "Invalid state update signature",
          });
          addStrike(indexerId, "invalid_signature", check.key);
          continue;
        }
      }

      if (!stateByKey.has(check.key)) {
        stateByKey.set(check.key, []);
      }
      stateByKey.get(check.key).push({
        indexerId,
        seq: check.seq,
        updatedAt: check.updatedAt,
        state: check.state,
        raw: update,
      });

      if (isTerminalState(check.state)) {
        if (!tombstoneIndexersByKey.has(check.key)) {
          tombstoneIndexersByKey.set(check.key, new Set());
        }
        tombstoneIndexersByKey.get(check.key).add(indexerId);
      }
    }
  }

  // 3. Reconcile monotonic irrevocable tombstones & detect equivocation / resurrection
  const tombstoned = [];
  const tombstonedKeys = new Set();
  const highestActiveSeqByKey = new Map();

  for (const [key, updates] of stateByKey.entries()) {
    // Check timestamp binding against any known listing for this exact (seller_pubkey, listing_id)
    const variants = listingsByKey.get(key);
    let minCreatedAt = null;
    if (variants) {
      for (const v of variants.values()) {
        if (minCreatedAt === null || v.createdAt < minCreatedAt) {
          minCreatedAt = v.createdAt;
        }
      }
    }

    const validUpdates = [];
    for (const u of updates) {
      if (minCreatedAt !== null && u.updatedAt < minCreatedAt) {
        rejected.push({
          indexerId: u.indexerId,
          kind: "state_update",
          key,
          reason: `State update updated_at_unix (${u.updatedAt}) precedes listing created_at_unix (${minCreatedAt})`,
        });
        addStrike(u.indexerId, "invalid_state_update", key, "timestamp precedes listing creation");
        continue;
      }
      validUpdates.push(u);
    }

    // Detect equal-seq equivocation (two different states at the same seq)
    const stateAtSeq = new Map();
    for (const u of validUpdates) {
      const prev = stateAtSeq.get(u.seq);
      if (prev !== undefined && prev.state !== u.state) {
        rejected.push({
          indexerId: u.indexerId,
          kind: "state_update",
          key,
          reason: `Equivocation at seq=${u.seq}: conflicting states "${prev.state}" vs "${u.state}"`,
        });
        addStrike(u.indexerId, "equivocation", key, `seq=${u.seq}`);
        addStrike(prev.indexerId, "equivocation", key, `seq=${u.seq}`);
      } else {
        stateAtSeq.set(u.seq, u);
      }
    }

    // Find any verified terminal tombstone (monotonic & irrevocable once observed!)
    let bestTombstone = null;
    const tombstoneReporters = new Set();
    for (const u of validUpdates) {
      if (isTerminalState(u.state)) {
        tombstoneReporters.add(u.indexerId);
        if (bestTombstone === null || u.seq > bestTombstone.seq) {
          bestTombstone = u;
        }
      }
    }

    if (bestTombstone !== null) {
      tombstonedKeys.add(key);
      const [sellerPubkey, ...idParts] = key.split("::");
      tombstoned.push({
        key,
        seller_pubkey: sellerPubkey,
        listing_id: idParts.join("::"),
        state: bestTombstone.state,
        seq: bestTombstone.seq,
        reportedBy: [...tombstoneReporters].sort(),
      });

      // Reject any resurrection attempts (Active state with seq > tombstone.seq)
      for (const u of validUpdates) {
        if (!isTerminalState(u.state) && u.seq > bestTombstone.seq) {
          rejected.push({
            indexerId: u.indexerId,
            kind: "state_update",
            key,
            reason: `Irrevocable tombstone resurrection rejected: Active at seq=${u.seq} after ${bestTombstone.state} at seq=${bestTombstone.seq}`,
          });
          addStrike(u.indexerId, "resurrection_attempt", key, `seq=${u.seq}`);
        }
      }

      // Record tombstone_suppression strikes against indexers that served this key as active
      // without relaying the tombstone
      const activeIndexers = activeClaimIndexersByKey.get(key) ?? new Set();
      const tombIndexers = tombstoneIndexersByKey.get(key) ?? new Set();
      for (const idxId of activeIndexers) {
        if (!tombIndexers.has(idxId)) {
          addStrike(
            idxId,
            "tombstone_suppression",
            key,
            `Served active listing while tombstoned (${bestTombstone.state} seq=${bestTombstone.seq})`,
          );
        }
      }
    } else {
      // Track highest verified Active seq
      let maxActiveSeq = 0n;
      for (const u of validUpdates) {
        if (u.seq > maxActiveSeq) maxActiveSeq = u.seq;
      }
      highestActiveSeqByKey.set(key, maxActiveSeq);
    }
  }

  // 4. Quorum verification for non-tombstoned listings
  const active = [];
  const unconfirmed = [];

  for (const [key, variants] of listingsByKey.entries()) {
    if (tombstonedKeys.has(key)) {
      continue; // Suppressed permanently by irrevocable tombstone
    }

    // Pick variant with highest distinct indexer quorum count (tie-break by canonical digest)
    const sortedVariants = [...variants.values()].sort((a, b) => {
      if (b.indexers.size !== a.indexers.size) return b.indexers.size - a.indexers.size;
      return a.digest.localeCompare(b.digest);
    });

    const winner = sortedVariants[0];
    // Any conflicting minority variant indicates tampering / stale divergence
    if (sortedVariants.length > 1) {
      for (let i = 1; i < sortedVariants.length; i++) {
        for (const badIdx of sortedVariants[i].indexers) {
          addStrike(
            badIdx,
            "payload_divergence",
            key,
            `Served conflicting listing digest ${sortedVariants[i].digest.slice(0, 12)}`,
          );
        }
      }
    }

    const entry = {
      key,
      listing: winner.listing,
      digest: winner.digest,
      quorumCount: winner.indexers.size,
      indexers: [...winner.indexers].sort(),
      seq: highestActiveSeqByKey.get(key) ?? 0n,
    };

    if (winner.indexers.size >= minQuorum) {
      active.push(entry);
    } else {
      unconfirmed.push(entry);
    }
  }

  active.sort((a, b) => a.key.localeCompare(b.key));
  unconfirmed.sort((a, b) => a.key.localeCompare(b.key));
  tombstoned.sort((a, b) => a.key.localeCompare(b.key));

  return {
    active,
    unconfirmed,
    tombstoned,
    rejected,
    strikes,
  };
}
