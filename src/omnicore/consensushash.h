#ifndef BITCOIN_OMNICORE_CONSENSUSHASH_H
#define BITCOIN_OMNICORE_CONSENSUSHASH_H

#include <uint256.h>

namespace mastercore
{
/** Checks if a given block should be consensus hashed. */
bool ShouldConsensusHashBlock(int block);

/**
 * Obtains a hash of the active state to use for consensus verification
 * and checkpointing. This is the extended definition: every stage
 * commits to the full consensus-relevant record it samples (full
 * smart-property entries in Stage 6, the complete persisted offer,
 * accept, MetaDEx and crowdsale records, peg reserves and peg state
 * whether or not FEATURE_PEGGED is active, and the globals record),
 * so restored snapshot state cannot diverge from replayed state in a
 * way this hash cannot detect (FAST-SYNC-STATE-SNAPSHOT.md section 3).
 */
uint256 GetConsensusHash();

/**
 * The pre-extension consensus hash definition, retained only to verify
 * embedded checkpoints recorded before the extension (their hashes
 * were produced by full replays under the old definition). New code
 * must use GetConsensusHash(); nothing may anchor trusted state to
 * this hash alone, because it does not commit to the full property
 * records.
 */
uint256 GetLegacyConsensusHash();

/** Obtains a hash of the overall MetaDEx state (default) or a specific orderbook (supply a property ID). */
uint256 GetMetaDExHash(const uint32_t propertyId = 0);

/** Obtains a hash of the balances for a specific property. */
uint256 GetBalancesHash(const uint32_t hashPropertyId);

}

#endif // BITCOIN_OMNICORE_CONSENSUSHASH_H
