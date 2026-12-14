// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef MASTERCOIN_OMNICORE_RATELIMIT_H
#define MASTERCOIN_OMNICORE_RATELIMIT_H

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>

namespace mastercore
{

/**
 * A scheduled, not yet effective change to a rate-limit mark.
 *
 * Created by a loosening Type 12 mark or by a Type 14 removal; the
 * mark's current removal_delay governs when it takes effect
 * (see doc/mastercoin/design/RATE-LIMITED-ADDRESSES.md, sections
 * 4.1 and 4.2). First announcement wins: while a pending change
 * exists, further loosening or removal announcements are rejected.
 */
struct PendingRateLimitChange {
    bool is_removal{false};        //!< true -> delete the mark; false -> apply new_cap/new_window/new_removal_delay
    int64_t new_cap{0};
    uint32_t new_window{0};
    uint32_t new_removal_delay{0};
    int announced_block{0};
    int effective_block{0};
};

/**
 * An active rate-limit mark for one (address, property) pair.
 *
 * See doc/mastercoin/design/RATE-LIMITED-ADDRESSES.md, section 5.1.
 */
struct RateLimitMark {
    int64_t cap{0};                //!< 1 .. MAX_INT_8_BYTES
    uint32_t window_blocks{0};     //!< [RATELIMIT_MIN_WINDOW, RATELIMIT_MAX_WINDOW]
    uint32_t removal_delay{0};     //!< per-mark, [RATELIMIT_REMOVAL_DELAY_MIN, RATELIMIT_REMOVAL_DELAY_MAX]
    int marked_block{0};
    std::optional<PendingRateLimitChange> pending_change;
    //! Block-aggregated counted spends within the active rolling
    //! window: key = confirmation block height, value = cumulative
    //! counted spend in that block (> 0).
    std::map<int, int64_t> spent_by_block;
};

//! (address, propertyId)
using RateLimitKey = std::pair<std::string, uint32_t>;

//! All active rate-limit marks, guarded by cs_tally.
extern std::map<RateLimitKey, RateLimitMark> mapRateLimits;

/** Erases spent_by_block entries outside the rolling window (nBlock - window_blocks, nBlock]. */
void PruneRateLimitWindow(RateLimitMark& mark, int nBlock);

/**
 * Read-only check: would spending amount of propertyId from address
 * at block nBlock stay within the address's rate limit?
 *
 * Returns true when there is no active mark or the feature is not
 * activated. Safe to call during pre-pass checks; does not mutate
 * state. The caller is expected to hold cs_tally.
 */
bool CheckRateLimit(const std::string& address, uint32_t propertyId, int64_t amount, int nBlock);

/**
 * Records a counted spend after CheckRateLimit passed and the
 * balance debit succeeded. The caller is expected to hold cs_tally.
 */
void RecordRateLimitSpend(const std::string& address, uint32_t propertyId, int64_t amount, int nBlock);

/**
 * Block-boundary processing: applies matured pending changes and
 * deterministically prunes expired spend buckets for every mark.
 * Must be called under LOCK(cs_tally).
 */
void ProcessRateLimitBlockBegin(int nBlock);

/** Clears all rate-limit state (used by clear_all_state()). */
void ClearRateLimitState();

} // namespace mastercore

#endif // MASTERCOIN_OMNICORE_RATELIMIT_H
