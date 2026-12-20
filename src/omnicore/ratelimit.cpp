// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/ratelimit.h>

#include <omnicore/rules.h>

#include <cstdint>
#include <map>
#include <string>

namespace mastercore
{

std::map<RateLimitKey, RateLimitMark> mapRateLimits;

void PruneRateLimitWindow(RateLimitMark& mark, int nBlock)
{
    const int64_t cutoff = static_cast<int64_t>(nBlock) - static_cast<int64_t>(mark.window_blocks);
    for (auto it = mark.spent_by_block.begin(); it != mark.spent_by_block.end();) {
        if (static_cast<int64_t>(it->first) <= cutoff) {
            it = mark.spent_by_block.erase(it);
        } else {
            ++it;
        }
    }
}

bool CheckRateLimit(const std::string& address, uint32_t propertyId, int64_t amount, int nBlock)
{
    if (mapRateLimits.empty() || !IsFeatureActivated(FEATURE_RATELIMIT, nBlock)) {
        return true;
    }

    const auto it = mapRateLimits.find(RateLimitKey(address, propertyId));
    if (it == mapRateLimits.end()) {
        return true;
    }

    const RateLimitMark& mark = it->second;
    const int64_t cutoff = static_cast<int64_t>(nBlock) - static_cast<int64_t>(mark.window_blocks);
    int64_t window_spent = 0;
    for (const auto& entry : mark.spent_by_block) {
        if (static_cast<int64_t>(entry.first) > cutoff) {
            window_spent += entry.second;
        }
    }

    // Overflow-safe form of: window_spent + amount > mark.cap
    if (amount < 0 || amount > mark.cap || window_spent > mark.cap - amount) {
        return false;
    }
    return true;
}

void RecordRateLimitSpend(const std::string& address, uint32_t propertyId, int64_t amount, int nBlock)
{
    if (!IsFeatureActivated(FEATURE_RATELIMIT, nBlock)) {
        return;
    }

    auto it = mapRateLimits.find(RateLimitKey(address, propertyId));
    if (it == mapRateLimits.end()) {
        return;
    }

    RateLimitMark& mark = it->second;
    PruneRateLimitWindow(mark, nBlock);
    mark.spent_by_block[nBlock] += amount;
}

void ProcessRateLimitBlockBegin(int nBlock)
{
    // Hard activation guard (CP-06/CP-15): while parked, block-begin
    // processing must not mutate rate-limit state.
    if (!IsFeatureActivated(FEATURE_RATELIMIT, nBlock)) {
        return;
    }

    if (mapRateLimits.empty()) {
        return;
    }

    for (auto it = mapRateLimits.begin(); it != mapRateLimits.end();) {
        RateLimitMark& mark = it->second;
        if (mark.pending_change.has_value() && mark.pending_change->effective_block <= nBlock) {
            if (mark.pending_change->is_removal) {
                it = mapRateLimits.erase(it);
                continue;
            }
            mark.cap = mark.pending_change->new_cap;
            mark.window_blocks = mark.pending_change->new_window;
            mark.removal_delay = mark.pending_change->new_removal_delay;
            mark.pending_change.reset();
        }
        PruneRateLimitWindow(mark, nBlock);
        ++it;
    }
}

void ClearRateLimitState()
{
    mapRateLimits.clear();
}

} // namespace mastercore
