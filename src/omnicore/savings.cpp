#include <omnicore/savings.h>

#include <omnicore/omnicore.h>

#include <algorithm>
#include <vector>

namespace mastercore
{
std::map<std::string, SavingsMark> mapSavingsMarks;
std::map<uint256, PendingReversibleSend> mapPendingReversibleSends;

void ClearSavingsState()
{
    mapSavingsMarks.clear();
    mapPendingReversibleSends.clear();
}

void ProcessSavingsBlockBegin(int nBlock)
{
    LOCK(cs_tally);

    // Pass 1: finalize expired pending sends, in deterministic
    // (created_block, created_tx_idx, txid) order (spec s.5.3).
    if (!mapPendingReversibleSends.empty()) {
        std::vector<PendingReversibleSend> vExpired;
        for (const auto& kv : mapPendingReversibleSends) {
            if (kv.second.expiry_block <= nBlock) {
                vExpired.push_back(kv.second);
            }
        }
        std::sort(vExpired.begin(), vExpired.end(), [](const PendingReversibleSend& a, const PendingReversibleSend& b) {
            if (a.created_block != b.created_block) return a.created_block < b.created_block;
            if (a.created_tx_idx != b.created_tx_idx) return a.created_tx_idx < b.created_tx_idx;
            return a.txid < b.txid;
        });
        for (const auto& p : vExpired) {
            if (mapPendingReversibleSends.find(p.txid) == mapPendingReversibleSends.end()) continue;
            update_tally_map(p.sender, p.property_id, -p.amount, SAVINGS_RESERVE);
            if (isAddressFrozen(p.sender, p.property_id)) {
                update_tally_map(p.sender, p.property_id, p.amount, BALANCE);
            } else {
                update_tally_map(p.receiver, p.property_id, p.amount, BALANCE);
            }
            mapPendingReversibleSends.erase(p.txid);
        }
    }

    // Pass 2: apply matured savings-mark changes, in address order (spec s.5.3).
    for (auto it = mapSavingsMarks.begin(); it != mapSavingsMarks.end();) {
        SavingsMark& mark = it->second;
        if (mark.compromised || !mark.pending_change.has_value() || mark.pending_change->effective_block > nBlock) {
            ++it;
            continue;
        }
        if (mark.pending_change->is_removal) {
            it = mapSavingsMarks.erase(it);
            continue;
        }
        mark.guardian = mark.pending_change->new_guardian;
        mark.window_blocks = mark.pending_change->new_window;
        mark.pending_change.reset();
        ++it;
    }
}

} // namespace mastercore
