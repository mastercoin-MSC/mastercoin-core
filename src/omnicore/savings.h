#ifndef BITCOIN_OMNICORE_SAVINGS_H
#define BITCOIN_OMNICORE_SAVINGS_H

#include <uint256.h>

#include <stdint.h>
#include <map>
#include <optional>
#include <string>

namespace mastercore
{
/** Maximum concurrent pending reversible sends per sender address
 *  (REVERSIBLE-SENDS: consensus constant bounding COMPROMISED_SWEEP cost). */
const unsigned int MAX_PENDING_SENDS_PER_ADDRESS = 256;

/** A pending change (or removal) of a savings mark, announced with
 *  MSC_TYPE_SAVINGS_MARK subaction 2 and applied at effective_block.
 *  See doc/mastercoin/design/REVERSIBLE-SENDS.md section 5.2.
 */
struct PendingSavingsChange {
    bool is_removal{false};        // true -> delete mark; false -> apply new_guardian & new_window
    std::string new_guardian;      // ignored when is_removal == true
    uint32_t new_window{0};
    int announced_block{0};
    int effective_block{0};
};

/** A savings mark on an address, created by MSC_TYPE_SAVINGS_MARK.
 *  See doc/mastercoin/design/REVERSIBLE-SENDS.md section 5.2.
 */
struct SavingsMark {
    std::string guardian;          // == address for self-reversible mode
    uint32_t window_blocks{0};
    int marked_block{0};
    bool compromised{false};
    std::optional<PendingSavingsChange> pending_change;
};

/** A reversible send whose amount sits in SAVINGS_RESERVE until
 *  expiry_block, unless clawed back or finalized early via
 *  MSC_TYPE_SAVINGS_COMPROMISED. The guardian is snapshotted at
 *  creation time so the send stays self-contained even if the
 *  sender's mark later changes or is removed.
 *  See doc/mastercoin/design/REVERSIBLE-SENDS.md section 5.2.
 */
struct PendingReversibleSend {
    uint256 txid;
    std::string sender;
    std::string receiver;
    std::string guardian;          // snapshotted at creation time (from mark[sender].guardian or sender)
    uint32_t property_id{0};
    int64_t amount{0};
    int created_block{0};
    unsigned int created_tx_idx{0};
    int expiry_block{0};           // created_block + effective_window
};

//! Primary savings-mark state (deterministic iteration via std::map); guarded by cs_tally
extern std::map<std::string, SavingsMark> mapSavingsMarks;
//! Pending reversible sends, keyed by the creating transaction id; guarded by cs_tally
extern std::map<uint256, PendingReversibleSend> mapPendingReversibleSends;

/** Clears all savings state (savings marks and pending reversible sends). */
/** Applies savings block-boundary processing at the start of a block (REVERSIBLE-SENDS s.5.3). */
void ProcessSavingsBlockBegin(int nBlock);

void ClearSavingsState();

}

#endif // BITCOIN_OMNICORE_SAVINGS_H
