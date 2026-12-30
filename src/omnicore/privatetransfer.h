#ifndef BITCOIN_OMNICORE_PRIVATETRANSFER_H
#define BITCOIN_OMNICORE_PRIVATETRANSFER_H

#include <cstdint>
#include <string>
#include <vector>

class CCoinsViewCache;
class CTransaction;

/** Plonky3 private transfers (issue #751): Shield / Transfer /
 * Unshield verified through the mastercoin-consensus-ffi C ABI and
 * carried in exactly one taproot script-path envelope on input 0.
 * Everything here is inert unless FEATURE_PRIVATE_TRANSFER is
 * activated for the block being processed. */
namespace mastercore
{
/** (Re)initialize the FFI shielded pool for the active network. */
void InitPrivatePool();
/** Reset the pool to genesis (clear_all_state / startclean). */
void ResetPrivatePool();
/** Hex of the pool WAL snapshot for persistence, into `out` (empty
 *  for a genuinely empty pool). Returns false on an FFI snapshot
 *  error and leaves `out` empty: an error must never alias to the
 *  empty-pool snapshot, so callers have to fail closed instead of
 *  persisting, hashing or rolling back to an empty pool. */
bool PrivatePoolSnapshotHex(std::string& out);
/** Restore the pool from a hex WAL snapshot; false keeps old state. */
bool RestorePrivatePoolHex(const std::string& hex);
/** Shielded-pool supply for a property (0 when uninitialized). */
uint64_t PrivatePoolSupply(uint32_t propertyId);
/** Read-only snapshot of shielded-pool capacity, exit-reserve state, and root. */
struct PrivatePoolInfo {
    uint64_t note_count{0};
    uint64_t entry_cap{0};
    uint64_t tree_capacity{0};
    uint64_t remaining_entry_slots{0};
    bool exit_only_mode{false};
    bool terminal_drain_mode{false};
    bool has_root{false};
    std::string current_note_root_hex;
};
/** Hard DoS cap on leaves per GetPrivatePoolLeaves() call (matches MCPT_MAX_LEAVES_PAGE). */
constexpr uint64_t MAX_PRIVATE_POOL_LEAVES_PAGE = 4096;
/** Read pool capacity, exit-only status, and current Merkle root. False on FFI error. */
bool GetPrivatePoolInfo(PrivatePoolInfo& out);
/** Read up to `max_count` (<= MAX_PRIVATE_POOL_LEAVES_PAGE) ordered 64-hex note commitments
 *  starting at `start_index`, writing total tree leaf count to `total_out`. False on error. */
bool GetPrivatePoolLeaves(uint64_t start_index,
                          uint64_t max_count,
                          std::vector<std::string>& leaves_out,
                          uint64_t& total_out);
/** True if a 32-byte nullifier is spent in the shielded pool (fails closed as true on error). */
bool IsPrivateNullifierSpent(const unsigned char nullifier[32]);
/** Strict canonical parse of one tapscript carrier leaf:
 *  OP_0 OP_IF <520-byte MCPT wire slices> OP_ENDIF <32-byte x-only
 *  key> OP_CHECKSIG. On success `wire` holds the full concatenated
 *  wire and `xonly` the leaf key; any non-minimal push, short
 *  non-final slice, extra opcode, or trailing byte is refused. */
bool ExtractPrivateTransferWire(const std::vector<unsigned char>& leaf,
                                std::vector<unsigned char>& wire,
                                std::vector<unsigned char>& xonly);
/** True only when input 0 spends a P2TR output and its script-path
 *  leaf is an MCPT candidate (starts OP_0 OP_IF, first push starts
 *  with "MCPT"). Later inputs are never inspected, and a P2WSH
 *  input is never a carrier. */
bool HasPrivateTransferCarrier(CCoinsViewCache& view, const CTransaction& tx);
/** Public (non-proof) fields decoded from an MCPT wire, for RPC
 *  display only. Proof and memo bytes are never retained: only
 *  their lengths are reported. */
struct PrivateTransferPublicInfo {
    uint8_t network{0};
    uint8_t mode{0};
    uint32_t property_id{0};
    uint64_t delta{0};
    bool has_bound_account{false};
    std::vector<unsigned char> bound_account; //!< 33 bytes when present
    std::vector<unsigned char> merkle_root; //!< 32 bytes
    std::vector<std::vector<unsigned char>> nullifiers; //!< 2 x 32 bytes
    std::vector<std::vector<unsigned char>> new_commitments; //!< 2 x 32 bytes
    bool has_shield_auth{false};
    std::vector<unsigned char> shield_auth_pubkey; //!< 33 bytes when present
    uint64_t shield_auth_nonce{0};
    size_t memo_len{0};
    size_t proof_len{0};
};
/** Witness-only classification of a stored carrier tx: true when
 *  input 0's script-path leaf is an MCPT candidate. Unlike
 *  HasPrivateTransferCarrier this needs no coins view, so it can
 *  classify transactions read back from COmniTransactionDB (which
 *  persists the witness). It performs no validation or pool work. */
bool IsPrivateTransferCarrier(const CTransaction& tx);
/** True only for the exact canonical taproot script-path witness
 *  ProcessPrivateTransfer accepts structurally: input 0's stack is
 *  exactly [64-byte signature, MCPT leaf, 33-byte control block]
 *  with a 0xc0/0xc1 leaf version whose internal key matches the
 *  leaf's x-only key, and the leaf envelope extracts cleanly. A
 *  P2WSH witness (e.g. [leaf, redeemScript]) never satisfies this.
 *  Witness-only; performs no proof, pool or prevout checks. */
bool HasCanonicalPrivateTransferWitness(const CTransaction& tx);
/** Decode the public fields of a carrier tx into `out`. Returns
 *  false when the tx is not a carrier or its wire is malformed;
 *  proof bytes are skipped, never copied into `out`. */
bool DecodePrivateTransferPublicInfo(const CTransaction& tx, PrivateTransferPublicInfo& out);
/** Extract, verify and apply one carrier. Returns 0 when accepted,
 *  a negative code when the carrier is present but refused (bad
 *  proof, spent nullifier, over-reserve unshield, malformed or
 *  non-canonical carrier, insufficient transparent balance), and 1
 *  when there is no carrier on input 0. */
int ProcessPrivateTransfer(CCoinsViewCache& view, const CTransaction& tx, int nBlock);
}

#endif // BITCOIN_OMNICORE_PRIVATETRANSFER_H
