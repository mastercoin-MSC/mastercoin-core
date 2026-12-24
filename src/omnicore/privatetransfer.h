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
/** Extract, verify and apply one carrier. Returns 0 when accepted,
 *  a negative code when the carrier is present but refused (bad
 *  proof, spent nullifier, over-reserve unshield, malformed or
 *  non-canonical carrier, insufficient transparent balance), and 1
 *  when there is no carrier on input 0. */
int ProcessPrivateTransfer(CCoinsViewCache& view, const CTransaction& tx, int nBlock);
}

#endif // BITCOIN_OMNICORE_PRIVATETRANSFER_H
