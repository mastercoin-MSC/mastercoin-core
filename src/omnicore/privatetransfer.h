#ifndef BITCOIN_OMNICORE_PRIVATETRANSFER_H
#define BITCOIN_OMNICORE_PRIVATETRANSFER_H

#include <cstdint>
#include <string>
#include <vector>

class CCoinsViewCache;
class CTransaction;

/** Plonky3 private transfers (issue #751): witness-carried Shield /
 * Transfer / Unshield verified through the mastercoin-consensus-ffi
 * C ABI. Everything here is inert unless FEATURE_PRIVATE_TRANSFER is
 * activated for the block being processed. */
namespace mastercore
{
/** (Re)initialize the FFI shielded pool for the active network. */
void InitPrivatePool();
/** Reset the pool to genesis (clear_all_state / startclean). */
void ResetPrivatePool();
/** Hex of the pool WAL snapshot for persistence (empty pre-genesis). */
std::string PrivatePoolSnapshotHex();
/** Restore the pool from a hex WAL snapshot; false keeps old state. */
bool RestorePrivatePoolHex(const std::string& hex);
/** True if the tx carries a candidate MCPT payload in P2WSH witnesses. */
bool HasPrivateTransferCarrier(const CTransaction& tx);
/** Extract, verify and apply one carrier. Returns 0 when accepted,
 *  a negative code when the carrier is present but refused (bad
 *  proof, spent nullifier, over-reserve unshield, malformed carrier,
 *  insufficient transparent balance), and 1 when there is no carrier. */
int ProcessPrivateTransfer(CCoinsViewCache& view, const CTransaction& tx, int nBlock);
}

#endif // BITCOIN_OMNICORE_PRIVATETRANSFER_H
