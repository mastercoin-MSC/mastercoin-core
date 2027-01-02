#ifndef BITCOIN_OMNICORE_UTILSBITCOIN_H
#define BITCOIN_OMNICORE_UTILSBITCOIN_H

#include <omnicore/validationinterface.h>

#include <stdint.h>
#include <optional>

#include <uint256.h>

class CScript;

namespace mastercore
{
/** Returns the current chain length. */
int GetHeight();
/** Returns the timestamp of the latest block. */
uint32_t GetLatestBlockTime();
/** Used to inform the node is in initial block download. */
bool IsInitialBlockDownload();
/** Used to inform the node is in processing a block. */
bool IsProcessingBlock();
/** Returns the active chain. */
const CChainIndex& GetActiveChain();
/**
 * Looks up `blockHeight` on Bitcoin Core's live active chain (falling back to
 * COmniValidationInterface's cached chain only in isolated unit tests with no
 * ChainstateManager). Populates `chainHeightOut` with the current active tip
 * height, and when `blockHeight` is on the active chain, populates
 * `blockHashOut` and `blockTimeOut` and returns true.
 */
bool GetCanonicalActiveBlockInfo(int blockHeight, int& chainHeightOut, uint256& blockHashOut, int64_t& blockTimeOut);
/** Abort the node. */
void MayAbortNode(const std::string& message);

std::optional<std::pair<unsigned int, uint256>> AddressToUint(const std::string& address);
std::optional<std::pair<unsigned int, uint256>> ScriptToUint(const CScript& scriptPubKey);

bool MainNet();
bool TestNet();
bool SigNet();
bool RegTest();
bool UnitTest();
bool isNonMainNet();
}

#endif // BITCOIN_OMNICORE_UTILSBITCOIN_H
