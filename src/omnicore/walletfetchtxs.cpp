/**
 * @file walletfetchtxs.cpp
 *
 * The fetch functions provide a sorted list of transaction hashes ordered by block,
 * position in block and position in wallet including STO receipts.
 */

#include <omnicore/walletfetchtxs.h>

#include <omnicore/convert.h>
#include <omnicore/dbstolist.h>
#include <omnicore/dbtransaction.h>
#include <omnicore/dbtxlist.h>
#include <omnicore/log.h>
#include <omnicore/omnicore.h>
#include <omnicore/pending.h>
#include <omnicore/utilsbitcoin.h>

#include <init.h>
#include <interfaces/wallet.h>
#include <validation.h>
#include <sync.h>
#include <tinyformat.h>
#ifdef ENABLE_WALLET
#include <omnicore/walletutils.h>
#include <wallet/wallet.h>
#endif

#include <boost/algorithm/string.hpp>

#include <stdint.h>
#include <algorithm>
#include <limits>
#include <list>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace mastercore
{

/**
 * Returns an ordered list of Omni transactions including STO receipts that are relevant to the wallet.
 *
 * Ignores order in the wallet (which can be skewed by watch addresses) and utilizes block height and position within block.
 */
std::map<std::string, uint256> FetchWalletOmniTransactions(interfaces::Wallet& iWallet, unsigned int count, int startBlock, int endBlock)
{
    std::map<std::string, uint256> mapResponse;
#ifdef ENABLE_WALLET
    std::set<uint256> seenHashes;
    std::map<uint256, int64_t> walletOrderPos;
    std::multimap<int64_t, const interfaces::WalletTx*> txOrdered;
    // getWalletTxs() returns by value; copy it before taking cs_tally so
    // no wallet lock is held while the Omni tally lock is acquired.
    const auto transactions = iWallet.getWalletTxs();
    for (const auto& transaction : transactions) {
        txOrdered.emplace(transaction.order_position, &transaction);
        walletOrderPos.emplace(transaction.tx->GetHash(), transaction.order_position);
    }

    // Every LevelDB read below races with BlockConnected /
    // BlockDisconnected (recordTX, deleteTransactions, CDBBase::nRead /
    // nWritten) unless cs_tally is held, as in upstream. Hold it for the
    // whole scan so existence, height and position form one snapshot.
    LOCK(cs_tally);

    // Iterate backwards through wallet transactions until we have count items to return:
    for (std::multimap<int64_t, const interfaces::WalletTx*>::reverse_iterator it = txOrdered.rbegin(); it != txOrdered.rend(); ++it) {
        const interfaces::WalletTx* pwtx = it->second;
        const uint256& txHash = pwtx->tx->GetHash();
        if (pwtx->block_hash.IsNull()) {
            // Unconfirmed: handled by the my_pending pass below, never
            // listed as a confirmed transaction.
            continue;
        }
        int blockHeight = 0;
        // List every recorded Omni transaction, valid or not: upstream
        // used exists() here, and omni_listtransactions must surface
        // invalid wallet transactions with valid=false/invalidreason
        // (rpctxobject.cpp). One checked lookup replaces the old
        // existsMPTX() + (void)getValidMPTX() pair: a record deleted by
        // a reorg rewind between the two reads used to fall through
        // with blockHeight == 0 and pass a startBlock of 0.
        if (!pDbTransactionList->getMPTXBlock(txHash, blockHeight)) continue;
        if (blockHeight <= 0) continue;
        if (blockHeight < startBlock || blockHeight > endBlock) continue;
        // A block disconnected by invalidateblock (whose Omni rewind is
        // deferred to the next BlockConnected) must not be listed as
        // confirmed: query Bitcoin Core's live active chain rather than
        // COmniValidationInterface's deferred chain view.
        int activeChainHeight = 0;
        uint256 activeBlockHash;
        int64_t activeBlockTime = 0;
        if (!GetCanonicalActiveBlockInfo(blockHeight, activeChainHeight, activeBlockHash, activeBlockTime) ||
            activeBlockHash != pwtx->block_hash) {
            continue;
        }
        uint32_t blockPosition = pDbTransaction->FetchTransactionPosition(txHash);
        std::string sortKey = strprintf("%010d%010u", blockHeight, blockPosition);
        mapResponse.emplace(sortKey, txHash);
        seenHashes.insert(txHash);
        if (mapResponse.size() >= count) break;
    }

    // Insert STO receipts - receiving an STO has no inbound transaction to the wallet, so we will insert these manually into the response
    auto mySTOReceipts = pDbStoList->getMySTOReceipts({}, startBlock, endBlock, iWallet);
    for (const auto& [blockHeight, txHash] : mySTOReceipts) {
        if (seenHashes.find(txHash) != seenHashes.end()) continue; // an STO may already be in the wallet if we sent it
        int activeChainHeight = 0;
        uint256 activeBlockHash;
        int64_t activeBlockTime = 0;
        if (blockHeight <= 0 || !GetCanonicalActiveBlockInfo(blockHeight, activeChainHeight, activeBlockHash, activeBlockTime)) {
            continue;
        }
        uint32_t blockPosition = pDbTransaction->FetchTransactionPosition(txHash);
        std::string sortKey = strprintf("%010d%010u", blockHeight, blockPosition);
        mapResponse.emplace(sortKey, txHash);
        seenHashes.insert(txHash);
    }

    // Pending (unconfirmed) wallet Omni transactions, listed first so
    // omni_listtransactions matches upstream's my_pending pass instead
    // of silently omitting mempool transactions. Format the sort key in
    // the 20-digit "%010d%010d" layout expected by ParseWalletHistorySortKey
    // (qt/txhistorysortkey.h) using wallet order_position (matching upstream's
    // order_pos tie-break rather than raw txid order). Lock order follows
    // LOCK2(cs_tally, cs_pending) in omnicore.cpp.
    constexpr int PENDING_SENTINEL_HEIGHT = 999999999;
    if (PENDING_SENTINEL_HEIGHT >= startBlock && PENDING_SENTINEL_HEIGHT <= endBlock) {
        LOCK(cs_pending);
        for (const auto& [txHash, pending] : my_pending) {
            (void)pending;
            const auto orderIt = walletOrderPos.find(txHash);
            if (orderIt == walletOrderPos.end()) continue;
            if (seenHashes.find(txHash) != seenHashes.end()) continue;
            int pendingPos = static_cast<int>(
                std::clamp<int64_t>(orderIt->second, 0, std::numeric_limits<int>::max()));
            std::string sortKey = strprintf("%010d%010d", std::numeric_limits<int>::max(), pendingPos);
            while (mapResponse.find(sortKey) != mapResponse.end() &&
                   pendingPos < std::numeric_limits<int>::max()) {
                ++pendingPos;
                sortKey = strprintf("%010d%010d", std::numeric_limits<int>::max(), pendingPos);
            }
            mapResponse.emplace(sortKey, txHash);
            seenHashes.insert(txHash);
        }
    }
#endif
    return mapResponse;
}


} // namespace mastercore
