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
    std::set<uint256> walletHashes;
    std::multimap<int64_t, const interfaces::WalletTx*> txOrdered;
    // getWalletTxs() returns by value; copy it before taking cs_tally so
    // no wallet lock is held while the Omni tally lock is acquired.
    const auto transactions = iWallet.getWalletTxs();
    for (const auto& transaction : transactions) {
        txOrdered.emplace(transaction.order_position, &transaction);
        walletHashes.insert(transaction.tx->GetHash());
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
        // confirmed: the wallet block must still be the active-chain
        // block at the recorded height.
        const CBlockIndex* pindex = GetActiveChain()[blockHeight];
        if (pindex == nullptr || pindex->GetBlockHash() != pwtx->block_hash) continue;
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
        uint32_t blockPosition = pDbTransaction->FetchTransactionPosition(txHash);
        std::string sortKey = strprintf("%010d%010u", blockHeight, blockPosition);
        mapResponse.emplace(sortKey, txHash);
        seenHashes.insert(txHash);
    }

    // Pending (unconfirmed) wallet Omni transactions, listed first so
    // omni_listtransactions matches upstream's my_pending pass instead
    // of silently omitting mempool transactions. Lock order follows
    // LOCK2(cs_tally, cs_pending) in omnicore.cpp.
    {
        LOCK(cs_pending);
        for (const auto& [txHash, pending] : my_pending) {
            (void)pending;
            if (walletHashes.find(txHash) == walletHashes.end()) continue;
            if (seenHashes.find(txHash) != seenHashes.end()) continue;
            std::string sortKey = strprintf("%010d%010u%s", std::numeric_limits<int>::max(), 999999u, txHash.GetHex());
            mapResponse.emplace(sortKey, txHash);
            seenHashes.insert(txHash);
        }
    }
#endif
    return mapResponse;
}


} // namespace mastercore
