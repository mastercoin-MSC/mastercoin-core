#ifndef BITCOIN_OMNICORE_DBTRANSACTION_H
#define BITCOIN_OMNICORE_DBTRANSACTION_H

#include <omnicore/dbbase.h>

#include <fs.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <stdint.h>

#include <string>
#include <vector>

/** LevelDB based storage for storing Omni transaction validation and position in block data.
 */
class COmniTransactionDB : public CDBBase
{
public:
    COmniTransactionDB(const fs::path& path, bool fWipe);
    virtual ~COmniTransactionDB();

    /** Stores block height, position in block, block time and validation result for a transaction. */
    void RecordTransaction(const CTransaction& tx, int block, uint32_t posInBlock, int processingResult);

    /** Deletes transactions in case of rollback. */
    void DeleteTransactions(const std::set<uint256>& txs);

    /** Returns the position of a transaction in a block. */
    uint32_t FetchTransactionPosition(const uint256& txid);

    /** Fills block height, position in block and validity (stored
     *  processing result was 0) for a recorded transaction. Returns
     *  false when the transaction was never recorded. */
    bool FetchTransactionRecord(const uint256& txid, int& blockHeight, uint32_t& posInBlock, bool& valid);

    /** Returns the reason why a transaction is invalid. */
    std::string FetchInvalidReason(const uint256& txid);

    /** Returns transaction, block and blockTime. */
    bool GetTransaction(const uint256& txid, CTransactionRef& tx, int& block);
};

namespace mastercore
{
    //! LevelDB based storage for storing Omni transaction validation and position in block data
    extern COmniTransactionDB* pDbTransaction;
}

#endif // BITCOIN_OMNICORE_DBTRANSACTION_H

