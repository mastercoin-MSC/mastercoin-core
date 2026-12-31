#ifndef BITCOIN_OMNICORE_DBTXLIST_H
#define BITCOIN_OMNICORE_DBTXLIST_H

#include <cstdint>
#include <omnicore/dbbase.h>
#include <omnicore/nftdb.h>

#include <fs.h>
#include <uint256.h>

#include <stdint.h>

#include <set>
#include <string>

/** LevelDB based storage for transactions, with txid as key and validity bit, and other data as value.
 */
class CMPTxList : public CDBBase
{
    struct CTxKey;
    bool getTX(const uint256& txid, CTxKey& key, int64_t& value);
public:
    CMPTxList(const fs::path& path, bool fWipe);
    virtual ~CMPTxList();

    void recordTX(const uint256& txid, bool fValid, int nBlock, unsigned int type, uint64_t nValue);
    void recordPaymentTX(const uint256& txid, bool fValid, int nBlock, unsigned int vout, unsigned int propertyId, uint64_t nValue, const std::string& buyer, const std::string& seller);
    void recordMetaDExCancelTX(const uint256 &txidMaster, const uint256& txidSub, bool fValid, int nBlock, unsigned int propertyId, uint64_t nValue);
    /** Records a "send all" sub record. */
    void recordSendAllSubRecord(const uint256& txid, int nBlock, int subRecordNumber, uint32_t propertyId, int64_t nvalue);
    /** Records the range awarded in a grant applied to a non-fungible property. */
    void RecordNonFungibleGrant(const uint256 &txid, int64_t start, int64_t end);

    void deleteTransactions(const std::set<uint256>& txs, int block);

    uint256 findMetaDExCancel(const uint256& txid);
    /** Returns the number of sub records. */
    int getNumberOfSubRecords(const uint256& txid);
    int getNumberOfMetaDExCancels(const uint256& txid);
    bool getPurchaseDetails(const uint256& txid, int purchaseNumber, std::string* buyer, std::string* seller, uint64_t* vout, uint64_t *propertyId, uint64_t* nValue);
    /** Retrieves details about a "metadex cancel" record. */
    bool getMetaDExCancelDetails(const uint256& txid, int subSend, uint32_t& propertyId, int64_t& amount);
    /** Retrieves details about a "send all" record. */
    bool getSendAllDetails(const uint256& txid, int subSend, uint32_t& propertyId, int64_t& amount);
    /** Retrieves details about the range awarded in a grant to a non-fungible property. */
    std::pair<int64_t,int64_t> GetNonFungibleGrant(const uint256& txid);

    int getMPTransactionCountTotal();
    int getMPTransactionCountBlock(int block);
    /** Returns a list of all Omni transactions in the given block range. */
    int GetOmniTxsInBlockRange(int blockFirst, int blockLast, std::set<uint256>& retTxs);

    int getDBVersion();
    int setDBVersion();

    bool existsMPTX(const uint256& txid);
    bool getValidMPTX(const uint256& txid, int* block = nullptr, unsigned int* type = nullptr, uint64_t* nAmended = nullptr);
    /** Single-lookup existence + block height for a recorded Omni tx
     *  (valid or not). Returns false when no record exists, so callers
     *  never act on a default height from a failed second lookup. The
     *  caller must hold cs_tally (see FetchWalletOmniTransactions). */
    bool getMPTXBlock(const uint256& txid, int& block);

    std::set<int> GetSeedBlocks(int startHeight, int endHeight);
    std::map<uint256, int> LoadValidTxs(int blockHeight, const std::set<int>& txtypes = {});
    bool CheckForFreezeTxs(int blockHeight);
    bool CheckForActivationTxs(int blockHeight);

    void printStats();
    void printAll();

    bool isMPinBlockRange(int, int);
};

namespace mastercore
{
    //! LevelDB based storage for transactions, with txid as key and validity bit, and other data as value
    extern CMPTxList* pDbTransactionList;
}


#endif // BITCOIN_OMNICORE_DBTXLIST_H
