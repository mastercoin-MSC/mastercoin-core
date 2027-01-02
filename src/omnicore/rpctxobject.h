#ifndef BITCOIN_OMNICORE_RPCTXOBJECT_H
#define BITCOIN_OMNICORE_RPCTXOBJECT_H

#include <univalue.h>

#include <string>

class uint256;
class CMPTransaction;
class CTransaction;

namespace interfaces {
class Wallet;
} // namespace interfaces

class PrevTxsEntry;

int GetTxConfirmations(int blockHeight, int chainHeight, bool fBlockInActiveChain);

int populateRPCTransactionObject(const uint256& txid, UniValue& txobj, const std::string& filterAddress = {}, bool extendedDetails = false, const std::string& extendedDetailsFilter = {}, interfaces::Wallet* iWallet = nullptr);
/** Shared recorded-carrier predicate for the explorer RPCs (issue
 *  #751): true only when a transaction can only have been recorded
 *  by the consensus carrier path in ProcessTransaction -- the
 *  private-transfer feature was activated at `recordedBlock`, the
 *  tx is not in the MPTX list, and input 0 is a proven P2TR MCPT
 *  carrier (persisted prevout via the coins cache when available,
 *  else the exact canonical taproot witness shape). This refuses
 *  forged carriers recorded through the Class A / DEx-payment path
 *  (e.g. pre-activation or P2WSH witnesses with dust to the Exodus
 *  address), which share the same transaction DB. The caller must
 *  already have confirmed the record itself (FetchTransactionRecord
 *  / GetTransaction) for this tx at `recordedBlock`. */
bool IsRecordedShieldedCarrier(const CTransaction& tx, int recordedBlock);
/** Builds the RPC object for a recorded MCPT shielded carrier (issue
 *  #751). Returns 0 on success, or MP_TX_IS_NOT_OMNI_PROTOCOL when the
 *  txid was not recorded as a carrier, so callers keep the usual -5.
 *  A verified recorded carrier whose wire is malformed is described
 *  by a minimal invalid object, so a txid returned by
 *  omni_listblocktransactions never fails here. */
int populateRPCShieldedTransferObject(const uint256& txid, UniValue& txobj);
/** Explorer dispatch shared by omni_gettransaction and
 *  omni_gettransactions: a recorded non-MPTX shielded carrier is
 *  described before Omni payload parsing, mirroring the consensus
 *  carrier priority, so a carrier that also carries an (unexecuted)
 *  Omni marker output is not hidden behind that marker. Otherwise
 *  the result is exactly populateRPCTransactionObject's. */
int populateRPCExplorerTransactionObject(const uint256& txid, UniValue& txobj, interfaces::Wallet* iWallet = nullptr);
/** Pure builder used by the recorded lookup above; false if not a carrier. */
bool populateRPCShieldedTransferObject(const CTransaction& tx, int blockHeight, int confirmations, bool valid, UniValue& txobj);
int populateRPCTransactionObject(const CTransaction& tx, std::vector<PrevTxsEntry> inputs, UniValue& txobj, const std::string& filterAddress = {}, bool extendedDetails = false, const std::string& extendedDetailsFilter = {}, int blockHeight = 0, interfaces::Wallet* iWallet = nullptr);

void populateRPCTypeInfo(CMPTransaction& mp_obj, UniValue& txobj, uint32_t txType, bool extendedDetails, std::string extendedDetailsFilter, int confirmations, interfaces::Wallet* iWallet = nullptr);

void populateRPCTypeSimpleSend(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeSendToMany(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeSendToOwners(CMPTransaction& omniObj, UniValue& txobj, bool extendedDetails, std::string extendedDetailsFilter, interfaces::Wallet* iWallet = nullptr);
void populateRPCTypeSendAll(CMPTransaction& omniObj, UniValue& txobj, int confirmations);
void populateRPCTypeTradeOffer(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeMetaDExTrade(CMPTransaction& omniObj, UniValue& txobj, bool extendedDetails);
void populateRPCTypeMetaDExCancelPrice(CMPTransaction& omniObj, UniValue& txobj, bool extendedDetails);
void populateRPCTypeMetaDExCancelPair(CMPTransaction& omniObj, UniValue& txobj, bool extendedDetails);
void populateRPCTypeMetaDExCancelEcosystem(CMPTransaction& omniObj, UniValue& txobj, bool extendedDetails);
void populateRPCTypeAcceptOffer(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeCreatePropertyFixed(CMPTransaction& omniObj, UniValue& txobj, int confirmations);
void populateRPCTypeCreatePropertyVariable(CMPTransaction& omniObj, UniValue& txobj, int confirmations);
void populateRPCTypeCreatePropertyManual(CMPTransaction& omniObj, UniValue& txobj, int confirmations);
void populateRPCTypeCloseCrowdsale(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeGrant(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeRevoke(CMPTransaction& omniOobj, UniValue& txobj);
void populateRPCTypeSendNonFungible(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeSetNonFungibleData(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeChangeIssuer(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeActivation(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeEnableFreezing(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeDisableFreezing(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeFreezeTokens(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeUnfreezeTokens(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeAddDelegate(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeRemoveDelegate(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCTypeAnyData(CMPTransaction& omniObj, UniValue& txobj);

void populateRPCExtendedTypeSendToOwners(const uint256 txid, std::string extendedDetailsFilter, UniValue& txobj, uint16_t version, int txBlock, interfaces::Wallet* iWallet = nullptr);
void populateRPCExtendedTypeGrantNonFungible(CMPTransaction& omniObj, UniValue& txobj);
void populateRPCExtendedTypeMetaDExTrade(const uint256& txid, uint32_t propertyIdForSale, int64_t amountForSale, UniValue& txobj);
void populateRPCExtendedTypeMetaDExCancel(const uint256& txid, UniValue& txobj);

int populateRPCDExPurchases(const CTransaction& wtx, UniValue& purchases, std::string filterAddress, interfaces::Wallet* iWallet = nullptr);
int populateRPCSendAllSubSends(const uint256& txid, UniValue& subSends);

bool showRefForTx(uint32_t txType);

#endif // BITCOIN_OMNICORE_RPCTXOBJECT_H
