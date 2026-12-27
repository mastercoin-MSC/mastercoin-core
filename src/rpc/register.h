// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_RPC_REGISTER_H
#define BITCOIN_RPC_REGISTER_H

#include <bitcoin-build-config.h> // IWYU pragma: keep

/** These are in one header file to avoid creating tons of single-function
 * headers for everything under src/rpc/ */
class CRPCTable;

void RegisterBlockchainRPCCommands(CRPCTable &tableRPC);
void RegisterFeeRPCCommands(CRPCTable&);
void RegisterMempoolRPCCommands(CRPCTable&);
void RegisterMiningRPCCommands(CRPCTable &tableRPC);
void RegisterNodeRPCCommands(CRPCTable&);
void RegisterNetRPCCommands(CRPCTable&);
void RegisterOutputScriptRPCCommands(CRPCTable&);
void RegisterRawTransactionRPCCommands(CRPCTable &tableRPC);
void RegisterSignMessageRPCCommands(CRPCTable&);
void RegisterSignerRPCCommands(CRPCTable &tableRPC);
void RegisterTxoutProofRPCCommands(CRPCTable&);
#ifdef ENABLE_OMNI
void RegisterOmniDataRetrievalRPCCommands(CRPCTable &tableRPC);
#ifdef ENABLE_WALLET
void RegisterOmniTransactionCreationRPCCommands(CRPCTable &tableRPC);
#endif // ENABLE_WALLET
void RegisterOmniPayloadCreationRPCCommands(CRPCTable &tableRPC);
void RegisterOmniRawTransactionRPCCommands(CRPCTable &tableRPC);
void RegisterOmniMiscRPCCommands(CRPCTable &tableRPC);
#endif // ENABLE_OMNI

static inline void RegisterAllCoreRPCCommands(CRPCTable &t)
{
    RegisterBlockchainRPCCommands(t);
    RegisterFeeRPCCommands(t);
    RegisterMempoolRPCCommands(t);
    RegisterMiningRPCCommands(t);
    RegisterNodeRPCCommands(t);
    RegisterNetRPCCommands(t);
    RegisterOutputScriptRPCCommands(t);
    RegisterRawTransactionRPCCommands(t);
    RegisterSignMessageRPCCommands(t);
#ifdef ENABLE_EXTERNAL_SIGNER
    RegisterSignerRPCCommands(t);
#endif // ENABLE_EXTERNAL_SIGNER
    RegisterTxoutProofRPCCommands(t);
#ifdef ENABLE_OMNI
    RegisterOmniMiscRPCCommands(t);
    RegisterOmniDataRetrievalRPCCommands(t);
#ifdef ENABLE_WALLET
    RegisterOmniTransactionCreationRPCCommands(t);
#endif // ENABLE_WALLET
    RegisterOmniPayloadCreationRPCCommands(t);
    RegisterOmniRawTransactionRPCCommands(t);
#endif // ENABLE_OMNI
}

#endif // BITCOIN_RPC_REGISTER_H
