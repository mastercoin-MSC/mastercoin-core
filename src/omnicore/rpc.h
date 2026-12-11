/*
 * To change this license header, choose License Headers in Project Properties.
 * To change this template file, choose Tools | Templates
 * and open the template in the editor.
 */

/*
 * File:   rpc.h
 * Author: dexx
 *
 * Created on 13. Oktober 2016, 23:32
 */

#ifndef BITCOIN_OMNICORE_RPC_H
#define BITCOIN_OMNICORE_RPC_H

#include <omnicore/dbspinfo.h>

#include <cstdint>
#include <string>

class UniValue;

/** Throws a JSONRPCError, depending on error code. */
void PopulateFailure(int error);

/** Ensures interface isn't in the middle of block processing. */
void EnsureNotProcessingBlock();

/** Populates a JSON object with the balance of an address for a property. */
bool BalanceToJSON(const std::string& address, uint32_t property, UniValue& balance_obj, bool divisible);

/** Populates a JSON object with the details of a property. */
void PropertyToJSON(const CMPSPInfo::Entry& sProperty, UniValue& property_obj);

#endif // BITCOIN_OMNICORE_RPC_H
