# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
# Omni (Mastercoin) layer library, ported from develop's
# src/Makefile.omnicore.include onto Bitcoin Core v32.1 CMake.
add_library(bitcoin_omnicore STATIC EXCLUDE_FROM_ALL
  activation.cpp
  coinscache.cpp
  consensushash.cpp
  convert.cpp
  createpayload.cpp
  createtx.cpp
  dbaddress.cpp
  dbbase.cpp
  dbfees.cpp
  dbspinfo.cpp
  dbstolist.cpp
  dbtradelist.cpp
  dbtransaction.cpp
  dbtxlist.cpp
  dex.cpp
  encoding.cpp
  log.cpp
  mdex.cpp
  mempool.cpp
  misc.cpp
  nftdb.cpp
  notifications.cpp
  omnicore.cpp
  parse_string.cpp
  parsing.cpp
  pending.cpp
  persistence.cpp
  rpc.cpp
  rpcmbstring.cpp
  rpcpayload.cpp
  rpcrawtx.cpp
  rpcrequirements.cpp
  rpctxobject.cpp
  rpcvalues.cpp
  rules.cpp
  script.cpp
  seedblocks.cpp
  sp.cpp
  sto.cpp
  tally.cpp
  tx.cpp
  utilsbitcoin.cpp
  utilsui.cpp
  validationinterface.cpp
  version.cpp
  walletfetchtxs.cpp
  wallettxbuilder.cpp
  walletutils.cpp
  $<$<TARGET_EXISTS:bitcoin_wallet>:rpctx.cpp>
)
target_include_directories(bitcoin_omnicore PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(bitcoin_omnicore
  PRIVATE
    core_interface
    bitcoin_common
    bitcoin_util
    univalue
    secp256k1
    leveldb
    $<TARGET_NAME_IF_EXISTS:bitcoin_wallet>
    $<TARGET_NAME_IF_EXISTS:Boost::headers>
)
