// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_TXHISTORYSORTKEY_H
#define BITCOIN_QT_TXHISTORYSORTKEY_H

#include <cstdlib>
#include <string>

// Wallet history sort keys emitted by FetchWalletOmniTransactions()
// (src/omnicore/walletfetchtxs.cpp) are currently formatted with
// strprintf("%010d%010d", blockHeight, blockPosition): a 10-digit block
// height followed by a 10-digit in-block position, 20 characters total.
// Keys written before that widening used a 6-digit block height with the
// same 10-digit position, 16 characters total. Parse both layouts so the
// Qt history dialog keeps working with current keys without dropping the
// legacy fallback. Returns false (leaving both outputs untouched) for any
// other length.
inline bool ParseWalletHistorySortKey(const std::string& sortKey, int& blockHeight, int& blockByteOffset)
{
    if (sortKey.length() == 20) {
        blockHeight = std::atoi(sortKey.substr(0, 10).c_str());
        blockByteOffset = std::atoi(sortKey.substr(10, 10).c_str());
        return true;
    }
    if (sortKey.length() == 16) {
        blockHeight = std::atoi(sortKey.substr(0, 6).c_str());
        blockByteOffset = std::atoi(sortKey.substr(6, 10).c_str());
        return true;
    }
    return false;
}

#endif // BITCOIN_QT_TXHISTORYSORTKEY_H
