// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_TXHISTORYSORTKEY_H
#define BITCOIN_QT_TXHISTORYSORTKEY_H

#include <cstddef>
#include <limits>
#include <string>

// Wallet history sort keys emitted by FetchWalletOmniTransactions()
// (src/omnicore/walletfetchtxs.cpp) are currently formatted with
// strprintf("%010d%010d", blockHeight, blockPosition): a 10-digit block
// height followed by a 10-digit in-block position, 20 characters total.
// Keys written before that widening used a 6-digit block height with the
// same 10-digit position, 16 characters total. Parse both layouts so the
// Qt history dialog keeps working with current keys without dropping the
// legacy fallback. Rejects any other length, any non-ASCII-digit character,
// or any field exceeding INT_MAX without touching the outputs.
inline bool ParseWalletHistorySortKey(const std::string& sortKey, int& blockHeight, int& blockByteOffset)
{
    std::size_t heightLen = 0;
    if (sortKey.length() == 20) {
        heightLen = 10;
    } else if (sortKey.length() == 16) {
        heightLen = 6;
    } else {
        return false;
    }

    auto parseField = [&](std::size_t start, std::size_t len, int& out) -> bool {
        constexpr int kMax = std::numeric_limits<int>::max();
        int value = 0;
        for (std::size_t i = 0; i < len; ++i) {
            const char c = sortKey[start + i];
            if (c < '0' || c > '9') {
                return false;
            }
            const int digit = c - '0';
            if (value > (kMax - digit) / 10) {
                return false;
            }
            value = value * 10 + digit;
        }
        out = value;
        return true;
    };

    int parsedHeight = 0;
    int parsedOffset = 0;
    if (!parseField(0, heightLen, parsedHeight) || !parseField(heightLen, 10, parsedOffset)) {
        return false;
    }

    blockHeight = parsedHeight;
    blockByteOffset = parsedOffset;
    return true;
}

#endif // BITCOIN_QT_TXHISTORYSORTKEY_H
