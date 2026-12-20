// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/txhistorytests.h>

#include <qt/txhistorysortkey.h>

#include <string>

// Regression test for the wallet history sort-key widening: keys emitted by
// FetchWalletOmniTransactions() are 20 chars ("%010d%010d"), while the Qt
// history dialog previously only parsed the legacy 16-char layout, leaving
// blockHeight and blockByteOffset at their defaults for every row.
void TXHistoryTests::sortKeyTests()
{
    int blockHeight = -1;
    int blockByteOffset = -1;

    // Current 20-char layout: 10-digit height + 10-digit position.
    QVERIFY(ParseWalletHistorySortKey("00008500000000001234", blockHeight, blockByteOffset));
    QCOMPARE(blockHeight, 850000);
    QCOMPARE(blockByteOffset, 1234);

    // Zero height with a wallet position (pending-style key).
    QVERIFY(ParseWalletHistorySortKey("00000000000000005678", blockHeight, blockByteOffset));
    QCOMPARE(blockHeight, 0);
    QCOMPARE(blockByteOffset, 5678);

    // Maximum-ish values stay in range.
    QVERIFY(ParseWalletHistorySortKey("00021474832147483647", blockHeight, blockByteOffset));
    QCOMPARE(blockHeight, 2147483);
    QCOMPARE(blockByteOffset, 2147483647);

    // Legacy 16-char layout: 6-digit height + 10-digit position.
    QVERIFY(ParseWalletHistorySortKey("8500000000001234", blockHeight, blockByteOffset));
    QCOMPARE(blockHeight, 850000);
    QCOMPARE(blockByteOffset, 1234);

    QVERIFY(ParseWalletHistorySortKey("0000000000005678", blockHeight, blockByteOffset));
    QCOMPARE(blockHeight, 0);
    QCOMPARE(blockByteOffset, 5678);

    // Any other length is rejected and leaves the outputs untouched.
    const std::string badKeys[] = {"", "123", "000085000000001234", "000085000000000012345", "850000000001234"};
    for (const std::string& badKey : badKeys) {
        blockHeight = -7;
        blockByteOffset = -9;
        QVERIFY(!ParseWalletHistorySortKey(badKey, blockHeight, blockByteOffset));
        QCOMPARE(blockHeight, -7);
        QCOMPARE(blockByteOffset, -9);
    }
}
