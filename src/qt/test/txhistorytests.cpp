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

    // Maximum INT_MAX values stay in range for both layouts.
    QVERIFY(ParseWalletHistorySortKey("21474836472147483647", blockHeight, blockByteOffset));
    QCOMPARE(blockHeight, 2147483647);
    QCOMPARE(blockByteOffset, 2147483647);

    // Legacy 16-char layout: 6-digit height + 10-digit position.
    QVERIFY(ParseWalletHistorySortKey("8500000000001234", blockHeight, blockByteOffset));
    QCOMPARE(blockHeight, 850000);
    QCOMPARE(blockByteOffset, 1234);

    QVERIFY(ParseWalletHistorySortKey("0000000000005678", blockHeight, blockByteOffset));
    QCOMPARE(blockHeight, 0);
    QCOMPARE(blockByteOffset, 5678);

    QVERIFY(ParseWalletHistorySortKey("9999992147483647", blockHeight, blockByteOffset));
    QCOMPARE(blockHeight, 999999);
    QCOMPARE(blockByteOffset, 2147483647);

    // Any wrong length, non-ASCII-digit character, or > INT_MAX field is
    // rejected fail-closed without modifying either output.
    const std::string badKeys[] = {
        // Wrong lengths
        "",
        "123",
        "000085000000001234",
        "000085000000000012345",
        "850000000001234",
        // Non-digit 20-char and 16-char strings (letters, signs, spaces, NUL)
        "000085000a0000001234",
        "0000850000000000123z",
        "85000a0000001234",
        "850000000000123z",
        "-0000000010000000001",
        "+0000000010000000001",
        "0000000001-000000001",
        "-000010000000001",
        " 0008500000000001234",
        "0000850000 000001234",
        " 500000000001234",
        std::string("0000850000\0" "000001234", 20),
        // > INT_MAX overflow in height, offset, or both (both layouts)
        "21474836480000000001",
        "00000000012147483648",
        "0000012147483648",
        "99999999990000000001",
        "00000000019999999999",
        "0000019999999999",
        "99999999999999999999",
    };
    for (const std::string& badKey : badKeys) {
        blockHeight = -7;
        blockByteOffset = -9;
        QVERIFY(!ParseWalletHistorySortKey(badKey, blockHeight, blockByteOffset));
        QCOMPARE(blockHeight, -7);
        QCOMPARE(blockByteOffset, -9);
    }
}
