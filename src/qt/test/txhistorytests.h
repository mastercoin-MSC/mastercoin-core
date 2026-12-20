// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_TEST_TXHISTORYTESTS_H
#define BITCOIN_QT_TEST_TXHISTORYTESTS_H

#include <QObject>
#include <QTest>

class TXHistoryTests : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void sortKeyTests();
};

#endif // BITCOIN_QT_TEST_TXHISTORYTESTS_H
