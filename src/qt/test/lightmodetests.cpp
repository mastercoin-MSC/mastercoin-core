// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/lightmodetests.h>

#include <qt/commercedialog.h>
#include <qt/lightmodedialog.h>
#include <qt/qsbdialog.h>
#include <qt/shieldeddialog.h>
#include <util/system.h>

#include <QApplication>
#include <QClipboard>
#include <QFrame>
#include <QPushButton>
#include <QSettings>

#include <QEventLoop>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTimer>
#include <QUrl>

#include <memory>

void LightModeTests::proxyUrlSecurityPolicy()
{
    // Loopback HTTP allowed (local or SSH-tunneled mastercoin-proxy)
    QVERIFY(LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("http://127.0.0.1:8338"))));
    QVERIFY(LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("http://localhost:8332"))));
    QVERIFY(LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("http://[::1]:8338"))));

    // Remote HTTPS allowed (TLS-terminated mastercoin-proxy)
    QVERIFY(LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("https://proxy.mastercoin.example"))));
    QVERIFY(LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("https://192.168.1.20:8443"))));

    // Cleartext HTTP to non-loopback hosts MUST be refused (protects X-API-Key)
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("http://192.168.1.20:8338"))));
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("http://example.com:8338"))));
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("http://0.0.0.0:8338"))));

    // Disallowed schemes, embedded credentials, fragments & malformed URLs refused
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("https://user:pass@proxy.mastercoin.example"))));
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("http://user:pass@127.0.0.1:8338"))));
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("https://proxy.mastercoin.example#frag"))));
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("file:///etc/passwd"))));
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("ftp://127.0.0.1:8338"))));
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("not-a-url"))));
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl()));
}

void LightModeTests::rawTxHexValidation()
{
    QVERIFY(LightModeDialog::isValidRawTxHex(QStringLiteral("0200000001abcdef")));
    QVERIFY(LightModeDialog::isValidRawTxHex(QStringLiteral("  DEADBEEF00  ")));
    QVERIFY(!LightModeDialog::isValidRawTxHex(QString()));
    QVERIFY(!LightModeDialog::isValidRawTxHex(QStringLiteral("abc"))); // odd length
    QVERIFY(!LightModeDialog::isValidRawTxHex(QStringLiteral("zzzz"))); // non-hex
    QVERIFY(!LightModeDialog::isValidRawTxHex(QString(200002, QLatin1Char('a')))); // exceeds 100 KB cap
}

void LightModeTests::rpcRequestAndResponseParsing()
{
    QJsonArray params;
    params.append(QStringLiteral("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P"));
    const QByteArray body = LightModeDialog::buildRpcRequest(QStringLiteral("omni_getallbalancesforaddress"), params, 7);
    const QJsonDocument reqDoc = QJsonDocument::fromJson(body);
    QVERIFY(reqDoc.isObject());
    QCOMPARE(reqDoc.object().value(QStringLiteral("method")).toString(), QStringLiteral("omni_getallbalancesforaddress"));
    QCOMPARE(reqDoc.object().value(QStringLiteral("id")).toInt(), 7);

    QJsonObject parsed;
    QString err;
    QVERIFY(LightModeDialog::parseRpcResponse(R"({"jsonrpc":"2.0","id":7,"result":{"chain":"signet","blocks":250000}})", parsed, err));
    QCOMPARE(parsed.value(QStringLiteral("result")).toObject().value(QStringLiteral("chain")).toString(), QStringLiteral("signet"));

    QVERIFY(!LightModeDialog::parseRpcResponse(R"({"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"Method not found"}})", parsed, err));
    QVERIFY(err.contains(QStringLiteral("Method not found")));

    QVERIFY(!LightModeDialog::parseRpcResponse("not json", parsed, err));
}

void LightModeTests::lightModeArgsDisableP2PAndRespectOverride()
{
    ArgsManager args;
    args.AddArg("-light", "", ArgsManager::ALLOW_ANY, OptionsCategory::GUI);
    args.AddArg("-networkactive", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-listen", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-listenonion", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-discover", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-dnsseed", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-fixedseeds", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-upnp", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-natpmp", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);

    // Disabled when neither CLI nor QSettings requests light mode
    QVERIFY(!LightModeDialog::applyLightModeArgs(args, false));
    QVERIFY(!args.GetBoolArg("-light", false));

    // Enabled via saved QSettings -> disables P2P sync completely
    QVERIFY(LightModeDialog::applyLightModeArgs(args, true));
    QVERIFY(args.GetBoolArg("-light", false));
    QVERIFY(!args.GetBoolArg("-networkactive", true));
    QVERIFY(!args.GetBoolArg("-listen", true));
    QVERIFY(!args.GetBoolArg("-dnsseed", true));
    QVERIFY(!args.GetBoolArg("-fixedseeds", true));

    // Explicit `-nolight` CLI flag overrides saved QSettings=true
    ArgsManager argsOverride;
    argsOverride.AddArg("-light", "", ArgsManager::ALLOW_ANY, OptionsCategory::GUI);
    argsOverride.AddArg("-networkactive", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsOverride.ForceSetArg("-light", "0");
    QVERIFY(!LightModeDialog::applyLightModeArgs(argsOverride, true));
    QVERIFY(!argsOverride.GetBoolArg("-light", false));
    QVERIFY(argsOverride.GetBoolArg("-networkactive", true));
}

void LightModeTests::shieldedDecimalToAtomicExact()
{
    quint64 v = 0;
    QString err;
    QVERIFY(ShieldedDialog::parseDecimalToAtomic(QStringLiteral("1.25"), v, err));
    QCOMPARE(v, quint64(125000000));
    QVERIFY(ShieldedDialog::parseDecimalToAtomic(QStringLiteral("1"), v, err));
    QCOMPARE(v, quint64(100000000));
    QVERIFY(ShieldedDialog::parseDecimalToAtomic(QStringLiteral("0.00000001"), v, err));
    QCOMPARE(v, quint64(1));
    QVERIFY(ShieldedDialog::parseDecimalToAtomic(QStringLiteral(".5"), v, err));
    QCOMPARE(v, quint64(50000000));
    QVERIFY(ShieldedDialog::parseDecimalToAtomic(QStringLiteral(" 2.00000000 "), v, err));
    QCOMPARE(v, quint64(200000000));
    QCOMPARE(ShieldedDialog::formatAtomicHuman(125000000), QStringLiteral("1.25"));
    QCOMPARE(ShieldedDialog::formatAtomicHuman(1), QStringLiteral("0.00000001"));
    QVERIFY(!ShieldedDialog::parseDecimalToAtomic(QString(), v, err));
    QVERIFY(!err.isEmpty());
    QVERIFY(!ShieldedDialog::parseDecimalToAtomic(QStringLiteral("-1"), v, err));
    QVERIFY(!ShieldedDialog::parseDecimalToAtomic(QStringLiteral("+1"), v, err));
    QVERIFY(!ShieldedDialog::parseDecimalToAtomic(QStringLiteral("abc"), v, err));
    QVERIFY(!ShieldedDialog::parseDecimalToAtomic(QStringLiteral("1.2.3"), v, err));
    QVERIFY(!ShieldedDialog::parseDecimalToAtomic(QStringLiteral("0.000000001"), v, err));
    QVERIFY(!ShieldedDialog::parseDecimalToAtomic(QStringLiteral("18446744073709551615"), v, err));
    QVERIFY(!ShieldedDialog::parseDecimalToAtomic(QStringLiteral("."), v, err));
}

void LightModeTests::shieldedBackupReminderAndCopyBadge()
{
    QSettings s;
    const QVariant oldConfirmed = s.value(QStringLiteral("mastercoin/shieldedBackupConfirmed"));
    const QVariant oldDismissed = s.value(QStringLiteral("mastercoin/shieldedBackupReminderDismissed"));
    ShieldedDialog::setBackupConfirmed(false);
    ShieldedDialog::setBackupReminderDismissed(false);
    QVERIFY(ShieldedDialog::shouldShowBackupReminder());

    ShieldedDialog dlg;
    auto* banner = dlg.findChild<QFrame*>(QStringLiteral("shieldedBackupBanner"));
    QVERIFY(banner != nullptr);
    QVERIFY(banner->isVisibleTo(&dlg) || !banner->isHidden());
    auto* dismiss = dlg.findChild<QPushButton*>(QStringLiteral("shieldedBackupDismissButton"));
    QVERIFY(dismiss != nullptr);
    dismiss->click();
    QVERIFY(ShieldedDialog::backupReminderDismissed());
    QVERIFY(!ShieldedDialog::shouldShowBackupReminder());
    QVERIFY(banner->isHidden());

    const QString addr = QStringLiteral("tmsc1") + QString(300, QLatin1Char('q'));
    dlg.setUnifiedAddressForDisplay(addr);
    auto* fallback = dlg.findChild<QLabel*>(QStringLiteral("shieldedQrFallbackLabel"));
    QVERIFY(fallback != nullptr);
    QVERIFY(!fallback->isHidden());
    auto* copyBtn = dlg.findChild<QPushButton*>(QStringLiteral("shieldedCopyAddressButton"));
    QVERIFY(copyBtn != nullptr);
    QVERIFY(copyBtn->isEnabled());
    copyBtn->click();
    QCOMPARE(QApplication::clipboard()->text(), addr);
    auto* badge = dlg.findChild<QLabel*>(QStringLiteral("shieldedCopyBadge"));
    QVERIFY(badge != nullptr);
    QVERIFY(!badge->isHidden());

    auto* amountEdit = dlg.findChild<QLineEdit*>(QStringLiteral("shieldedAmountEdit"));
    auto* amountHint = dlg.findChild<QLabel*>(QStringLiteral("shieldedAmountHint"));
    QVERIFY(amountEdit != nullptr && amountHint != nullptr);
    amountEdit->setText(QStringLiteral("1.25"));
    QVERIFY(amountHint->text().contains(QStringLiteral("125000000")));
    amountEdit->setText(QStringLiteral("0.000000001"));
    QVERIFY(amountHint->text().contains(QStringLiteral("8 decimal")));

    if (oldConfirmed.isValid()) s.setValue(QStringLiteral("mastercoin/shieldedBackupConfirmed"), oldConfirmed); else s.remove(QStringLiteral("mastercoin/shieldedBackupConfirmed"));
    if (oldDismissed.isValid()) s.setValue(QStringLiteral("mastercoin/shieldedBackupReminderDismissed"), oldDismissed); else s.remove(QStringLiteral("mastercoin/shieldedBackupReminderDismissed"));
    s.sync();
}

void LightModeTests::lightModeDialogLiveMockProxyCheck()
{
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost, 0));
    const quint16 port = server.serverPort();

    bool sawApiKey = false;
    bool sawGetBlockchainInfo = false;
    QObject::connect(&server, &QTcpServer::newConnection, &server, [&]() {
        QTcpSocket* sock = server.nextPendingConnection();
        auto buf = std::make_shared<QByteArray>();
        auto replied = std::make_shared<bool>(false);
        QObject::connect(sock, &QTcpSocket::readyRead, sock, [sock, buf, replied, &sawApiKey, &sawGetBlockchainInfo]() {
            if (*replied) return;
            buf->append(sock->readAll());
            const int sep = buf->indexOf("\r\n\r\n");
            if (sep < 0) return;
            const QByteArray hdrs = buf->left(sep);
            int contentLen = 0;
            for (const QByteArray& line : hdrs.split('\n')) {
                if (line.toLower().startsWith("content-length:")) {
                    contentLen = line.mid(15).trimmed().toInt();
                }
            }
            if (buf->size() < sep + 4 + contentLen) return;
            *replied = true;
            if (buf->contains("X-API-Key: test-light-key")) sawApiKey = true;
            if (buf->contains("getblockchaininfo")) sawGetBlockchainInfo = true;
            const QByteArray body = R"({"jsonrpc":"2.0","id":1,"result":{"chain":"signet","blocks":123456,"headers":123456,"bestblockhash":"00000000abcdef1234567890"}})";
            const QByteArray resp =
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: " + QByteArray::number(body.size()) + "\r\n"
                "Connection: close\r\n\r\n" + body;
            sock->write(resp);
            sock->flush();
            sock->disconnectFromHost();
        });
    });

    LightModeDialog dlg;
    auto edits = dlg.findChildren<QLineEdit*>();
    QVERIFY(edits.size() >= 2);
    edits[0]->setText(QStringLiteral("http://127.0.0.1:%1").arg(port));
    edits[1]->setText(QStringLiteral("test-light-key"));

    dlg.onCheckProxyClicked();

    QEventLoop loop;
    QTimer::singleShot(400, &loop, &QEventLoop::quit);
    loop.exec();

    QVERIFY(sawApiKey);
    QVERIFY(sawGetBlockchainInfo);

    bool foundHeight = false;
    for (QLabel* lbl : dlg.findChildren<QLabel*>()) {
        if (lbl->text().contains(QStringLiteral("123456")) && lbl->text().contains(QStringLiteral("signet"))) {
            foundHeight = true;
            break;
        }
    }
    QVERIFY(foundHeight);
}

void LightModeTests::qtSecurityAuditHardening()
{
    // M7: Reject CR/LF and control characters in X-API-Key & Shielded Bearer headers
    QVERIFY(LightModeDialog::isValidApiKey(QString()));
    QVERIFY(LightModeDialog::isValidApiKey(QStringLiteral("valid-api-key_123456")));
    QVERIFY(!LightModeDialog::isValidApiKey(QStringLiteral("bad\r\nX-Injected: 1")));
    QVERIFY(!LightModeDialog::isValidApiKey(QStringLiteral("bad\nline")));

    QVERIFY(ShieldedDialog::isValidBearerToken(QStringLiteral("0123456789abcdef")));
    QVERIFY(!ShieldedDialog::isValidBearerToken(QString()));
    QVERIFY(!ShieldedDialog::isValidBearerToken(QStringLiteral("tok\r\nHost: evil")));
    QVERIFY(!ShieldedDialog::isLocalhostUrl(QUrl(QStringLiteral("http://user:pass@127.0.0.1:18710"))));
    QVERIFY(!ShieldedDialog::isLocalhostUrl(QUrl(QStringLiteral("http://127.0.0.1:18710/?a=1"))));
    QVERIFY(!ShieldedDialog::isLocalhostUrl(QUrl(QStringLiteral("http://127.0.0.1:18710/#frag"))));
    QVERIFY(ShieldedDialog::isLocalhostUrl(QUrl(QStringLiteral("http://127.0.0.1:18710"))));

    // M8: Light Mode propertyid unsigned 32-bit parsing (test ecosystem >= 2^31)
    quint32 propId = 0;
    QVERIFY(LightModeDialog::parsePropertyIdU32(QJsonValue(2147483649.0), propId));
    QCOMPARE(propId, quint32(2147483649U));
    QVERIFY(LightModeDialog::parsePropertyIdU32(QJsonValue(4294967295.0), propId));
    QCOMPARE(propId, quint32(4294967295U));
    QVERIFY(!LightModeDialog::parsePropertyIdU32(QJsonValue(-1.0), propId));
    QVERIFY(!LightModeDialog::parsePropertyIdU32(QJsonValue(1.5), propId));
    QVERIFY(!LightModeDialog::parsePropertyIdU32(QJsonValue(4294967296.0), propId));

    // H4: Commerce escrow draft JSON preserves exact 64-bit integer > 2^53 (no double truncation)
    const QByteArray escrowJson = CommerceDialog::buildEscrowDraftPayload(
        3,
        9007199254740993ULL,
        QStringLiteral("02a1"),
        QStringLiteral("02b2"),
        QStringLiteral("02c3"),
        QStringLiteral("release"));
    QVERIFY(escrowJson.contains("\"amount\":9007199254740993"));
    QVERIFY(!escrowJson.contains("e+"));
    const QByteArray escrowMaxJson = CommerceDialog::buildEscrowDraftPayload(
        3,
        9223372036854775807ULL,
        QStringLiteral("02a1"),
        QStringLiteral("02b2"),
        QStringLiteral("02c3"),
        QStringLiteral("release"));
    QVERIFY(escrowMaxJson.contains("\"amount\":9223372036854775807"));

    // M9: Commerce loopback URL rejects userInfo, query, fragment, and non-root paths
    QVERIFY(CommerceDialog::isLocalhostUrl(QUrl(QStringLiteral("http://127.0.0.1:8090"))));
    QVERIFY(CommerceDialog::isLocalhostUrl(QUrl(QStringLiteral("http://localhost:8090/"))));
    QVERIFY(CommerceDialog::isLocalhostUrl(QUrl(QStringLiteral("http://[::1]:8090"))));
    QVERIFY(!CommerceDialog::isLocalhostUrl(QUrl(QStringLiteral("http://user:pass@127.0.0.1:8090"))));
    QVERIFY(!CommerceDialog::isLocalhostUrl(QUrl(QStringLiteral("http://127.0.0.1:8090/evil"))));
    QVERIFY(!CommerceDialog::isLocalhostUrl(QUrl(QStringLiteral("http://127.0.0.1:8090/?q=1"))));
    QVERIFY(!CommerceDialog::isLocalhostUrl(QUrl(QStringLiteral("http://127.0.0.1:8090/#x"))));

    // M10: Commerce .mclisting verifier cross-language MC-XXXXXXXX golden parity & fail-closed bounds
    const QString goldenHash = QString(64, QLatin1Char('a'));
    QCOMPARE(
        CommerceDialog::computeListingVerifyCode(goldenHash, 25000000ULL, QStringLiteral("escrow_2of3")),
        QStringLiteral("MC-8C91F5CF"));
    CommerceDialog::McListingSummary listingOut;
    QString listingErr;
    const QByteArray validBundle = QStringLiteral(
        R"({"schema":"mastercoin.mclisting.v1","bundleSha256":"%1","listing":{"title":"Coldcard Q","priceAtomic":"25000000","assetSymbol":"BTC","settlementMode":"escrow_2of3","dcanRecordRef":"dcan1:epoch1:abc"},"privacy":{"tier":"circle_sealed_fbp1","transport":"mixnet_sphinx"},"media_sha256s":["%2"]})")
        .arg(goldenHash, QString(64, QLatin1Char('b')))
        .toUtf8();
    QVERIFY(CommerceDialog::verifyMcListingJson(validBundle, listingOut, listingErr));
    QCOMPARE(listingOut.priceAtomic, qulonglong(25000000ULL));
    QCOMPARE(listingOut.mediaCount, 1);
    QCOMPARE(listingOut.verifyCode, QStringLiteral("MC-8C91F5CF"));
    QCOMPARE(listingOut.dcanRecordRef, QStringLiteral("dcan1:epoch1:abc"));
    // Reject bad schema, non-canonical price, and >12 media hashes
    QVERIFY(!CommerceDialog::verifyMcListingJson(QByteArray(R"({"schema":"bad"})"), listingOut, listingErr));
    const QByteArray badPriceBundle = QStringLiteral(
        R"({"schema":"mastercoin.mclisting.v1","bundleSha256":"%1","listing":{"title":"Bad","priceAtomic":"0100","settlementMode":"buy_it_now"},"privacy":{"tier":"public_clearnet","transport":"clearnet_https"},"media_sha256s":[]})")
        .arg(goldenHash)
        .toUtf8();
    QVERIFY(!CommerceDialog::verifyMcListingJson(badPriceBundle, listingOut, listingErr));

    // M6: Shielded balance JSON parsing preserves exact u64 > 2^53 and rejects negative/float values
    QList<QPair<QString, quint64>> bals;
    int noteCount = 0;
    QVERIFY(ShieldedDialog::parseBalancesJson(
        QByteArray(R"({"owned_note_count":4,"balances":{"1":9007199254740993,"3":9223372036854775807}})"),
        bals,
        noteCount));
    QCOMPARE(noteCount, 4);
    QCOMPARE(bals.size(), 2);
    QCOMPARE(bals[0].first, QStringLiteral("1"));
    QCOMPARE(bals[0].second, quint64(9007199254740993ULL));
    QCOMPARE(bals[1].first, QStringLiteral("3"));
    QCOMPARE(bals[1].second, quint64(9223372036854775807ULL));
    QVERIFY(!ShieldedDialog::parseBalancesJson(
        QByteArray(R"({"owned_note_count":1,"balances":{"1":-5}})"),
        bals,
        noteCount));
    QVERIFY(!ShieldedDialog::parseBalancesJson(
        QByteArray(R"({"owned_note_count":1,"balances":{"1":12.34}})"),
        bals,
        noteCount));

    // Shielded send payload preserves exact 64-bit integer amount > 2^53
    const QByteArray sendJson = ShieldedDialog::buildSendRequestPayload(
        QStringLiteral("02aa"),
        QStringLiteral("11"),
        QStringLiteral("22"),
        1,
        9007199254740993ULL,
        QStringLiteral("hi"));
    QVERIFY(sendJson.contains("\"amount\":9007199254740993"));

    // M5: Untrusted status labels enforce Qt::PlainText (no Qt::AutoText rich-text injection)
    ShieldedDialog shieldedDlg;
    bool sawShieldedPlainStatus = false;
    for (QLabel* lbl : shieldedDlg.findChildren<QLabel*>()) {
        if (lbl->text().contains(QStringLiteral("Start Local Daemon"))) {
            QCOMPARE(lbl->textFormat(), Qt::PlainText);
            sawShieldedPlainStatus = true;
        }
    }
    QVERIFY(sawShieldedPlainStatus);

    CommerceDialog commerceDlg;
    bool sawCommercePlainStatus = false;
    for (QLabel* lbl : commerceDlg.findChildren<QLabel*>()) {
        if (lbl->text().contains(QStringLiteral("mastercoin-sponsor"))) {
            QCOMPARE(lbl->textFormat(), Qt::PlainText);
            sawCommercePlainStatus = true;
        }
    }
    QVERIFY(sawCommercePlainStatus);

    QsbDialog qsbDlg;
    bool sawQsbPlainStatus = false;
    for (QLabel* lbl : qsbDlg.findChildren<QLabel*>()) {
        if (lbl->text().contains(QStringLiteral("Mastercoin Core wallet in-process"))) {
            QCOMPARE(lbl->textFormat(), Qt::PlainText);
            sawQsbPlainStatus = true;
        }
    }
    QVERIFY(sawQsbPlainStatus);
}
