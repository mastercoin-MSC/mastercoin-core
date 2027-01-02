// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/commercedialog.h>

#include <univalue.h>

#include <QComboBox>
#include <QCryptographicHash>
#include <QDesktopServices>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QTimer>
#include <QUrlQuery>
#include <QVBoxLayout>

#include <cstdint>
#include <limits>

namespace {
constexpr int kSponsorTimeoutMs = 15000;

void attachTimeout(QNetworkReply* reply, int timeoutMs)
{
    QTimer::singleShot(timeoutMs, reply, [reply]() {
        if (reply->isRunning()) reply->abort();
    });
}
} // namespace

bool CommerceDialog::isLocalhostUrl(const QUrl& url)
{
    if (!url.isValid() || url.isRelative()) return false;
    if (!url.userInfo().isEmpty() || !url.query().isEmpty() || !url.fragment().isEmpty()) {
        return false;
    }
    const QString path = url.path();
    if (!path.isEmpty() && path != QStringLiteral("/")) {
        return false;
    }
    const QString scheme = url.scheme().toLower();
    if (scheme != QStringLiteral("http")) return false;
    const QString host = url.host().toLower();
    return host == QStringLiteral("127.0.0.1") ||
           host == QStringLiteral("localhost") ||
           host == QStringLiteral("::1");
}

QByteArray CommerceDialog::buildEscrowDraftPayload(int propertyId,
                                                   qulonglong amount,
                                                   const QString& buyerPk,
                                                   const QString& sellerPk,
                                                   const QString& agentPk,
                                                   const QString& mode)
{
    UniValue payload(UniValue::VOBJ);
    payload.pushKV("topology", "2of3");
    payload.pushKV("property_id", propertyId);
    payload.pushKV("amount", static_cast<uint64_t>(amount));
    payload.pushKV("buyer_pubkey", buyerPk.trimmed().toStdString());
    payload.pushKV("seller_pubkey", sellerPk.trimmed().toStdString());
    payload.pushKV("agent_pubkey", agentPk.trimmed().toStdString());
    payload.pushKV("mode", mode.toStdString());
    const std::string json = payload.write();
    return QByteArray(json.data(), static_cast<int>(json.size()));
}

namespace {
constexpr int kMaxMcListingJsonBytes = 16 * 1024 * 1024; // 16 MiB cap
constexpr int kMaxMcListingMediaHashes = 12;

bool isLowerHex64(const std::string& s)
{
    if (s.size() != 64) return false;
    for (unsigned char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

bool parseCanonicalAtomicU64(const std::string& s, qulonglong& out)
{
    if (s.empty() || s.size() > 19) return false;
    if (s.size() > 1 && s[0] == '0') return false;
    qulonglong acc = 0;
    const qulonglong kMax = static_cast<qulonglong>(std::numeric_limits<qint64>::max());
    for (unsigned char c : s) {
        if (c < '0' || c > '9') return false;
        const qulonglong d = static_cast<qulonglong>(c - '0');
        if (acc > (kMax - d) / 10ULL) return false;
        acc = acc * 10ULL + d;
    }
    if (acc == 0) return false;
    out = acc;
    return true;
}
} // namespace

QString CommerceDialog::computeListingVerifyCode(const QString& bundleSha256,
                                                 qulonglong priceAtomic,
                                                 const QString& settlementMode)
{
    const QByteArray preimage =
        QStringLiteral("Mastercoin:ChatVerify:v1|%1|%2|%3")
            .arg(bundleSha256, QString::number(priceAtomic), settlementMode)
            .toUtf8();
    const QByteArray digestHex = QCryptographicHash::hash(preimage, QCryptographicHash::Sha256).toHex();
    return QStringLiteral("MC-") + QString::fromLatin1(digestHex.left(8)).toUpper();
}

bool CommerceDialog::verifyMcListingJson(const QByteArray& jsonBytes,
                                         McListingSummary& out,
                                         QString& errOut)
{
    out = McListingSummary{};
    errOut.clear();
    if (jsonBytes.isEmpty() || jsonBytes.size() > kMaxMcListingJsonBytes) {
        errOut = QStringLiteral("Bundle size must be between 1 byte and 16 MiB.");
        return false;
    }

    UniValue root;
    if (!root.read(jsonBytes.constData(), static_cast<size_t>(jsonBytes.size())) || !root.isObject()) {
        errOut = QStringLiteral("Invalid JSON object in .mclisting bundle.");
        return false;
    }

    const UniValue& schema = root["schema"];
    if (!schema.isStr() || schema.get_str() != "mastercoin.mclisting.v1") {
        errOut = QStringLiteral("Unsupported .mclisting schema (expected mastercoin.mclisting.v1).");
        return false;
    }

    const UniValue& bundleHashVal = root["bundleSha256"];
    if (!bundleHashVal.isStr() || !isLowerHex64(bundleHashVal.get_str())) {
        errOut = QStringLiteral("Invalid bundleSha256 (expected 64 lowercase hex chars).");
        return false;
    }

    const UniValue& listing = root["listing"];
    if (!listing.isObject()) {
        errOut = QStringLiteral("Missing listing object.");
        return false;
    }

    const UniValue& titleVal = listing["title"];
    if (!titleVal.isStr()) {
        errOut = QStringLiteral("Missing listing.title.");
        return false;
    }
    const QString title = QString::fromUtf8(titleVal.get_str().c_str()).trimmed();
    if (title.isEmpty() || title.size() > 120 || title.contains(QLatin1Char('\n')) || title.contains(QLatin1Char('\r'))) {
        errOut = QStringLiteral("listing.title must be single-line and 1..=120 chars.");
        return false;
    }

    const UniValue& priceVal = listing["priceAtomic"];
    qulonglong priceAtomic = 0;
    if (!priceVal.isStr() || !parseCanonicalAtomicU64(priceVal.get_str(), priceAtomic)) {
        errOut = QStringLiteral("listing.priceAtomic must be a canonical positive integer string <= i64::MAX.");
        return false;
    }

    const UniValue& modeVal = listing["settlementMode"];
    if (!modeVal.isStr()) {
        errOut = QStringLiteral("Missing listing.settlementMode.");
        return false;
    }
    const std::string modeStr = modeVal.get_str();
    if (modeStr != "buy_it_now" && modeStr != "escrow_2of3" &&
        modeStr != "atomic_digital_download" && modeStr != "milestone_service" &&
        modeStr != "english_auction") {
        errOut = QStringLiteral("Unsupported listing.settlementMode.");
        return false;
    }

    const UniValue& privacy = root["privacy"];
    if (!privacy.isObject() || !privacy["tier"].isStr() || !privacy["transport"].isStr()) {
        errOut = QStringLiteral("Missing privacy.tier or privacy.transport.");
        return false;
    }
    const std::string tierStr = privacy["tier"].get_str();
    if (tierStr != "public_clearnet" && tierStr != "public_tor" &&
        tierStr != "circle_sealed_fbp1" && tierStr != "direct_mscm1") {
        errOut = QStringLiteral("Unsupported privacy.tier.");
        return false;
    }
    const std::string transportStr = privacy["transport"].get_str();
    if (transportStr != "clearnet_https" && transportStr != "tor_onion" &&
        transportStr != "i2p" && transportStr != "mixnet_sphinx" &&
        transportStr != "airgapped_bundle") {
        errOut = QStringLiteral("Unsupported privacy.transport.");
        return false;
    }

    const UniValue& mediaHashes = root["media_sha256s"];
    if (!mediaHashes.isArray() || mediaHashes.size() > static_cast<size_t>(kMaxMcListingMediaHashes)) {
        errOut = QStringLiteral("media_sha256s must be an array of at most 12 SHA-256 hashes.");
        return false;
    }
    for (size_t i = 0; i < mediaHashes.size(); ++i) {
        if (!mediaHashes[i].isStr() || !isLowerHex64(mediaHashes[i].get_str())) {
            errOut = QStringLiteral("Invalid SHA-256 entry in media_sha256s.");
            return false;
        }
    }

    out.title = title;
    out.priceAtomic = priceAtomic;
    out.assetSymbol = listing["assetSymbol"].isStr()
        ? QString::fromUtf8(listing["assetSymbol"].get_str().c_str()).trimmed()
        : QStringLiteral("BTC");
    out.settlementMode = QString::fromStdString(modeStr);
    out.privacyTier = QString::fromStdString(tierStr);
    out.transport = QString::fromStdString(transportStr);
    if (listing["dcanRecordRef"].isStr()) {
        out.dcanRecordRef = QString::fromUtf8(listing["dcanRecordRef"].get_str().c_str()).trimmed();
    }
    out.bundleSha256 = QString::fromStdString(bundleHashVal.get_str());
    out.mediaCount = static_cast<int>(mediaHashes.size());
    out.verifyCode = computeListingVerifyCode(out.bundleSha256, out.priceAtomic, out.settlementMode);
    return true;
}

CommerceDialog::CommerceDialog(QWidget* parent)
    : QWidget(parent),
      m_nam(new QNetworkAccessManager(this))
{
    auto* outerLayout = new QVBoxLayout(this);
    outerLayout->setContentsMargins(0, 0, 0, 0);

    auto* scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);

    auto* content = new QWidget(scroll);
    auto* mainLayout = new QVBoxLayout(content);
    mainLayout->setSpacing(12);
    mainLayout->setContentsMargins(12, 12, 12, 12);

    auto* titleLabel = new QLabel(
        tr("<b>Mastercoin Commerce &amp; Gasless Swap</b> — Fee Sponsor, 128-bit MetaDEx Quote Simulator, and 2-of-3 Escrow"),
        content);
    titleLabel->setWordWrap(true);
    mainLayout->addWidget(titleLabel);

    // 1. Sponsor Daemon Connection
    auto* connGroup = new QGroupBox(tr("Local Sponsor Relay Daemon (Loopback Only)"), content);
    auto* connLayout = new QFormLayout(connGroup);

    m_urlEdit = new QLineEdit(QStringLiteral("http://127.0.0.1:8090"), connGroup);
    connLayout->addRow(tr("Sponsor Relay URL:"), m_urlEdit);

    auto* btnRow = new QHBoxLayout();
    m_refreshBtn = new QPushButton(tr("Refresh Status"), connGroup);
    m_openWebUiBtn = new QPushButton(tr("Open Full Commerce Web UI"), connGroup);
    btnRow->addWidget(m_refreshBtn);
    btnRow->addWidget(m_openWebUiBtn);
    btnRow->addStretch();
    connLayout->addRow(QString(), btnRow);

    m_statusLabel = new QLabel(tr("Idle — start `mastercoin-sponsor` locally and click Refresh Status."), connGroup);
    m_statusLabel->setTextFormat(Qt::PlainText);
    m_statusLabel->setWordWrap(true);
    connLayout->addRow(tr("Status:"), m_statusLabel);

    m_sponsorSummary = new QPlainTextEdit(connGroup);
    m_sponsorSummary->setReadOnly(true);
    m_sponsorSummary->setMaximumHeight(110);
    m_sponsorSummary->setPlaceholderText(tr("Sponsor pool UTXOs, fee rate, whitelisted properties, and live community dollar stats..."));
    connLayout->addRow(tr("Relay Summary:"), m_sponsorSummary);
    mainLayout->addWidget(connGroup);

    // 2. Gasless MetaDEx 128-bit Quote Simulator
    auto* quoteGroup = new QGroupBox(tr("MetaDEx 128-bit Swap Quote Simulator"), content);
    auto* quoteLayout = new QFormLayout(quoteGroup);

    m_sellPropSpin = new QSpinBox(quoteGroup);
    m_sellPropSpin->setRange(1, 2147483647);
    m_sellPropSpin->setValue(3);
    quoteLayout->addRow(tr("Sell Property ID:"), m_sellPropSpin);

    m_buyPropSpin = new QSpinBox(quoteGroup);
    m_buyPropSpin->setRange(1, 2147483647);
    m_buyPropSpin->setValue(1);
    quoteLayout->addRow(tr("Buy Property ID:"), m_buyPropSpin);

    m_sellAmtEdit = new QLineEdit(QStringLiteral("100000000"), quoteGroup);
    quoteLayout->addRow(tr("Sell Amount (base units):"), m_sellAmtEdit);

    m_quoteBtn = new QPushButton(tr("Simulate Quote"), quoteGroup);
    quoteLayout->addRow(QString(), m_quoteBtn);

    m_quoteResult = new QPlainTextEdit(quoteGroup);
    m_quoteResult->setReadOnly(true);
    m_quoteResult->setMaximumHeight(100);
    m_quoteResult->setPlaceholderText(tr("Simulated fill, effective rate, and orderbook depth will appear here..."));
    quoteLayout->addRow(tr("Quote Output:"), m_quoteResult);
    mainLayout->addWidget(quoteGroup);

    // 3. 2-of-3 Escrow Draft Builder
    auto* escrowGroup = new QGroupBox(tr("2-of-3 Escrow Draft Builder (Convention Variant)"), content);
    auto* escrowLayout = new QFormLayout(escrowGroup);

    m_escrowPropSpin = new QSpinBox(escrowGroup);
    m_escrowPropSpin->setRange(1, 2147483647);
    m_escrowPropSpin->setValue(3);
    escrowLayout->addRow(tr("Property ID:"), m_escrowPropSpin);

    m_escrowAmtEdit = new QLineEdit(QStringLiteral("50000000"), escrowGroup);
    escrowLayout->addRow(tr("Amount (base units):"), m_escrowAmtEdit);

    m_buyerPkEdit = new QLineEdit(escrowGroup);
    m_buyerPkEdit->setPlaceholderText(tr("33-byte compressed hex pubkey"));
    escrowLayout->addRow(tr("Buyer Pubkey:"), m_buyerPkEdit);

    m_sellerPkEdit = new QLineEdit(escrowGroup);
    m_sellerPkEdit->setPlaceholderText(tr("33-byte compressed hex pubkey"));
    escrowLayout->addRow(tr("Seller Pubkey:"), m_sellerPkEdit);

    m_agentPkEdit = new QLineEdit(escrowGroup);
    m_agentPkEdit->setPlaceholderText(tr("33-byte compressed hex pubkey"));
    escrowLayout->addRow(tr("Escrow Agent Pubkey:"), m_agentPkEdit);

    m_escrowModeCombo = new QComboBox(escrowGroup);
    m_escrowModeCombo->addItems({QStringLiteral("release"), QStringLiteral("refund"), QStringLiteral("split")});
    escrowLayout->addRow(tr("Resolution Mode:"), m_escrowModeCombo);

    m_draftEscrowBtn = new QPushButton(tr("Build Unsigned Escrow Draft"), escrowGroup);
    escrowLayout->addRow(QString(), m_draftEscrowBtn);

    m_escrowResult = new QPlainTextEdit(escrowGroup);
    m_escrowResult->setReadOnly(true);
    m_escrowResult->setMaximumHeight(100);
    m_escrowResult->setPlaceholderText(tr("Unsigned 2-of-3 escrow settlement draft JSON will appear here..."));
    escrowLayout->addRow(tr("Escrow Draft:"), m_escrowResult);
    mainLayout->addWidget(escrowGroup);

    // 4. Native .mclisting Bundle Verifier (Sovereign mastercoin-qt — Zero Hot-Wallet Cut-Offs)
    auto* listingGroup = new QGroupBox(
        tr(".mclisting Bundle Verifier (Full Sovereign mastercoin-qt — All Privacy Tiers & L1 DCAN Unlocked)"),
        content);
    auto* listingLayout = new QVBoxLayout(listingGroup);
    auto* listingBtnRow = new QHBoxLayout();
    m_loadListingBtn = new QPushButton(tr("Load .mclisting Bundle..."), listingGroup);
    m_applyListingBtn = new QPushButton(tr("Apply Amount to 2-of-3 Escrow"), listingGroup);
    m_applyListingBtn->setEnabled(false);
    listingBtnRow->addWidget(m_loadListingBtn);
    listingBtnRow->addWidget(m_applyListingBtn);
    listingBtnRow->addStretch();
    listingLayout->addLayout(listingBtnRow);

    m_listingSummary = new QPlainTextEdit(listingGroup);
    m_listingSummary->setReadOnly(true);
    m_listingSummary->setMaximumHeight(120);
    m_listingSummary->setPlaceholderText(
        tr("Load an offline .mclisting file exported from Listing Studio to verify Bundle SHA-256, MC-XXXXXXXX Verify Code, media hashes, and DCAN v1 provenance locally..."));
    listingLayout->addWidget(m_listingSummary);
    mainLayout->addWidget(listingGroup);

    mainLayout->addStretch();
    scroll->setWidget(content);
    outerLayout->addWidget(scroll);

    connect(m_refreshBtn, &QPushButton::clicked, this, &CommerceDialog::onRefreshStatusClicked);
    connect(m_openWebUiBtn, &QPushButton::clicked, this, &CommerceDialog::onOpenWebUiClicked);
    connect(m_quoteBtn, &QPushButton::clicked, this, &CommerceDialog::onSimulateQuoteClicked);
    connect(m_draftEscrowBtn, &QPushButton::clicked, this, &CommerceDialog::onDraftEscrowClicked);
    connect(m_loadListingBtn, &QPushButton::clicked, this, &CommerceDialog::onLoadMcListingClicked);
    connect(m_applyListingBtn, &QPushButton::clicked, this, &CommerceDialog::onApplyListingToEscrowClicked);
}

bool CommerceDialog::validateEndpoint(QUrl& baseOut)
{
    baseOut = QUrl(m_urlEdit->text().trimmed());
    if (!isLocalhostUrl(baseOut)) {
        setStatus(tr("Refused: Sponsor Relay URL must be http://127.0.0.1:<port>, localhost, or [::1]."), true);
        return false;
    }
    return true;
}

void CommerceDialog::setStatus(const QString& text, bool isError)
{
    m_statusLabel->setText(text);
    m_statusLabel->setStyleSheet(isError ? QStringLiteral("color: #c62828;") : QStringLiteral("color: #2e7d32;"));
}

void CommerceDialog::onRefreshStatusClicked()
{
    QUrl base;
    if (!validateEndpoint(base)) return;

    QUrl url = base;
    url.setPath(QStringLiteral("/api/v1/status"));
    QNetworkRequest req(url);
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    setStatus(tr("Querying %1...").arg(url.toString()));
    QNetworkReply* reply = m_nam->get(req);
    attachTimeout(reply, kSponsorTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Status request failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonDocument doc = QJsonDocument::fromJson(data);
        m_sponsorSummary->setPlainText(QString::fromUtf8(doc.toJson(QJsonDocument::Indented)));
        setStatus(tr("Connected to local mastercoin-sponsor relay."));
    });
}

void CommerceDialog::onOpenWebUiClicked()
{
    QUrl base;
    if (!validateEndpoint(base)) return;
    QDesktopServices::openUrl(base);
}

void CommerceDialog::onSimulateQuoteClicked()
{
    QUrl base;
    if (!validateEndpoint(base)) return;

    bool okAmt = false;
    const qulonglong sellAmt = m_sellAmtEdit->text().trimmed().toULongLong(&okAmt);
    if (!okAmt || sellAmt == 0) {
        setStatus(tr("Enter a positive integer sell amount in base units."), true);
        return;
    }

    QUrl url = base;
    url.setPath(QStringLiteral("/api/v1/dex/quote"));
    QUrlQuery q;
    q.addQueryItem(QStringLiteral("sell_property"), QString::number(m_sellPropSpin->value()));
    q.addQueryItem(QStringLiteral("buy_property"), QString::number(m_buyPropSpin->value()));
    q.addQueryItem(QStringLiteral("sell_amount"), QString::number(sellAmt));
    url.setQuery(q);

    QNetworkRequest req(url);
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);

    setStatus(tr("Simulating 128-bit MetaDEx quote..."));
    QNetworkReply* reply = m_nam->get(req);
    attachTimeout(reply, kSponsorTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Quote failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonDocument doc = QJsonDocument::fromJson(data);
        m_quoteResult->setPlainText(QString::fromUtf8(doc.toJson(QJsonDocument::Indented)));
        setStatus(tr("MetaDEx quote received."));
    });
}

void CommerceDialog::onDraftEscrowClicked()
{
    QUrl base;
    if (!validateEndpoint(base)) return;

    bool okAmt = false;
    const qulonglong amt = m_escrowAmtEdit->text().trimmed().toULongLong(&okAmt);
    if (!okAmt || amt == 0 || amt > static_cast<qulonglong>(std::numeric_limits<qint64>::max())) {
        setStatus(tr("Enter a positive integer escrow amount (<= 9223372036854775807 base units)."), true);
        return;
    }

    const QByteArray body = buildEscrowDraftPayload(
        m_escrowPropSpin->value(),
        amt,
        m_buyerPkEdit->text(),
        m_sellerPkEdit->text(),
        m_agentPkEdit->text(),
        m_escrowModeCombo->currentText());

    QUrl url = base;
    url.setPath(QStringLiteral("/api/v1/escrow/draft"));
    QNetworkRequest req(url);
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));

    setStatus(tr("Building unsigned 2-of-3 escrow draft..."));
    QNetworkReply* reply = m_nam->post(req, body);
    attachTimeout(reply, kSponsorTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Escrow draft failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonDocument doc = QJsonDocument::fromJson(data);
        m_escrowResult->setPlainText(QString::fromUtf8(doc.toJson(QJsonDocument::Indented)));
        setStatus(tr("Unsigned 2-of-3 escrow draft ready."));
    });
}

void CommerceDialog::onLoadMcListingClicked()
{
    const QString path = QFileDialog::getOpenFileName(
        this,
        tr("Open Mastercoin .mclisting Bundle"),
        QString(),
        tr("Mastercoin Listings (*.mclisting *.json);;All Files (*)"));
    if (path.isEmpty()) return;

    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        setStatus(tr("Failed to open .mclisting file: %1").arg(file.errorString()), true);
        return;
    }
    if (file.size() <= 0 || file.size() > kMaxMcListingJsonBytes) {
        setStatus(tr("Refused: .mclisting file size must be between 1 byte and 16 MiB."), true);
        return;
    }
    const QByteArray raw = file.readAll();
    McListingSummary summary;
    QString err;
    if (!verifyMcListingJson(raw, summary, err)) {
        m_hasLoadedListing = false;
        m_applyListingBtn->setEnabled(false);
        m_listingSummary->setPlainText(tr("REJECTED: %1").arg(err));
        setStatus(tr(".mclisting verification failed: %1").arg(err), true);
        return;
    }

    m_loadedListing = summary;
    m_hasLoadedListing = true;
    m_applyListingBtn->setEnabled(true);

    QStringList lines;
    lines << tr("Title: %1").arg(summary.title);
    lines << tr("Price: %1 atomic %2 (%3)").arg(QString::number(summary.priceAtomic), summary.assetSymbol, summary.settlementMode);
    lines << tr("Verify Code: %1 (compare against chat/seller)").arg(summary.verifyCode);
    lines << tr("Bundle SHA-256: %1").arg(summary.bundleSha256);
    lines << tr("Verified Media Commitments: %1 / 12").arg(summary.mediaCount);
    lines << tr("Privacy / Transport: %1 / %2 (mastercoin-qt sovereign mode: ALL UNLOCKED)").arg(summary.privacyTier, summary.transport);
    if (!summary.dcanRecordRef.isEmpty()) {
        lines << tr("DCAN v1 Provenance: %1").arg(summary.dcanRecordRef);
    }
    m_listingSummary->setPlainText(lines.join(QLatin1Char('\n')));
    setStatus(tr("Verified .mclisting bundle (%1).").arg(summary.verifyCode));
}

void CommerceDialog::onApplyListingToEscrowClicked()
{
    if (!m_hasLoadedListing) return;
    m_escrowAmtEdit->setText(QString::number(m_loadedListing.priceAtomic));
    setStatus(tr("Applied %1 atomic units from verified listing %2 to 2-of-3 Escrow Builder.")
                  .arg(QString::number(m_loadedListing.priceAtomic), m_loadedListing.verifyCode));
}
