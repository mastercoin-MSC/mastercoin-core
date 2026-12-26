// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/shieldeddialog.h>

#include <chainparams.h>
#include <hash.h>
#include <qt/guiutil.h>
#include <qt/qrimagewidget.h>
#include <support/cleanse.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <QApplication>
#include <QClipboard>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QFrame>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProcessEnvironment>
#include <QPushButton>
#include <QRandomGenerator>
#include <QSaveFile>
#include <QScrollArea>
#include <QSettings>
#include <QSpinBox>
#include <QStandardPaths>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <limits>
#include <vector>

namespace {
constexpr int kRequestTimeoutMs = 15000;
constexpr int kRecoveryClipboardClearMs = 60 * 1000;
constexpr char kShieldedBech32Alphabet[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

void cleanseQString(QString& s)
{
    if (!s.isEmpty()) {
        memory_cleanse(s.data(), static_cast<size_t>(s.size()) * sizeof(QChar));
    }
    s.clear();
}

void cleanseQByteArray(QByteArray& b)
{
    if (!b.isEmpty()) {
        memory_cleanse(b.data(), static_cast<size_t>(b.size()));
    }
    b.clear();
}

void cleanseStdString(std::string& s)
{
    if (!s.empty()) {
        memory_cleanse(&s[0], s.size());
    }
    s.clear();
}

bool parseStrictUint64FromUniValue(const UniValue& v, quint64& out)
{
    std::string raw;
    if (v.isNum()) {
        raw = v.getValStr();
    } else if (v.isStr()) {
        raw = v.get_str();
    } else {
        return false;
    }
    if (raw.empty()) return false;
    for (unsigned char c : raw) {
        if (!std::isdigit(c)) return false;
    }
    uint64_t parsed = 0;
    const auto [ptr, ec] = std::from_chars(raw.data(), raw.data() + raw.size(), parsed);
    if (ec != std::errc{} || ptr != raw.data() + raw.size()) {
        return false;
    }
    out = static_cast<quint64>(parsed);
    return true;
}

QNetworkRequest prepareLocalRequest(const QUrl& url, const QString& token, bool isJson = false)
{
    QNetworkRequest req(url);
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    if (isJson) {
        req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    }
    QString authStr = QStringLiteral("Bearer %1").arg(token);
    QByteArray authBytes = authStr.toUtf8();
    req.setRawHeader("Authorization", authBytes);
    cleanseQByteArray(authBytes);
    cleanseQString(authStr);
    return req;
}
constexpr uint8_t kShieldedAddrVersion = 1;
constexpr size_t kSpendPkBytes = 33;
constexpr size_t kX25519PkBytes = 32;
constexpr size_t kMlkem768EkBytes = 1184;
constexpr size_t kShieldedPayloadBytes = 1 + kSpendPkBytes + kX25519PkBytes + kMlkem768EkBytes; // 1250
constexpr size_t kMaxShieldedAddrChars = 2200;

std::array<unsigned char, 4> computeShieldedAddrChecksum(const std::vector<unsigned char>& payload,
                                                         const std::string& hrp = "msc")
{
    static constexpr char kDomain[] = "Mastercoin:ShieldedAddr:v1:";
    CHash256 hasher;
    hasher.Write(MakeUCharSpan(std::string(kDomain)));
    if (hrp != "msc") {
        hasher.Write(MakeUCharSpan(hrp));
        const unsigned char sep = ':';
        hasher.Write(Span<const unsigned char>(&sep, 1));
    }
    hasher.Write(payload);
    unsigned char digest[CHash256::OUTPUT_SIZE];
    hasher.Finalize(digest);
    return {digest[0], digest[1], digest[2], digest[3]};
}

QString activeShieldedNetworkName()
{
    const std::string net = Params().NetworkIDString();
    if (net == CBaseChainParams::SIGNET) return QStringLiteral("signet");
    if (net == CBaseChainParams::TESTNET) return QStringLiteral("testnet");
    if (net == CBaseChainParams::REGTEST) return QStringLiteral("regtest");
    return QStringLiteral("mainnet");
}

QString activeShieldedHrp()
{
    const std::string net = Params().NetworkIDString();
    if (net == CBaseChainParams::SIGNET || net == CBaseChainParams::TESTNET) {
        return QStringLiteral("tmsc");
    }
    if (net == CBaseChainParams::REGTEST) {
        return QStringLiteral("rmsc");
    }
    return QStringLiteral("msc");
}

bool parseExactHexBytes(const QString& hexStr, size_t expectedBytes, std::vector<unsigned char>& out)
{
    const std::string s = hexStr.trimmed().toStdString();
    if (s.size() != expectedBytes * 2 || !IsHex(s)) {
        return false;
    }
    out = ParseHex(s);
    return out.size() == expectedBytes;
}

bool isAllZero(const std::vector<unsigned char>& v)
{
    return std::all_of(v.begin(), v.end(), [](unsigned char b) { return b == 0; });
}

void attachTimeout(QNetworkReply* reply, int timeoutMs)
{
    QTimer::singleShot(timeoutMs, reply, [reply]() {
        if (reply->isRunning()) reply->abort();
    });
}

QString findSiblingBinary(const QString& baseName)
{
#ifdef Q_OS_WIN
    const QString binName = baseName.endsWith(QStringLiteral(".exe")) ? baseName : baseName + QStringLiteral(".exe");
#else
    const QString binName = baseName;
#endif
    const QString appDir = QCoreApplication::applicationDirPath();
    const QString sibling = QDir(appDir).filePath(binName);
    if (QFileInfo::exists(sibling) && QFileInfo(sibling).isExecutable()) {
        return sibling;
    }
    return QStandardPaths::findExecutable(binName);
}
} // namespace

bool ShieldedDialog::isLocalhostUrl(const QUrl& url)
{
    if (!url.isValid() || url.isRelative()) return false;
    if (!url.userInfo().isEmpty() || !url.query().isEmpty() || !url.fragment().isEmpty()) {
        return false;
    }
    const QString scheme = url.scheme().toLower();
    if (scheme != QStringLiteral("http")) return false;
    const QString host = url.host().toLower();
    return host == QStringLiteral("127.0.0.1") ||
           host == QStringLiteral("localhost") ||
           host == QStringLiteral("::1");
}

bool ShieldedDialog::isValidBearerToken(const QString& token)
{
    if (token.isEmpty()) return false;
    for (const QChar c : token) {
        const ushort u = c.unicode();
        if (u < 0x20 || u == 0x7f) {
            return false;
        }
    }
    return true;
}

bool ShieldedDialog::parseBalancesJson(const QByteArray& data,
                                       QList<QPair<QString, quint64>>& balancesOut,
                                       int& noteCountOut)
{
    balancesOut.clear();
    noteCountOut = 0;
    UniValue doc;
    if (!doc.read(data.constData(), static_cast<size_t>(data.size())) || !doc.isObject()) {
        return false;
    }
    const UniValue& countVal = find_value(doc, "owned_note_count");
    quint64 parsedCount = 0;
    if (parseStrictUint64FromUniValue(countVal, parsedCount) &&
        parsedCount <= static_cast<quint64>(std::numeric_limits<int>::max())) {
        noteCountOut = static_cast<int>(parsedCount);
    }
    const UniValue& balances = find_value(doc, "balances");
    if (balances.isObject()) {
        const std::vector<std::string>& keys = balances.getKeys();
        const std::vector<UniValue>& vals = balances.getValues();
        for (size_t i = 0; i < keys.size() && i < vals.size(); ++i) {
            quint64 amt = 0;
            if (!parseStrictUint64FromUniValue(vals[i], amt)) {
                return false;
            }
            balancesOut.append(qMakePair(QString::fromStdString(keys[i]), amt));
        }
    }
    return true;
}

QByteArray ShieldedDialog::buildSendRequestPayload(const QString& spendPkHex,
                                                   const QString& x25519PkHex,
                                                   const QString& mlkem768EkHex,
                                                   int assetId,
                                                   quint64 amount,
                                                   const QString& memo)
{
    UniValue payload(UniValue::VOBJ);
    payload.pushKV("spend_pk", spendPkHex.toStdString());
    payload.pushKV("x25519_pk", x25519PkHex.toStdString());
    payload.pushKV("mlkem768_ek", mlkem768EkHex.toStdString());
    payload.pushKV("asset_id", assetId);
    payload.pushKV("amount", static_cast<uint64_t>(amount));
    payload.pushKV("memo", memo.toStdString());
    const std::string json = payload.write();
    return QByteArray(json.data(), static_cast<int>(json.size()));
}

QString ShieldedDialog::generateLoopbackTokenHex()
{
    QByteArray raw(32, 0);
    auto* rng = QRandomGenerator::system();
    for (int i = 0; i < 8; ++i) {
        const quint32 w = rng->generate();
        raw[i * 4 + 0] = static_cast<char>((w >> 24) & 0xff);
        raw[i * 4 + 1] = static_cast<char>((w >> 16) & 0xff);
        raw[i * 4 + 2] = static_cast<char>((w >> 8) & 0xff);
        raw[i * 4 + 3] = static_cast<char>(w & 0xff);
    }
    QByteArray hexBytes = raw.toHex();
    QString token = QString::fromLatin1(hexBytes);
    cleanseQByteArray(raw);
    cleanseQByteArray(hexBytes);
    return token;
}

bool ShieldedDialog::encodeUnifiedAddress(const QString& spendPkHex,
                                          const QString& x25519PkHex,
                                          const QString& mlkem768EkHex,
                                          QString& unifiedAddrOut,
                                          QString& errOut,
                                          const QString& hrp)
{
    const std::string hrpStd = hrp.trimmed().toLower().toStdString();
    if (hrpStd != "msc" && hrpStd != "tmsc" && hrpStd != "rmsc") {
        errOut = QObject::tr("Unsupported shielded address HRP (expected msc, tmsc, or rmsc).");
        return false;
    }
    std::vector<unsigned char> sp, xp, ek;
    if (!parseExactHexBytes(spendPkHex, kSpendPkBytes, sp) || (sp[0] != 0x02 && sp[0] != 0x03)) {
        errOut = QObject::tr("spend_pk must be a 33-byte compressed secp256k1 pubkey hex.");
        return false;
    }
    if (!parseExactHexBytes(x25519PkHex, kX25519PkBytes, xp) || isAllZero(xp)) {
        errOut = QObject::tr("x25519_pk must be a 32-byte non-zero hex key.");
        return false;
    }
    if (!parseExactHexBytes(mlkem768EkHex, kMlkem768EkBytes, ek) || isAllZero(ek)) {
        errOut = QObject::tr("mlkem768_ek must be a 1184-byte non-zero ML-KEM-768 encapsulation key hex.");
        return false;
    }

    std::vector<unsigned char> payload;
    payload.reserve(kShieldedPayloadBytes + 4);
    payload.push_back(kShieldedAddrVersion);
    payload.insert(payload.end(), sp.begin(), sp.end());
    payload.insert(payload.end(), xp.begin(), xp.end());
    payload.insert(payload.end(), ek.begin(), ek.end());

    const auto cksum = computeShieldedAddrChecksum(payload, hrpStd);
    payload.insert(payload.end(), cksum.begin(), cksum.end());

    std::vector<unsigned char> five_bit;
    five_bit.reserve((payload.size() * 8 + 4) / 5);
    ConvertBits<8, 5, true>([&](unsigned char v) { five_bit.push_back(v); }, payload.begin(), payload.end());
    std::string encoded = hrpStd + "1";
    encoded.reserve(hrpStd.size() + 1 + five_bit.size());
    for (unsigned char v : five_bit) {
        encoded.push_back(kShieldedBech32Alphabet[v & 31]);
    }
    unifiedAddrOut = QString::fromStdString(encoded);
    return true;
}

bool ShieldedDialog::decodeRecipientAddress(const QString& input,
                                            QString& spendPkHexOut,
                                            QString& x25519PkHexOut,
                                            QString& mlkem768EkHexOut,
                                            QString& errOut,
                                            const QString& expectedHrp)
{
    const std::string expHrp = expectedHrp.trimmed().toLower().toStdString();
    if (expHrp != "msc" && expHrp != "tmsc" && expHrp != "rmsc") {
        errOut = QObject::tr("Unsupported expected shielded address HRP.");
        return false;
    }
    const std::string expPrefix = expHrp + "1";
    const QString trimmed = input.trimmed();
    if (trimmed.isEmpty()) {
        errOut = QObject::tr("Enter a recipient shielded address (%1...).").arg(QString::fromStdString(expPrefix));
        return false;
    }

    // Backward-compatible legacy JSON support if user pastes old daemon output.
    if (trimmed.startsWith(QLatin1Char('{'))) {
        const QJsonDocument doc = QJsonDocument::fromJson(trimmed.toUtf8());
        if (!doc.isObject()) {
            errOut = QObject::tr("Invalid legacy shielded address JSON.");
            return false;
        }
        const QJsonObject obj = doc.object();
        const QString spHex = obj.value(QStringLiteral("spend_pk")).toString().trimmed();
        const QString xpHex = obj.value(QStringLiteral("x25519_pk")).toString().trimmed();
        const QString ekHex = obj.value(QStringLiteral("mlkem768_ek")).toString().trimmed();
        QString probe;
        if (!encodeUnifiedAddress(spHex, xpHex, ekHex, probe, errOut, QString::fromStdString(expHrp))) {
            return false;
        }
        spendPkHexOut = spHex.toLower();
        x25519PkHexOut = xpHex.toLower();
        mlkem768EkHexOut = ekHex.toLower();
        return true;
    }

    const std::string raw = trimmed.toStdString();
    if (raw.size() > kMaxShieldedAddrChars) {
        errOut = QObject::tr("Shielded address exceeds maximum allowed length.");
        return false;
    }
    bool hasLower = false;
    bool hasUpper = false;
    std::string lower;
    lower.reserve(raw.size());
    for (unsigned char c : raw) {
        if (c >= 'a' && c <= 'z') hasLower = true;
        if (c >= 'A' && c <= 'Z') hasUpper = true;
        lower.push_back(static_cast<char>(std::tolower(c)));
    }
    if (hasLower && hasUpper) {
        errOut = QObject::tr("Shielded address must not mix uppercase and lowercase characters.");
        return false;
    }
    if (lower.rfind(expPrefix, 0) != 0 || lower.size() <= expPrefix.size()) {
        errOut = QObject::tr("Shielded address network mismatch: expected '%1...'.").arg(QString::fromStdString(expPrefix));
        return false;
    }

    static const std::array<int8_t, 128> rev = []() {
        std::array<int8_t, 128> t;
        t.fill(-1);
        for (int i = 0; i < 32; ++i) {
            t[static_cast<unsigned char>(kShieldedBech32Alphabet[i])] = static_cast<int8_t>(i);
        }
        return t;
    }();

    std::vector<unsigned char> five_bit;
    five_bit.reserve(lower.size() - expPrefix.size());
    for (size_t i = expPrefix.size(); i < lower.size(); ++i) {
        const unsigned char ch = static_cast<unsigned char>(lower[i]);
        if (ch >= 128 || rev[ch] < 0) {
            errOut = QObject::tr("Shielded address contains invalid character.");
            return false;
        }
        five_bit.push_back(static_cast<unsigned char>(rev[ch]));
    }

    std::vector<unsigned char> wire;
    if (!ConvertBits<5, 8, false>([&](unsigned char b) { wire.push_back(b); }, five_bit.begin(), five_bit.end())) {
        errOut = QObject::tr("Shielded address has invalid base32 padding.");
        return false;
    }
    if (wire.size() != kShieldedPayloadBytes + 4) {
        errOut = QObject::tr("Shielded address length is invalid.");
        return false;
    }

    std::vector<unsigned char> payload(wire.begin(), wire.end() - 4);
    const auto expectedCksum = computeShieldedAddrChecksum(payload, expHrp);
    if (!std::equal(expectedCksum.begin(), expectedCksum.end(), wire.end() - 4)) {
        errOut = QObject::tr("Shielded address checksum mismatch (corrupted or mistyped).");
        return false;
    }
    if (payload[0] != kShieldedAddrVersion) {
        errOut = QObject::tr("Unsupported shielded address version.");
        return false;
    }

    std::vector<unsigned char> sp(payload.begin() + 1, payload.begin() + 1 + kSpendPkBytes);
    std::vector<unsigned char> xp(payload.begin() + 1 + kSpendPkBytes, payload.begin() + 1 + kSpendPkBytes + kX25519PkBytes);
    std::vector<unsigned char> ek(payload.begin() + 1 + kSpendPkBytes + kX25519PkBytes, payload.end());
    if ((sp[0] != 0x02 && sp[0] != 0x03) || isAllZero(xp) || isAllZero(ek)) {
        errOut = QObject::tr("Shielded address contains invalid public key bytes.");
        return false;
    }

    spendPkHexOut = QString::fromStdString(HexStr(sp));
    x25519PkHexOut = QString::fromStdString(HexStr(xp));
    mlkem768EkHexOut = QString::fromStdString(HexStr(ek));
    return true;
}

bool ShieldedDialog::parseDecimalToAtomic(const QString& raw, quint64& atomicOut, QString& errOut)
{
    const QString t = raw.trimmed();
    if (t.isEmpty()) { errOut = QObject::tr("Enter an amount (e.g. 1.25)."); return false; }
    if (t.startsWith(QLatin1Char('-')) || t.startsWith(QLatin1Char('+'))) {
        errOut = QObject::tr("Amount must not be signed — enter a positive amount such as 1.25."); return false;
    }
    if (t.count(QLatin1Char('.')) > 1) {
        errOut = QObject::tr("Amount must contain at most one decimal point (e.g. 1.25)."); return false;
    }
    const int dot = t.indexOf(QLatin1Char('.'));
    const QString whole = dot < 0 ? t : t.left(dot);
    const QString frac = dot < 0 ? QString() : t.mid(dot + 1);
    if (whole.isEmpty() && frac.isEmpty()) { errOut = QObject::tr("Amount has no digits — enter an amount such as 1.25."); return false; }
    for (QChar c : whole) if (c < QLatin1Char('0') || c > QLatin1Char('9')) { errOut = QObject::tr("Amount must contain digits only (e.g. 1.25)."); return false; }
    for (QChar c : frac) if (c < QLatin1Char('0') || c > QLatin1Char('9')) { errOut = QObject::tr("Amount must contain digits only (e.g. 1.25)."); return false; }
    if (frac.size() > 8) { errOut = QObject::tr("Amount has more than 8 decimal places — the smallest unit is 0.00000001."); return false; }
    quint64 wholeVal = 0;
    for (QChar c : whole) {
        const quint64 d = static_cast<quint64>(c.unicode() - '0');
        if (wholeVal > (std::numeric_limits<quint64>::max() - d) / 10) { errOut = QObject::tr("Amount is too large."); return false; }
        wholeVal = wholeVal * 10 + d;
    }
    quint64 fracVal = 0;
    for (QChar c : frac) fracVal = fracVal * 10 + static_cast<quint64>(c.unicode() - '0');
    for (int i = frac.size(); i < 8; ++i) fracVal *= 10;
    if (wholeVal > (std::numeric_limits<quint64>::max() - fracVal) / 100000000ULL) {
        errOut = QObject::tr("Amount is too large (overflows base units)."); return false;
    }
    atomicOut = wholeVal * 100000000ULL + fracVal;
    return true;
}

QString ShieldedDialog::formatAtomicHuman(quint64 atomic)
{
    const quint64 whole = atomic / 100000000ULL;
    const quint64 frac = atomic % 100000000ULL;
    if (frac == 0) return QString::number(whole);
    QString fracStr = QStringLiteral("%1").arg(frac, 8, 10, QLatin1Char('0'));
    while (fracStr.endsWith(QLatin1Char('0'))) fracStr.chop(1);
    return QStringLiteral("%1.%2").arg(whole).arg(fracStr);
}

bool ShieldedDialog::backupConfirmed() { return QSettings().value(QStringLiteral("mastercoin/shieldedBackupConfirmed"), false).toBool(); }
void ShieldedDialog::setBackupConfirmed(bool v) { QSettings s; s.setValue(QStringLiteral("mastercoin/shieldedBackupConfirmed"), v); s.sync(); }
bool ShieldedDialog::backupReminderDismissed() { return QSettings().value(QStringLiteral("mastercoin/shieldedBackupReminderDismissed"), false).toBool(); }
void ShieldedDialog::setBackupReminderDismissed(bool v) { QSettings s; s.setValue(QStringLiteral("mastercoin/shieldedBackupReminderDismissed"), v); s.sync(); }
bool ShieldedDialog::shouldShowBackupReminder() { return !backupConfirmed() && !backupReminderDismissed(); }

void ShieldedDialog::refreshBackupReminder()
{
    if (m_backupBanner) m_backupBanner->setVisible(shouldShowBackupReminder());
}

void ShieldedDialog::setUnifiedAddressForDisplay(const QString& unifiedAddr)
{
    m_lastUnifiedAddress = unifiedAddr.trimmed();
    if (m_addressDisplay) m_addressDisplay->setPlainText(m_lastUnifiedAddress);
    if (m_copyAddrBtn) m_copyAddrBtn->setEnabled(!m_lastUnifiedAddress.isEmpty());
    if (m_copyBadge) m_copyBadge->setVisible(false);
    if (!m_qrWidget) return;
    if (m_lastUnifiedAddress.isEmpty()) {
        m_qrWidget->setText(tr("Shielded address QR will appear after Refresh."));
        if (m_qrFallbackLabel) m_qrFallbackLabel->setVisible(false);
        return;
    }
    const bool ok = m_qrWidget->setQR(m_lastUnifiedAddress);
    if (m_qrFallbackLabel) {
        // QRImageWidget caps URIs at MAX_URI_LENGTH; long Hybrid PQ addresses use the copyable card instead.
        m_qrFallbackLabel->setVisible(!ok);
        if (!ok) m_qrWidget->setText(tr("QR unavailable for this long shielded address — use Copy below."));
    }
}

ShieldedDialog::~ShieldedDialog()
{
    if (m_tokenEdit) {
        QString tok = m_tokenEdit->text();
        cleanseQString(tok);
        m_tokenEdit->clear();
    }
    if (m_auditKeyDisplay) {
        QString ak = m_auditKeyDisplay->toPlainText();
        cleanseQString(ak);
        m_auditKeyDisplay->clear();
    }
    if (m_daemonProc) {
        QProcessEnvironment cleanEnv = m_daemonProc->processEnvironment();
        cleanEnv.remove(QStringLiteral("MASTERCOIN_SHIELDED_TOKEN_HEX"));
        cleanEnv.remove(QStringLiteral("MASTERCOIN_SHIELDED_PASSPHRASE"));
        m_daemonProc->setProcessEnvironment(cleanEnv);
        if (m_daemonProc->state() != QProcess::NotRunning) {
            m_daemonProc->terminate();
            if (!m_daemonProc->waitForFinished(1500)) {
                m_daemonProc->kill();
                m_daemonProc->waitForFinished(1000);
            }
        }
    }
}

ShieldedDialog::ShieldedDialog(QWidget* parent)
    : QWidget(parent),
      m_nam(new QNetworkAccessManager(this)),
      m_daemonProc(new QProcess(this))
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

    // Header
    auto* titleLabel = new QLabel(tr("<b>Mastercoin Shielded Layer</b> — Hybrid PQ (ML-KEM-768 + X25519) Private Wallet"), content);
    titleLabel->setWordWrap(true);
    mainLayout->addWidget(titleLabel);

    m_backupBanner = new QFrame(content);
    m_backupBanner->setObjectName(QStringLiteral("shieldedBackupBanner"));
    m_backupBanner->setStyleSheet(QStringLiteral("QFrame { background:#fff8e1; border:1px solid #f0b429; border-radius:6px; } QLabel { background: transparent; color: #3b2600; }"));
    auto* bannerLayout = new QHBoxLayout(m_backupBanner);
    auto* bannerText = new QLabel(tr("<b>Back up your Shielded wallet.</b> Save an encrypted MCW1 backup (.mcw) or write down your <b>mscseed1...</b> recovery code before receiving funds — L1 wallet.dat backup does not cover Shielded keys."), m_backupBanner);
    bannerText->setWordWrap(true);
    bannerLayout->addWidget(bannerText, 1);
    auto* bannerBackupBtn = new QPushButton(tr("Back up now"), m_backupBanner);
    bannerBackupBtn->setObjectName(QStringLiteral("shieldedBackupNowButton"));
    auto* bannerDismissBtn = new QPushButton(tr("Dismiss"), m_backupBanner);
    bannerDismissBtn->setObjectName(QStringLiteral("shieldedBackupDismissButton"));
    bannerLayout->addWidget(bannerBackupBtn);
    bannerLayout->addWidget(bannerDismissBtn);
    connect(bannerBackupBtn, &QPushButton::clicked, this, &ShieldedDialog::onBackupReminderClicked);
    connect(bannerDismissBtn, &QPushButton::clicked, this, &ShieldedDialog::onDismissBackupReminderClicked);
    m_backupBanner->setVisible(shouldShowBackupReminder());
    mainLayout->addWidget(m_backupBanner);

    // 1. Daemon Connection Group
    auto* connGroup = new QGroupBox(tr("Local Shielded Wallet Daemon (Loopback Only)"), content);
    auto* connLayout = new QFormLayout(connGroup);

    m_urlEdit = new QLineEdit(QStringLiteral("http://127.0.0.1:18710"), connGroup);
    m_urlEdit->setPlaceholderText(QStringLiteral("http://127.0.0.1:18710"));
    connLayout->addRow(tr("Wallet Daemon URL:"), m_urlEdit);

    m_tokenEdit = new QLineEdit(connGroup);
    m_tokenEdit->setEchoMode(QLineEdit::Password);
    m_tokenEdit->setPlaceholderText(tr("Auto-generated on Start Local Daemon, or paste 64-hex --token-hex"));
    connLayout->addRow(tr("Bearer Token (hex):"), m_tokenEdit);

    auto* walletFileRow = new QHBoxLayout();
    m_walletFileEdit = new QLineEdit(connGroup);
    m_walletFileEdit->setPlaceholderText(tr("Optional encrypted wallet file (e.g. shielded.mcw) — leave blank for ephemeral"));
    m_browseWalletFileBtn = new QPushButton(tr("Browse..."), connGroup);
    walletFileRow->addWidget(m_walletFileEdit);
    walletFileRow->addWidget(m_browseWalletFileBtn);
    connLayout->addRow(tr("Encrypted Wallet (.mcw):"), walletFileRow);

    auto* connBtnRow = new QHBoxLayout();
    m_startDaemonBtn = new QPushButton(tr("Start Local Daemon"), connGroup);
    m_syncBtn = new QPushButton(tr("Sync Pool"), connGroup);
    m_refreshBtn = new QPushButton(tr("Refresh Address && Balances"), connGroup);
    connBtnRow->addWidget(m_startDaemonBtn);
    connBtnRow->addWidget(m_syncBtn);
    connBtnRow->addWidget(m_refreshBtn);
    connBtnRow->addStretch();
    connLayout->addRow(QString(), connBtnRow);

    m_statusLabel = new QLabel(tr("Idle — click Start Local Daemon (zero-config) or connect to an existing local wallet."), connGroup);
    m_statusLabel->setTextFormat(Qt::PlainText);
    m_statusLabel->setWordWrap(true);
    connLayout->addRow(tr("Status:"), m_statusLabel);

    m_backupStatusLabel = new QLabel(tr("Backup status: not yet checked — click Refresh after connecting."), connGroup);
    m_backupStatusLabel->setTextFormat(Qt::PlainText);
    m_backupStatusLabel->setWordWrap(true);
    connLayout->addRow(tr("Persistence:"), m_backupStatusLabel);
    mainLayout->addWidget(connGroup);

    // 2. Hybrid PQ Shielded Address Group
    auto* addrGroup = new QGroupBox(tr("Receiving Shielded Address (Hybrid Post-Quantum msc1...)"), content);
    auto* addrLayout = new QVBoxLayout(addrGroup);
    m_addressDisplay = new QPlainTextEdit(addrGroup);
    m_addressDisplay->setReadOnly(true);
    m_addressDisplay->setMaximumHeight(90);
    m_addressDisplay->setPlaceholderText(tr("Click Refresh to load your unified msc1... Hybrid PQ shielded address..."));
    addrLayout->addWidget(m_addressDisplay);

    m_qrWidget = new QRImageWidget(addrGroup);
    m_qrWidget->setObjectName(QStringLiteral("shieldedQrWidget"));
    m_qrWidget->setAlignment(Qt::AlignCenter);
    m_qrWidget->setMinimumSize(120, 120);
    m_qrWidget->setText(tr("Shielded address QR will appear after Refresh."));
    addrLayout->addWidget(m_qrWidget, 0, Qt::AlignHCenter);
    m_qrFallbackLabel = new QLabel(tr("QR unavailable for this long Hybrid PQ address — use the copyable address above and Copy below."), addrGroup);
    m_qrFallbackLabel->setObjectName(QStringLiteral("shieldedQrFallbackLabel"));
    m_qrFallbackLabel->setWordWrap(true);
    m_qrFallbackLabel->setVisible(false);
    addrLayout->addWidget(m_qrFallbackLabel);

    auto* addrBtnRow = new QHBoxLayout();
    m_copyAddrBtn = new QPushButton(tr("Copy Shielded Address"), addrGroup);
    m_copyAddrBtn->setObjectName(QStringLiteral("shieldedCopyAddressButton"));
    m_copyAddrBtn->setEnabled(false);
    addrBtnRow->addWidget(m_copyAddrBtn);
    m_copyBadge = new QLabel(tr("✓ Copied to clipboard"), addrGroup);
    m_copyBadge->setObjectName(QStringLiteral("shieldedCopyBadge"));
    m_copyBadge->setStyleSheet(QStringLiteral("QLabel { background:#e8f5e9; color:#2e7d32; border:1px solid #a5d6a7; border-radius:10px; padding:2px 8px; font-weight:bold; }"));
    m_copyBadge->setVisible(false);
    addrBtnRow->addWidget(m_copyBadge);
    addrBtnRow->addStretch();
    addrLayout->addLayout(addrBtnRow);
    m_copyBadgeTimer = new QTimer(this);
    m_copyBadgeTimer->setSingleShot(true);
    connect(m_copyBadgeTimer, &QTimer::timeout, this, [this]() { if (m_copyBadge) m_copyBadge->setVisible(false); });
    mainLayout->addWidget(addrGroup);

    // 3. Shielded Balances Group
    auto* balGroup = new QGroupBox(tr("Shielded Balances"), content);
    auto* balLayout = new QVBoxLayout(balGroup);
    m_noteCountLabel = new QLabel(tr("Owned shielded notes: 0"), balGroup);
    m_noteCountLabel->setTextFormat(Qt::PlainText);
    balLayout->addWidget(m_noteCountLabel);

    m_balancesTable = new QTableWidget(0, 2, balGroup);
    m_balancesTable->setHorizontalHeaderLabels({tr("Asset / Property ID"), tr("Shielded Balance (base units)")});
    m_balancesTable->horizontalHeader()->setStretchLastSection(true);
    m_balancesTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_balancesTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_balancesTable->setMaximumHeight(140);
    balLayout->addWidget(m_balancesTable);
    mainLayout->addWidget(balGroup);

    // 4. Private Send Group
    auto* sendGroup = new QGroupBox(tr("Private Shielded Send (0 vB on L1)"), content);
    auto* sendLayout = new QFormLayout(sendGroup);

    m_recipientJsonEdit = new QPlainTextEdit(sendGroup);
    m_recipientJsonEdit->setMaximumHeight(72);
    m_recipientJsonEdit->setPlaceholderText(tr("Paste recipient's unified shielded address (msc1...)"));
    sendLayout->addRow(tr("Recipient Address:"), m_recipientJsonEdit);

    m_assetIdSpin = new QSpinBox(sendGroup);
    m_assetIdSpin->setRange(1, 2147483647);
    m_assetIdSpin->setValue(1);
    sendLayout->addRow(tr("Asset / Property ID:"), m_assetIdSpin);

    m_amountEdit = new QLineEdit(sendGroup);
    m_amountEdit->setObjectName(QStringLiteral("shieldedAmountEdit"));
    m_amountEdit->setPlaceholderText(tr("e.g. 1.25"));
    sendLayout->addRow(tr("Amount:"), m_amountEdit);
    m_amountHintLabel = new QLabel(tr("Enter an amount with up to 8 decimal places (e.g. 1.25 = 125000000 base units)."), sendGroup);
    m_amountHintLabel->setObjectName(QStringLiteral("shieldedAmountHint"));
    m_amountHintLabel->setTextFormat(Qt::PlainText);
    m_amountHintLabel->setWordWrap(true);
    sendLayout->addRow(QString(), m_amountHintLabel);
    connect(m_amountEdit, &QLineEdit::textChanged, this, &ShieldedDialog::onAmountTextChanged);

    m_memoEdit = new QLineEdit(sendGroup);
    m_memoEdit->setPlaceholderText(tr("Optional encrypted memo (hidden from pool & L1)"));
    sendLayout->addRow(tr("Encrypted Memo:"), m_memoEdit);

    m_sendBtn = new QPushButton(tr("Prove && Send Privately"), sendGroup);
    sendLayout->addRow(QString(), m_sendBtn);

    m_sendResultLabel = new QLabel(sendGroup);
    m_sendResultLabel->setTextFormat(Qt::PlainText);
    m_sendResultLabel->setWordWrap(true);
    m_sendResultLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    sendLayout->addRow(tr("Transfer Digest:"), m_sendResultLabel);
    mainLayout->addWidget(sendGroup);

    // 5. Wallet Backup & Recovery Group
    auto* backupGroup = new QGroupBox(tr("Shielded Wallet Backup && Recovery (Encrypted .mcw + Recovery Code)"), content);
    auto* backupLayout = new QVBoxLayout(backupGroup);
    auto* backupNote = new QLabel(
        tr("Back up your Shielded keys separately from L1 wallet.dat (File -> Backup Wallet... backs up L1/QSB). "
           "Save an encrypted MCW1 backup file (.mcw) and/or write down your checksummed mscseed1... recovery code offline."),
        backupGroup);
    backupNote->setWordWrap(true);
    backupLayout->addWidget(backupNote);

    auto* backupBtnRow = new QHBoxLayout();
    m_backupMcwBtn = new QPushButton(tr("Backup Shielded Wallet (.mcw)..."), backupGroup);
    m_showRecoveryBtn = new QPushButton(tr("Show Recovery Code (mscseed1...)"), backupGroup);
    m_restoreFileBtn = new QPushButton(tr("Restore from .mcw..."), backupGroup);
    m_restoreCodeBtn = new QPushButton(tr("Restore from Recovery Code..."), backupGroup);
    backupBtnRow->addWidget(m_backupMcwBtn);
    backupBtnRow->addWidget(m_showRecoveryBtn);
    backupBtnRow->addWidget(m_restoreFileBtn);
    backupBtnRow->addWidget(m_restoreCodeBtn);
    backupBtnRow->addStretch();
    backupLayout->addLayout(backupBtnRow);
    mainLayout->addWidget(backupGroup);

    // 6. Auditor View Key Export Group
    auto* auditGroup = new QGroupBox(tr("Compliance — Read-Only Incoming Auditor View Key"), content);
    auto* auditLayout = new QVBoxLayout(auditGroup);
    auto* auditNote = new QLabel(
        tr("Exporting your incoming view key lets an auditor decrypt incoming shielded notes and memos "
           "without granting spend authority."),
        auditGroup);
    auditNote->setWordWrap(true);
    auditLayout->addWidget(auditNote);

    auto* auditBtnRow = new QHBoxLayout();
    m_exportAuditBtn = new QPushButton(tr("Export Read-Only Auditor View Key"), auditGroup);
    auditBtnRow->addWidget(m_exportAuditBtn);
    auditBtnRow->addStretch();
    auditLayout->addLayout(auditBtnRow);

    m_auditKeyDisplay = new QPlainTextEdit(auditGroup);
    m_auditKeyDisplay->setReadOnly(true);
    m_auditKeyDisplay->setMaximumHeight(80);
    m_auditKeyDisplay->setPlaceholderText(tr("Auditor view key JSON will appear here when requested..."));
    auditLayout->addWidget(m_auditKeyDisplay);
    mainLayout->addWidget(auditGroup);

    mainLayout->addStretch();
    scroll->setWidget(content);
    outerLayout->addWidget(scroll);

    connect(m_browseWalletFileBtn, &QPushButton::clicked, this, &ShieldedDialog::onBrowseWalletFileClicked);
    connect(m_startDaemonBtn, &QPushButton::clicked, this, &ShieldedDialog::onToggleDaemonClicked);
    connect(m_syncBtn, &QPushButton::clicked, this, &ShieldedDialog::onSyncClicked);
    connect(m_refreshBtn, &QPushButton::clicked, this, &ShieldedDialog::onRefreshClicked);
    connect(m_copyAddrBtn, &QPushButton::clicked, this, &ShieldedDialog::onCopyAddressClicked);
    connect(m_sendBtn, &QPushButton::clicked, this, &ShieldedDialog::onSendClicked);
    connect(m_backupMcwBtn, &QPushButton::clicked, this, &ShieldedDialog::onBackupWalletClicked);
    connect(m_showRecoveryBtn, &QPushButton::clicked, this, &ShieldedDialog::onShowRecoveryCodeClicked);
    connect(m_restoreFileBtn, &QPushButton::clicked, this, &ShieldedDialog::onRestoreFromFileClicked);
    connect(m_restoreCodeBtn, &QPushButton::clicked, this, &ShieldedDialog::onRestoreFromCodeClicked);
    connect(m_exportAuditBtn, &QPushButton::clicked, this, &ShieldedDialog::onExportAuditKeyClicked);

    connect(m_daemonProc, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this, [this](int code, QProcess::ExitStatus) {
        m_startDaemonBtn->setText(tr("Start Local Daemon"));
        setStatus(tr("Local mastercoin-shielded-wallet exited (code %1).").arg(code), code != 0);
    });
}

void ShieldedDialog::onBrowseWalletFileClicked()
{
    const QString path = QFileDialog::getSaveFileName(
        this,
        tr("Select or Create Encrypted Shielded Wallet (.mcw)"),
        QDir::home().filePath(QStringLiteral("mastercoin-shielded.mcw")),
        tr("Mastercoin Shielded Wallet (*.mcw);;All Files (*)"),
        nullptr,
        QFileDialog::DontConfirmOverwrite);
    if (!path.isEmpty()) {
        m_walletFileEdit->setText(path);
    }
}

void ShieldedDialog::onToggleDaemonClicked()
{
    if (m_daemonProc->state() != QProcess::NotRunning) {
        m_daemonProc->terminate();
        if (!m_daemonProc->waitForFinished(1500)) {
            m_daemonProc->kill();
        }
        m_startDaemonBtn->setText(tr("Start Local Daemon"));
        setStatus(tr("Stopped local mastercoin-shielded-wallet daemon."));
        return;
    }

    const QUrl base(m_urlEdit->text().trimmed());
    if (!isLocalhostUrl(base)) {
        setStatus(tr("Refused: Wallet Daemon URL must be http://127.0.0.1:<port>, localhost, or [::1]."), true);
        return;
    }
    const QString bin = findSiblingBinary(QStringLiteral("mastercoin-shielded-wallet"));
    if (bin.isEmpty()) {
        setStatus(tr("Could not find `mastercoin-shielded-wallet` next to Mastercoin-Qt or in PATH."), true);
        return;
    }

    QString token = m_tokenEdit->text().trimmed();
    if (token.isEmpty()) {
        token = generateLoopbackTokenHex();
        m_tokenEdit->setText(token);
    } else if (!isValidBearerToken(token)) {
        cleanseQString(token);
        setStatus(tr("Refused: Bearer token must not contain newlines or control characters."), true);
        return;
    }

    const QString bindAddr = QStringLiteral("%1:%2").arg(base.host()).arg(base.port(18710));
    QStringList args{
        QStringLiteral("--bind"), bindAddr,
        QStringLiteral("--pool"), QStringLiteral("127.0.0.1:18700"),
        QStringLiteral("--network"), activeShieldedNetworkName()
    };
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    // Pass Bearer token via process environment (never in CLI argv / ps table).
    env.insert(QStringLiteral("MASTERCOIN_SHIELDED_TOKEN_HEX"), token);
    QString pass;
    const QString walletFile = m_walletFileEdit->text().trimmed();
    if (!walletFile.isEmpty()) {
        bool okPass = false;
        const QString prompt = QFileInfo::exists(walletFile)
            ? tr("Enter passphrase to unlock existing encrypted wallet:\n%1").arg(walletFile)
            : tr("Choose a strong passphrase (min 8 chars) to encrypt new wallet:\n%1").arg(walletFile);
        pass = QInputDialog::getText(
            this, tr("Shielded Wallet Passphrase"), prompt, QLineEdit::Password, QString(), &okPass);
        if (!okPass || pass.isEmpty()) {
            cleanseQString(pass);
            cleanseQString(token);
            setStatus(tr("Cancelled starting local daemon (passphrase required for encrypted .mcw file)."), true);
            return;
        }
        if (!QFileInfo::exists(walletFile) && pass.size() < 8) {
            cleanseQString(pass);
            cleanseQString(token);
            setStatus(tr("New encrypted wallet passphrase must be at least 8 characters."), true);
            return;
        }
        args << QStringLiteral("--wallet-file") << walletFile;
        // Pass passphrase via process environment (never in CLI argv / ps table).
        env.insert(QStringLiteral("MASTERCOIN_SHIELDED_PASSPHRASE"), pass);
    } else {
        env.remove(QStringLiteral("MASTERCOIN_SHIELDED_PASSPHRASE"));
    }

    m_daemonProc->setProcessEnvironment(env);
    m_daemonProc->start(bin, args);
    // Immediately scrub secrets from QProcess's stored environment and local buffers
    // (already-spawned child received its own envp).
    env.remove(QStringLiteral("MASTERCOIN_SHIELDED_TOKEN_HEX"));
    env.remove(QStringLiteral("MASTERCOIN_SHIELDED_PASSPHRASE"));
    m_daemonProc->setProcessEnvironment(env);
    cleanseQString(pass);
    cleanseQString(token);
    if (!m_daemonProc->waitForStarted(3000)) {
        setStatus(tr("Failed to start %1: %2").arg(bin, m_daemonProc->errorString()), true);
        return;
    }

    m_startDaemonBtn->setText(tr("Stop Local Daemon"));
    setStatus(tr("Started local mastercoin-shielded-wallet on %1 — connecting...").arg(bindAddr));
    QTimer::singleShot(600, this, &ShieldedDialog::onRefreshClicked);
}

bool ShieldedDialog::validateEndpoint(QUrl& baseOut, QString& tokenOut)
{
    baseOut = QUrl(m_urlEdit->text().trimmed());
    if (!isLocalhostUrl(baseOut)) {
        setStatus(tr("Refused: Wallet Daemon URL must be http://127.0.0.1:<port>, localhost, or [::1]."), true);
        return false;
    }
    tokenOut = m_tokenEdit->text().trimmed();
    if (tokenOut.isEmpty()) {
        setStatus(tr("Enter the Bearer token (--token-hex) or click Start Local Daemon."), true);
        return false;
    }
    if (!isValidBearerToken(tokenOut)) {
        cleanseQString(tokenOut);
        setStatus(tr("Refused: Bearer token must not contain newlines or control characters."), true);
        return false;
    }
    return true;
}

void ShieldedDialog::setStatus(const QString& text, bool isError)
{
    m_statusLabel->setText(text);
    m_statusLabel->setStyleSheet(isError ? QStringLiteral("color: #c62828;") : QStringLiteral("color: #2e7d32;"));
}

void ShieldedDialog::onRefreshClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;
    setStatus(tr("Refreshing address, status, and balances from %1...").arg(base.toString()));
    fetchStatus(base, token);
    fetchAddress(base, token);
    fetchBalances(base, token);
    cleanseQString(token);
}

void ShieldedDialog::onSyncClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/sync"));
    QNetworkRequest req = prepareLocalRequest(url, token, /*isJson=*/true);

    setStatus(tr("Syncing shielded notes from pool..."));
    QNetworkReply* reply = m_nam->post(req, QByteArray("{}"));
    attachTimeout(reply, kRequestTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply, base, token]() mutable {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            cleanseQString(token);
            setStatus(tr("Sync failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        const int newNotes = obj.value(QStringLiteral("new_notes")).toInt(0);
        setStatus(tr("Pool synced cleanly (+%1 new notes).").arg(newNotes));
        fetchAddress(base, token);
        fetchBalances(base, token);
        cleanseQString(token);
    });
    cleanseQString(token);
}

void ShieldedDialog::fetchAddress(const QUrl& base, const QString& token)
{
    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/address"));
    QNetworkRequest req = prepareLocalRequest(url, token);

    QNetworkReply* reply = m_nam->get(req);
    attachTimeout(reply, kRequestTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Address fetch failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        QString unified = obj.value(QStringLiteral("address")).toString().trimmed();
        if (unified.isEmpty()) {
            QString encErr;
            encodeUnifiedAddress(
                obj.value(QStringLiteral("spend_pk")).toString(),
                obj.value(QStringLiteral("x25519_pk")).toString(),
                obj.value(QStringLiteral("mlkem768_ek")).toString(),
                unified,
                encErr,
                activeShieldedHrp());
        }
        setUnifiedAddressForDisplay(unified);
    });
}

void ShieldedDialog::fetchBalances(const QUrl& base, const QString& token)
{
    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/balance"));
    QNetworkRequest req = prepareLocalRequest(url, token);

    QNetworkReply* reply = m_nam->get(req);
    attachTimeout(reply, kRequestTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Balance fetch failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        QList<QPair<QString, quint64>> balances;
        int noteCount = 0;
        if (!parseBalancesJson(data, balances, noteCount)) {
            setStatus(tr("Balance response contained invalid JSON or out-of-range integer."), true);
            return;
        }
        populateBalancesTable(balances, noteCount);
        setStatus(tr("Connected — %1 owned shielded notes.").arg(noteCount));
    });
}

void ShieldedDialog::populateBalancesTable(const QList<QPair<QString, quint64>>& balances, int noteCount)
{
    m_noteCountLabel->setText(tr("Owned shielded notes: %1").arg(noteCount));
    m_balancesTable->setRowCount(0);
    int row = 0;
    for (const auto& entry : balances) {
        m_balancesTable->insertRow(row);
        m_balancesTable->setItem(row, 0, new QTableWidgetItem(entry.first));
        m_balancesTable->setItem(row, 1, new QTableWidgetItem(QString::number(entry.second)));
        ++row;
    }
}

void ShieldedDialog::onDismissBackupReminderClicked()
{
    setBackupReminderDismissed(true);
    refreshBackupReminder();
}

void ShieldedDialog::onBackupReminderClicked()
{
    onBackupWalletClicked();
}

void ShieldedDialog::onAmountTextChanged(const QString& text)
{
    if (!m_amountHintLabel) return;
    if (text.trimmed().isEmpty()) {
        m_amountHintLabel->setText(tr("Enter an amount with up to 8 decimal places (e.g. 1.25 = 125000000 base units)."));
        m_amountHintLabel->setStyleSheet(QString());
        return;
    }
    quint64 atomic = 0;
    QString err;
    if (parseDecimalToAtomic(text, atomic, err)) {
        m_amountHintLabel->setText(tr("= %1 base units").arg(atomic));
        m_amountHintLabel->setStyleSheet(QStringLiteral("color: #2e7d32;"));
    } else {
        m_amountHintLabel->setText(err);
        m_amountHintLabel->setStyleSheet(QStringLiteral("color: #c62828;"));
    }
}

void ShieldedDialog::onCopyAddressClicked()
{
    if (!m_lastUnifiedAddress.isEmpty()) {
        GUIUtil::setClipboard(m_lastUnifiedAddress);
        if (m_copyBadge) { m_copyBadge->setVisible(true); m_copyBadgeTimer->start(3000); }
        setStatus(tr("Shielded address copied to clipboard."));
    }
}

void ShieldedDialog::onSendClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    QString spendPkHex, x25519PkHex, mlkem768EkHex, addrErr;
    if (!decodeRecipientAddress(
            m_recipientJsonEdit->toPlainText(),
            spendPkHex,
            x25519PkHex,
            mlkem768EkHex,
            addrErr,
            activeShieldedHrp())) {
        cleanseQString(token);
        setStatus(addrErr, true);
        return;
    }
    quint64 amount = 0;
    QString amtErr;
    if (!parseDecimalToAtomic(m_amountEdit->text(), amount, amtErr)) {
        cleanseQString(token);
        if (m_amountHintLabel) { m_amountHintLabel->setText(amtErr); m_amountHintLabel->setStyleSheet(QStringLiteral("color: #c62828;")); }
        setStatus(amtErr, true);
        return;
    }
    if (amount == 0) {
        cleanseQString(token);
        const QString msg = tr("Amount must be greater than zero (e.g. 1.25).");
        if (m_amountHintLabel) { m_amountHintLabel->setText(msg); m_amountHintLabel->setStyleSheet(QStringLiteral("color: #c62828;")); }
        setStatus(msg, true);
        return;
    }
    if (amount > static_cast<quint64>(std::numeric_limits<qint64>::max())) {
        cleanseQString(token);
        const QString msg = tr("Amount is too large.");
        if (m_amountHintLabel) { m_amountHintLabel->setText(msg); m_amountHintLabel->setStyleSheet(QStringLiteral("color: #c62828;")); }
        setStatus(msg, true);
        return;
    }

    const QByteArray body = buildSendRequestPayload(
        spendPkHex,
        x25519PkHex,
        mlkem768EkHex,
        m_assetIdSpin->value(),
        amount,
        m_memoEdit->text());

    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/send"));
    QNetworkRequest req = prepareLocalRequest(url, token, /*isJson=*/true);

    setStatus(tr("Generating 64-bit Bulletproof + Triptych proof and submitting to pool..."));
    QNetworkReply* reply = m_nam->post(req, body);
    attachTimeout(reply, 60000);
    connect(reply, &QNetworkReply::finished, this, [this, reply, base, token]() mutable {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            cleanseQString(token);
            setStatus(tr("Private send failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        const QString digest = obj.value(QStringLiteral("tx_digest")).toString();
        m_sendResultLabel->setText(digest.isEmpty() ? QString::fromUtf8(data) : digest);
        setStatus(tr("Private transfer accepted by shielded pool."));
        fetchBalances(base, token);
        cleanseQString(token);
    });
    cleanseQString(token);
}

void ShieldedDialog::onExportAuditKeyClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    const auto confirm = QMessageBox::question(
        this,
        tr("Export Read-Only Auditor View Key"),
        tr("This exports your incoming view key (x25519_sk + mlkem768_dk) for read-only auditability.\n"
           "An auditor holding this key can view incoming shielded amounts and memos, but CANNOT spend funds.\n\n"
           "Continue?"),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (confirm != QMessageBox::Yes) {
        cleanseQString(token);
        return;
    }

    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/audit-key"));
    QNetworkRequest req = prepareLocalRequest(url, token);
    cleanseQString(token);

    QNetworkReply* reply = m_nam->get(req);
    attachTimeout(reply, kRequestTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            const QString errMsg = QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data);
            cleanseQByteArray(data);
            setStatus(tr("Audit key export failed: %1").arg(errMsg), true);
            return;
        }
        m_auditKeyDisplay->setPlainText(QString::fromUtf8(data));
        cleanseQByteArray(data);
        setStatus(tr("Read-only auditor view key exported."));
    });
}

void ShieldedDialog::fetchStatus(const QUrl& base, const QString& token)
{
    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/status"));
    QNetworkRequest req = prepareLocalRequest(url, token);

    QNetworkReply* reply = m_nam->get(req);
    attachTimeout(reply, kRequestTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            m_backupStatusLabel->setText(tr("Persistence status unavailable (upgrade mastercoin-shielded-wallet if older build)."));
            m_backupStatusLabel->setStyleSheet(QStringLiteral("color: #b26a00;"));
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        const bool persistent = obj.value(QStringLiteral("persistent")).toBool(false);
        const QString wf = obj.value(QStringLiteral("wallet_file")).toString();
        const QString fp = obj.value(QStringLiteral("seed_fingerprint")).toString();
        if (persistent) {
            m_backupStatusLabel->setText(
                tr("Encrypted & Persistent (%1) · Seed fingerprint: %2 — keep an offline backup copy too.")
                    .arg(wf.isEmpty() ? QStringLiteral(".mcw") : wf, fp));
            m_backupStatusLabel->setStyleSheet(QStringLiteral("color: #2e7d32; font-weight: bold;"));
        } else {
            m_backupStatusLabel->setText(
                tr("WARNING: Ephemeral in-memory shielded wallet (fingerprint %1) — restarting will wipe keys unless you click Backup Shielded Wallet (.mcw) or save your Recovery Code!")
                    .arg(fp));
            m_backupStatusLabel->setStyleSheet(QStringLiteral("color: #c62828; font-weight: bold;"));
        }
    });
}

void ShieldedDialog::onBackupWalletClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    bool ok1 = false;
    QString pass1 = QInputDialog::getText(
        this,
        tr("Encrypt Shielded Wallet Backup (.mcw)"),
        tr("Enter a strong passphrase (min 8 characters) to encrypt your MCW1 backup file:"),
        QLineEdit::Password,
        QString(),
        &ok1);
    if (!ok1) {
        cleanseQString(pass1);
        cleanseQString(token);
        return;
    }
    if (pass1.size() < 8) {
        cleanseQString(pass1);
        cleanseQString(token);
        setStatus(tr("Backup passphrase must be at least 8 characters."), true);
        return;
    }

    bool ok2 = false;
    QString pass2 = QInputDialog::getText(
        this,
        tr("Confirm Backup Passphrase"),
        tr("Re-enter the backup passphrase to confirm:"),
        QLineEdit::Password,
        QString(),
        &ok2);
    if (!ok2) {
        cleanseQString(pass1);
        cleanseQString(pass2);
        cleanseQString(token);
        return;
    }
    if (pass1 != pass2) {
        cleanseQString(pass1);
        cleanseQString(pass2);
        cleanseQString(token);
        setStatus(tr("Backup passphrases do not match."), true);
        return;
    }
    cleanseQString(pass2);

    UniValue payload(UniValue::VOBJ);
    std::string passStd = pass1.toStdString();
    cleanseQString(pass1);
    payload.pushKV("passphrase", passStd);
    payload.pushKV("confirm", true);
    cleanseStdString(passStd);
    std::string payloadJson = payload.write();
    payload.clear();
    QByteArray body(payloadJson.data(), static_cast<int>(payloadJson.size()));
    cleanseStdString(payloadJson);

    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/backup"));
    QNetworkRequest req = prepareLocalRequest(url, token, /*isJson=*/true);
    cleanseQString(token);

    setStatus(tr("Encrypting MCW1 shielded wallet backup (100,000-round SHA3-256 KDF)..."));
    QNetworkReply* reply = m_nam->post(req, body);
    cleanseQByteArray(body);
    attachTimeout(reply, 30000);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Shielded wallet backup failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        const QByteArray rawMcw = QByteArray::fromBase64(obj.value(QStringLiteral("mcw_base64")).toString().toLatin1());
        if (rawMcw.size() < 91 || !rawMcw.startsWith("MCW1")) {
            setStatus(tr("Backup response did not contain a valid MCW1 payload."), true);
            return;
        }
        const QString suggested = obj.value(QStringLiteral("filename")).toString(QStringLiteral("mastercoin-shielded-backup.mcw"));
        const QString savePath = QFileDialog::getSaveFileName(
            this,
            tr("Save Encrypted Shielded Wallet Backup"),
            QDir::home().filePath(suggested),
            tr("Mastercoin Shielded Wallet (*.mcw);;All Files (*)"));
        if (savePath.isEmpty()) {
            setStatus(tr("Shielded backup save cancelled."), true);
            return;
        }
        QSaveFile out(savePath);
        if (!out.open(QIODevice::WriteOnly)) {
            setStatus(tr("Failed to open %1 for writing: %2").arg(savePath, out.errorString()), true);
            return;
        }
        out.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        if (out.write(rawMcw) != rawMcw.size() || !out.commit()) {
            setStatus(tr("Failed to write encrypted backup to %1.").arg(savePath), true);
            return;
        }
        QFile::setPermissions(savePath, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        setBackupConfirmed(true);
        refreshBackupReminder();
        const QString fp = obj.value(QStringLiteral("seed_fingerprint")).toString();
        const QString sha = obj.value(QStringLiteral("sha256")).toString();
        setStatus(tr("Saved encrypted MCW1 backup (%1 bytes, fingerprint %2) to %3.")
                      .arg(rawMcw.size())
                      .arg(fp, savePath));
        QMessageBox savedBox(this);
        savedBox.setIcon(QMessageBox::Information);
        savedBox.setTextFormat(Qt::PlainText);
        savedBox.setWindowTitle(tr("Shielded Backup Saved"));
        savedBox.setText(
            tr("Encrypted MCW1 backup saved to:\n%1\n\nSeed Fingerprint: %2\nSHA-256: %3\n\nStore this file and remember your passphrase offline.")
                .arg(savePath, fp, sha));
        savedBox.exec();
    });
}

void ShieldedDialog::onShowRecoveryCodeClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    const auto confirm = QMessageBox::warning(
        this,
        tr("Reveal Private Shielded Recovery Code"),
        tr("WARNING: Anyone who sees your Recovery Code (mscseed1...) or 256-bit hex seed can spend ALL your shielded funds.\n\n"
           "Make sure nobody is looking at your screen and store it offline.\n\nReveal now?"),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (confirm != QMessageBox::Yes) {
        cleanseQString(token);
        return;
    }

    QJsonObject payload;
    payload.insert(QStringLiteral("confirm_reveal_secret"), true);

    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/export-seed"));
    QNetworkRequest req = prepareLocalRequest(url, token, /*isJson=*/true);
    cleanseQString(token);

    QNetworkReply* reply = m_nam->post(req, QJsonDocument(payload).toJson(QJsonDocument::Compact));
    attachTimeout(reply, kRequestTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            const QString errMsg = QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data);
            cleanseQByteArray(data);
            setStatus(tr("Export recovery code failed: %1").arg(errMsg), true);
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        cleanseQByteArray(data);
        QString code = obj.value(QStringLiteral("recovery_code")).toString();
        QString seedHex = obj.value(QStringLiteral("seed_hex")).toString();
        const QString fp = obj.value(QStringLiteral("seed_fingerprint")).toString();
        if (code.isEmpty()) {
            cleanseQString(seedHex);
            setStatus(tr("Daemon did not return a recovery code."), true);
            return;
        }
        QMessageBox box(this);
        box.setIcon(QMessageBox::Warning);
        box.setTextFormat(Qt::PlainText);
        box.setWindowTitle(tr("Private Shielded Recovery Code (Keep Offline!)"));
        box.setText(tr("Write down this checksummed Recovery Code and store it offline (Seed Fingerprint: %1):").arg(fp));
        box.setInformativeText(tr("Recovery Code:\n%1\n\n256-bit Hex Seed:\n%2").arg(code, seedHex));
        box.setTextInteractionFlags(Qt::TextSelectableByMouse);
        QPushButton* copyBtn = box.addButton(tr("Copy Recovery Code"), QMessageBox::ActionRole);
        box.addButton(QMessageBox::Close);
        box.exec();
        if (box.clickedButton() == copyBtn) {
            QString copied = code;
            GUIUtil::setClipboard(copied);
            QTimer::singleShot(kRecoveryClipboardClearMs, this, [copied]() mutable {
                if (QClipboard* cb = QApplication::clipboard()) {
                    if (cb->text(QClipboard::Clipboard) == copied) {
                        cb->clear(QClipboard::Clipboard);
                    }
                    if (cb->supportsSelection() && cb->text(QClipboard::Selection) == copied) {
                        cb->clear(QClipboard::Selection);
                    }
                }
                cleanseQString(copied);
            });
            setStatus(tr("Copied mscseed1... recovery code to clipboard (will auto-clear in 60 seconds)."));
        }
        cleanseQString(code);
        cleanseQString(seedHex);
    });
}

void ShieldedDialog::onRestoreFromFileClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    const QString openPath = QFileDialog::getOpenFileName(
        this,
        tr("Select Encrypted Shielded Backup (.mcw)"),
        QDir::homePath(),
        tr("Mastercoin Shielded Wallet (*.mcw);;All Files (*)"));
    if (openPath.isEmpty()) {
        cleanseQString(token);
        return;
    }

    QFile f(openPath);
    if (f.size() <= 0 || f.size() > 65536) {
        cleanseQString(token);
        setStatus(tr("Invalid .mcw backup file size (must be 1..65536 bytes)."), true);
        return;
    }
    if (!f.open(QIODevice::ReadOnly)) {
        cleanseQString(token);
        setStatus(tr("Failed to read %1: %2").arg(openPath, f.errorString()), true);
        return;
    }
    QByteArray raw = f.readAll();
    f.close();

    bool okPass = false;
    QString pass = QInputDialog::getText(
        this,
        tr("Decrypt Shielded Backup"),
        tr("Enter the passphrase used to encrypt %1:").arg(QFileInfo(openPath).fileName()),
        QLineEdit::Password,
        QString(),
        &okPass);
    if (!okPass || pass.isEmpty()) {
        cleanseQString(pass);
        cleanseQByteArray(raw);
        cleanseQString(token);
        return;
    }

    QMessageBox confirmBox(this);
    confirmBox.setIcon(QMessageBox::Warning);
    confirmBox.setTextFormat(Qt::PlainText);
    confirmBox.setWindowTitle(tr("Confirm Shielded Wallet Restore"));
    confirmBox.setText(
        tr("This will overwrite the active shielded keys in your local daemon with the keys from %1.\n\nContinue?")
            .arg(QFileInfo(openPath).fileName()));
    confirmBox.setStandardButtons(QMessageBox::Yes | QMessageBox::No);
    confirmBox.setDefaultButton(QMessageBox::No);
    if (confirmBox.exec() != QMessageBox::Yes) {
        cleanseQString(pass);
        cleanseQByteArray(raw);
        cleanseQString(token);
        return;
    }

    UniValue payload(UniValue::VOBJ);
    QByteArray b64 = raw.toBase64();
    cleanseQByteArray(raw);
    payload.pushKV("mcw_base64", std::string(b64.constData(), static_cast<size_t>(b64.size())));
    cleanseQByteArray(b64);
    std::string passStd = pass.toStdString();
    cleanseQString(pass);
    payload.pushKV("passphrase", passStd);
    payload.pushKV("confirm_overwrite", true);
    cleanseStdString(passStd);
    std::string payloadJson = payload.write();
    payload.clear();
    QByteArray body(payloadJson.data(), static_cast<int>(payloadJson.size()));
    cleanseStdString(payloadJson);

    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/restore"));
    QNetworkRequest req = prepareLocalRequest(url, token, /*isJson=*/true);
    cleanseQString(token);

    setStatus(tr("Decrypting and restoring shielded wallet from .mcw..."));
    QNetworkReply* reply = m_nam->post(req, body);
    cleanseQByteArray(body);
    attachTimeout(reply, 30000);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Shielded wallet restore failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        const QString fp = obj.value(QStringLiteral("seed_fingerprint")).toString();
        setStatus(tr("Shielded wallet restored (fingerprint %1) — refreshing & syncing...").arg(fp));
        onRefreshClicked();
        onSyncClicked();
    });
}

void ShieldedDialog::onRestoreFromCodeClicked()
{
    QUrl base;
    QString token;
    if (!validateEndpoint(base, token)) return;

    bool okCode = false;
    QString input = QInputDialog::getText(
        this,
        tr("Restore Shielded Wallet from Recovery Code"),
        tr("Paste your checksummed Recovery Code (mscseed1...) or 64-hex seed:"),
        QLineEdit::Password,
        QString(),
        &okCode).trimmed();
    if (!okCode || input.isEmpty()) {
        cleanseQString(input);
        cleanseQString(token);
        return;
    }

    const auto confirm = QMessageBox::warning(
        this,
        tr("Confirm Shielded Wallet Restore"),
        tr("This will overwrite the active shielded keys in your local daemon with the keys derived from this Recovery Code.\n\nContinue?"),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (confirm != QMessageBox::Yes) {
        cleanseQString(input);
        cleanseQString(token);
        return;
    }

    UniValue payload(UniValue::VOBJ);
    const bool isRecoveryCode = input.toLower().startsWith(QStringLiteral("mscseed1"));
    std::string inputStd = input.toStdString();
    cleanseQString(input);
    if (isRecoveryCode) {
        payload.pushKV("recovery_code", inputStd);
    } else {
        payload.pushKV("seed_hex", inputStd);
    }
    cleanseStdString(inputStd);
    payload.pushKV("confirm_overwrite", true);
    std::string payloadJson = payload.write();
    payload.clear();
    QByteArray body(payloadJson.data(), static_cast<int>(payloadJson.size()));
    cleanseStdString(payloadJson);

    QUrl url = base;
    url.setPath(QStringLiteral("/wallet/restore"));
    QNetworkRequest req = prepareLocalRequest(url, token, /*isJson=*/true);
    cleanseQString(token);

    setStatus(tr("Restoring shielded wallet from recovery code..."));
    QNetworkReply* reply = m_nam->post(req, body);
    cleanseQByteArray(body);
    attachTimeout(reply, kRequestTimeoutMs);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        if (err != QNetworkReply::NoError) {
            setStatus(tr("Recovery code restore failed: %1").arg(QString::fromUtf8(data.isEmpty() ? reply->errorString().toUtf8() : data)), true);
            return;
        }
        const QJsonObject obj = QJsonDocument::fromJson(data).object();
        const QString fp = obj.value(QStringLiteral("seed_fingerprint")).toString();
        setStatus(tr("Shielded wallet restored from Recovery Code (fingerprint %1) — refreshing & syncing...").arg(fp));
        onRefreshClicked();
        onSyncClicked();
    });
}
