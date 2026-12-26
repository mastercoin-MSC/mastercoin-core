// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_SHIELDEDDIALOG_H
#define BITCOIN_QT_SHIELDEDDIALOG_H

#include <QList>
#include <QPair>
#include <QUrl>
#include <QWidget>

class QFrame;
class QLabel;
class QLineEdit;
class QNetworkAccessManager;
class QPlainTextEdit;
class QProcess;
class QPushButton;
class QSpinBox;
class QTableWidget;
class QTimer;
class QRImageWidget;

/**
 * Thin Mastercoin-Qt tab for the Phase 4 Shielded Layer.
 *
 * Talks exclusively to a local `mastercoin-shielded-wallet` HTTP daemon
 * (default `http://127.0.0.1:18710`) using constant-time Bearer token auth.
 * Remote hosts are strictly rejected so Bearer tokens never leave loopback.
 */
class ShieldedDialog : public QWidget
{
    Q_OBJECT

public:
    explicit ShieldedDialog(QWidget* parent = nullptr);
    ~ShieldedDialog() override;

    /** Returns true iff url uses http:// on a strict loopback host (127.0.0.1, localhost, ::1)
     *  without embedded userInfo, query, or fragment. */
    static bool isLocalhostUrl(const QUrl& url);

    /** Returns true iff bearer token is non-empty and free of CR/LF or ASCII control chars. */
    static bool isValidBearerToken(const QString& token);

    /**
     * Parses a `/wallet/balance` JSON response using exact 64-bit unsigned integer
     * parsing (avoiding IEEE-754 double precision loss above 2^53).
     */
    static bool parseBalancesJson(const QByteArray& data,
                                  QList<QPair<QString, quint64>>& balancesOut,
                                  int& noteCountOut);

    /**
     * Serializes a `/wallet/send` request body with exact 64-bit integer amount
     * (no Qt5 double conversion).
     */
    static QByteArray buildSendRequestPayload(const QString& spendPkHex,
                                              const QString& x25519PkHex,
                                              const QString& mlkem768EkHex,
                                              int assetId,
                                              quint64 amount,
                                              const QString& memo);

    /** Generates a cryptographically secure 256-bit (64 lowercase hex chars) loopback Bearer token. */
    static QString generateLoopbackTokenHex();

    /**
     * Encodes a Hybrid PQ shielded address (33B spend_pk, 32B x25519_pk, 1184B mlkem768_ek)
     * into a single checksummed, JSON-free unified address string (`msc1...` mainnet,
     * `tmsc1...` signet/testnet, `rmsc1...` regtest).
     */
    static bool encodeUnifiedAddress(const QString& spendPkHex,
                                     const QString& x25519PkHex,
                                     const QString& mlkem768EkHex,
                                     QString& unifiedAddrOut,
                                     QString& errOut,
                                     const QString& hrp = QStringLiteral("msc"));

    /**
     * Decodes a recipient shielded address (either the checksummed `msc1...`/`tmsc1...`/`rmsc1...`
     * unified string matching expectedHrp or backward-compatible legacy JSON) into validated hex key components.
     */
    static bool decodeRecipientAddress(const QString& input,
                                       QString& spendPkHexOut,
                                       QString& x25519PkHexOut,
                                       QString& mlkem768EkHexOut,
                                       QString& errOut,
                                       const QString& expectedHrp = QStringLiteral("msc"));

    /** Exact decimal (8 dp) -> atomic base units, string math only (no float). */
    static bool parseDecimalToAtomic(const QString& raw, quint64& atomicOut, QString& errOut);
    /** Atomic base units -> trimmed human decimal, e.g. 125000000 -> "1.25". */
    static QString formatAtomicHuman(quint64 atomic);

    static bool backupConfirmed();
    static void setBackupConfirmed(bool confirmed);
    static bool backupReminderDismissed();
    static void setBackupReminderDismissed(bool dismissed);
    static bool shouldShowBackupReminder();

    void refreshBackupReminder();
    void setUnifiedAddressForDisplay(const QString& unifiedAddr);

private Q_SLOTS:
    void onToggleDaemonClicked();
    void onBrowseWalletFileClicked();
    void onSyncClicked();
    void onRefreshClicked();
    void onCopyAddressClicked();
    void onSendClicked();
    void onBackupWalletClicked();
    void onShowRecoveryCodeClicked();
    void onRestoreFromFileClicked();
    void onRestoreFromCodeClicked();
    void onExportAuditKeyClicked();
    void onDismissBackupReminderClicked();
    void onBackupReminderClicked();
    void onAmountTextChanged(const QString& text);

private:
    bool validateEndpoint(QUrl& baseOut, QString& tokenOut);
    void setStatus(const QString& text, bool isError = false);
    void fetchStatus(const QUrl& base, const QString& token);
    void fetchAddress(const QUrl& base, const QString& token);
    void fetchBalances(const QUrl& base, const QString& token);
    void populateBalancesTable(const QList<QPair<QString, quint64>>& balances, int noteCount);

    QNetworkAccessManager* m_nam{nullptr};
    QProcess* m_daemonProc{nullptr};

    QLineEdit* m_urlEdit{nullptr};
    QLineEdit* m_tokenEdit{nullptr};
    QLineEdit* m_walletFileEdit{nullptr};
    QPushButton* m_browseWalletFileBtn{nullptr};
    QPushButton* m_startDaemonBtn{nullptr};
    QPushButton* m_syncBtn{nullptr};
    QPushButton* m_refreshBtn{nullptr};
    QLabel* m_statusLabel{nullptr};
    QLabel* m_backupStatusLabel{nullptr};

    QFrame* m_backupBanner{nullptr};

    QPlainTextEdit* m_addressDisplay{nullptr};
    QPushButton* m_copyAddrBtn{nullptr};
    QRImageWidget* m_qrWidget{nullptr};
    QLabel* m_qrFallbackLabel{nullptr};
    QLabel* m_copyBadge{nullptr};
    QTimer* m_copyBadgeTimer{nullptr};
    QString m_lastUnifiedAddress;

    QTableWidget* m_balancesTable{nullptr};
    QLabel* m_noteCountLabel{nullptr};

    QPlainTextEdit* m_recipientJsonEdit{nullptr};
    QSpinBox* m_assetIdSpin{nullptr};
    QLineEdit* m_amountEdit{nullptr};
    QLineEdit* m_memoEdit{nullptr};
    QLabel* m_amountHintLabel{nullptr};
    QPushButton* m_sendBtn{nullptr};
    QLabel* m_sendResultLabel{nullptr};

    QPushButton* m_backupMcwBtn{nullptr};
    QPushButton* m_showRecoveryBtn{nullptr};
    QPushButton* m_restoreFileBtn{nullptr};
    QPushButton* m_restoreCodeBtn{nullptr};

    QPushButton* m_exportAuditBtn{nullptr};
    QPlainTextEdit* m_auditKeyDisplay{nullptr};
};

#endif // BITCOIN_QT_SHIELDEDDIALOG_H
