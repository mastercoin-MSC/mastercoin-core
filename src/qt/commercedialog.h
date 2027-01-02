// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_COMMERCEDIALOG_H
#define BITCOIN_QT_COMMERCEDIALOG_H

#include <QUrl>
#include <QWidget>

class QComboBox;
class QLabel;
class QLineEdit;
class QNetworkAccessManager;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;

/**
 * Thin Mastercoin-Qt tab for Commerce, Gasless MetaDEx Quotes, and 2-of-3 Escrow Drafts.
 *
 * Talks exclusively to a local `mastercoin-sponsor` HTTP daemon
 * (default `http://127.0.0.1:8090`). Remote hosts are rejected.
 */
class CommerceDialog : public QWidget
{
    Q_OBJECT

public:
    explicit CommerceDialog(QWidget* parent = nullptr);
    ~CommerceDialog() override = default;

    /** Returns true iff url uses http:// on a strict loopback host (127.0.0.1, localhost, ::1)
     *  with no userInfo, query, fragment, or non-root path. */
    static bool isLocalhostUrl(const QUrl& url);

    /**
     * Serializes a `/api/v1/escrow/draft` request body using exact 64-bit integer
     * JSON serialization (avoiding Qt5 IEEE-754 double truncation above 2^53).
     */
    static QByteArray buildEscrowDraftPayload(int propertyId,
                                              qulonglong amount,
                                              const QString& buyerPk,
                                              const QString& sellerPk,
                                              const QString& agentPk,
                                              const QString& mode);

    /** Verified summary of a portable `.mclisting` (`mastercoin.mclisting.v1`) bundle. */
    struct McListingSummary {
        QString title;
        qulonglong priceAtomic{0};
        QString assetSymbol;
        QString settlementMode;
        QString privacyTier;
        QString transport;
        QString dcanRecordRef;
        QString bundleSha256;
        int mediaCount{0};
        QString verifyCode;
    };

    /** Computes the cross-language `MC-XXXXXXXX` anti-impersonation verification code. */
    static QString computeListingVerifyCode(const QString& bundleSha256,
                                            qulonglong priceAtomic,
                                            const QString& settlementMode);

    /** Fail-closed parser and validator for `.mclisting` JSON bundles. */
    static bool verifyMcListingJson(const QByteArray& jsonBytes,
                                    McListingSummary& out,
                                    QString& errOut);

private Q_SLOTS:
    void onRefreshStatusClicked();
    void onOpenWebUiClicked();
    void onSimulateQuoteClicked();
    void onDraftEscrowClicked();
    void onLoadMcListingClicked();
    void onApplyListingToEscrowClicked();

private:
    bool validateEndpoint(QUrl& baseOut);
    void setStatus(const QString& text, bool isError = false);

    QNetworkAccessManager* m_nam{nullptr};

    QLineEdit* m_urlEdit{nullptr};
    QPushButton* m_refreshBtn{nullptr};
    QPushButton* m_openWebUiBtn{nullptr};
    QLabel* m_statusLabel{nullptr};
    QPlainTextEdit* m_sponsorSummary{nullptr};

    QSpinBox* m_sellPropSpin{nullptr};
    QSpinBox* m_buyPropSpin{nullptr};
    QLineEdit* m_sellAmtEdit{nullptr};
    QPushButton* m_quoteBtn{nullptr};
    QPlainTextEdit* m_quoteResult{nullptr};

    QSpinBox* m_escrowPropSpin{nullptr};
    QLineEdit* m_escrowAmtEdit{nullptr};
    QLineEdit* m_buyerPkEdit{nullptr};
    QLineEdit* m_sellerPkEdit{nullptr};
    QLineEdit* m_agentPkEdit{nullptr};
    QComboBox* m_escrowModeCombo{nullptr};
    QPushButton* m_draftEscrowBtn{nullptr};
    QPlainTextEdit* m_escrowResult{nullptr};

    QPushButton* m_loadListingBtn{nullptr};
    QPushButton* m_applyListingBtn{nullptr};
    QPlainTextEdit* m_listingSummary{nullptr};
    bool m_hasLoadedListing{false};
    McListingSummary m_loadedListing;
};

#endif // BITCOIN_QT_COMMERCEDIALOG_H
