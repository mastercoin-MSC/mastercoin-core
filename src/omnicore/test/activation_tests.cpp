#include <omnicore/activation.h>
#include <omnicore/createpayload.h>
#include <omnicore/createtx.h>
#include <omnicore/dbspinfo.h>
#include <omnicore/dbtransaction.h>
#include <omnicore/notifications.h>
#include <omnicore/omnicore.h>
#include <omnicore/rules.h>
#include <omnicore/sp.h>

#include <coins.h>
#include <consensus/amount.h>
#include <index/txindex.h>
#include <interfaces/chain.h>
#include <key.h>
#include <key_io.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/standard.h>
#include <sync.h>
#include <util/system.h>
#include <util/time.h>
#include <util/translation.h>
#include <test/util/setup_common.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <limits>
#include <map>
#include <string>
#include <utility>
#include <vector>

using namespace mastercore;

BOOST_FIXTURE_TEST_SUITE(omnicore_activation_tests, BasicTestingSetup)

//! Legacy activation senders (Omni Foundation multisigs)
static const char* const LEGACY_ACTIVATION_SENDER_4OF5 = "3Fc5gWzEQh1YGeqVXH6E4GDEGgbZJREJQ3";
static const char* const LEGACY_ACTIVATION_SENDER_3OF3 = "33jx18123xJS59hnHwCgsr6zvYPfiCussh";
//! Legacy deactivation sender (Omni Foundation 3-of-5 multisig)
static const char* const LEGACY_DEACTIVATION_SENDER_STR = "34kwkVRSvFVEoUwcQSgpQ4ZUasuZ54DJLD";
//! A sender that is authorized in neither era
static const char* const UNAUTHORIZED_SENDER = "1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T";

BOOST_AUTO_TEST_CASE(authority_rotation_param_defaults)
{
    // Mainnet: not scheduled, so the rotation ships inert
    BOOST_CHECK_EQUAL(ConsensusParams("main").AUTHORITY_ROTATION_BLOCK, std::numeric_limits<int>::max());
    // Testnet, signet, and regtest: rotated from the start, exercising the steward sets
    BOOST_CHECK_EQUAL(ConsensusParams("test").AUTHORITY_ROTATION_BLOCK, 0);
    BOOST_CHECK_EQUAL(ConsensusParams("signet").AUTHORITY_ROTATION_BLOCK, 0);
    BOOST_CHECK_EQUAL(ConsensusParams("regtest").AUTHORITY_ROTATION_BLOCK, 0);
}

BOOST_AUTO_TEST_CASE(activation_legacy_authorization)
{
    // Below the rotation block (never on mainnet by default) only the
    // legacy senders are authorized
    BOOST_CHECK(CheckActivationAuthorization(LEGACY_ACTIVATION_SENDER_4OF5, 0));
    BOOST_CHECK(CheckActivationAuthorization(LEGACY_ACTIVATION_SENDER_3OF3, 0));
    BOOST_CHECK(!CheckActivationAuthorization(STEWARD_ACTIVATION_SENDER, 0));
    BOOST_CHECK(!CheckActivationAuthorization(UNAUTHORIZED_SENDER, 0));
}

BOOST_AUTO_TEST_CASE(deactivation_legacy_authorization)
{
    BOOST_CHECK(CheckDeactivationAuthorization(LEGACY_DEACTIVATION_SENDER_STR, 0));
    BOOST_CHECK(!CheckDeactivationAuthorization(STEWARD_DEACTIVATION_SENDER, 0));
    BOOST_CHECK(!CheckDeactivationAuthorization(UNAUTHORIZED_SENDER, 0));
}

BOOST_AUTO_TEST_CASE(activation_authority_rotation)
{
    // Schedule the authority rotation at a test height
    const int rotationBlock = 500000;
    const int oldRotationBlock = MutableConsensusParams().AUTHORITY_ROTATION_BLOCK;
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = rotationBlock;

    // Below the rotation block only the legacy set is authorized
    BOOST_CHECK(CheckActivationAuthorization(LEGACY_ACTIVATION_SENDER_4OF5, rotationBlock - 1));
    BOOST_CHECK(CheckActivationAuthorization(LEGACY_ACTIVATION_SENDER_3OF3, rotationBlock - 1));
    BOOST_CHECK(!CheckActivationAuthorization(STEWARD_ACTIVATION_SENDER, rotationBlock - 1));

    // At and above the rotation block only the steward set is authorized
    BOOST_CHECK(!CheckActivationAuthorization(LEGACY_ACTIVATION_SENDER_4OF5, rotationBlock));
    BOOST_CHECK(!CheckActivationAuthorization(LEGACY_ACTIVATION_SENDER_3OF3, rotationBlock));
    BOOST_CHECK(CheckActivationAuthorization(STEWARD_ACTIVATION_SENDER, rotationBlock));
    BOOST_CHECK(CheckActivationAuthorization(STEWARD_ACTIVATION_SENDER, rotationBlock + 1));
    BOOST_CHECK(!CheckActivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock));

    // Restore original
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = oldRotationBlock;
}

BOOST_AUTO_TEST_CASE(deactivation_authority_rotation)
{
    // Schedule the authority rotation at a test height
    const int rotationBlock = 500000;
    const int oldRotationBlock = MutableConsensusParams().AUTHORITY_ROTATION_BLOCK;
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = rotationBlock;

    // Below the rotation block only the legacy sender is authorized
    BOOST_CHECK(CheckDeactivationAuthorization(LEGACY_DEACTIVATION_SENDER_STR, rotationBlock - 1));
    BOOST_CHECK(!CheckDeactivationAuthorization(STEWARD_DEACTIVATION_SENDER, rotationBlock - 1));

    // At and above the rotation block only the steward sender is authorized
    BOOST_CHECK(!CheckDeactivationAuthorization(LEGACY_DEACTIVATION_SENDER_STR, rotationBlock));
    BOOST_CHECK(CheckDeactivationAuthorization(STEWARD_DEACTIVATION_SENDER, rotationBlock));
    BOOST_CHECK(CheckDeactivationAuthorization(STEWARD_DEACTIVATION_SENDER, rotationBlock + 1));
    BOOST_CHECK(!CheckDeactivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock));

    // Restore original
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = oldRotationBlock;
}

BOOST_AUTO_TEST_CASE(client_expiry_shutdown_sender_rotation)
{
    // With the mainnet default (never), the shutdown authority is always
    // the legacy deactivation multisig
    BOOST_CHECK_EQUAL(GetClientExpiryShutdownSender(0), LEGACY_DEACTIVATION_SENDER_STR);

    // Schedule the authority rotation at a test height
    const int rotationBlock = 500000;
    const int oldRotationBlock = MutableConsensusParams().AUTHORITY_ROTATION_BLOCK;
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = rotationBlock;

    BOOST_CHECK_EQUAL(GetClientExpiryShutdownSender(rotationBlock - 1), LEGACY_DEACTIVATION_SENDER_STR);
    BOOST_CHECK_EQUAL(GetClientExpiryShutdownSender(rotationBlock), STEWARD_DEACTIVATION_SENDER);

    // Restore original
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = oldRotationBlock;
}

BOOST_AUTO_TEST_CASE(activation_manual_sources_across_rotation)
{
    // Schedule the authority rotation at a test height
    const int rotationBlock = 500000;
    const int oldRotationBlock = MutableConsensusParams().AUTHORITY_ROTATION_BLOCK;
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = rotationBlock;

    // Manually whitelisted sources are authorized in both eras, for both
    // activations and deactivations
    gArgs.ForceSetArg("-omniactivationallowsender", UNAUTHORIZED_SENDER);
    BOOST_CHECK(CheckActivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock - 1));
    BOOST_CHECK(CheckActivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock));
    BOOST_CHECK(CheckDeactivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock - 1));
    BOOST_CHECK(CheckDeactivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock));
    gArgs.ForceSetArg("-omniactivationallowsender", "");

    // Manually ignored sources are rejected in the era they belong to
    gArgs.ForceSetArg("-omniactivationignoresender", LEGACY_ACTIVATION_SENDER_4OF5);
    BOOST_CHECK(!CheckActivationAuthorization(LEGACY_ACTIVATION_SENDER_4OF5, rotationBlock - 1));
    gArgs.ForceSetArg("-omniactivationignoresender", STEWARD_ACTIVATION_SENDER);
    BOOST_CHECK(!CheckActivationAuthorization(STEWARD_ACTIVATION_SENDER, rotationBlock));
    gArgs.ForceSetArg("-omniactivationignoresender", "");

    // "any" authorizes every source in both eras
    gArgs.ForceSetArg("-omniactivationallowsender", "any");
    BOOST_CHECK(CheckActivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock - 1));
    BOOST_CHECK(CheckActivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock));
    gArgs.ForceSetArg("-omniactivationallowsender", "");

    // Restore original
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = oldRotationBlock;
}

BOOST_AUTO_TEST_CASE(pending_activation_completes_at_activation_block)
{
    // Regression test for issue #431: once the activation block is
    // reached, the feature must leave the pending list (and appear in
    // the completed list) -- omni_getactivations must not keep
    // reporting it as pending.
    ClearActivations();

    const uint16_t featureId = FEATURE_TRADEALLPAIRS; // feature 8 in #431
    const int activationBlock = 112; // activation height in the #431 log
    AddPendingActivation(featureId, activationBlock, 0, GetFeatureName(featureId));
    AddPendingActivation(FEATURE_FEES, activationBlock + 23, 0, GetFeatureName(FEATURE_FEES));

    auto hasFeature = [](const std::vector<FeatureActivation>& vec, uint16_t id) {
        for (const auto& act : vec) {
            if (act.featureId == id) return true;
        }
        return false;
    };

    // Before the activation block: still pending, not completed.
    CheckLiveActivations(activationBlock - 1);
    BOOST_CHECK(hasFeature(GetPendingActivations(), featureId));
    BOOST_CHECK(!hasFeature(GetCompletedActivations(), featureId));

    // At the activation block: completed, no longer pending. The later
    // FEATURE_FEES activation (feature 9) stays pending.
    CheckLiveActivations(activationBlock);
    BOOST_CHECK(!hasFeature(GetPendingActivations(), featureId));
    BOOST_CHECK(hasFeature(GetCompletedActivations(), featureId));
    BOOST_CHECK(hasFeature(GetPendingActivations(), FEATURE_FEES));

    // Re-checking at a later height must not duplicate the entry.
    CheckLiveActivations(activationBlock + 1);
    BOOST_CHECK(!hasFeature(GetPendingActivations(), featureId));
    BOOST_CHECK_EQUAL(GetCompletedActivations().size(), 1U);

    ClearActivations();
}

BOOST_AUTO_TEST_CASE(activation_reorg_rewind_reverts_and_reparse_reapplies)
{
    // Regression test for PR #573 Finding 1 (job 20261225-0231): an
    // activation orphaned by a reorg must not stay in force. RewindDBsState
    // now forces a full rescan when the reorg contains an activation, which
    // is exactly: ResetConsensusParams() + ClearActivations() (via
    // clear_all_state) followed by a reparse that re-applies only the
    // activations still in the active chain. This test exercises that
    // state sequence at the parameter level.
    ClearActivations();
    ResetConsensusParams();

    const int txBlock = 100000;
    const int activationBlock = txBlock + 2048; // mainnet MIN_ACTIVATION_BLOCKS

    // Chain tip includes the activation: feature goes live at its block.
    BOOST_CHECK(ActivateFeature(FEATURE_AMOUNTBOUNDS, activationBlock, 0, txBlock));
    BOOST_CHECK(IsFeatureActivated(FEATURE_AMOUNTBOUNDS, activationBlock));

    // Reorg crosses the activation boundary, orphaning the activation tx:
    // the rescan reset must revert the parameter to its default.
    ResetConsensusParams();
    ClearActivations();
    BOOST_CHECK(!IsFeatureActivated(FEATURE_AMOUNTBOUNDS, activationBlock));
    BOOST_CHECK(!IsFeatureActivated(FEATURE_AMOUNTBOUNDS, activationBlock + 1000));

    // Re-connecting a fork that still carries the activation re-applies it
    // during reparse.
    BOOST_CHECK(ActivateFeature(FEATURE_AMOUNTBOUNDS, activationBlock, 0, txBlock));
    BOOST_CHECK(IsFeatureActivated(FEATURE_AMOUNTBOUNDS, activationBlock));

    // A second crossing of the same boundary reverts it again (the state is
    // a pure function of the active chain, not of history).
    ResetConsensusParams();
    ClearActivations();
    BOOST_CHECK(!IsFeatureActivated(FEATURE_AMOUNTBOUNDS, activationBlock));

    ClearActivations();
    ResetConsensusParams();
}

BOOST_AUTO_TEST_CASE(deactivation_reorg_rewind_restores_surviving_activation)
{
    // Same defect in the deactivation direction: a deactivation orphaned by
    // a reorg must not stay in force; after the rescan reset, reparse
    // re-applies the surviving activation and the feature is live again.
    ClearActivations();
    ResetConsensusParams();

    const int txBlock = 100000;
    const int activationBlock = txBlock + 2048;

    BOOST_CHECK(ActivateFeature(FEATURE_AMOUNTBOUNDS, activationBlock, 0, txBlock));
    BOOST_CHECK(IsFeatureActivated(FEATURE_AMOUNTBOUNDS, activationBlock));
    BOOST_CHECK(DeactivateFeature(FEATURE_AMOUNTBOUNDS, activationBlock));
    BOOST_CHECK(!IsFeatureActivated(FEATURE_AMOUNTBOUNDS, activationBlock));

    // Rewind across the deactivation only: reset, then reparse replays the
    // surviving activation (and not the orphaned deactivation).
    ResetConsensusParams();
    ClearActivations();
    BOOST_CHECK(ActivateFeature(FEATURE_AMOUNTBOUNDS, activationBlock, 0, txBlock));
    BOOST_CHECK(IsFeatureActivated(FEATURE_AMOUNTBOUNDS, activationBlock));

    ClearActivations();
    ResetConsensusParams();
}

// Startup restoration in ProcessActivations() must use the consensus-only
// GetTransaction() lookup and never fall back to Bitcoin Core's -txindex:
// otherwise a node with -txindex enabled could restore activation, alert, or
// freeze state that a node without -txindex skips.
BOOST_FIXTURE_TEST_CASE(process_activations_ignores_txindex_only_txs_while_rpc_helper_finds_them, TestChain100Setup)
{
    SyncWithValidationInterfaceQueue();

    struct CleanupGuard {
        ~CleanupGuard()
        {
            if (g_txindex) {
                g_txindex->Stop();
                g_txindex.reset();
            }
            gArgs.ForceSetArg("-omniactivationallowsender", "");
            gArgs.ForceSetArg("-omnialertallowsender", "");
            LOCK(cs_tally);
            ClearActivations();
            ClearAlerts();
            ClearFreezeState();
            ResetConsensusParams();
        }
    } cleanup;

    g_txindex = std::make_unique<TxIndex>(interfaces::MakeChain(m_node), 1 << 20, /*f_memory=*/true);
    BOOST_REQUIRE(g_txindex->Start());

    constexpr int64_t timeout_ms = 10 * 1000;
    const int64_t time_start = GetTimeMillis();
    while (!g_txindex->BlockUntilSyncedToCurrentChain()) {
        BOOST_REQUIRE(time_start + timeout_ms > GetTimeMillis());
        UninterruptibleSleep(std::chrono::milliseconds{50});
    }

    gArgs.ForceSetArg("-omniactivationallowsender", "any");
    gArgs.ForceSetArg("-omnialertallowsender", "any");
    {
        LOCK(cs_tally);
        ClearActivations();
        ClearAlerts();
        ClearFreezeState();
        ResetConsensusParams();
    }

    // Fund four P2PKH outputs from the single mature coinbase m_coinbase_txns[0]
    // (height 1, depth 100 at block 101) so our Class C Omni transactions in
    // block 102 each spend an allowed, mature PUBKEYHASH output.
    const PKHash senderDest{coinbaseKey.GetPubKey()};
    const CScript senderScript = GetScriptForDestination(senderDest);
    const std::string senderAddress = EncodeDestination(senderDest);
    const CScript coinbaseScript = GetScriptForRawPubKey(coinbaseKey.GetPubKey());

    FillableSigningProvider keystore;
    BOOST_REQUIRE(keystore.AddKey(coinbaseKey));

    CMutableTransaction fundMtx;
    const COutPoint coinbaseOutpoint(m_coinbase_txns[0]->GetHash(), 0);
    fundMtx.vin.emplace_back(coinbaseOutpoint);
    for (int i = 0; i < 4; ++i) {
        fundMtx.vout.emplace_back(10 * COIN, senderScript);
    }
    {
        std::map<COutPoint, Coin> fundInputCoins{
            {coinbaseOutpoint, Coin(m_coinbase_txns[0]->vout[0], /*nHeightIn=*/1, /*fCoinBaseIn=*/true)}};
        std::map<int, bilingual_str> fundErrors;
        BOOST_REQUIRE(SignTransaction(fundMtx, &keystore, fundInputCoins, SIGHASH_ALL, fundErrors));
    }

    const CBlock block101 = CreateAndProcessBlock({fundMtx}, coinbaseScript);
    SyncWithValidationInterfaceQueue();
    BOOST_REQUIRE_EQUAL(block101.vtx.size(), 2U);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Height()), 101);

    // Register a managed property issued by senderAddress for the freeze tests.
    CMPSPInfo::Entry sp;
    sp.issuer = senderAddress;
    sp.updateIssuer(101, 0, senderAddress);
    sp.txid = block101.vtx[1]->GetHash();
    sp.creation_block = block101.GetHash();
    sp.update_block = block101.GetHash();
    sp.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
    sp.name = "TxIndexIsolationTest";
    sp.manual = true;
    const uint32_t propId = WITH_LOCK(cs_tally, return pDbSpInfo->putSP(OMNI_PROPERTY_MSC, sp, 101));
    BOOST_REQUIRE_GT(propId, 2U);

    CKey frozenKey;
    frozenKey.MakeNewKey(true);
    const std::string frozenAddress = EncodeDestination(PKHash{frozenKey.GetPubKey()});

    auto buildSignedOmniTx = [&](const CTransactionRef& prevTx, uint32_t prevOutIdx, const std::vector<unsigned char>& payload) {
        const PrevTxsEntry prevEntry(
            prevTx->GetHash(), prevOutIdx, prevTx->vout[prevOutIdx].nValue, prevTx->vout[prevOutIdx].scriptPubKey);
        CCoinsViewCacheOnly view;
        InputsToView({prevEntry}, view);
        CMutableTransaction mtx = OmniTxBuilder()
            .addInputs({prevEntry})
            .addOpReturn(payload)
            .addChange(senderAddress, view, /*txFee=*/10000)
            .build();
        std::map<COutPoint, Coin> inputCoins{
            {prevEntry.outPoint, Coin(prevTx->vout[prevOutIdx], /*nHeightIn=*/101, /*fCoinBaseIn=*/false)}};
        std::map<int, bilingual_str> inputErrors;
        BOOST_REQUIRE(SignTransaction(mtx, &keystore, inputCoins, SIGHASH_ALL, inputErrors));
        return mtx;
    };

    // On regtest MIN_ACTIVATION_BLOCKS=5 and MAX_ACTIVATION_BLOCKS=10, so
    // activationBlock=109 is valid for a transaction mined in block 102.
    constexpr uint16_t kTestFeature = FEATURE_TRADEALLPAIRS;
    constexpr int kActivationBlock = 109;
    const std::string kAlertMsg = "txindex-only-alert";

    const CMutableTransaction actTx = buildSignedOmniTx(
        block101.vtx[1], 0, CreatePayload_ActivateFeature(kTestFeature, kActivationBlock, /*minClientVersion=*/0));
    const CMutableTransaction alertTx = buildSignedOmniTx(
        block101.vtx[1], 1, CreatePayload_OmniCoreAlert(/*alertType=*/1, /*expiryValue=*/999999, kAlertMsg));
    const CMutableTransaction enableFreezeTx = buildSignedOmniTx(
        block101.vtx[1], 2, CreatePayload_EnableFreezing(propId));
    const CMutableTransaction freezeTx = buildSignedOmniTx(
        block101.vtx[1], 3, CreatePayload_FreezeTokens(propId, /*amount=*/0, frozenAddress));

    const CBlock block102 = CreateAndProcessBlock({actTx, alertTx, enableFreezeTx, freezeTx}, coinbaseScript);
    SyncWithValidationInterfaceQueue();
    BOOST_REQUIRE(g_txindex->BlockUntilSyncedToCurrentChain());
    BOOST_REQUIRE_EQUAL(block102.vtx.size(), 5U);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Height()), 102);

    auto hasTestActivation = [&]() {
        for (const auto& act : GetPendingActivations()) {
            if (act.featureId == kTestFeature) return true;
        }
        for (const auto& act : GetCompletedActivations()) {
            if (act.featureId == kTestFeature) return true;
        }
        return false;
    };
    auto hasTestAlert = [&]() {
        for (const auto& alert : GetOmniCoreAlerts()) {
            if (alert.alert_message == kAlertMsg) return true;
        }
        return false;
    };

    // BlockConnected applied all four transactions and recorded them in Omni_TXDB.
    {
        LOCK(cs_tally);
        BOOST_REQUIRE(hasTestActivation());
        BOOST_REQUIRE(hasTestAlert());
        BOOST_REQUIRE(isFreezingEnabled(propId, 102));
        BOOST_REQUIRE(isAddressFrozen(frozenAddress, propId));
    }

    const std::vector<mastercore::ActivationEntry> activations{
        {{102, 1}, block102.vtx[1]->GetHash()},
        {{102, 2}, block102.vtx[2]->GetHash()},
        {{102, 3}, block102.vtx[3]->GetHash()},
        {{102, 4}, block102.vtx[4]->GetHash()},
    };

    // Positive control: while the transactions exist in Omni_TXDB,
    // ProcessActivations() restores activation, alert, and freeze state.
    {
        LOCK(cs_tally);
        ClearActivations();
        ClearAlerts();
        ClearFreezeState();
        ResetConsensusParams();
        BOOST_REQUIRE(!hasTestActivation());
        BOOST_REQUIRE(!hasTestAlert());
        BOOST_REQUIRE(!isFreezingEnabled(propId, 102));
        BOOST_REQUIRE(!isAddressFrozen(frozenAddress, propId));

        mastercore::ProcessActivations(/*blockHeight=*/103, activations);
        BOOST_CHECK(hasTestActivation());
        BOOST_CHECK(hasTestAlert());
        BOOST_CHECK(isFreezingEnabled(propId, 102));
        BOOST_CHECK(isAddressFrozen(frozenAddress, propId));
    }

    // Regression check: wipe Omni_TXDB so the four confirmed transactions exist
    // ONLY in Bitcoin Core's g_txindex (not in mempool and not in Omni_TXDB,
    // while pCoinsCache still retains their inputs). Shared GetTransaction()
    // must return false, GetRPCTransaction() must still find them via g_txindex,
    // and ProcessActivations() must NOT restore activation, alert, or freeze state.
    {
        LOCK(cs_tally);
        ClearActivations();
        ClearAlerts();
        ClearFreezeState();
        ResetConsensusParams();
        pDbTransaction->Clear();
    }

    for (const auto& [pos, txid] : activations) {
        (void)pos;
        CTransactionRef sharedTx;
        int sharedHeight = -1;
        BOOST_CHECK(!GetTransaction(txid, sharedTx, sharedHeight));
        BOOST_CHECK(sharedTx == nullptr);

        CTransactionRef rpcTx;
        int rpcHeight = 0;
        BOOST_REQUIRE(mastercore::GetRPCTransaction(txid, rpcTx, rpcHeight));
        BOOST_REQUIRE(rpcTx != nullptr);
        BOOST_CHECK_EQUAL(rpcTx->GetHash(), txid);
        BOOST_CHECK_EQUAL(rpcHeight, 102);
    }

    {
        LOCK(cs_tally);
        mastercore::ProcessActivations(/*blockHeight=*/103, activations);
        BOOST_CHECK(!hasTestActivation());
        BOOST_CHECK(!IsFeatureActivated(kTestFeature, kActivationBlock));
        BOOST_CHECK(!hasTestAlert());
        BOOST_CHECK(!isFreezingEnabled(propId, 102));
        BOOST_CHECK(!isFreezingEnabledOrPending(propId));
        BOOST_CHECK(!isAddressFrozen(frozenAddress, propId));
    }
}

BOOST_AUTO_TEST_SUITE_END()
