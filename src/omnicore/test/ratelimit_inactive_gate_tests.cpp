// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Attack tests for CP-06/CP-15: while FEATURE_RATELIMIT is parked
// (MSC_RATELIMIT_BLOCK == NEVER_ACTIVATED_BLOCK, the mainnet/testnet
// configuration), an unauthenticated Type 12/14 transaction against
// property 2 (TMSC, for which IsTransactionTypeAllowed returns true
// via the test-ecosystem shortcut) must not mutate mapRateLimits,
// and GetConsensusHash() must not diverge even if rate-limit state
// is somehow present. Deleting any of the hard IsFeatureActivated
// guards in logicMath_RateLimitMark/Remove,
// ProcessRateLimitBlockBegin or GetConsensusHash must fail here.

#include <omnicore/consensushash.h>
#include <omnicore/createpayload.h>
#include <omnicore/omnicore.h>
#include <omnicore/ratelimit.h>
#include <omnicore/rules.h>
#include <omnicore/tx.h>

#include <test/util/setup_common.h>
#include <uint256.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <string>
#include <thread>
#include <vector>

using namespace mastercore;

namespace {

class RateLimitInactiveGateSetup : public TestChain100Setup
{
public:
    RateLimitInactiveGateSetup()
        : oldRateLimitBlock(ConsensusParams().MSC_RATELIMIT_BLOCK)
    {
        SyncWithValidationInterfaceQueue();
        const int targetHeight = m_node.chainman->ActiveChain().Height();
        for (int i = 0; i < 10000 && GetActiveChain().Height() != targetHeight; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        BOOST_REQUIRE_EQUAL(GetActiveChain().Height(), targetHeight);
        // Park the gate exactly as on mainnet/testnet.
        MutableConsensusParams().MSC_RATELIMIT_BLOCK = NEVER_ACTIVATED_BLOCK;
        ClearRateLimitState();
    }

    ~RateLimitInactiveGateSetup()
    {
        MutableConsensusParams().MSC_RATELIMIT_BLOCK = oldRateLimitBlock;
        ClearRateLimitState();
    }

    int ExecTx(const std::string& sender, std::vector<unsigned char> payload, int block, uint32_t txIdx = 0)
    {
        uint256 txid;
        txid.SetNull();
        CMPTransaction mptx;
        mptx.Set(sender, "", 0, txid, block, txIdx,
            payload.data(), static_cast<unsigned int>(payload.size()), OMNI_CLASS_C, 0);
        mptx.unlockLogic();
        return mptx.interpretPacket();
    }

private:
    int oldRateLimitBlock;
};

const std::string kAttacker = "mvB4iF6n6rzNMD9xJRrMdnvSzQwvQhSfdS";

} // namespace

BOOST_FIXTURE_TEST_SUITE(omnicore_ratelimit_inactive_gate_tests, RateLimitInactiveGateSetup)

// Attack: unauthenticated TMSC (property 2) Type 12 mark while parked.
BOOST_AUTO_TEST_CASE(attack_tmsc_type12_rejected_while_parked)
{
    const int block = GetActiveChain().Height();
    BOOST_REQUIRE(!IsFeatureActivated(FEATURE_RATELIMIT, block));
    // The hole this closes: the type-allowance check alone permits it.
    BOOST_CHECK(IsTransactionTypeAllowed(block, OMNI_PROPERTY_TMSC, MSC_TYPE_RATELIMITED_MARK, MP_TX_PKT_V0));

    const uint256 hashBefore = GetConsensusHash();
    std::vector<unsigned char> payload = CreatePayload_RateLimitMark(OMNI_PROPERTY_TMSC, 100, 1000, 1008);
    const int rc = ExecTx(kAttacker, payload, block);

    BOOST_CHECK_NE(rc, 0);
    BOOST_CHECK(mapRateLimits.empty());
    BOOST_CHECK_EQUAL(GetConsensusHash().GetHex(), hashBefore.GetHex());
}

// Attack: Type 14 removal while parked is likewise refused.
BOOST_AUTO_TEST_CASE(attack_tmsc_type14_rejected_while_parked)
{
    const int block = GetActiveChain().Height();
    std::vector<unsigned char> payload = CreatePayload_RateLimitRemove(OMNI_PROPERTY_TMSC);
    const int rc = ExecTx(kAttacker, payload, block);

    BOOST_CHECK_NE(rc, 0);
    BOOST_CHECK(mapRateLimits.empty());
}

// Consensus-hash non-divergence: even with rate-limit state forced
// into the map, the parked gate writes 0 bytes into the hash.
BOOST_AUTO_TEST_CASE(attack_forced_state_does_not_change_consensus_hash_while_parked)
{
    const uint256 hashEmpty = GetConsensusHash();

    RateLimitMark mark;
    mark.cap = 100;
    mark.window_blocks = 1000;
    mark.removal_delay = 1008;
    mark.marked_block = 1;
    mark.spent_by_block[1] = 42;
    mapRateLimits[RateLimitKey(kAttacker, OMNI_PROPERTY_TMSC)] = mark;

    BOOST_CHECK_EQUAL(GetConsensusHash().GetHex(), hashEmpty.GetHex());
}

// Block-begin processing must not apply pending changes while parked.
BOOST_AUTO_TEST_CASE(attack_block_begin_inert_while_parked)
{
    RateLimitMark mark;
    mark.cap = 100;
    mark.window_blocks = 1000;
    mark.removal_delay = 1;
    mark.marked_block = 1;
    PendingRateLimitChange change;
    change.is_removal = true;
    change.announced_block = 1;
    change.effective_block = 2;
    mark.pending_change = change;
    mapRateLimits[RateLimitKey(kAttacker, OMNI_PROPERTY_TMSC)] = mark;

    ProcessRateLimitBlockBegin(1000000);

    BOOST_REQUIRE_EQUAL(mapRateLimits.size(), 1U);
    BOOST_CHECK(mapRateLimits.begin()->second.pending_change.has_value());
}

BOOST_AUTO_TEST_SUITE_END()
