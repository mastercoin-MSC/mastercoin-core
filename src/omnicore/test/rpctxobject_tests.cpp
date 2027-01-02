#include <omnicore/rpctxobject.h>
#include <omnicore/utilsbitcoin.h>

#include <consensus/validation.h>
#include <script/script.h>
#include <sync.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(omnicore_rpctxobject_tests, BasicTestingSetup)

// A transaction in the tip block has exactly one confirmation, and the
// count grows as the chain advances beyond its block.
BOOST_AUTO_TEST_CASE(confirmations_in_active_chain)
{
    BOOST_CHECK_EQUAL(GetTxConfirmations(100, 100, true), 1);
    BOOST_CHECK_EQUAL(GetTxConfirmations(100, 101, true), 2);
    BOOST_CHECK_EQUAL(GetTxConfirmations(1, 100, true), 100);
}

// #244: a transaction whose block was orphaned by a reorganisation is
// not part of the active chain and must not report a positive number of
// confirmations, even if its recorded block height is below the tip.
BOOST_AUTO_TEST_CASE(confirmations_orphaned_block)
{
    BOOST_CHECK_EQUAL(GetTxConfirmations(100, 100, false), 0);
    BOOST_CHECK_EQUAL(GetTxConfirmations(100, 250, false), 0);
    BOOST_CHECK_EQUAL(GetTxConfirmations(1, 250, false), 0);
}

// A transaction without a block (unconfirmed, or a raw transaction
// decoded without a block height) has no confirmations.
BOOST_AUTO_TEST_CASE(confirmations_no_block)
{
    BOOST_CHECK_EQUAL(GetTxConfirmations(0, 250, false), 0);
    BOOST_CHECK_EQUAL(GetTxConfirmations(0, 250, true), 0);
    BOOST_CHECK_EQUAL(GetTxConfirmations(-1, 250, false), 0);
}

// COmniValidationInterface defers rewinding its internal chain view after
// BlockDisconnected until the next BlockConnected. Immediately after
// invalidateblock, RPC active-chain and confirmation queries must reflect
// Bitcoin Core's live active tip rather than the stale deferred height.
BOOST_FIXTURE_TEST_CASE(canonical_active_block_tracks_invalidateblock_immediately, TestChain100Setup)
{
    SyncWithValidationInterfaceQueue();
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    SyncWithValidationInterfaceQueue();

    int chainHeight = 0;
    uint256 blockHash;
    int64_t blockTime = 0;
    BOOST_REQUIRE(mastercore::GetCanonicalActiveBlockInfo(101, chainHeight, blockHash, blockTime));
    BOOST_CHECK_EQUAL(chainHeight, 101);
    BOOST_CHECK_EQUAL(GetTxConfirmations(100, chainHeight, true), 2);
    BOOST_CHECK_EQUAL(GetTxConfirmations(101, chainHeight, true), 1);

    CBlockIndex* tip101 = WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(tip101 != nullptr);
    BOOST_REQUIRE_EQUAL(tip101->nHeight, 101);

    BlockValidationState state;
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, tip101));
    BOOST_REQUIRE(state.IsValid());
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(state));
    SyncWithValidationInterfaceQueue();

    // Even while COmniValidationInterface's deferred chain view has not yet
    // rewound from 101, GetCanonicalActiveBlockInfo reports the disconnected
    // height 101 as inactive and reports active tip height 100 for height 100.
    BOOST_CHECK(!mastercore::GetCanonicalActiveBlockInfo(101, chainHeight, blockHash, blockTime));
    BOOST_CHECK_EQUAL(chainHeight, 100);
    BOOST_CHECK(blockHash.IsNull());
    BOOST_CHECK_EQUAL(GetTxConfirmations(101, chainHeight, false), 0);

    uint256 hash100;
    int64_t time100 = 0;
    BOOST_REQUIRE(mastercore::GetCanonicalActiveBlockInfo(100, chainHeight, hash100, time100));
    BOOST_CHECK_EQUAL(chainHeight, 100);
    BOOST_CHECK(!hash100.IsNull());
    BOOST_CHECK_EQUAL(GetTxConfirmations(100, chainHeight, true), 1);
}

BOOST_AUTO_TEST_SUITE_END()
