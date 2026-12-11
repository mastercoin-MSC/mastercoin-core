#include <omnicore/rpctxobject.h>

#include <test/util/setup_common.h>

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

BOOST_AUTO_TEST_SUITE_END()
