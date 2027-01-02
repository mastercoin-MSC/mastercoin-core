#include <omnicore/rpctxobject.h>

#include <omnicore/dbstolist.h>

#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/system.h>

#include <univalue.h>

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

// omni_getsto's totalstofee reads the fee persisted at execution time
// (populateRPCExtendedTypeSendToOwners), so a later deactivation or
// re-activation of FEATURE_STO_FEE_REMOVAL cannot falsify it. A recorded
// zero fee (post-activation STO) must be distinguishable from a legacy
// record with no fee entry, and both must roll back on reorg.
BOOST_AUTO_TEST_CASE(stolist_fee_record_roundtrip_and_reorg_delete)
{
    CMPSTOList db(gArgs.GetDataDirNet() / "OMNI_test_stolist", /*fWipe=*/true);
    uint256 txidZeroFee;
    txidZeroFee.SetHex("0000000000000000000000000000000000000000000000000000000000000001");
    uint256 txidLegacyFee;
    txidLegacyFee.SetHex("0000000000000000000000000000000000000000000000000000000000000002");

    uint64_t fee = 999;
    BOOST_CHECK(!db.getSTOFee(txidZeroFee, 100, &fee));

    db.recordSTOReceives({{"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", 5}, {"1Po1oWkD2LmodfkBYiKk3FmrS65uNg53W", 7}}, txidZeroFee, 100, 3, 0);
    BOOST_REQUIRE(db.getSTOFee(txidZeroFee, 100, &fee));
    BOOST_CHECK_EQUAL(fee, 0);
    BOOST_CHECK(!db.getSTOFee(txidZeroFee, 101, &fee));

    db.recordSTOReceives({{"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", 1}}, txidLegacyFee, 101, 3, 3000);
    BOOST_REQUIRE(db.getSTOFee(txidLegacyFee, 101, &fee));
    BOOST_CHECK_EQUAL(fee, 3000);

    UniValue receiveArray(UniValue::VARR);
    uint64_t total = 0, numRecipients = 0;
    db.getRecipients(txidZeroFee, "*", &receiveArray, &total, &numRecipients, nullptr);
    BOOST_CHECK_EQUAL(numRecipients, 2);
    BOOST_CHECK_EQUAL(total, 12);

    // Reorg rollback removes the block-101 fee and recipients, and leaves
    // the block-100 records intact.
    db.deleteAboveBlock(101);
    BOOST_CHECK(!db.getSTOFee(txidLegacyFee, 101, &fee));
    BOOST_REQUIRE(db.getSTOFee(txidZeroFee, 100, &fee));
    BOOST_CHECK_EQUAL(fee, 0);
    db.deleteAboveBlock(100);
    BOOST_CHECK(!db.getSTOFee(txidZeroFee, 100, &fee));
}

BOOST_AUTO_TEST_SUITE_END()
