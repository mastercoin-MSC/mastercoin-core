#include <omnicore/errors.h>
#include <omnicore/omnicore.h>
#include <omnicore/rpc.h>

#include <rpc/protocol.h>
#include <test/util/setup_common.h>
#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <string>

BOOST_FIXTURE_TEST_SUITE(omnicore_error_str_tests, BasicTestingSetup)

// The codes below previously fell through to the "Unknown error" default in
// error_str() (issue #618); each must now map to its concrete reason.
BOOST_AUTO_TEST_CASE(error_str_crowdsale_codes)
{
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_CROWD -1), "No active crowdsale");
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_CROWD -2), "Active crowdsale, but not for this property");
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_CROWD -3), "No tokens were transferred");
}

BOOST_AUTO_TEST_CASE(error_str_dex_payment_codes)
{
    BOOST_CHECK_EQUAL(error_str(DEX_ERROR_PAYMENT -1), "No active accept order for this payment");
    BOOST_CHECK_EQUAL(error_str(DEX_ERROR_PAYMENT -2), "Desired amount of accept order is zero");
}

BOOST_AUTO_TEST_CASE(error_str_send_many_codes)
{
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_SEND_MANY -22), "Transaction type or version not permitted");
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_SEND_MANY -23), "Value out of range or zero");
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_SEND_MANY -24), "Property does not exist");
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_SEND_MANY -25), "Sender has insufficient balance");
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_SEND_MANY -26), "Output does not refer to a valid destination");
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_SEND_MANY -27), "Receiver is invalid or property is non-fungible");
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_SEND_MANY -28), "Sum of output amounts does not match the total amount");
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_SEND_MANY -29), "Number of outputs does not match the number of receivers");
}

BOOST_AUTO_TEST_CASE(error_str_token_codes)
{
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_TOKENS -20), "Block is not in the active chain");
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_TOKENS -42), "Property is not managed");
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_TOKENS -44), "Attempt to grant more than the maximum number of tokens");
}

BOOST_AUTO_TEST_CASE(error_str_anydata_code)
{
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_ANYDATA -22), "Transaction type or version not permitted");
}

BOOST_AUTO_TEST_CASE(error_str_no_reason_recorded)
{
    // Sentinel used by FetchInvalidReason() when no reason is stored.
    BOOST_CHECK_EQUAL(error_str(-999999), "No invalid reason was recorded");
}

BOOST_AUTO_TEST_CASE(error_str_mapped_and_unmapped)
{
    // A long-standing mapping is unchanged.
    BOOST_CHECK_EQUAL(error_str(PKT_ERROR_SEND -25), "Sender has insufficient balance");
    // A genuinely unmapped code keeps the generic fallback.
    BOOST_CHECK_EQUAL(error_str(-424242), "Unknown error");
}

namespace {

UniValue PopulateFailureError(int error)
{
    try {
        PopulateFailure(error);
    } catch (const UniValue& e) {
        return e;
    }
    return UniValue(UniValue::VNULL);
}

} // namespace

// Issue #833: a failed DEx purchase population must surface a specific
// error instead of the generic population failure.
BOOST_AUTO_TEST_CASE(populate_failure_dex_purchase)
{
    UniValue e = PopulateFailureError(MP_POPULATE_DEX_PURCHASE_FAILED);
    BOOST_REQUIRE(e.isObject());
    BOOST_CHECK_EQUAL(e["code"].getInt<int>(), RPC_INTERNAL_ERROR);
    BOOST_CHECK_EQUAL(e["message"].get_str(), "Failed to populate DEx purchase details for transaction");
}

BOOST_AUTO_TEST_CASE(populate_failure_mapped_and_unmapped)
{
    UniValue e = PopulateFailureError(MP_TX_NOT_FOUND);
    BOOST_REQUIRE(e.isObject());
    BOOST_CHECK_EQUAL(e["message"].get_str(), "No information available about transaction");

    // Genuinely unmapped codes keep the generic fallback.
    UniValue g = PopulateFailureError(-424242);
    BOOST_REQUIRE(g.isObject());
    BOOST_CHECK_EQUAL(g["code"].getInt<int>(), RPC_INTERNAL_ERROR);
    BOOST_CHECK_EQUAL(g["message"].get_str(), "Generic transaction population failure");
}

BOOST_AUTO_TEST_SUITE_END()
