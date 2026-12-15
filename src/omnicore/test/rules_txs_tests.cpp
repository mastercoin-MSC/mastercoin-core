#include <omnicore/omnicore.h>
#include <omnicore/rules.h>

#include <test/util/setup_common.h>

#include <stdint.h>
#include <limits>

#include <boost/test/unit_test.hpp>

using namespace mastercore;

BOOST_FIXTURE_TEST_SUITE(omnicore_rules_txs_tests, BasicTestingSetup)

const int MAX_BLOCK = std::numeric_limits<int>::max();
const int MAX_VERSION = std::numeric_limits<uint16_t>::max();

BOOST_AUTO_TEST_CASE(simple_send_restrictions)
{
    int MSC_SEND_BLOCK = ConsensusParams().MSC_SEND_BLOCK;

    BOOST_CHECK(!IsTransactionTypeAllowed(0,                OMNI_PROPERTY_BTC,  MSC_TYPE_SIMPLE_SEND, MP_TX_PKT_V0));
    BOOST_CHECK(!IsTransactionTypeAllowed(MSC_SEND_BLOCK,   OMNI_PROPERTY_BTC,  MSC_TYPE_SIMPLE_SEND, MP_TX_PKT_V0));
    BOOST_CHECK(!IsTransactionTypeAllowed(MAX_BLOCK,        OMNI_PROPERTY_BTC,  MSC_TYPE_SIMPLE_SEND, MAX_VERSION));
    BOOST_CHECK(!IsTransactionTypeAllowed(0,                OMNI_PROPERTY_MSC,  MSC_TYPE_SIMPLE_SEND, MAX_VERSION));
    BOOST_CHECK(!IsTransactionTypeAllowed(MSC_SEND_BLOCK-1, OMNI_PROPERTY_MSC,  MSC_TYPE_SIMPLE_SEND, MP_TX_PKT_V0));
    // Type 0 v1 is the reversible send (REVERSIBLE-SENDS s.4.3, OPEN-1): gated by
    // MSC_SAVINGS_BLOCK (FEATURE_SAVINGS), which is NEVER_ACTIVATED on mainnet, so v1
    // stays unpermitted at every finite mainnet block height.
    BOOST_CHECK(!IsTransactionTypeAllowed(MSC_SEND_BLOCK,   OMNI_PROPERTY_MSC,  MSC_TYPE_SIMPLE_SEND, MP_TX_PKT_V1));
    BOOST_CHECK(!IsTransactionTypeAllowed(MSC_SEND_BLOCK,   OMNI_PROPERTY_TMSC, MSC_TYPE_SIMPLE_SEND, MAX_VERSION));

    BOOST_CHECK(IsTransactionTypeAllowed(MSC_SEND_BLOCK,    OMNI_PROPERTY_MSC,  MSC_TYPE_SIMPLE_SEND, MP_TX_PKT_V0));
    BOOST_CHECK(IsTransactionTypeAllowed(MAX_BLOCK,         OMNI_PROPERTY_MSC,  MSC_TYPE_SIMPLE_SEND, MP_TX_PKT_V0));
    BOOST_CHECK(IsTransactionTypeAllowed(0,                 OMNI_PROPERTY_TMSC, MSC_TYPE_SIMPLE_SEND, MP_TX_PKT_V0));
    BOOST_CHECK(IsTransactionTypeAllowed(MAX_BLOCK,         OMNI_PROPERTY_TMSC, MSC_TYPE_SIMPLE_SEND, MP_TX_PKT_V0));
    // Test ecosystem properties are unrestricted once a restriction entry exists
    // (same rule that allows TMSC v0 at block 0 above), so TMSC v1 is allowed too.
    BOOST_CHECK(IsTransactionTypeAllowed(0,                 OMNI_PROPERTY_TMSC, MSC_TYPE_SIMPLE_SEND, MP_TX_PKT_V1));
}


BOOST_AUTO_TEST_SUITE_END()
