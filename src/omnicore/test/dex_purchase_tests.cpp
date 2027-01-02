#include <omnicore/dex.h>
#include <omnicore/omnicore.h>
#include <omnicore/sp.h>
#include <omnicore/tally.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <stdint.h>
#include <string>

using mastercore::calculateDExPurchase;

BOOST_FIXTURE_TEST_SUITE(omnicore_dex_purchase_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(purchase_amount_exact)
{
    const int64_t MAX = 9223372036854775807LL;

    BOOST_CHECK_EQUAL(0, calculateDExPurchase(1, 1, 0));
    BOOST_CHECK_EQUAL(1, calculateDExPurchase(1, 1, 1));
    BOOST_CHECK_EQUAL(2, calculateDExPurchase(4, 8, 4));
    BOOST_CHECK_EQUAL(3, calculateDExPurchase(9, 9, 3));
    BOOST_CHECK_EQUAL(7, calculateDExPurchase(MAX, MAX, 7));
    BOOST_CHECK_EQUAL(MAX, calculateDExPurchase(MAX, 1, 1));
    BOOST_CHECK_EQUAL(MAX, calculateDExPurchase(MAX, MAX, MAX));
}

BOOST_AUTO_TEST_CASE(purchase_amount_ladder)
{
    const int64_t MAX = 9223372036854775807LL;

    BOOST_CHECK_EQUAL(1, calculateDExPurchase(MAX, MAX, 1));
    BOOST_CHECK_EQUAL(10, calculateDExPurchase(MAX, MAX, 10));
    BOOST_CHECK_EQUAL(100, calculateDExPurchase(MAX, MAX, 100));
    BOOST_CHECK_EQUAL(1000, calculateDExPurchase(MAX, MAX, 1000));
    BOOST_CHECK_EQUAL(10000, calculateDExPurchase(MAX, MAX, 10000));
    BOOST_CHECK_EQUAL(100000L, calculateDExPurchase(MAX, MAX, 100000L));
    BOOST_CHECK_EQUAL(1000000L, calculateDExPurchase(MAX, MAX, 1000000L));
    BOOST_CHECK_EQUAL(10000000L, calculateDExPurchase(MAX, MAX, 10000000L));
    BOOST_CHECK_EQUAL(100000000L, calculateDExPurchase(MAX, MAX, 100000000L));
    BOOST_CHECK_EQUAL(1000000000L, calculateDExPurchase(MAX, MAX, 1000000000L));
    BOOST_CHECK_EQUAL(10000000000LL, calculateDExPurchase(MAX, MAX, 10000000000LL));
    BOOST_CHECK_EQUAL(100000000000LL, calculateDExPurchase(MAX, MAX, 100000000000LL));
    BOOST_CHECK_EQUAL(1000000000000LL, calculateDExPurchase(MAX, MAX, 1000000000000LL));
    BOOST_CHECK_EQUAL(10000000000000LL, calculateDExPurchase(MAX, MAX, 10000000000000LL));
    BOOST_CHECK_EQUAL(100000000000000LL, calculateDExPurchase(MAX, MAX, 100000000000000LL));
    BOOST_CHECK_EQUAL(1000000000000000LL, calculateDExPurchase(MAX, MAX, 1000000000000000LL));
    BOOST_CHECK_EQUAL(10000000000000000LL, calculateDExPurchase(MAX, MAX, 10000000000000000LL));
    BOOST_CHECK_EQUAL(100000000000000000LL, calculateDExPurchase(MAX, MAX, 100000000000000000LL));
    BOOST_CHECK_EQUAL(1000000000000000000LL, calculateDExPurchase(MAX, MAX, 1000000000000000000LL));
    BOOST_CHECK_EQUAL(2345678901234567890LL, calculateDExPurchase(MAX, MAX, 2345678901234567890LL));
    BOOST_CHECK_EQUAL(3333333333333333333LL, calculateDExPurchase(MAX, MAX, 3333333333333333333LL));
    BOOST_CHECK_EQUAL(4008001500160023042LL, calculateDExPurchase(MAX, MAX, 4008001500160023042LL));
    BOOST_CHECK_EQUAL(5000000000000000001LL, calculateDExPurchase(MAX, MAX, 5000000000000000001LL));
    BOOST_CHECK_EQUAL(6777677767776777677LL, calculateDExPurchase(MAX, MAX, 6777677767776777677LL));
    BOOST_CHECK_EQUAL(7107297387477567653LL, calculateDExPurchase(MAX, MAX, 7107297387477567653LL));
    BOOST_CHECK_EQUAL(8999999999999999999LL, calculateDExPurchase(MAX, MAX, 8999999999999999999LL));
    BOOST_CHECK_EQUAL(9111111111111111111LL, calculateDExPurchase(MAX, MAX, 9111111111111111111LL));
}

BOOST_AUTO_TEST_CASE(purchase_amount_fraction)
{
    BOOST_CHECK_EQUAL(10, calculateDExPurchase(17, 13, 7));
    BOOST_CHECK_EQUAL(14, calculateDExPurchase(19, 11, 8));
    BOOST_CHECK_EQUAL(100000000000000000LL, calculateDExPurchase(200000000000000000LL, 1000000000000000000LL, 499999999999999999LL));
    BOOST_CHECK_EQUAL(100000000000000001LL, calculateDExPurchase(200000000000000001LL, 1000000000000000000LL, 500000000000000000LL));
}

BOOST_AUTO_TEST_CASE(overflow_protection)
{
    BOOST_CHECK_EQUAL(0, calculateDExPurchase(100000000, 10000, 0));
}


BOOST_AUTO_TEST_CASE(calculate_desired_btc_bounds)
{
    using mastercore::calculateDesiredBTC;
    const int64_t MAX = std::numeric_limits<int64_t>::max();
    const int64_t MIN = std::numeric_limits<int64_t>::min();

    BOOST_CHECK_EQUAL(25000000, calculateDesiredBTC(100000000, 50000000, 50000000));
    BOOST_CHECK_EQUAL(0, calculateDesiredBTC(0, 100, 100));
    BOOST_CHECK_EQUAL(0, calculateDesiredBTC(-1, 100, 100));
    BOOST_CHECK_EQUAL(0, calculateDesiredBTC(100, 0, 100));
    BOOST_CHECK_EQUAL(0, calculateDesiredBTC(100, -1, 100));
    BOOST_CHECK_EQUAL(0, calculateDesiredBTC(100, MIN, 100));
    BOOST_CHECK_EQUAL(0, calculateDesiredBTC(100, 100, 0));
    BOOST_CHECK_EQUAL(0, calculateDesiredBTC(100, 100, -1));
    BOOST_CHECK_EQUAL(MAX, calculateDesiredBTC(1, MAX, 2));
    BOOST_CHECK_EQUAL(MAX, calculateDesiredBTC(100, MAX, 200));
}

BOOST_AUTO_TEST_CASE(erase_expired_accept_test_ecosystem_property)
{
    using namespace mastercore;
    const uint32_t propId = TEST_ECO_PROPERTY_1; // 2147483651 > INT_MAX
    const std::string seller = "1EraseExpiredSeller1111111111111";
    const std::string buyer = "1EraseExpiredBuyer11111111111111";
    const std::string key = STR_ACCEPT_ADDR_PROP_ADDR_COMBO(seller, buyer, propId);

    my_accepts.erase(key);
    const int64_t prevRes = GetTokenBalance(seller, propId, ACCEPT_RESERVE);
    const int64_t prevBal = GetTokenBalance(seller, propId, BALANCE);
    if (prevRes) update_tally_map(seller, propId, -prevRes, ACCEPT_RESERVE);
    if (prevBal) update_tally_map(seller, propId, -prevBal, BALANCE);

    BOOST_REQUIRE(update_tally_map(seller, propId, 500, ACCEPT_RESERVE));
    CMPAccept accept(500, 100, 10, propId, 500, 1000, uint256());
    my_accepts.insert(std::make_pair(key, accept));

    BOOST_CHECK_EQUAL(eraseExpiredAccepts(110), 1U);
    BOOST_CHECK_EQUAL(GetTokenBalance(seller, propId, ACCEPT_RESERVE), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(seller, propId, BALANCE), 500);
    BOOST_CHECK(!DEx_acceptExists(seller, propId, buyer));

    BOOST_REQUIRE(update_tally_map(seller, propId, -500, BALANCE));
}

BOOST_AUTO_TEST_SUITE_END()
