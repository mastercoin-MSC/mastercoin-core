// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <key_io.h>
#include <omnicore/omnicore.h>
#include <omnicore/script.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <vector>

BOOST_FIXTURE_TEST_SUITE(omnicore_script_safeaddress_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(p2sh_address_not_omni_encoded)
{
    // Regression test for the Core 26+ CTxDestination shift: PubKeyDestination
    // was inserted at index 1, moving ScriptHash (P2SH) to index 3. The old
    // dest.index() > 2 check in TryEncodeOmniAddress() therefore matched P2SH
    // and blanked it. With the type-based check, a P2SH address must pass
    // through unchanged even with -omnisafeaddresses=1.
    const bool fPrev = fOmniSafeAddresses;
    fOmniSafeAddresses = true;

    std::vector<unsigned char> vchHash = ParseHex("da59767e81f4b019fe9f5984dbaa4f61bf197967");
    uint160 hash;
    std::copy(vchHash.begin(), vchHash.end(), hash.begin());
    const std::string strP2SH = EncodeDestination(ScriptHash(hash));
    BOOST_CHECK(!strP2SH.empty());
    BOOST_CHECK_EQUAL(TryEncodeOmniAddress(strP2SH), strP2SH);

    // A witness address, by contrast, is omni-encoded to a non-empty string
    // that decodes back to the original address.
    std::vector<unsigned char> vchWit = ParseHex("751e76e8199196d454941c45d1b3a323f1433bd6");
    uint160 whash;
    std::copy(vchWit.begin(), vchWit.end(), whash.begin());
    const std::string strWit = EncodeDestination(WitnessV0KeyHash(whash));
    const std::string strEncoded = TryEncodeOmniAddress(strWit);
    BOOST_CHECK(!strEncoded.empty());
    BOOST_CHECK(strEncoded != strWit);
    BOOST_CHECK_EQUAL(TryDecodeOmniAddress(strEncoded), strWit);

    fOmniSafeAddresses = fPrev;
}

BOOST_AUTO_TEST_SUITE_END()
