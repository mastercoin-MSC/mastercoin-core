#include <omnicore/encoding.h>

#include <omnicore/script.h>

#include <script/script.h>
#include <common/args.h>
#include <policy/policy.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

// Core 32 port (slice40): there is no nMaxDatacarrierBytes global anymore;
// OmniCore_Encode_ClassC / the solver read the -datacarriersize arg via gArgs.
static unsigned GetMaxDatacarrierBytes()
{
    return static_cast<unsigned>(gArgs.GetIntArg("-datacarriersize", MAX_OP_RETURN_RELAY));
}
static void SetMaxDatacarrierBytes(unsigned n)
{
    gArgs.ForceSetArg("-datacarriersize", std::to_string(n));
}

BOOST_FIXTURE_TEST_SUITE(omnicore_encoding_c_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(class_c_marker)
{
    // Store initial data carrier size
    unsigned nMaxDatacarrierBytesOriginal = GetMaxDatacarrierBytes();

    SetMaxDatacarrierBytes(40); // byte

    std::vector<unsigned char> vchMarker;
    vchMarker.push_back(0x6f); // "o"
    vchMarker.push_back(0x6d); // "m"
    vchMarker.push_back(0x6e); // "n"
    vchMarker.push_back(0x69); // "i"

    std::vector<unsigned char> vchPayload = ParseHex(
        "00000000000000010000000006dac2c0");

    std::vector<std::pair<CScript, int64_t> > vecOutputs;
    BOOST_CHECK(OmniCore_Encode_ClassC(vchPayload, vecOutputs));

    // One output was created
    BOOST_CHECK_EQUAL(vecOutputs.size(), 1);

    // Extract the embedded data
    std::pair<CScript, int64_t> pairOutput = vecOutputs.front();
    CScript scriptData = pairOutput.first;

    std::vector<std::string> vstrEmbeddedData;
    BOOST_CHECK(GetScriptPushes(scriptData, vstrEmbeddedData));

    BOOST_CHECK_EQUAL(vstrEmbeddedData.size(), 1);
    std::string strEmbeddedData = vstrEmbeddedData.front();
    std::vector<unsigned char> vchEmbeddedData = ParseHex(strEmbeddedData);

    // The embedded data has a size of the payload plus marker
    BOOST_CHECK_EQUAL(
            vchEmbeddedData.size(),
            vchMarker.size() + vchPayload.size());

    // The output script really starts with the marker
    for (size_t n = 0; n < vchMarker.size(); ++n) {
        BOOST_CHECK_EQUAL(vchMarker[n], vchEmbeddedData[n]);
    }

    // The output script really ends with the payload
    std::vector<unsigned char> vchEmbeddedPayload(
        vchEmbeddedData.begin() + vchMarker.size(),
        vchEmbeddedData.end());

    BOOST_CHECK_EQUAL(HexStr(vchEmbeddedPayload), HexStr(vchPayload));

    // Restore original data carrier size settings
    SetMaxDatacarrierBytes(nMaxDatacarrierBytesOriginal);
}

BOOST_AUTO_TEST_CASE(class_c_with_empty_payload)
{
    // Store initial data carrier size
    unsigned nMaxDatacarrierBytesOriginal = GetMaxDatacarrierBytes();

    const std::vector<unsigned char> vchEmptyPayload;
    BOOST_CHECK_EQUAL(vchEmptyPayload.size(), 0);

    // Even less than the size of the marker
    SetMaxDatacarrierBytes(0); // byte

    std::vector<std::pair<CScript, int64_t> > vecOutputs;
    BOOST_CHECK(!OmniCore_Encode_ClassC(vchEmptyPayload, vecOutputs));
    BOOST_CHECK_EQUAL(vecOutputs.size(), 0);

    // Exactly the size of the marker
    SetMaxDatacarrierBytes(4); // byte

    BOOST_CHECK(OmniCore_Encode_ClassC(vchEmptyPayload, vecOutputs));
    BOOST_CHECK_EQUAL(vecOutputs.size(), 1);

    // Restore original data carrier size settings
    SetMaxDatacarrierBytes(nMaxDatacarrierBytesOriginal);
}


BOOST_AUTO_TEST_SUITE_END()
