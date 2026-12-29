#include <omnicore/omnicore.h>
#include <omnicore/parsing.h>
#include <omnicore/rules.h>
#include <omnicore/tx.h>

#include <chainparams.h>
#include <chainparamsbase.h>
#include <key_io.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

using namespace mastercore;

struct RegtestSetup : BasicTestingSetup {
    RegtestSetup() : BasicTestingSetup(CBaseChainParams::REGTEST) {}
};

BOOST_FIXTURE_TEST_SUITE(omnicore_freeze_unfreeze_receiver_tests, RegtestSetup)

namespace {
const std::string kPreset = "preset-reference-must-not-survive";

std::vector<unsigned char> LegacyPayload(uint16_t type, unsigned char version)
{
    std::vector<unsigned char> payload(37, 0);
    payload[0] = 0;
    payload[1] = 0;
    payload[2] = static_cast<unsigned char>(type >> 8);
    payload[3] = static_cast<unsigned char>(type & 0xff);
    payload[7] = 1; // property id 1
    payload[15] = 1; // amount 1
    payload[16] = version;
    for (int i = 0; i < 20; ++i) {
        payload[17 + i] = static_cast<unsigned char>(i + 1);
    }
    return payload;
}

std::vector<unsigned char> WitnessPayload(uint16_t type)
{
    std::vector<unsigned char> payload(49, 0);
    payload[2] = static_cast<unsigned char>(type >> 8);
    payload[3] = static_cast<unsigned char>(type & 0xff);
    payload[7] = 1;
    payload[15] = 1;
    payload[16] = WITNESS_V0_BYTE;
    for (int i = 0; i < 32; ++i) {
        payload[17 + i] = static_cast<unsigned char>(0xa0 + i);
    }
    return payload;
}

bool Interpret(const std::vector<unsigned char>& payload, int block, CMPTransaction& tx)
{
    uint256 txid;
    txid.SetNull();
    tx.SetNull();
    tx.Set("sender", kPreset, 0, txid, block, 0,
        const_cast<unsigned char*>(payload.data()),
        static_cast<unsigned int>(payload.size()), OMNI_CLASS_B, 0);
    return tx.interpret_Transaction();
}

std::string ExpectedLegacy(unsigned char version, const std::vector<unsigned char>& payload)
{
    uint160 hash;
    memcpy(&hash, &payload[17], 20);
    return HashToAddress(version, hash);
}

std::string ExpectedWitness(const std::vector<unsigned char>& payload)
{
    uint256 hash;
    memcpy(&hash, &payload[17], 32);
    return EncodeDestination(WitnessV0ScriptHash(hash));
}
} // namespace

BOOST_AUTO_TEST_CASE(witness_active_legacy_and_padded_class_b)
{
    BOOST_REQUIRE_EQUAL(Params().NetworkIDString(), "regtest");
    BOOST_REQUIRE(ConsensusParams().WITNESS_V0_BLOCK == 0);

    for (uint16_t type : {uint16_t{185}, uint16_t{186}}) {
        auto payload = LegacyPayload(type, 111);
        const std::string expected = ExpectedLegacy(111, payload);
        BOOST_REQUIRE(!expected.empty());

        CMPTransaction exact;
        BOOST_CHECK(Interpret(payload, 200, exact));
        BOOST_CHECK_EQUAL(exact.getReceiver(), expected);
        BOOST_CHECK(exact.getReceiver() != kPreset);

        auto padded = payload;
        padded.resize(60, 0);
        CMPTransaction class_b;
        BOOST_CHECK(Interpret(padded, 200, class_b));
        BOOST_CHECK_EQUAL(class_b.getReceiver(), expected);

        auto junk = padded;
        junk[59] = 0x01;
        CMPTransaction rejected;
        BOOST_CHECK(!Interpret(junk, 200, rejected));
        BOOST_CHECK(rejected.getReceiver() != kPreset);
    }
}

BOOST_AUTO_TEST_CASE(witness_active_p2wpkh_legacy_form)
{
    for (uint16_t type : {uint16_t{185}, uint16_t{186}}) {
        auto payload = LegacyPayload(type, WITNESS_V0_BYTE);
        const std::string expected = ExpectedLegacy(WITNESS_V0_BYTE, payload);
        BOOST_REQUIRE(!expected.empty());

        CMPTransaction exact;
        BOOST_CHECK(Interpret(payload, 200, exact));
        BOOST_CHECK_EQUAL(exact.getReceiver(), expected);

        auto padded = payload;
        padded.resize(60, 0);
        CMPTransaction class_b;
        BOOST_CHECK(Interpret(padded, 200, class_b));
        BOOST_CHECK_EQUAL(class_b.getReceiver(), expected);
    }
}

BOOST_AUTO_TEST_CASE(witness_active_witness_form_and_padded_class_b)
{
    for (uint16_t type : {uint16_t{185}, uint16_t{186}}) {
        auto payload = WitnessPayload(type);
        const std::string expected = ExpectedWitness(payload);
        BOOST_REQUIRE(!expected.empty());

        CMPTransaction exact;
        BOOST_CHECK(Interpret(payload, 200, exact));
        BOOST_CHECK_EQUAL(exact.getReceiver(), expected);
        BOOST_CHECK(exact.getReceiver() != kPreset);

        auto padded = payload;
        padded.resize(60, 0);
        CMPTransaction class_b;
        BOOST_CHECK(Interpret(padded, 200, class_b));
        BOOST_CHECK_EQUAL(class_b.getReceiver(), expected);
    }
}

BOOST_AUTO_TEST_CASE(witness_inactive_matches_v012_legacy_decode)
{
    SelectParams(CBaseChainParams::MAIN);
    BOOST_REQUIRE(ConsensusParams().WITNESS_V0_BLOCK == NEVER_ACTIVATED_BLOCK);
    BOOST_REQUIRE(ConsensusParams().WITNESS_V1_BLOCK == NEVER_ACTIVATED_BLOCK);

    for (uint16_t type : {uint16_t{185}, uint16_t{186}}) {
        auto payload = LegacyPayload(type, 0);
        const std::string expected = ExpectedLegacy(0, payload);
        BOOST_REQUIRE(!expected.empty());

        // v0.12.0.1 decodes the legacy hash160 for any size >= 37, including
        // a 49-byte payload and a Class B 60-byte payload with non-zero tail.
        auto sized49 = payload;
        sized49.resize(49, 0x5a);
        CMPTransaction tx49;
        BOOST_CHECK(Interpret(sized49, 500000, tx49));
        BOOST_CHECK_EQUAL(tx49.getReceiver(), expected);

        auto padded = payload;
        padded.resize(60, 0);
        padded[59] = 0x7f;
        CMPTransaction class_b;
        BOOST_CHECK(Interpret(padded, 500000, class_b));
        BOOST_CHECK_EQUAL(class_b.getReceiver(), expected);
        BOOST_CHECK(class_b.getReceiver() != kPreset);

        // v0.12.0.1 HashToAddress accepts only the mainnet pubkey and script
        // version bytes. Every other address_version byte leaves the receiver
        // empty and the packet is invalid, including 0xFF and 0xFE.
        for (int version = 0; version < 256; ++version) {
            auto candidate = LegacyPayload(type, static_cast<unsigned char>(version));
            candidate.resize(60, 0x5a);
            const std::string decoded = ExpectedLegacy(static_cast<unsigned char>(version), candidate);
            CMPTransaction tx;
            const bool accepted = Interpret(candidate, 500000, tx);
            if (version == 0 || version == 5) {
                BOOST_REQUIRE(!decoded.empty());
                BOOST_CHECK(accepted);
                BOOST_CHECK_EQUAL(tx.getReceiver(), decoded);
            } else {
                // This fork's HashToAddress maps 0xFF to P2WPKH. v0.12.0.1
                // does not, and the witness-inactive decoder must reject it.
                BOOST_CHECK(!accepted);
                BOOST_CHECK(tx.getReceiver().empty());
                BOOST_CHECK(tx.getReceiver() != kPreset);
                if (version != WITNESS_V0_BYTE) {
                    BOOST_CHECK(decoded.empty());
                }
            }
        }
    }

    SelectParams(CBaseChainParams::REGTEST);
}

BOOST_AUTO_TEST_SUITE_END()
