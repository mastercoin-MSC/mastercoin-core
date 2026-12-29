// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Adversarial tests for the taproot private-transfer carrier
// (issue #751): the full MCPT wire must be recovered from exactly
// one canonical tapscript envelope on input 0, non-canonical
// envelopes must be refused, and no other input shape (later
// inputs, P2WSH) may be classified as a carrier.

#include <omnicore/omnicore.h>
#include <omnicore/privatetransfer.h>

#include <coins.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstring>
#include <vector>

using namespace mastercore;

namespace {

const std::vector<unsigned char> XONLY(32, 0x11);

void PushSlice(std::vector<unsigned char>& out, const unsigned char* data, size_t len)
{
    if (len <= 75) {
        out.push_back(static_cast<unsigned char>(len));
    } else if (len <= 255) {
        out.push_back(0x4c);
        out.push_back(static_cast<unsigned char>(len));
    } else {
        out.push_back(0x4d);
        out.push_back(static_cast<unsigned char>(len));
        out.push_back(static_cast<unsigned char>(len >> 8));
    }
    out.insert(out.end(), data, data + len);
}

std::vector<unsigned char> CarrierLeaf(const std::vector<unsigned char>& wire)
{
    std::vector<unsigned char> leaf;
    leaf.push_back(0x00); // OP_0
    leaf.push_back(0x63); // OP_IF
    for (size_t off = 0; off < wire.size(); off += 520) {
        const size_t n = std::min<size_t>(520, wire.size() - off);
        PushSlice(leaf, wire.data() + off, n);
    }
    leaf.push_back(0x68); // OP_ENDIF
    leaf.push_back(0x20);
    leaf.insert(leaf.end(), XONLY.begin(), XONLY.end());
    leaf.push_back(0xac); // OP_CHECKSIG
    return leaf;
}

std::vector<unsigned char> RealSizedWire()
{
    // The real Shield wire size named in the job (238958 bytes);
    // the content only needs the MCPT magic for extraction tests.
    std::vector<unsigned char> wire(238958);
    for (size_t i = 0; i < wire.size(); ++i) wire[i] = static_cast<unsigned char>(i * 31 + 7);
    std::memcpy(wire.data(), "MCPT", 4);
    return wire;
}

bool Extracts(const std::vector<unsigned char>& leaf, std::vector<unsigned char>& wire)
{
    std::vector<unsigned char> xonly;
    const bool ok = ExtractPrivateTransferWire(leaf, wire, xonly);
    if (ok) BOOST_CHECK(xonly == XONLY);
    return ok;
}

CScript P2TRScript()
{
    CScript spk;
    spk << OP_1 << std::vector<unsigned char>(32, 0x22);
    return spk;
}

CScript P2WSHScript()
{
    CScript spk;
    spk << OP_0 << std::vector<unsigned char>(32, 0x33);
    return spk;
}

// One-input mutable tx spending a fresh coin with `spk`, its
// witness set to `stack`; the coin is registered in `view`.
CMutableTransaction CarrierTx(CCoinsViewCache& view, const CScript& spk,
                              const std::vector<std::vector<unsigned char>>& stack,
                              uint8_t coinSalt)
{
    CMutableTransaction funding;
    funding.vin.push_back(CTxIn(COutPoint(uint256::ZERO, coinSalt), CScript()));
    funding.vout.push_back(CTxOut(100000, spk));
    const CTransaction fundingTx(funding);
    Coin coin;
    coin.out = fundingTx.vout[0];
    coin.nHeight = 1;
    view.AddCoin(COutPoint(fundingTx.GetHash(), 0), std::move(coin), true);

    CMutableTransaction mtx;
    CTxIn in(COutPoint(fundingTx.GetHash(), 0), CScript());
    in.scriptWitness.stack = stack;
    mtx.vin.push_back(in);
    mtx.vout.push_back(CTxOut(90000, CScript() << OP_TRUE));
    return mtx;
}

std::vector<std::vector<unsigned char>> GoodStack(const std::vector<unsigned char>& wire)
{
    std::vector<unsigned char> control;
    control.push_back(0xc0);
    control.insert(control.end(), XONLY.begin(), XONLY.end());
    return {std::vector<unsigned char>(64, 0x44), CarrierLeaf(wire), control};
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(omnicore_privatetransfer_carrier_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(real_sized_wire_extracted_in_full)
{
    const std::vector<unsigned char> wire = RealSizedWire();
    std::vector<unsigned char> out;
    BOOST_CHECK(Extracts(CarrierLeaf(wire), out));
    // The whole envelope, not the first 520-byte slice (B-2).
    BOOST_CHECK(out == wire);
}

BOOST_AUTO_TEST_CASE(small_wire_single_slice)
{
    std::vector<unsigned char> wire{'M', 'C', 'P', 'T', 1, 2, 3};
    std::vector<unsigned char> out;
    BOOST_CHECK(Extracts(CarrierLeaf(wire), out));
    BOOST_CHECK(out == wire);
}

BOOST_AUTO_TEST_CASE(non_canonical_envelopes_refused)
{
    const std::vector<unsigned char> wire = RealSizedWire();
    std::vector<unsigned char> out;

    // Non-minimal push: OP_PUSHDATA1 for the small final slice.
    {
        std::vector<unsigned char> small{'M', 'C', 'P', 'T', 9};
        std::vector<unsigned char> leaf{0x00, 0x63, 0x4c, 0x05};
        leaf.insert(leaf.end(), small.begin(), small.end());
        leaf.push_back(0x68);
        leaf.push_back(0x20);
        leaf.insert(leaf.end(), XONLY.begin(), XONLY.end());
        leaf.push_back(0xac);
        BOOST_CHECK(!Extracts(leaf, out));
    }
    // Short non-final slice (100 bytes, then more slices).
    {
        std::vector<unsigned char> leaf{0x00, 0x63};
        PushSlice(leaf, wire.data(), 100);
        PushSlice(leaf, wire.data() + 100, 520);
        leaf.push_back(0x68);
        leaf.push_back(0x20);
        leaf.insert(leaf.end(), XONLY.begin(), XONLY.end());
        leaf.push_back(0xac);
        BOOST_CHECK(!Extracts(leaf, out));
    }
    // Extra opcode inside the envelope.
    {
        std::vector<unsigned char> leaf = CarrierLeaf(wire);
        leaf.insert(leaf.begin() + 2, 0x75); // OP_DROP
        BOOST_CHECK(!Extracts(leaf, out));
    }
    // Trailing byte after OP_CHECKSIG.
    {
        std::vector<unsigned char> leaf = CarrierLeaf(wire);
        leaf.push_back(0x00);
        BOOST_CHECK(!Extracts(leaf, out));
    }
    // Truncated envelope (no OP_ENDIF / key tail).
    {
        std::vector<unsigned char> leaf = CarrierLeaf(wire);
        leaf.resize(leaf.size() / 2);
        BOOST_CHECK(!Extracts(leaf, out));
    }
    // OP_PUSHDATA4 is never canonical here.
    {
        std::vector<unsigned char> leaf{0x00, 0x63, 0x4e, 0x04, 0x00, 0x00, 0x00, 'M', 'C', 'P', 'T', 0x68, 0x20};
        leaf.insert(leaf.end(), XONLY.begin(), XONLY.end());
        leaf.push_back(0xac);
        BOOST_CHECK(!Extracts(leaf, out));
    }
    // Empty envelope.
    {
        std::vector<unsigned char> leaf{0x00, 0x63, 0x68, 0x20};
        leaf.insert(leaf.end(), XONLY.begin(), XONLY.end());
        leaf.push_back(0xac);
        BOOST_CHECK(!Extracts(leaf, out));
    }
    // Missing OP_0 OP_IF prefix.
    {
        std::vector<unsigned char> leaf = CarrierLeaf(wire);
        leaf[1] = 0x64; // OP_NOTIF
        BOOST_CHECK(!Extracts(leaf, out));
    }
    // Oversized wire (past the carrier cap) refused.
    {
        std::vector<unsigned char> huge(262144 + 512 + 1024 + 1, 0x55);
        std::memcpy(huge.data(), "MCPT", 4);
        BOOST_CHECK(!Extracts(CarrierLeaf(huge), out));
    }
}

BOOST_AUTO_TEST_CASE(input0_p2tr_carrier_recognized)
{
    CCoinsViewCacheOnly view;
    const std::vector<unsigned char> wire = RealSizedWire();
    const CTransaction tx(CarrierTx(view, P2TRScript(), GoodStack(wire), 1));
    BOOST_CHECK(HasPrivateTransferCarrier(view, tx));
}

BOOST_AUTO_TEST_CASE(later_input_mcpt_not_hijacked)
{
    CCoinsViewCacheOnly view;
    const std::vector<unsigned char> wire = RealSizedWire();
    // Input 0 is an unrelated P2TR key-path spend (one witness
    // item); input 1 carries a perfect MCPT envelope. Recognition
    // is input 0 only (B-11), so this tx is not a carrier.
    CMutableTransaction mtx = CarrierTx(view, P2TRScript(),
                                        {std::vector<unsigned char>(64, 0x66)}, 2);
    CMutableTransaction second = CarrierTx(view, P2TRScript(), GoodStack(wire), 3);
    mtx.vin.push_back(second.vin[0]);
    const CTransaction tx(mtx);
    BOOST_CHECK(!HasPrivateTransferCarrier(view, tx));
}

BOOST_AUTO_TEST_CASE(p2wsh_input_is_not_a_carrier)
{
    CCoinsViewCacheOnly view;
    const std::vector<unsigned char> wire = RealSizedWire();
    // The old P2WSH witness-chunk shape (and even a tapscript-like
    // leaf under P2WSH) must not classify (B-10).
    const CTransaction tx(CarrierTx(view, P2WSHScript(), GoodStack(wire), 4));
    BOOST_CHECK(!HasPrivateTransferCarrier(view, tx));
}

BOOST_AUTO_TEST_CASE(unrelated_tapscript_leaf_not_a_carrier)
{
    CCoinsViewCacheOnly view;
    // A P2TR script-path spend whose leaf does not start with
    // OP_0 OP_IF / MCPT stays ordinary parsing material.
    std::vector<unsigned char> leaf{0x20};
    leaf.insert(leaf.end(), XONLY.begin(), XONLY.end());
    leaf.push_back(0xac);
    std::vector<unsigned char> control{0xc0};
    control.insert(control.end(), XONLY.begin(), XONLY.end());
    const CTransaction tx(CarrierTx(view, P2TRScript(),
                                    {std::vector<unsigned char>(64, 0x44), leaf, control}, 5));
    BOOST_CHECK(!HasPrivateTransferCarrier(view, tx));
}

BOOST_AUTO_TEST_CASE(private_pool_read_only_queries_and_bounds)
{
    ResetPrivatePool();

    PrivatePoolInfo info;
    BOOST_REQUIRE(GetPrivatePoolInfo(info));
    BOOST_CHECK_EQUAL(info.note_count, 0U);
    BOOST_CHECK_EQUAL(info.entry_cap, 349524U);
    BOOST_CHECK_EQUAL(info.tree_capacity, 1048576U);
    BOOST_CHECK_EQUAL(info.remaining_entry_slots, 349524U / 2U);
    BOOST_CHECK(!info.exit_only_mode);
    BOOST_CHECK(!info.terminal_drain_mode);
    BOOST_CHECK(!info.has_root);
    BOOST_CHECK(info.current_note_root_hex.empty());

    std::vector<std::string> leaves;
    uint64_t total = 99;
    BOOST_REQUIRE(GetPrivatePoolLeaves(0, 16, leaves, total));
    BOOST_CHECK_EQUAL(total, 0U);
    BOOST_CHECK(leaves.empty());

    // Oversized page request (> MAX_PRIVATE_POOL_LEAVES_PAGE) must fail closed.
    BOOST_CHECK(!GetPrivatePoolLeaves(0, MAX_PRIVATE_POOL_LEAVES_PAGE + 1, leaves, total));

    // Nullifier query: fresh nullifier is unspent; null pointer fails closed as spent.
    const unsigned char nf[32] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    BOOST_CHECK(!IsPrivateNullifierSpent(nf));
    BOOST_CHECK(IsPrivateNullifierSpent(nullptr));
}

BOOST_AUTO_TEST_SUITE_END()
