// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Unit tests for the shielded-carrier RPC lookup (issue #751): a
// recorded MCPT carrier must be described by
// populateRPCShieldedTransferObject whether it was applied (stored
// result 0) or refused (negative result), while a plain non-Omni
// transaction keeps the MP_TX_IS_NOT_OMNI_PROTOCOL outcome that
// omni_gettransaction maps to error -5.

#include <omnicore/dbtransaction.h>
#include <omnicore/errors.h>
#include <omnicore/privatetransfer.h>
#include <omnicore/rpctxobject.h>
#include <omnicore/validationinterface.h>

#include <fs.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <cstring>
#include <vector>

using namespace mastercore;

namespace {

const std::vector<unsigned char> XONLY(32, 0x11);

void PushBE32(std::vector<unsigned char>& out, uint32_t v)
{
    out.push_back(static_cast<unsigned char>(v >> 24));
    out.push_back(static_cast<unsigned char>(v >> 16));
    out.push_back(static_cast<unsigned char>(v >> 8));
    out.push_back(static_cast<unsigned char>(v));
}
void PushBE64(std::vector<unsigned char>& out, uint64_t v)
{
    PushBE32(out, static_cast<uint32_t>(v >> 32));
    PushBE32(out, static_cast<uint32_t>(v));
}
void PushBE16(std::vector<unsigned char>& out, uint16_t v)
{
    out.push_back(static_cast<unsigned char>(v >> 8));
    out.push_back(static_cast<unsigned char>(v));
}
void PushBytes(std::vector<unsigned char>& out, unsigned char fill, size_t n)
{
    out.insert(out.end(), n, fill);
}

// One canonical Shield-mode MCPT wire (see consensus-ffi wire.rs).
std::vector<unsigned char> ShieldWire(uint64_t delta, uint64_t nonce)
{
    std::vector<unsigned char> w;
    const char magic[4] = {'M', 'C', 'P', 'T'};
    w.insert(w.end(), magic, magic + 4);
    w.push_back(1); // version
    w.push_back(3); // network: regtest
    PushBE32(w, 1); // property
    w.push_back(1); // mode: shield
    PushBE64(w, delta);
    w.push_back(1); // bound account present
    w.push_back(0x02);
    PushBytes(w, 0xaa, 32);
    PushBytes(w, 0x11, 32); // merkle root
    PushBytes(w, 0x22, 32); // nullifier 0
    PushBytes(w, 0x33, 32); // nullifier 1
    PushBytes(w, 0x44, 32); // commitment 0
    PushBytes(w, 0x55, 32); // commitment 1
    w.push_back(1); // shield auth present
    w.push_back(0x03);
    PushBytes(w, 0xbb, 32); // shield auth pubkey
    PushBE64(w, nonce);
    PushBytes(w, 0x66, 64); // signature (not reported)
    PushBE16(w, 3);
    w.push_back('a'); w.push_back('b'); w.push_back('c'); // memo (not reported)
    PushBE32(w, 4);
    PushBytes(w, 0x99, 4); // proof (never returned)
    return w;
}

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
    leaf.push_back(0x00);
    leaf.push_back(0x63);
    for (size_t off = 0; off < wire.size(); off += 520) {
        PushSlice(leaf, wire.data() + off, std::min<size_t>(520, wire.size() - off));
    }
    leaf.push_back(0x68);
    leaf.push_back(0x20);
    leaf.insert(leaf.end(), XONLY.begin(), XONLY.end());
    leaf.push_back(0xac);
    return leaf;
}

CTransaction CarrierTx(const std::vector<unsigned char>& wire, unsigned char salt)
{
    std::vector<unsigned char> control;
    control.push_back(0xc0);
    control.insert(control.end(), XONLY.begin(), XONLY.end());
    CMutableTransaction mtx;
    CTxIn in(COutPoint(uint256(std::vector<unsigned char>(32, salt)), 0), CScript());
    in.scriptWitness.stack = {std::vector<unsigned char>(64, 0x44), CarrierLeaf(wire), control};
    mtx.vin.push_back(in);
    mtx.vout.push_back(CTxOut(90000, CScript() << OP_TRUE));
    return CTransaction(mtx);
}

class ShieldedRpcTestingSetup : public BasicTestingSetup
{
public:
    ShieldedRpcTestingSetup()
        : oldDb(pDbTransaction)
    {
        if (!omniValidationInterface) {
            omniValidationInterface = std::make_shared<COmniValidationInterface>();
            createdValidationInterface = true;
        }
        pDbTransaction = new COmniTransactionDB(gArgs.GetDataDirNet() / "Omni_TXDB_shielded_rpc_tests", true);
    }
    ~ShieldedRpcTestingSetup()
    {
        delete pDbTransaction;
        pDbTransaction = oldDb;
        if (createdValidationInterface) omniValidationInterface.reset();
    }

private:
    COmniTransactionDB* oldDb;
    bool createdValidationInterface = false;
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(omnicore_shielded_rpc_tests, ShieldedRpcTestingSetup)

BOOST_AUTO_TEST_CASE(applied_carrier_is_described)
{
    const CTransaction tx = CarrierTx(ShieldWire(100, 7), 0x01);
    pDbTransaction->RecordTransaction(tx, 100, 1, 0);

    UniValue obj(UniValue::VOBJ);
    BOOST_REQUIRE_EQUAL(populateRPCShieldedTransferObject(tx.GetHash(), obj), 0);
    BOOST_CHECK_EQUAL(obj["txid"].get_str(), tx.GetHash().GetHex());
    BOOST_CHECK_EQUAL(obj["block"].getInt<int>(), 100);
    BOOST_CHECK_EQUAL(obj["type"].get_str(), "Shielded Transfer (MCPT)");
    BOOST_CHECK_EQUAL(obj["valid"].get_bool(), true);
    BOOST_CHECK_EQUAL(obj["network"].get_str(), "regtest");
    BOOST_CHECK_EQUAL(obj["mode"].get_str(), "shield");
    BOOST_CHECK_EQUAL(obj["propertyid"].getInt<uint64_t>(), 1u);
    BOOST_CHECK_EQUAL(obj["delta"].getInt<uint64_t>(), 100u);
    BOOST_CHECK_EQUAL(obj["bound_account"].get_str().size(), 66u);
    BOOST_CHECK_EQUAL(obj["merkle_root"].get_str(), HexStr(std::vector<unsigned char>(32, 0x11)));
    BOOST_CHECK_EQUAL(obj["nullifiers"].size(), 2u);
    BOOST_CHECK_EQUAL(obj["new_commitments"].size(), 2u);
    BOOST_CHECK_EQUAL(obj["shield_auth_pubkey"].get_str().size(), 66u);
    BOOST_CHECK_EQUAL(obj["shield_auth_nonce"].getInt<uint64_t>(), 7u);
    BOOST_CHECK_EQUAL(obj["memo_len"].getInt<uint64_t>(), 3u);
    BOOST_CHECK_EQUAL(obj["proof_len"].getInt<uint64_t>(), 4u);
    // Proof bytes must never appear in the object.
    BOOST_CHECK(obj.write().find(HexStr(std::vector<unsigned char>(4, 0x99))) == std::string::npos);
}

BOOST_AUTO_TEST_CASE(refused_carrier_is_described_as_invalid)
{
    const CTransaction tx = CarrierTx(ShieldWire(50, 9), 0x02);
    pDbTransaction->RecordTransaction(tx, 101, 2, -2);

    UniValue obj(UniValue::VOBJ);
    BOOST_REQUIRE_EQUAL(populateRPCShieldedTransferObject(tx.GetHash(), obj), 0);
    BOOST_CHECK_EQUAL(obj["valid"].get_bool(), false);
    BOOST_CHECK_EQUAL(obj["block"].getInt<int>(), 101);
    BOOST_CHECK_EQUAL(obj["delta"].getInt<uint64_t>(), 50u);
    BOOST_CHECK_EQUAL(obj["shield_auth_nonce"].getInt<uint64_t>(), 9u);
}

BOOST_AUTO_TEST_CASE(plain_non_omni_tx_keeps_not_omni_outcome)
{
    CMutableTransaction mtx;
    mtx.vin.push_back(CTxIn(COutPoint(uint256::ZERO, 0), CScript()));
    mtx.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    const CTransaction tx(mtx);

    // Not recorded and not a carrier: the lookup must not describe it,
    // so omni_gettransaction keeps returning -5 for it.
    UniValue obj(UniValue::VOBJ);
    BOOST_CHECK_EQUAL(populateRPCShieldedTransferObject(tx.GetHash(), obj), MP_TX_IS_NOT_OMNI_PROTOCOL);
    BOOST_CHECK(!populateRPCShieldedTransferObject(tx, 100, 0, true, obj));
    BOOST_CHECK(!IsPrivateTransferCarrier(tx));
}

BOOST_AUTO_TEST_CASE(unrecorded_carrier_is_not_described)
{
    // A carrier-shaped witness that was never recorded (e.g. the
    // feature was not activated when its block was processed) must
    // not be invented by the RPC lookup.
    const CTransaction tx = CarrierTx(ShieldWire(100, 7), 0x03);
    BOOST_CHECK(IsPrivateTransferCarrier(tx));
    UniValue obj(UniValue::VOBJ);
    BOOST_CHECK_EQUAL(populateRPCShieldedTransferObject(tx.GetHash(), obj), MP_TX_IS_NOT_OMNI_PROTOCOL);
}

BOOST_AUTO_TEST_SUITE_END()
