// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Unit tests for the shielded-carrier RPC lookup (issue #751): a
// recorded MCPT carrier must be described by
// populateRPCShieldedTransferObject whether it was applied (stored
// result 0) or refused (negative result), while a plain non-Omni
// transaction keeps the MP_TX_IS_NOT_OMNI_PROTOCOL outcome that
// omni_gettransaction maps to error -5. Attack cases: a forged
// carrier witness recorded before activation or through a P2WSH
// input (both reach the transaction DB via the Class A recording
// path with a stored "valid" result) must never be described, a
// recorded malformed carrier must describe as a minimal invalid
// object (listing and lookup agree), and an applied carrier that
// also carries an Omni marker output must still describe as the
// shielded transfer consensus applied.

#include <omnicore/coinscache.h>
#include <omnicore/dbtransaction.h>
#include <omnicore/dbtxlist.h>
#include <omnicore/errors.h>
#include <omnicore/privatetransfer.h>
#include <omnicore/rpctxobject.h>
#include <omnicore/rules.h>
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

// P2WSH-shaped forgery: the MCPT leaf rides as a witness stack item
// under an OP_DROP OP_TRUE redeem script, so the candidate peek
// sees a "carrier" although input 0 spends no P2TR output.
CTransaction P2WSHForgedTx(const std::vector<unsigned char>& wire, unsigned char salt)
{
    CMutableTransaction mtx;
    CTxIn in(COutPoint(uint256(std::vector<unsigned char>(32, salt)), 0), CScript());
    in.scriptWitness.stack = {CarrierLeaf(wire), std::vector<unsigned char>{0x75, 0x51}};
    mtx.vin.push_back(in);
    mtx.vout.push_back(CTxOut(90000, CScript() << OP_TRUE));
    return CTransaction(mtx);
}

// Canonical carrier that also carries an (in consensus unexecuted)
// Class C Omni marker output.
CTransaction HybridCarrierTx(const std::vector<unsigned char>& wire, unsigned char salt)
{
    CMutableTransaction mtx{CarrierTx(wire, salt)};
    const std::vector<unsigned char> marker{'o', 'm', 'n', 'i', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    mtx.vout.push_back(CTxOut(0, CScript() << OP_RETURN << marker));
    return CTransaction(mtx);
}

class ShieldedRpcTestingSetup : public BasicTestingSetup
{
public:
    ShieldedRpcTestingSetup()
        : oldDb(pDbTransaction),
          oldCoinsCache(pCoinsCache),
          oldTxList(pDbTransactionList),
          oldActivationBlock(ConsensusParams().PRIVATE_TRANSFER_FEATURE_BLOCK)
    {
        if (!omniValidationInterface) {
            omniValidationInterface = std::make_shared<COmniValidationInterface>();
            createdValidationInterface = true;
        }
        pDbTransaction = new COmniTransactionDB(gArgs.GetDataDirNet() / "Omni_TXDB_shielded_rpc_tests", true);
        // Deterministic isolated-RPC environment: no coins cache (the
        // recorded-carrier predicate then requires the canonical
        // taproot witness shape), no MPTX list, feature active from
        // genesis unless a test moves the activation height.
        pCoinsCache = nullptr;
        pDbTransactionList = nullptr;
        MutableConsensusParams().PRIVATE_TRANSFER_FEATURE_BLOCK = 0;
    }
    ~ShieldedRpcTestingSetup()
    {
        delete pDbTransaction;
        pDbTransaction = oldDb;
        pCoinsCache = oldCoinsCache;
        pDbTransactionList = oldTxList;
        MutableConsensusParams().PRIVATE_TRANSFER_FEATURE_BLOCK = oldActivationBlock;
        if (createdValidationInterface) omniValidationInterface.reset();
    }

private:
    COmniTransactionDB* oldDb;
    COmniCoinsCache* oldCoinsCache;
    CMPTxList* oldTxList;
    int oldActivationBlock;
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

BOOST_AUTO_TEST_CASE(unactivated_forged_carrier_is_not_described)
{
    // Attack: a forged MCPT witness whose block was processed before
    // activation still lands in the transaction DB through the
    // Class A path (pop_ret = 1, stored as a "valid" result). The
    // RPC must not invent a valid shielded transfer from it.
    const CTransaction tx = CarrierTx(ShieldWire(100, 7), 0x04);
    BOOST_CHECK(IsPrivateTransferCarrier(tx));
    BOOST_CHECK(HasCanonicalPrivateTransferWitness(tx));
    pDbTransaction->RecordTransaction(tx, 100, 1, 1);

    MutableConsensusParams().PRIVATE_TRANSFER_FEATURE_BLOCK = 200;
    BOOST_CHECK(!IsRecordedShieldedCarrier(tx, 100));
    UniValue obj(UniValue::VOBJ);
    BOOST_CHECK_EQUAL(populateRPCShieldedTransferObject(tx.GetHash(), obj), MP_TX_IS_NOT_OMNI_PROTOCOL);
    BOOST_CHECK(!obj.exists("valid"));

    // Control: the same record describes once the activation height
    // covers its block, so the refusal above is the activation gate.
    MutableConsensusParams().PRIVATE_TRANSFER_FEATURE_BLOCK = 0;
    BOOST_CHECK(IsRecordedShieldedCarrier(tx, 100));
    UniValue liveObj(UniValue::VOBJ);
    BOOST_REQUIRE_EQUAL(populateRPCShieldedTransferObject(tx.GetHash(), liveObj), 0);
    BOOST_CHECK_EQUAL(liveObj["valid"].get_bool(), true);
}

BOOST_AUTO_TEST_CASE(p2wsh_forged_carrier_is_not_described)
{
    // Attack: post-activation, the forged leaf rides a P2WSH witness
    // (never a carrier in consensus) but the tx is still recorded
    // via the Class A path with a stored "valid" result.
    const CTransaction tx = P2WSHForgedTx(ShieldWire(100, 7), 0x05);
    // The candidate peek alone classifies it ...
    BOOST_CHECK(IsPrivateTransferCarrier(tx));
    // ... but it is not the canonical taproot script-path witness.
    BOOST_CHECK(!HasCanonicalPrivateTransferWitness(tx));
    pDbTransaction->RecordTransaction(tx, 100, 1, 1);

    BOOST_CHECK(!IsRecordedShieldedCarrier(tx, 100));
    UniValue obj(UniValue::VOBJ);
    BOOST_CHECK_EQUAL(populateRPCShieldedTransferObject(tx.GetHash(), obj), MP_TX_IS_NOT_OMNI_PROTOCOL);
    BOOST_CHECK(!obj.exists("valid"));
}

BOOST_AUTO_TEST_CASE(malformed_recorded_carrier_is_described_as_invalid)
{
    // A P2TR carrier candidate with a truncated wire is recorded by
    // consensus with pt_ret = -1. Listing includes it (the shared
    // predicate holds), so the lookup must describe it as a minimal
    // invalid object instead of returning the -5 outcome.
    std::vector<unsigned char> wire = ShieldWire(100, 7);
    wire.resize(30);
    const CTransaction tx = CarrierTx(wire, 0x06);
    BOOST_CHECK(IsPrivateTransferCarrier(tx));
    pDbTransaction->RecordTransaction(tx, 100, 3, -1);

    BOOST_CHECK(IsRecordedShieldedCarrier(tx, 100));
    UniValue obj(UniValue::VOBJ);
    BOOST_REQUIRE_EQUAL(populateRPCShieldedTransferObject(tx.GetHash(), obj), 0);
    BOOST_CHECK_EQUAL(obj["txid"].get_str(), tx.GetHash().GetHex());
    BOOST_CHECK_EQUAL(obj["type"].get_str(), "Shielded Transfer (MCPT)");
    BOOST_CHECK_EQUAL(obj["valid"].get_bool(), false);
    BOOST_CHECK_EQUAL(obj["block"].getInt<int>(), 100);
    BOOST_CHECK_EQUAL(obj["positioninblock"].getInt<uint64_t>(), 3u);
    BOOST_CHECK(obj.exists("invalidreason"));
    // Nothing decoded, so no wire fields may be reported.
    BOOST_CHECK(!obj.exists("delta"));
    BOOST_CHECK(!obj.exists("merkle_root"));
    BOOST_CHECK(!obj.exists("proof_len"));
}

BOOST_AUTO_TEST_CASE(hybrid_carrier_with_omni_marker_describes_as_shielded)
{
    // Consensus applies the carrier before Omni payload parsing, so
    // an applied carrier that also carries an Omni marker output
    // must describe as the shielded transfer through the explorer
    // dispatch, not as the (unexecuted) Omni transaction.
    const CTransaction tx = HybridCarrierTx(ShieldWire(100, 7), 0x07);
    pDbTransaction->RecordTransaction(tx, 100, 1, 0);

    BOOST_CHECK(IsRecordedShieldedCarrier(tx, 100));
    UniValue obj(UniValue::VOBJ);
    BOOST_REQUIRE_EQUAL(populateRPCExplorerTransactionObject(tx.GetHash(), obj), 0);
    BOOST_CHECK_EQUAL(obj["type"].get_str(), "Shielded Transfer (MCPT)");
    BOOST_CHECK_EQUAL(obj["valid"].get_bool(), true);
    BOOST_CHECK_EQUAL(obj["delta"].getInt<uint64_t>(), 100u);
}

BOOST_AUTO_TEST_SUITE_END()
