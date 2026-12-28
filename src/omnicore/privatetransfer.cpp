/**
 * @file privatetransfer.cpp
 *
 * Plonky3 private transfers in Mastercoin consensus (issue #751).
 *
 * Carrier: the whole wire-encoded PrivateTransfer (see the Rust
 * `mastercoin-consensus-ffi` crate, wire.rs), STARK proof included,
 * is split into chunks. Chunk i rides as the second-to-last witness
 * stack item of consecutive P2WSH input i of one transaction (the
 * last item stays the witnessScript, e.g. `OP_DROP <pk> OP_CHECKSIG`
 * drops the chunk and checks the signature below it). The first
 * chunk starts with the "MCPT" magic; the wire is self-delimiting,
 * so the node knows exactly how many bytes (and inputs) it spans.
 * No off-chain data availability is involved: the proof is in the
 * block, and the witness bytes are persisted in the Omni
 * transaction database.
 *
 * Verification and pool state live behind the C ABI of the Rust
 * staticlib (mcpt_*). This file only extracts the carrier, checks
 * the transparent side against Omni tallies (Shield debit, Unshield
 * credit), and fails closed on anything malformed. Reorg safety
 * comes from the persistence layer: the pool WAL snapshot is stored
 * per block height, so a rewind restores the shorter WAL and the
 * reparse re-applies surviving transfers in order.
 */

#include <omnicore/privatetransfer.h>

#include <omnicore/log.h>
#include <omnicore/omnicore.h>
#include <omnicore/rules.h>

#include <chainparams.h>
#include <coins.h>
#include <key.h>
#include <key_io.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/script.h>
#include <util/strencodings.h>

#include <mastercoin_consensus_ffi.h>

#include <cstring>

namespace mastercore
{
namespace {

//! Hard cap on one carrier: proof cap (262144) + memo cap (512) + fixed part.
constexpr size_t MAX_MCPT_WIRE_BYTES = 262144 + 512 + 1024;
//! PrivateDeltaMode tags, must match mastercoin-ledger-core.
constexpr uint8_t MODE_TRANSFER = 0;
constexpr uint8_t MODE_SHIELD = 1;
constexpr uint8_t MODE_UNSHIELD = 2;

bool g_private_pool_init = false;

uint8_t NetworkTag()
{
    const std::string& net = Params().NetworkIDString();
    if (net == "test") return MCPT_NETWORK_TESTNET;
    if (net == "signet") return MCPT_NETWORK_SIGNET;
    if (net == "regtest") return MCPT_NETWORK_REGTEST;
    return MCPT_NETWORK_MAINNET;
}

void EnsurePool()
{
    if (!g_private_pool_init) {
        mcpt_init(NetworkTag());
        g_private_pool_init = true;
    }
}

/** The MCPT chunk of a P2WSH input: the second-to-last witness item. */
bool InputChunk(const CTxIn& in, const std::vector<unsigned char>*& chunk)
{
    const auto& stack = in.scriptWitness.stack;
    if (stack.size() < 2) return false;
    chunk = &stack[stack.size() - 2];
    return !chunk->empty();
}

bool IsP2WSHInput(CCoinsViewCache& view, const CTxIn& in)
{
    Coin coin;
    if (!view.GetCoin(in.prevout, coin) || coin.IsSpent()) {
        // Fall back to Omni's own coins cache / tx DB view.
        if (!GetCoin(in.prevout, coin)) return false;
    }
    return coin.out.scriptPubKey.IsPayToWitnessScriptHash();
}

uint32_t ReadBE32(const unsigned char* p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
uint64_t ReadBE64(const unsigned char* p)
{
    return (uint64_t(ReadBE32(p)) << 32) | uint64_t(ReadBE32(p + 4));
}
uint16_t ReadBE16(const unsigned char* p)
{
    return (uint16_t(p[0]) << 8) | uint16_t(p[1]);
}

/** Total wire length once enough header bytes are in, or 0 if more
 *  chunks are needed, or SIZE_MAX when the header is malformed. */
size_t ExpectedWireLen(const std::vector<unsigned char>& w)
{
    // magic4 ver1 net1 asset4 mode1 delta8 boundflag1
    if (w.size() < 20) return 0;
    if (std::memcmp(w.data(), "MCPT", 4) != 0 || w[4] != 1) return SIZE_MAX;
    const uint8_t boundFlag = w[19];
    if (boundFlag > 1) return SIZE_MAX;
    size_t pos = 20 + (boundFlag ? 33 : 0) + 32 + 64 + 64; // root + nullifiers + commitments
    if (w.size() <= pos) return 0;
    const uint8_t shieldFlag = w[pos];
    if (shieldFlag > 1) return SIZE_MAX;
    pos += 1 + (shieldFlag ? (33 + 8 + 64) : 0);
    if (w.size() < pos + 2) return 0;
    const size_t memoLen = ReadBE16(&w[pos]);
    if (memoLen > 512) return SIZE_MAX;
    pos += 2 + memoLen;
    if (w.size() < pos + 4) return 0;
    const size_t proofLen = ReadBE32(&w[pos]);
    if (proofLen > 262144) return SIZE_MAX;
    pos += 4 + proofLen;
    if (pos > MAX_MCPT_WIRE_BYTES) return SIZE_MAX;
    return pos;
}

std::string PubkeyAddress(const unsigned char* pk33)
{
    CPubKey pk(pk33, pk33 + 33);
    if (!pk.IsValid() || !pk.IsCompressed()) return "";
    return EncodeDestination(PKHash(pk));
}

} // namespace

void InitPrivatePool()
{
    mcpt_init(NetworkTag());
    g_private_pool_init = true;
}

void ResetPrivatePool()
{
    InitPrivatePool();
}

std::string PrivatePoolSnapshotHex()
{
    EnsurePool();
    const int64_t need = mcpt_snapshot(nullptr, 0);
    if (need <= 0) return "";
    std::vector<unsigned char> buf(static_cast<size_t>(need));
    if (mcpt_snapshot(buf.data(), buf.size()) != need) return "";
    return HexStr(buf);
}

bool RestorePrivatePoolHex(const std::string& hex)
{
    EnsurePool();
    if (hex.empty()) {
        InitPrivatePool();
        return true;
    }
    auto bytes = ParseHex(hex);
    if (bytes.size() * 2 != hex.size()) return false;
    return mcpt_restore(bytes.data(), bytes.size()) == MCPT_OK;
}

bool HasPrivateTransferCarrier(const CTransaction& tx)
{
    // ProcessPrivateTransfer only ever reads the carrier from input 0.
    // An "MCPT" chunk in a later input must not intercept an ordinary
    // Omni transaction before parseTransaction() runs.
    if (tx.vin.empty()) return false;
    const std::vector<unsigned char>* chunk = nullptr;
    return InputChunk(tx.vin[0], chunk) && chunk->size() >= 4 &&
           std::memcmp(chunk->data(), "MCPT", 4) == 0;
}

int ProcessPrivateTransfer(CCoinsViewCache& view, const CTransaction& tx, int nBlock)
{
    if (!IsFeatureActivated(FEATURE_PRIVATE_TRANSFER, nBlock)) return 1;
    if (!HasPrivateTransferCarrier(tx)) return 1;

    // The carrier must start at input 0 and span consecutive P2WSH inputs.
    std::vector<unsigned char> wire;
    size_t expected = 0;
    size_t consumedInputs = 0;
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const std::vector<unsigned char>* chunk = nullptr;
        if (!IsP2WSHInput(view, tx.vin[i]) || !InputChunk(tx.vin[i], chunk)) break;
        if (i == 0 && (chunk->size() < 4 || std::memcmp(chunk->data(), "MCPT", 4) != 0)) break;
        wire.insert(wire.end(), chunk->begin(), chunk->end());
        ++consumedInputs;
        if (wire.size() > MAX_MCPT_WIRE_BYTES) return -1;
        expected = ExpectedWireLen(wire);
        if (expected == SIZE_MAX) return -1;
        if (expected > 0 && wire.size() >= expected) break;
    }
    if (expected == 0 || wire.size() != expected || consumedInputs == 0) {
        PrintToLog("MCPT: malformed carrier in tx %s (have %u, want %u)\n",
                   tx.GetHash().ToString(), unsigned(wire.size()), unsigned(expected));
        return -1;
    }

    const uint32_t asset = ReadBE32(&wire[6]);
    const uint8_t mode = wire[10];
    const uint64_t delta = ReadBE64(&wire[11]);
    if (mode > MODE_UNSHIELD || delta > uint64_t(INT64_MAX)) return -1;
    const bool hasBound = wire[19] == 1;
    const size_t shieldFlagPos = 20 + (hasBound ? 33 : 0) + 32 + 64 + 64;

    EnsurePool();

    // Transparent side + funding id, checked before the pool moves.
    std::string shieldSender;
    unsigned char fundingId[36];
    const unsigned char* fundingPtr = nullptr;
    if (mode == MODE_SHIELD) {
        if (wire[shieldFlagPos] != 1 || delta == 0) return -1;
        shieldSender = PubkeyAddress(&wire[shieldFlagPos + 1]);
        if (shieldSender.empty()) return -1;
        if (GetAvailableTokenBalance(shieldSender, asset) < int64_t(delta)) {
            PrintToLog("MCPT: shield refused, %s lacks %llu of property %u\n",
                       shieldSender, (unsigned long long)delta, asset);
            return -2;
        }
        // Replay-protected deposit id: L1 txid || vout of carrier input 0.
        const COutPoint& op = tx.vin[0].prevout;
        std::memcpy(fundingId, op.hash.begin(), 32);
        fundingId[32] = static_cast<unsigned char>(op.n >> 24);
        fundingId[33] = static_cast<unsigned char>(op.n >> 16);
        fundingId[34] = static_cast<unsigned char>(op.n >> 8);
        fundingId[35] = static_cast<unsigned char>(op.n);
        fundingPtr = fundingId;
    }
    std::string unshieldRecipient;
    if (mode == MODE_UNSHIELD) {
        if (!hasBound || delta == 0) return -1;
        unshieldRecipient = PubkeyAddress(&wire[20]);
        if (unshieldRecipient.empty()) return -1;
        if (mcpt_pool_supply(asset) < delta) {
            PrintToLog("MCPT: unshield of %llu exceeds pool reserve for property %u\n",
                       (unsigned long long)delta, asset);
            return -3;
        }
    }
    if (mode == MODE_TRANSFER && delta != 0) return -1;

    // Snapshot the Rust pool before the FFI mutates it: if the
    // transparent-side tally update below fails, the pool must be
    // rolled back, or pool and tally diverge (pool moved, tally not).
    const bool poolMayMove = (mode == MODE_SHIELD || mode == MODE_UNSHIELD);
    const std::string poolSnapshot = poolMayMove ? PrivatePoolSnapshotHex() : "";
    if (poolMayMove && poolSnapshot.empty()) {
        PrintToLog("MCPT: could not snapshot private pool before apply in tx %s\n",
                   tx.GetHash().ToString());
        return -4;
    }

    const int32_t rc = mcpt_apply_private_transfer(wire.data(), wire.size(), fundingPtr);
    if (rc != MCPT_OK) {
        PrintToLog("MCPT: private transfer refused by FFI (code %d) in tx %s\n",
                   rc, tx.GetHash().ToString());
        return -100 - rc;
    }

    // Pool accepted; settle the transparent side atomically with it.
    // On tally failure, restore the pre-apply pool snapshot so the
    // Rust pool does not keep a transfer the tally never settled.
    if (mode == MODE_SHIELD) {
        if (!update_tally_map(shieldSender, asset, -int64_t(delta), BALANCE)) {
            RestorePrivatePoolHex(poolSnapshot);
            return -2;
        }
    } else if (mode == MODE_UNSHIELD) {
        if (!update_tally_map(unshieldRecipient, asset, int64_t(delta), BALANCE)) {
            RestorePrivatePoolHex(poolSnapshot);
            return -3;
        }
    }
    PrintToLog("MCPT: applied mode %u delta %llu property %u in tx %s\n",
               mode, (unsigned long long)delta, asset, tx.GetHash().ToString());
    return 0;
}

} // namespace mastercore
