/**
 * @file privatetransfer.cpp
 *
 * Plonky3 private transfers in Mastercoin consensus (issue #751).
 *
 * Carrier: exactly one tapscript envelope on input 0. The revealed
 * leaf is `OP_0 OP_IF <pushes> OP_ENDIF <32-byte x-only key>
 * OP_CHECKSIG`, where the pushes are canonical minimal pushes of
 * the MCPT wire in 520-byte slices (the last slice is the non-empty
 * remainder). The leaf version is tapscript 0xc0, the taproot tree
 * is this single leaf, the internal key is the leaf key (33-byte
 * control block), and the witness of input 0 is exactly
 * [64-byte Schnorr signature, leaf_script, control_block] with no
 * annex. The old P2WSH witness-chunk carrier is not recognized.
 *
 * Verification and pool state live behind the C ABI of the Rust
 * staticlib (mcpt_*). This file only extracts the carrier, checks
 * the transparent side against Omni tallies (Shield debit,
 * Unshield credit), and fails closed on anything malformed. Reorg
 * safety comes from the persistence layer: the pool WAL snapshot
 * is stored per block height, so a rewind restores the shorter WAL
 * and the reparse re-applies surviving transfers in order.
 */

#include <omnicore/privatetransfer.h>

#include <omnicore/log.h>
#include <omnicore/omnicore.h>
#include <omnicore/rules.h>
#include <omnicore/sp.h>
#include <omnicore/utilsbitcoin.h>

#include <chainparams.h>
#include <coins.h>
#include <key.h>
#include <key_io.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/script.h>
#include <span.h>
#include <util/strencodings.h>

#include <mastercoin_consensus_ffi.h>

#include <cstring>
#include <limits>

namespace mastercore
{
namespace {

//! Hard cap on one carrier: proof cap (262144) + memo cap (512) + fixed part.
constexpr size_t MAX_MCPT_WIRE_BYTES = 262144 + 512 + 1024;
//! Bytes per wire slice inside the envelope (Bitcoin 520-byte push limit).
constexpr size_t SLICE_BYTES = 520;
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

bool IsP2TRInput(CCoinsViewCache& view, const CTxIn& in)
{
    Coin coin;
    if (!view.GetCoin(in.prevout, coin) || coin.IsSpent()) {
        // Fall back to Omni's own coins cache / tx DB view.
        if (!GetCoin(in.prevout, coin)) return false;
    }
    int version = 0;
    std::vector<unsigned char> program;
    return coin.out.scriptPubKey.IsWitnessProgram(version, program) &&
           version == 1 && program.size() == 32;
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

/** Total wire length once enough header bytes are in, or 0 if the
 *  wire is too short to tell yet, or SIZE_MAX when malformed. */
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

/** Parse one canonical minimal push at `pos`. On success `len` is
 *  the pushed length and `hdr` the push-prefix length. OP_PUSHDATA4
 *  and every non-push opcode are refused. */
bool ParsePush(const std::vector<unsigned char>& leaf, size_t pos, size_t& len, size_t& hdr)
{
    if (pos >= leaf.size()) return false;
    const unsigned char b = leaf[pos];
    if (b >= 1 && b <= 75) {
        len = b; hdr = 1; return true;
    }
    if (b == 0x4c) { // OP_PUSHDATA1
        if (pos + 1 >= leaf.size()) return false;
        len = leaf[pos + 1];
        if (len < 76) return false; // non-minimal
        hdr = 2; return true;
    }
    if (b == 0x4d) { // OP_PUSHDATA2
        if (pos + 2 >= leaf.size()) return false;
        len = size_t(leaf[pos + 1]) | (size_t(leaf[pos + 2]) << 8);
        if (len < 256) return false; // non-minimal
        hdr = 3; return true;
    }
    return false;
}

/** Candidate peek: the leaf starts with OP_0 OP_IF and its first
 *  push starts with "MCPT". Used only to classify input 0; the
 *  strict parse in ExtractPrivateTransferWire decides acceptance. */
bool LeafStartsWithMCPT(const std::vector<unsigned char>& leaf)
{
    if (leaf.size() < 2 || leaf[0] != 0x00 || leaf[1] != 0x63) return false;
    size_t len = 0, hdr = 0;
    if (!ParsePush(leaf, 2, len, hdr)) return false;
    const size_t start = 2 + hdr;
    return len >= 4 && start + 4 <= leaf.size() &&
           std::memcmp(leaf.data() + start, "MCPT", 4) == 0;
}

/** The script-path leaf candidate of input 0's witness, or nullptr.
 *  Without an annex the leaf is the second-to-last stack item;
 *  with an annex (last item starting 0x50) it is the third-to-last,
 *  so an annexed candidate is still classified and then refused by
 *  the exact-witness check instead of falling through. */
const std::vector<unsigned char>* CandidateLeaf(const CTransaction& tx)
{
    if (tx.vin.empty()) return nullptr;
    const auto& stack = tx.vin[0].scriptWitness.stack;
    if (stack.size() < 2) return nullptr;
    const bool annex = !stack.back().empty() && stack.back()[0] == 0x50;
    if (annex) {
        if (stack.size() < 3) return nullptr;
        return &stack[stack.size() - 3];
    }
    return &stack[stack.size() - 2];
}

std::string PubkeyAddress(const unsigned char* pk33)
{
    CPubKey pk(pk33, pk33 + 33);
    // IsFullyValid (on-curve), not IsValid (length only): an
    // off-curve Unshield bound_account has no private key, so
    // crediting its address would burn the released funds.
    if (!pk.IsFullyValid() || !pk.IsCompressed()) return "";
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

bool PrivatePoolSnapshotHex(std::string& out)
{
    out.clear();
    EnsurePool();
    const int64_t need = mcpt_snapshot(nullptr, 0);
    if (need < 0) return false; // FFI error, never an empty pool
    if (need == 0) return true;
    std::vector<unsigned char> buf(static_cast<size_t>(need));
    if (mcpt_snapshot(buf.data(), buf.size()) != need) return false;
    out = HexStr(buf);
    return true;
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

uint64_t PrivatePoolSupply(uint32_t propertyId)
{
    EnsurePool();
    return mcpt_pool_supply(propertyId);
}

bool GetPrivatePoolInfo(PrivatePoolInfo& out)
{
    out = PrivatePoolInfo{};
    EnsurePool();
    uint8_t exit_only = 0;
    uint8_t terminal_drain = 0;
    uint8_t has_root = 0;
    unsigned char root[32] = {0};
    const int32_t rc = mcpt_pool_info(&out.note_count,
                                      &out.entry_cap,
                                      &out.tree_capacity,
                                      &out.remaining_entry_slots,
                                      &exit_only,
                                      &terminal_drain,
                                      &has_root,
                                      root);
    if (rc != MCPT_OK) return false;
    out.exit_only_mode = (exit_only != 0);
    out.terminal_drain_mode = (terminal_drain != 0);
    out.has_root = (has_root != 0);
    out.current_note_root_hex = out.has_root ? HexStr(Span<const unsigned char>(root, 32)) : "";
    return true;
}

bool GetPrivatePoolLeaves(uint64_t start_index,
                          uint64_t max_count,
                          std::vector<std::string>& leaves_out,
                          uint64_t& total_out)
{
    leaves_out.clear();
    total_out = 0;
    if (max_count > MAX_PRIVATE_POOL_LEAVES_PAGE) return false;
    EnsurePool();
    std::vector<unsigned char> buf(static_cast<size_t>(max_count) * 32);
    const int64_t copied = mcpt_note_leaves(start_index,
                                            max_count,
                                            buf.empty() ? nullptr : buf.data(),
                                            buf.size(),
                                            &total_out);
    if (copied < 0) return false;
    leaves_out.reserve(static_cast<size_t>(copied));
    for (int64_t i = 0; i < copied; ++i) {
        leaves_out.push_back(HexStr(Span<const unsigned char>(buf.data() + static_cast<size_t>(i) * 32, 32)));
    }
    return true;
}

bool IsPrivateNullifierSpent(const unsigned char nullifier[32])
{
    if (nullifier == nullptr) return true; // fail closed
    EnsurePool();
    return mcpt_nullifier_spent(nullifier) != 0;
}

bool ExtractPrivateTransferWire(const std::vector<unsigned char>& leaf,
                                std::vector<unsigned char>& wire,
                                std::vector<unsigned char>& xonly)
{
    wire.clear();
    xonly.clear();
    // OP_0 OP_IF, at least one push, OP_ENDIF, <0x20 key> OP_CHECKSIG.
    if (leaf.size() < 2 + 1 + 1 + 1 + 32 + 1 || leaf[0] != 0x00 || leaf[1] != 0x63) return false;
    size_t pos = 2;
    std::vector<std::pair<size_t, size_t>> slices; // (offset, length)
    while (true) {
        if (pos >= leaf.size()) return false; // unterminated envelope
        if (leaf[pos] == 0x68) { ++pos; break; } // OP_ENDIF
        size_t len = 0, hdr = 0;
        if (!ParsePush(leaf, pos, len, hdr)) return false; // extra opcode / non-minimal
        if (len == 0 || len > SLICE_BYTES) return false;
        const size_t start = pos + hdr;
        if (start > leaf.size() || len > leaf.size() - start) return false; // truncated push
        slices.emplace_back(start, len);
        pos = start + len;
    }
    if (slices.empty()) return false;
    for (size_t i = 0; i + 1 < slices.size(); ++i) {
        if (slices[i].second != SLICE_BYTES) return false; // non-final slice must be full
    }
    // Exactly <32-byte key> OP_CHECKSIG and nothing after.
    if (pos + 34 != leaf.size() || leaf[pos] != 0x20 || leaf[pos + 33] != 0xac) return false;
    xonly.assign(leaf.begin() + pos + 1, leaf.begin() + pos + 33);
    // Concatenate every slice: the full envelope is the wire (B-2).
    for (const auto& s : slices) {
        wire.insert(wire.end(), leaf.begin() + s.first, leaf.begin() + s.first + s.second);
        if (wire.size() > MAX_MCPT_WIRE_BYTES) return false;
    }
    return true;
}

bool HasPrivateTransferCarrier(CCoinsViewCache& view, const CTransaction& tx)
{
    if (tx.vin.empty()) return false;
    if (!IsP2TRInput(view, tx.vin[0])) return false;
    const std::vector<unsigned char>* leaf = CandidateLeaf(tx);
    return leaf != nullptr && LeafStartsWithMCPT(*leaf);
}

bool IsPrivateTransferCarrier(const CTransaction& tx)
{
    const std::vector<unsigned char>* leaf = CandidateLeaf(tx);
    return leaf != nullptr && LeafStartsWithMCPT(*leaf);
}

bool HasCanonicalPrivateTransferWitness(const CTransaction& tx)
{
    if (tx.vin.empty()) return false;
    const auto& stack = tx.vin[0].scriptWitness.stack;
    if (stack.size() != 3 || stack[0].size() != 64 || stack[2].size() != 33 ||
        (stack[2][0] & 0xfe) != 0xc0 || !LeafStartsWithMCPT(stack[1])) {
        return false;
    }
    std::vector<unsigned char> wire;
    std::vector<unsigned char> xonly;
    return ExtractPrivateTransferWire(stack[1], wire, xonly) &&
           xonly.size() == 32 &&
           std::memcmp(stack[2].data() + 1, xonly.data(), 32) == 0;
}

bool DecodePrivateTransferPublicInfo(const CTransaction& tx, PrivateTransferPublicInfo& out)
{
    out = PrivateTransferPublicInfo{};
    const std::vector<unsigned char>* leaf = CandidateLeaf(tx);
    if (leaf == nullptr || !LeafStartsWithMCPT(*leaf)) return false;
    std::vector<unsigned char> wire;
    std::vector<unsigned char> xonly;
    if (!ExtractPrivateTransferWire(*leaf, wire, xonly)) return false;
    const size_t expected = ExpectedWireLen(wire);
    if (expected == SIZE_MAX || expected == 0 || wire.size() != expected) return false;
    if (wire.size() < 20 || wire[5] > 3 || wire[10] > MODE_UNSHIELD) return false;

    size_t pos = 0;
    auto take = [&](size_t n, std::vector<unsigned char>& dst) {
        if (pos > wire.size() || n > wire.size() - pos) return false;
        dst.assign(wire.begin() + pos, wire.begin() + pos + n);
        pos += n;
        return true;
    };
    std::vector<unsigned char> tmp;
    if (!take(4, tmp) || std::memcmp(tmp.data(), "MCPT", 4) != 0) return false;
    if (!take(1, tmp) || tmp[0] != 1) return false; // version
    out.network = wire[5];
    out.property_id = ReadBE32(&wire[6]);
    out.mode = wire[10];
    out.delta = ReadBE64(&wire[11]);
    pos = 19;
    if (!take(1, tmp) || tmp[0] > 1) return false;
    out.has_bound_account = tmp[0] == 1;
    if (out.has_bound_account && !take(33, out.bound_account)) return false;
    if (!take(32, out.merkle_root)) return false;
    for (int i = 0; i < 2; ++i) {
        std::vector<unsigned char> nf;
        if (!take(32, nf)) return false;
        out.nullifiers.push_back(std::move(nf));
    }
    for (int i = 0; i < 2; ++i) {
        std::vector<unsigned char> cm;
        if (!take(32, cm)) return false;
        out.new_commitments.push_back(std::move(cm));
    }
    if (!take(1, tmp) || tmp[0] > 1) return false;
    out.has_shield_auth = tmp[0] == 1;
    if (out.has_shield_auth) {
        if (!take(33, out.shield_auth_pubkey)) return false;
        if (pos > wire.size() || 8 > wire.size() - pos) return false;
        out.shield_auth_nonce = ReadBE64(&wire[pos]);
        pos += 8;
        if (!take(64, tmp)) return false; // signature: public, but not reported
    }
    if (pos > wire.size() || 2 > wire.size() - pos) return false;
    out.memo_len = ReadBE16(&wire[pos]);
    pos += 2;
    if (!take(out.memo_len, tmp)) return false; // memo bytes are not reported
    if (pos > wire.size() || 4 > wire.size() - pos) return false;
    out.proof_len = ReadBE32(&wire[pos]);
    pos += 4;
    // Proof bytes are deliberately not copied; only the length is public.
    if (out.proof_len > wire.size() - pos) return false;
    pos += out.proof_len;
    return pos == wire.size();
}

int ProcessPrivateTransfer(CCoinsViewCache& view, const CTransaction& tx, int nBlock)
{
    if (!IsFeatureActivated(FEATURE_PRIVATE_TRANSFER, nBlock)) return 1;
    if (!HasPrivateTransferCarrier(view, tx)) return 1;

    // The witness of input 0 is exactly [signature, leaf, control]:
    // a 64-byte SIGHASH_DEFAULT Schnorr signature, no annex, and a
    // 33-byte control block (single leaf, tapscript 0xc0).
    const auto& stack = tx.vin[0].scriptWitness.stack;
    std::vector<unsigned char> wire;
    std::vector<unsigned char> xonly;
    if (stack.size() != 3 || stack[0].size() != 64 || stack[2].size() != 33 ||
        (stack[2][0] & 0xfe) != 0xc0 ||
        !ExtractPrivateTransferWire(stack[1], wire, xonly) ||
        std::memcmp(stack[2].data() + 1, xonly.data(), 32) != 0) {
        PrintToLog("MCPT: non-canonical taproot carrier in tx %s\n", tx.GetHash().ToString());
        return -1;
    }
    const size_t expected = ExpectedWireLen(wire);
    if (expected == SIZE_MAX || expected == 0 || wire.size() != expected) {
        PrintToLog("MCPT: malformed carrier in tx %s (have %u, want %u)\n",
                   tx.GetHash().ToString(), unsigned(wire.size()), unsigned(expected));
        return -1;
    }

    const uint32_t asset = ReadBE32(&wire[6]);
    const uint8_t mode = wire[10];
    const uint64_t delta = ReadBE64(&wire[11]);
    if (mode > MODE_UNSHIELD || delta > uint64_t(INT64_MAX)) return -1;
    // B-6: every mode names an existing fungible property.
    if (!IsPropertyIdValid(asset) || isPropertyNonFungible(asset)) {
        PrintToLog("MCPT: refused for invalid or non-fungible property %u in tx %s\n",
                   asset, tx.GetHash().ToString());
        return -1;
    }
    const bool hasBound = wire[19] == 1;
    const size_t shieldFlagPos = 20 + (hasBound ? 33 : 0) + 32 + 64 + 64;

    EnsurePool();

    // Transparent side + funding id, fully pre-validated (B-4, B-5,
    // B-7) before the pool or the WAL moves (B-12).
    std::string shieldSender;
    unsigned char fundingId[36];
    const unsigned char* fundingPtr = nullptr;
    if (mode == MODE_SHIELD) {
        if (wire[shieldFlagPos] != 1 || delta == 0) return -1;
        shieldSender = PubkeyAddress(&wire[shieldFlagPos + 1]);
        if (shieldSender.empty()) return -1;
        if (isAddressFrozen(shieldSender, asset)) {
            PrintToLog("MCPT: shield refused, %s is frozen for property %u\n", shieldSender, asset);
            return -2;
        }
        // Confirmed BALANCE only; mempool PENDING tallies never fund a Shield.
        if (GetTokenBalance(shieldSender, asset, BALANCE) < int64_t(delta)) {
            PrintToLog("MCPT: shield refused, %s lacks %llu of property %u\n",
                       shieldSender, (unsigned long long)delta, asset);
            return -2;
        }
        // Replay-protected deposit id: L1 txid || vout of carrier
        // input 0, vout little-endian to match DepositId (B-3).
        const COutPoint& op = tx.vin[0].prevout;
        std::memcpy(fundingId, op.hash.begin(), 32);
        fundingId[32] = static_cast<unsigned char>(op.n);
        fundingId[33] = static_cast<unsigned char>(op.n >> 8);
        fundingId[34] = static_cast<unsigned char>(op.n >> 16);
        fundingId[35] = static_cast<unsigned char>(op.n >> 24);
        fundingPtr = fundingId;
    }
    std::string unshieldRecipient;
    if (mode == MODE_UNSHIELD) {
        if (!hasBound || delta == 0) return -1;
        unshieldRecipient = PubkeyAddress(&wire[20]);
        if (unshieldRecipient.empty()) return -1;
        if (isAddressFrozen(unshieldRecipient, asset)) {
            PrintToLog("MCPT: unshield refused, %s is frozen for property %u\n",
                       unshieldRecipient, asset);
            return -3;
        }
        if (mcpt_pool_supply(asset) < delta) {
            PrintToLog("MCPT: unshield of %llu exceeds pool reserve for property %u\n",
                       (unsigned long long)delta, asset);
            return -3;
        }
        // The credit must not overflow the recipient's tally.
        const int64_t recipientBalance = GetTokenBalance(unshieldRecipient, asset, BALANCE);
        if (recipientBalance < 0 ||
            int64_t(delta) > std::numeric_limits<int64_t>::max() - recipientBalance) {
            PrintToLog("MCPT: unshield of %llu would overflow %s for property %u\n",
                       (unsigned long long)delta, unshieldRecipient, asset);
            return -3;
        }
    }
    if (mode == MODE_TRANSFER && delta != 0) return -1;

    // For Shield/Unshield, mark an O(1) pool checkpoint (the WAL
    // length) before the pool moves so a post-pool tally failure
    // can be rolled back. This runs only after every cheap C++
    // pre-check above, and it copies and hex-encodes nothing:
    // cheap rejected carriers must not trigger a whole-WAL copy
    // before the FFI has verified anything (B-3). The FFI itself
    // pre-validates (proof included) before mutating and restores
    // its own pre-call state on refusal (B-12), so the checkpoint
    // is spent only on the rare tally-settlement failure below,
    // where mcpt_rollback replays the truncated WAL. A Transfer
    // has no transparent settlement to roll back. A checkpoint
    // error refuses the carrier: proceeding without a rollback
    // point could diverge pool and tallies.
    int64_t poolCheckpoint = -1;
    if (mode != MODE_TRANSFER) {
        poolCheckpoint = mcpt_checkpoint();
        if (poolCheckpoint < 0) {
            PrintToLog("MCPT: pool checkpoint failed before apply in tx %s\n", tx.GetHash().ToString());
            return -1;
        }
    }

    const int32_t rc = mcpt_apply_private_transfer(wire.data(), wire.size(), fundingPtr);
    if (rc != MCPT_OK) {
        PrintToLog("MCPT: private transfer refused by FFI (code %d) in tx %s\n",
                   rc, tx.GetHash().ToString());
        return -100 - rc;
    }

    // Pool accepted; settle the transparent side atomically with
    // it. If the tally move still fails, restore the pool and
    // never ignore a rollback failure (B-7, B-12).
    bool settled = true;
    int settleCode = 0;
    if (mode == MODE_SHIELD) {
        settled = update_tally_map(shieldSender, asset, -int64_t(delta), BALANCE);
        settleCode = -2;
    } else if (mode == MODE_UNSHIELD) {
        settled = update_tally_map(unshieldRecipient, asset, int64_t(delta), BALANCE);
        settleCode = -3;
    }
    if (!settled) {
        if (mcpt_rollback(static_cast<uint64_t>(poolCheckpoint)) != MCPT_OK) {
            // Pool and tallies have diverged and cannot be repaired
            // in place: processing further blocks would extend a
            // corrupt consensus state, so abort for a reparse.
            MayAbortNode("MCPT: pool rollback failed after tally failure in tx " + tx.GetHash().ToString());
            return -4;
        }
        PrintToLog("MCPT: tally settlement failed, pool rolled back in tx %s\n",
                   tx.GetHash().ToString());
        return settleCode;
    }
    PrintToLog("MCPT: applied mode %u delta %llu property %u in tx %s\n",
               mode, (unsigned long long)delta, asset, tx.GetHash().ToString());
    return 0;
}

} // namespace mastercore
