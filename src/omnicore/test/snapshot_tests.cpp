// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/consensushash.h>
#include <omnicore/dbbase.h>
#include <omnicore/persistence.h>
#include <omnicore/dbspinfo.h>
#include <omnicore/omnicore.h>
#include <omnicore/privatetransfer.h>
#include <omnicore/rules.h>
#include <omnicore/snapshot.h>
#include <omnicore/sp.h>
#include <omnicore/tally.h>
#include <omnicore/utilsbitcoin.h>

#include <chain.h>
#include <crypto/sha256.h>
#include <fs.h>
#include <hash.h>
#include <tinyformat.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <fstream>
#include <string>
#include <vector>

using namespace mastercore;

extern fs::path pathStateFiles;

namespace {

class SnapshotTestingSetup : public TestChain100Setup
{
public:
    SnapshotTestingSetup()
    {
        // Omni block processing runs on the validation-interface
        // queue (scheduler thread), not synchronously with mining:
        // each BlockConnected still in flight can credit Dev MSC to
        // the Exodus address and advance exodus_prev, both of which
        // the snapshot state hash commits to. Drain the queue before
        // clearing state so every hash computed in a test case
        // observes the same, settled block-100 state; without this, a
        // hash taken in PopulateState() and a hash taken moments later
        // (manifest at export, post-import check) can legitimately
        // differ and the tamper cases fail for a timing reason instead
        // of the attack under test.
        SyncWithValidationInterfaceQueue();
        // The shielded pool is process-global FFI state and the
        // snapshot now carries its WAL (privatepool payload, bound
        // into the snapshot state hash): start each case from the
        // empty pool so cases cannot leak pool state into one another.
        ResetPrivatePool();
        mp_tally_map.clear();
        if (pDbSpInfo) pDbSpInfo->Clear();
        dir = fs::temp_directory_path() / "omni_snapshot_tests";
        fs::remove_all(dir);
    }
    ~SnapshotTestingSetup()
    {
        mp_tally_map.clear();
        fs::remove_all(dir);
    }
    fs::path dir;
};

const std::string ADDR_ALICE = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
const std::string ADDR_BOB = "1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh";
uint32_t g_property = 0;

uint256 PopulateState(SnapshotTestingSetup& setup)
{
    CMPSPInfo::Entry sp;
    sp.issuer = ADDR_ALICE;
    sp.updateIssuer(10, 0, ADDR_ALICE);
    sp.txid = uint256S("00000000000000000000000000000000000000000000000000000000000000aa");
    const uint256 blk = GetActiveChain()[10]->GetBlockHash();
    sp.creation_block = blk;
    sp.update_block = blk;
    sp.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
    sp.name = "SnapshotTest";
    sp.fixed = true;
    sp.num_tokens = 10000;
    g_property = pDbSpInfo->putSP(OMNI_PROPERTY_MSC, sp, 10);
    BOOST_REQUIRE_GT(g_property, 2u);
    BOOST_REQUIRE(update_tally_map(ADDR_ALICE, g_property, 7000, BALANCE));
    BOOST_REQUIRE(update_tally_map(ADDR_ALICE, g_property, 250, SELLOFFER_RESERVE));
    BOOST_REQUIRE(update_tally_map(ADDR_BOB, g_property, 3000, BALANCE));
    return GetConsensusHash();
}

// Attacker-side helpers for the forged-snapshot cases below: they
// repair both self-consistency hash layers (manifest SHA-256 and the
// embedded "!<hash>") exactly the way the exporter computes them, so
// only a check anchored outside the snapshot can still refuse.
std::vector<std::string> ReadLines(const fs::path& p)
{
    std::ifstream in(p);
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(in, line)) lines.push_back(line);
    return lines;
}

void WriteLines(const fs::path& p, const std::vector<std::string>& lines)
{
    std::ofstream out(p, std::ios::trunc);
    for (const std::string& l : lines) out << l << "\n";
}

std::string Sha256Hex(const fs::path& p)
{
    std::ifstream file(p, std::ios::binary);
    CSHA256 hasher;
    char buf[8192];
    while (file.good()) {
        file.read(buf, sizeof(buf));
        const std::streamsize n = file.gcount();
        if (n > 0) hasher.Write(reinterpret_cast<const unsigned char*>(buf), n);
    }
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    hasher.Finalize(digest);
    return HexStr(Span<const unsigned char>(digest, CSHA256::OUTPUT_SIZE));
}

void RehashEmbedded(const fs::path& p)
{
    std::vector<std::string> lines = ReadLines(p);
    CHash256 hasher;
    for (std::string line : lines) {
        if (line.empty() || line[0] == '#') continue;
        line.erase(std::remove(line.begin(), line.end(), '\r'), line.end());
        if (!line.empty() && line[0] == '!') continue;
        hasher.Write(reinterpret_cast<const unsigned char*>(line.c_str()), line.length());
    }
    uint256 hash;
    hasher.Finalize(hash);
    for (std::string& l : lines) {
        if (!l.empty() && l[0] == '!') l = "!" + hash.ToString();
    }
    WriteLines(p, lines);
}

void EditManifestValue(const fs::path& d, const std::string& key, const std::string& value)
{
    const fs::path m = d / "manifest.txt";
    std::vector<std::string> lines = ReadLines(m);
    const std::string prefix = key + "=";
    for (std::string& l : lines) {
        if (l.rfind(prefix, 0) == 0) l = prefix + value;
    }
    WriteLines(m, lines);
}

void RehashManifestFileEntry(const fs::path& d, const std::string& name)
{
    EditManifestValue(d, "file." + name, Sha256Hex(d / fs::u8path(name)));
}

struct CwdGuard
{
    fs::path old;
    bool changed = false;
    explicit CwdGuard(const fs::path& p)
    {
        std::error_code ec;
        old = std::filesystem::current_path(ec);
        if (!ec) {
            std::filesystem::current_path(p, ec);
            changed = !ec;
        }
    }
    ~CwdGuard()
    {
        if (changed) {
            std::error_code ec;
            std::filesystem::current_path(old, ec);
        }
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(omnicore_snapshot_tests, SnapshotTestingSetup)

BOOST_AUTO_TEST_CASE(snapshot_export_import_verify_accept_and_differential)
{
    const uint256 replayHash = PopulateState(*this);
    // The replay oracle that anchors an import is the snapshot state
    // hash of the replayed state: it commits to the full restored
    // records, unlike the legacy consensus hash above.
    const uint256 oracleHash = GetSnapshotStateHash();
    const CBlockIndex* tip = GetActiveChain().Tip();
    BOOST_REQUIRE(tip != nullptr);

    std::string error;
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(dir, tip, error), error);

    SnapshotManifest manifest;
    BOOST_REQUIRE(ReadSnapshotManifest(dir, manifest, error));
    BOOST_CHECK_EQUAL(manifest.cutover_height, tip->nHeight);
    BOOST_CHECK(manifest.block_hash == tip->GetBlockHash());
    BOOST_CHECK(manifest.consensus_hash == replayHash);
    BOOST_CHECK(manifest.state_hash == oracleHash);
    // Every MP_persist payload must be exported and listed,
    // including the privatepool WAL (issue #751): a snapshot that
    // silently skipped it would restart the shielded pool empty
    // while its notes/nullifiers were live at the cutover.
    BOOST_CHECK(manifest.file_sha256.count(
            strprintf("privatepool-%s.dat", tip->GetBlockHash().ToString())));
    BOOST_CHECK(manifest.balances_hashes.count(g_property));
    BOOST_CHECK(manifest.balances_hashes.at(g_property) == GetBalancesHash(g_property));

    // Verify-only pass against the replay-oracle hash (the hash the
    // in-memory "full replay" state produced above).
    SnapshotManifest verified;
    BOOST_REQUIRE_MESSAGE(VerifySnapshotFiles(dir, oracleHash, true, tip->nHeight, verified, error), error);

    // Wipe the live state, then bootstrap from the snapshot. The
    // restored consensus hash must equal the replay hash: state via
    // snapshot at the cutover equals state via replay at that height.
    mp_tally_map.clear();
    pDbSpInfo->Clear();
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 0);

    int importedHeight = -1;
    BOOST_REQUIRE_MESSAGE(ImportSnapshot(dir, oracleHash, true, tip->nHeight, importedHeight, error), error);
    BOOST_CHECK_EQUAL(importedHeight, tip->nHeight);
    BOOST_CHECK(GetConsensusHash() == replayHash);
    BOOST_CHECK(GetSnapshotStateHash() == oracleHash);
    BOOST_CHECK(GetBalancesHash(g_property) == manifest.balances_hashes.at(g_property));
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 7000);
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, SELLOFFER_RESERVE), 250);
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_BOB, g_property, BALANCE), 3000);
    CMPSPInfo::Entry restored;
    BOOST_REQUIRE(pDbSpInfo->getSP(g_property, restored));
    BOOST_CHECK_EQUAL(restored.issuer, ADDR_ALICE);
    BOOST_CHECK_EQUAL(restored.name, "SnapshotTest");
    BOOST_CHECK_EQUAL(restored.num_tokens, 10000);
}

BOOST_AUTO_TEST_CASE(snapshot_import_rejects_tampered_payload_in_full)
{
    const uint256 replayHash = PopulateState(*this);
    const uint256 oracleHash = GetSnapshotStateHash();
    const CBlockIndex* tip = GetActiveChain().Tip();
    std::string error;
    BOOST_REQUIRE(ExportSnapshot(dir, tip, error));

    // Tamper with the balances payload after export.
    const std::string balancesName = strprintf("balances-%s.dat", tip->GetBlockHash().ToString());
    {
        std::ofstream out(dir / fs::u8path(balancesName), std::ios::app);
        out << "1TamperedAddress1111111111111111=1:999,0,0,0;\n";
    }

    int importedHeight = -1;
    BOOST_CHECK(!ImportSnapshot(dir, oracleHash, true, tip->nHeight, importedHeight, error));
    BOOST_CHECK_EQUAL(importedHeight, -1);
    // Rejection happens before any load: the live state is untouched
    // and no partial snapshot state was trusted.
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 7000);
    BOOST_CHECK(GetConsensusHash() == replayHash);
}

BOOST_AUTO_TEST_CASE(snapshot_import_rejects_wrong_oracle_and_unanchored)
{
    const uint256 replayHash = PopulateState(*this);
    const uint256 oracleHash = GetSnapshotStateHash();
    const CBlockIndex* tip = GetActiveChain().Tip();
    std::string error;
    BOOST_REQUIRE(ExportSnapshot(dir, tip, error));

    int importedHeight = -1;
    const uint256 wrongOracle = uint256S("0000000000000000000000000000000000000000000000000000000000000001");
    BOOST_CHECK(!ImportSnapshot(dir, wrongOracle, true, tip->nHeight, importedHeight, error));
    // The legacy consensus hash is not an anchor: it does not commit
    // to the full restored property records, so offering it as the
    // oracle must be rejected even though it matches the manifest's
    // consensus_hash.
    BOOST_CHECK(!ImportSnapshot(dir, replayHash, true, tip->nHeight, importedHeight, error));
    // Regtest has no embedded checkpoints, so without an oracle hash
    // there is no trust anchor and the snapshot must be rejected.
    BOOST_CHECK(!ImportSnapshot(dir, uint256(), false, tip->nHeight, importedHeight, error));
    // A configured cutover height that differs is also rejected.
    BOOST_CHECK(!ImportSnapshot(dir, oracleHash, true, tip->nHeight + 1, importedHeight, error));
    BOOST_CHECK(GetConsensusHash() == replayHash);
}

// (a) Forged snapshot refused: smart-property fields the legacy
// consensus hash does not cover (name, num_tokens) are edited in
// spinfo.dat and both self-consistency hash layers are repaired, so
// the file layer passes and GetConsensusHash() still equals the
// genuine hash. Only the anchored snapshot state hash can refuse:
// deleting the post-load state-hash comparison in ImportSnapshot()
// (or the oracle comparison in VerifySnapshotAnchors()) makes this
// case import the attacker's values and fail.
BOOST_AUTO_TEST_CASE(snapshot_import_rejects_forged_spinfo_fields_outside_legacy_hash)
{
    const uint256 replayHash = PopulateState(*this);
    const uint256 oracleHash = GetSnapshotStateHash();
    const CBlockIndex* tip = GetActiveChain().Tip();
    std::string error;
    BOOST_REQUIRE(ExportSnapshot(dir, tip, error));

    const fs::path spinfoPath = dir / "spinfo.dat";
    std::vector<std::string> lines = ReadLines(spinfoPath);
    bool edited = false;
    for (std::string& line : lines) {
        if (line.empty() || line[0] == '!' || line[0] == '#') continue;
        const size_t sp = line.find(' ');
        BOOST_REQUIRE(sp != std::string::npos);
        const std::vector<unsigned char> bytes = ParseHex(line.substr(sp + 1));
        CMPSPInfo::Entry entry;
        BOOST_REQUIRE(StringToValue(std::string_view(
                reinterpret_cast<const char*>(bytes.data()), bytes.size()), entry));
        entry.name = "EvilTokenXYZ";
        entry.num_tokens = 999999999;
        const std::string serialized = ValueToString(entry);
        line = line.substr(0, sp + 1) + HexStr(Span<const unsigned char>(
                reinterpret_cast<const unsigned char*>(serialized.data()), serialized.size()));
        edited = true;
    }
    BOOST_REQUIRE(edited);
    WriteLines(spinfoPath, lines);
    RehashEmbedded(spinfoPath);
    RehashManifestFileEntry(dir, "spinfo.dat");

    // The tamper is invisible to the file layer and to the legacy
    // consensus hash: file verification passes with the correct oracle.
    SnapshotManifest verified;
    BOOST_REQUIRE_MESSAGE(VerifySnapshotFiles(dir, oracleHash, true, tip->nHeight, verified, error), error);
    BOOST_CHECK(verified.consensus_hash == replayHash);

    int importedHeight = -1;
    BOOST_CHECK(!ImportSnapshot(dir, oracleHash, true, tip->nHeight, importedHeight, error));
    BOOST_CHECK_EQUAL(importedHeight, -1);
    // The partially restored state was discarded in full: neither the
    // forged property nor any snapshot balance is live.
    CMPSPInfo::Entry restored;
    if (pDbSpInfo->getSP(g_property, restored)) {
        BOOST_CHECK(restored.name != "EvilTokenXYZ");
        BOOST_CHECK(restored.num_tokens != 999999999);
    }
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_BOB, g_property, BALANCE), 0);
}

// One framed PegInCredited WAL record (ledger-core wal.rs: length ||
// tag || payload || FNV-1a-32, payload's first byte repeats the tag).
// Replays cleanly against an empty pool, crediting a ledger balance
// no L1 tally backs — exactly the forged pool an attacker wants a
// snapshot import to adopt.
std::vector<unsigned char> ForgedPoolWal()
{
    std::vector<unsigned char> tagPayload;
    tagPayload.push_back(0x01); // tag: PegInCredited
    tagPayload.push_back(0x01); // payload domain byte
    tagPayload.insert(tagPayload.end(), 36, 0xaa); // deposit id
    tagPayload.push_back(0x02); // account: compressed-pubkey-shaped
    tagPayload.insert(tagPayload.end(), 32, 0x11);
    const uint32_t asset = 1;
    for (int i = 3; i >= 0; --i) tagPayload.push_back(static_cast<unsigned char>(asset >> (8 * i)));
    const uint64_t amount = 500000000;
    for (int i = 7; i >= 0; --i) tagPayload.push_back(static_cast<unsigned char>(amount >> (8 * i)));
    tagPayload.push_back(0x00); // no exit pre-commitment
    uint32_t checksum = 0x811c9dc5;
    for (unsigned char b : tagPayload) checksum = (checksum ^ b) * 0x01000193;
    std::vector<unsigned char> record;
    const uint32_t len = static_cast<uint32_t>(tagPayload.size());
    for (int i = 3; i >= 0; --i) record.push_back(static_cast<unsigned char>(len >> (8 * i)));
    record.insert(record.end(), tagPayload.begin(), tagPayload.end());
    for (int i = 3; i >= 0; --i) record.push_back(static_cast<unsigned char>(checksum >> (8 * i)));
    return record;
}

// Forged privatepool payload refused by the Stage 9 pool binding:
// the shielded-pool WAL line is replaced with an attacker WAL that
// replays cleanly (asserted below, so this case cannot silently
// degrade into a decode refusal) and both self-consistency hash
// layers are repaired, so file verification passes with the genuine
// oracle and restore adopts the forged pool. Only the snapshot state
// hash committing to the pool line (Stage 9 in consensushash.cpp)
// can still refuse: deleting Stage 9, dropping "privatepool" from
// the snapshot payload set, or aliasing the pool line to the empty
// pool makes this import succeed and fails this case. The partially
// restored state (balances and pool alike) must be discarded in full.
BOOST_AUTO_TEST_CASE(snapshot_import_rejects_forged_privatepool_payload)
{
    PopulateState(*this);

    const std::string forgedHex = HexStr(ForgedPoolWal());
    // The forged WAL must restore and round-trip verbatim; if the WAL
    // format moves, fail here rather than passing on a decode error.
    BOOST_REQUIRE_MESSAGE(RestorePrivatePoolHex(forgedHex), "forged WAL must replay cleanly");
    std::string roundTrip;
    BOOST_REQUIRE(PrivatePoolSnapshotHex(roundTrip));
    BOOST_REQUIRE_EQUAL(roundTrip, forgedHex);
    ResetPrivatePool();

    const uint256 oracleHash = GetSnapshotStateHash();
    const CBlockIndex* tip = GetActiveChain().Tip();
    std::string error;
    BOOST_REQUIRE(ExportSnapshot(dir, tip, error));

    const std::string poolName = strprintf("privatepool-%s.dat", tip->GetBlockHash().ToString());
    const fs::path poolPath = dir / fs::u8path(poolName);
    std::vector<std::string> lines = ReadLines(poolPath);
    bool edited = false;
    for (std::string& line : lines) {
        if (line.empty() || line[0] == '!' || line[0] == '#') continue;
        // The genuine line is "-" (empty pool in this fixture): any
        // other original would mean the fixture changed under us.
        BOOST_REQUIRE_EQUAL(line, "-");
        line = forgedHex;
        edited = true;
    }
    BOOST_REQUIRE(edited);
    WriteLines(poolPath, lines);
    RehashEmbedded(poolPath);
    RehashManifestFileEntry(dir, poolName);

    SnapshotManifest verified;
    BOOST_REQUIRE_MESSAGE(VerifySnapshotFiles(dir, oracleHash, true, tip->nHeight, verified, error), error);

    int importedHeight = -1;
    BOOST_CHECK(!ImportSnapshot(dir, oracleHash, true, tip->nHeight, importedHeight, error));
    BOOST_CHECK_EQUAL(importedHeight, -1);
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_BOB, g_property, BALANCE), 0);
    std::string poolAfter;
    BOOST_REQUIRE(PrivatePoolSnapshotHex(poolAfter));
    BOOST_CHECK(poolAfter.empty());
}

// Restoring an empty privatepool state file fails closed and
// clears the pool: the pool state is exactly one line ("-" alone
// encodes a genuinely empty pool), so a file with no data line is
// corrupt/truncated. It must be refused (-1, so the caller forces
// a reparse) instead of silently restoring an empty pool, and it
// must not leave a stale pool live either. Removing the
// lines != 1 check in RestoreInMemoryState (or the
// ResetPrivatePool() in its FILETYPE_PRIVATEPOOL case) fails this.
BOOST_AUTO_TEST_CASE(restore_empty_privatepool_file_clears_pool)
{
    BOOST_REQUIRE(RestorePrivatePoolHex(HexStr(ForgedPoolWal())));
    std::string before;
    BOOST_REQUIRE(PrivatePoolSnapshotHex(before));
    BOOST_REQUIRE(!before.empty());

    const fs::path emptyPath = dir / "privatepool-empty.dat";
    fs::create_directories(dir);
    WriteLines(emptyPath, {});
    BOOST_REQUIRE_EQUAL(RestoreInMemoryState(emptyPath.string(), FILETYPE_PRIVATEPOOL, false), -1);

    std::string after;
    BOOST_REQUIRE(PrivatePoolSnapshotHex(after));
    BOOST_CHECK(after.empty());
}

// Missing and multi-line privatepool files are likewise refused:
// the state is exactly one line, so zero-line and two-line files
// can never be a checkpoint write_state_file produced.
BOOST_AUTO_TEST_CASE(restore_missing_and_multiline_privatepool_refused)
{
    BOOST_REQUIRE(RestorePrivatePoolHex(HexStr(ForgedPoolWal())));
    fs::create_directories(dir);

    const fs::path missingPath = dir / "privatepool-missing.dat";
    BOOST_CHECK_EQUAL(RestoreInMemoryState(missingPath.string(), FILETYPE_PRIVATEPOOL, false), -1);
    std::string after;
    BOOST_REQUIRE(PrivatePoolSnapshotHex(after));
    BOOST_CHECK(after.empty());

    const fs::path multiPath = dir / "privatepool-multi.dat";
    WriteLines(multiPath, {"-", "-"});
    BOOST_CHECK_EQUAL(RestoreInMemoryState(multiPath.string(), FILETYPE_PRIVATEPOOL, false), -1);
}

// A failed private-pool write fails the whole checkpoint closed:
// PersistInMemoryState returns -1, the prior checkpoint's files
// are not pruned, and the SP watermark does not advance onto the
// incomplete state set. The pool write is forced to fail by
// pre-creating a directory at the pool payload's path, so only
// that one of the eight dumps cannot be written. Ignoring
// write_state_file's result in PersistInMemoryState (pruning and
// advancing anyway) makes this case fail.
BOOST_AUTO_TEST_CASE(persist_privatepool_write_failure_keeps_prior_checkpoint)
{
    PopulateState(*this);
    const CBlockIndex* prev = GetActiveChain()[99];
    const CBlockIndex* tip = GetActiveChain().Tip();
    BOOST_REQUIRE(prev != nullptr && tip != nullptr && prev != tip);

    BOOST_REQUIRE_EQUAL(PersistInMemoryState(prev), 0);
    uint256 watermark;
    int watermarkBlock = -1;
    BOOST_REQUIRE(pDbSpInfo->getWatermark(watermark, watermarkBlock));
    BOOST_CHECK(watermark == prev->GetBlockHash());
    BOOST_CHECK_EQUAL(watermarkBlock, prev->nHeight);
    const fs::path prevBalances = pathStateFiles /
            fs::u8path(strprintf("balances-%s.dat", prev->GetBlockHash().ToString()));
    BOOST_REQUIRE(fs::exists(prevBalances));

    const fs::path blocker = pathStateFiles /
            fs::u8path(strprintf("privatepool-%s.dat", tip->GetBlockHash().ToString()));
    fs::remove_all(blocker);
    fs::create_directories(blocker);
    BOOST_CHECK_EQUAL(PersistInMemoryState(tip), -1);
    fs::remove_all(blocker);

    // Prior checkpoint survives and the watermark stayed behind.
    BOOST_CHECK(fs::exists(prevBalances));
    BOOST_REQUIRE(pDbSpInfo->getWatermark(watermark, watermarkBlock));
    BOOST_CHECK(watermark == prev->GetBlockHash());
    BOOST_CHECK_EQUAL(watermarkBlock, prev->nHeight);
}

// Forged manifest state_hash label refused at the anchor: the oracle
// pins the genuine state hash, so relabelling state_hash (the move an
// attacker needs after recomputing a tampered state's hash) fails
// before any file is loaded. Deleting the oracle comparison in
// VerifySnapshotAnchors() makes this case pass verification and fail.
BOOST_AUTO_TEST_CASE(snapshot_import_rejects_forged_state_hash_label)
{
    PopulateState(*this);
    const uint256 oracleHash = GetSnapshotStateHash();
    const CBlockIndex* tip = GetActiveChain().Tip();
    std::string error;
    BOOST_REQUIRE(ExportSnapshot(dir, tip, error));

    EditManifestValue(dir, "state_hash",
            "0000000000000000000000000000000000000000000000000000000000000001");

    int importedHeight = -1;
    BOOST_CHECK(!ImportSnapshot(dir, oracleHash, true, tip->nHeight, importedHeight, error));
    BOOST_CHECK_EQUAL(importedHeight, -1);
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 7000);
}

// (b) Correct snapshot with a wrong height label refused: the oracle
// and payloads are genuine and no cutover height is configured
// (expectedHeight=-1, the startup default), so only resolving the
// claimed height against the node's own chain can refuse. The
// genuine height-100 snapshot relabelled as height 95 must not set
// the watermark to 95.
BOOST_AUTO_TEST_CASE(snapshot_import_rejects_forged_cutover_height_label)
{
    const uint256 replayHash = PopulateState(*this);
    const uint256 oracleHash = GetSnapshotStateHash();
    const CBlockIndex* tip = GetActiveChain().Tip();
    BOOST_REQUIRE_EQUAL(tip->nHeight, 100);
    std::string error;
    BOOST_REQUIRE(ExportSnapshot(dir, tip, error));

    EditManifestValue(dir, "cutover_height", "95");

    SnapshotManifest verified;
    BOOST_CHECK(!VerifySnapshotFiles(dir, oracleHash, true, -1, verified, error));
    int importedHeight = -1;
    BOOST_CHECK(!ImportSnapshot(dir, oracleHash, true, -1, importedHeight, error));
    BOOST_CHECK_EQUAL(importedHeight, -1);
    BOOST_CHECK(GetConsensusHash() == replayHash);
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 7000);
}

// (c) Correct snapshot with a wrong block-hash label refused: the
// manifest block_hash is relabelled to the height-90 block while the
// height stays 100 and the oracle is genuine. The chain resolves
// height 100 to a different block, so the snapshot must be refused
// before the watermark can be set to the wrong block hash.
BOOST_AUTO_TEST_CASE(snapshot_import_rejects_forged_block_hash_label)
{
    const uint256 replayHash = PopulateState(*this);
    const uint256 oracleHash = GetSnapshotStateHash();
    const CBlockIndex* tip = GetActiveChain().Tip();
    BOOST_REQUIRE_EQUAL(tip->nHeight, 100);
    std::string error;
    BOOST_REQUIRE(ExportSnapshot(dir, tip, error));

    const uint256 wrongBlock = GetActiveChain()[90]->GetBlockHash();
    BOOST_REQUIRE(wrongBlock != tip->GetBlockHash());
    EditManifestValue(dir, "block_hash", wrongBlock.ToString());

    SnapshotManifest verified;
    BOOST_CHECK(!VerifySnapshotFiles(dir, oracleHash, true, -1, verified, error));
    int importedHeight = -1;
    BOOST_CHECK(!ImportSnapshot(dir, oracleHash, true, -1, importedHeight, error));
    BOOST_CHECK_EQUAL(importedHeight, -1);
    BOOST_CHECK(GetConsensusHash() == replayHash);
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 7000);
}

BOOST_AUTO_TEST_CASE(snapshot_checkpoint_anchor_uses_embedded_checkpoints)
{
    // The mainnet checkpoint list is the embedded trust anchor: a
    // manifest at a checkpoint height must match it exactly, and the
    // working cutover height must be one of those checkpoints so no
    // new checkpoint is needed for the first slice.
    const auto checkpoints = ConsensusParams("main").GetCheckpoints();
    BOOST_REQUIRE(!checkpoints.empty());
    bool foundWorking = false;
    for (const ConsensusCheckpoint& cp : checkpoints) {
        if (cp.blockHeight == SNAPSHOT_CUTOVER_WORKING_HEIGHT) foundWorking = true;
    }
    BOOST_CHECK(foundWorking);

    SnapshotManifest manifest;
    manifest.format_version = SNAPSHOT_FORMAT_VERSION;
    manifest.network = "main";
    for (const ConsensusCheckpoint& cp : checkpoints) {
        if (cp.blockHeight != SNAPSHOT_CUTOVER_WORKING_HEIGHT) continue;
        manifest.cutover_height = cp.blockHeight;
        manifest.block_hash = cp.blockHash;
        manifest.consensus_hash = cp.consensusHash;
    }
    manifest.state_hash = uint256S("00000000000000000000000000000000000000000000000000000000000000ab");
    std::string error;
    // The 562708 working height is below the mainnet cutover floor
    // (CP-04), so on mainnet it is hard-refused even with a matching
    // checkpoint tuple and oracle: snapshots do not yet carry
    // dynamic activations or NFT state.
    BOOST_CHECK(!VerifySnapshotAnchors(manifest, checkpoints, manifest.state_hash, true, "main", -1, error));
    BOOST_CHECK(error.find("627250") != std::string::npos);
    // The checkpoint binding itself is network-independent: with the
    // same checkpoint list on a non-mainnet manifest, a checkpoint
    // carries only the legacy consensus hash, so alone it cannot
    // anchor full state.
    manifest.network = "test";
    BOOST_CHECK(!VerifySnapshotAnchors(manifest, checkpoints, uint256(), false, "test", -1, error));
    // Matching checkpoint tuple plus oracle snapshot state hash anchors it.
    BOOST_CHECK(VerifySnapshotAnchors(manifest, checkpoints, manifest.state_hash, true, "test", -1, error));
    manifest.consensus_hash = uint256S("0000000000000000000000000000000000000000000000000000000000000001");
    BOOST_CHECK(!VerifySnapshotAnchors(manifest, checkpoints, manifest.state_hash, true, "test", -1, error));
}

// Mainnet sub-627250 cutover hard-refusal (CP-04): with a genuine
// oracle and no checkpoint in the way, only the cutover floor can
// refuse height 627249 on mainnet, and height 627250 must pass it.
// Deleting the floor check in VerifySnapshotAnchors() makes the
// 627249 case verify and this test fail. Non-mainnet manifests are
// not subject to the floor.
BOOST_AUTO_TEST_CASE(snapshot_mainnet_sub627250_cutover_refused)
{
    SnapshotManifest manifest;
    manifest.format_version = SNAPSHOT_FORMAT_VERSION;
    manifest.network = "main";
    manifest.block_hash = uint256S("00000000000000000000000000000000000000000000000000000000000000aa");
    manifest.consensus_hash = uint256S("00000000000000000000000000000000000000000000000000000000000000bb");
    manifest.state_hash = uint256S("00000000000000000000000000000000000000000000000000000000000000cc");
    const std::vector<ConsensusCheckpoint> noCheckpoints;
    std::string error;

    manifest.cutover_height = SNAPSHOT_MAINNET_MIN_CUTOVER_HEIGHT - 1;
    BOOST_CHECK(!VerifySnapshotAnchors(manifest, noCheckpoints, manifest.state_hash, true, "main", -1, error));
    BOOST_CHECK(error.find("627250") != std::string::npos);

    manifest.cutover_height = SNAPSHOT_MAINNET_MIN_CUTOVER_HEIGHT;
    BOOST_CHECK(VerifySnapshotAnchors(manifest, noCheckpoints, manifest.state_hash, true, "main", -1, error));

    manifest.network = "regtest";
    manifest.cutover_height = 100;
    BOOST_CHECK(VerifySnapshotAnchors(manifest, noCheckpoints, manifest.state_hash, true, "regtest", -1, error));
}

// Truncated snapshot refused: a payload file cut short after export
// (partial download / truncated copy) no longer matches the
// manifest SHA-256, so import must refuse before loading anything
// and leave live state untouched.
BOOST_AUTO_TEST_CASE(snapshot_import_rejects_truncated_snapshot)
{
    const uint256 replayHash = PopulateState(*this);
    const uint256 oracleHash = GetSnapshotStateHash();
    const CBlockIndex* tip = GetActiveChain().Tip();
    std::string error;
    BOOST_REQUIRE(ExportSnapshot(dir, tip, error));

    const fs::path spinfoPath = dir / "spinfo.dat";
    const auto fullSize = fs::file_size(spinfoPath);
    BOOST_REQUIRE_GT(fullSize, 0u);
    fs::resize_file(spinfoPath, fullSize / 2);

    int importedHeight = -1;
    BOOST_CHECK(!ImportSnapshot(dir, oracleHash, true, tip->nHeight, importedHeight, error));
    BOOST_CHECK_EQUAL(importedHeight, -1);
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 7000);
    BOOST_CHECK(GetConsensusHash() == replayHash);
    // No boot-2 marker may be persisted for a refused import.
    BOOST_CHECK_EQUAL(pDbSpInfo->getSnapshotCutover(), -1);
}

// Wrong-network snapshot refused: a snapshot exported for another
// network (manifest relabelled to mainnet; this node is regtest)
// must be refused at the network binding, before any payload load,
// even with the genuine oracle hash for its state.
BOOST_AUTO_TEST_CASE(snapshot_import_rejects_wrong_network)
{
    const uint256 replayHash = PopulateState(*this);
    const uint256 oracleHash = GetSnapshotStateHash();
    const CBlockIndex* tip = GetActiveChain().Tip();
    std::string error;
    BOOST_REQUIRE(ExportSnapshot(dir, tip, error));

    EditManifestValue(dir, "network", "main");

    SnapshotManifest verified;
    BOOST_CHECK(!VerifySnapshotFiles(dir, oracleHash, true, tip->nHeight, verified, error));
    BOOST_CHECK(error.find("network") != std::string::npos);
    int importedHeight = -1;
    BOOST_CHECK(!ImportSnapshot(dir, oracleHash, true, tip->nHeight, importedHeight, error));
    BOOST_CHECK_EQUAL(importedHeight, -1);
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 7000);
    BOOST_CHECK(GetConsensusHash() == replayHash);
    BOOST_CHECK_EQUAL(pDbSpInfo->getSnapshotCutover(), -1);
}

// Boot-2 restart preserves snapshot state (CP-04): a successful
// import persists the cutover marker in MP_spinfo, and the boot-time
// transaction existence check with that marker skips checkpoints at
// or below the cutover (absent from MP_txlist by design) while still
// verifying checkpoints above it. Without the marker/skip, a normal
// restart after -omnisnapshot finds none of the embedded mainnet
// transaction checkpoints and clear_all_state() wipes the imported
// state. Deleting the skip (or the marker write) makes this fail.
BOOST_AUTO_TEST_CASE(snapshot_boot2_marker_skips_precutover_tx_checkpoints)
{
    PopulateState(*this);
    const uint256 oracleHash = GetSnapshotStateHash();
    const CBlockIndex* tip = GetActiveChain().Tip();
    std::string error;
    BOOST_REQUIRE(ExportSnapshot(dir, tip, error));
    BOOST_CHECK_EQUAL(pDbSpInfo->getSnapshotCutover(), -1);

    mp_tally_map.clear();
    pDbSpInfo->Clear();
    int importedHeight = -1;
    BOOST_REQUIRE_MESSAGE(ImportSnapshot(dir, oracleHash, true, tip->nHeight, importedHeight, error), error);
    BOOST_CHECK_EQUAL(pDbSpInfo->getSnapshotCutover(), tip->nHeight);

    // Simulate the mainnet boot-2 check: a transaction checkpoint at
    // the cutover whose tx is not (and cannot be) in MP_txlist.
    const std::vector<TransactionCheckpoint> atCutover = {
        {tip->nHeight, uint256S("00000000000000000000000000000000000000000000000000000000000000dd")},
    };
    // Pre-fix behaviour (no skip): the missing pre-cutover tx fails
    // the check — this is the self-wipe trigger.
    BOOST_CHECK(!VerifyTransactionExistence(tip->nHeight, -1, atCutover));
    // With the persisted cutover as the skip bound the same check
    // passes, so the restart keeps the imported state.
    BOOST_CHECK(VerifyTransactionExistence(tip->nHeight,
            pDbSpInfo->getSnapshotCutover(), atCutover));
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 7000);

    // The exemption ends at the cutover: a missing checkpoint above
    // it still fails, so post-cutover history stays verified.
    const std::vector<TransactionCheckpoint> aboveCutover = {
        {tip->nHeight + 10, uint256S("00000000000000000000000000000000000000000000000000000000000000ee")},
    };
    BOOST_CHECK(!VerifyTransactionExistence(tip->nHeight + 10,
            pDbSpInfo->getSnapshotCutover(), aboveCutover));

    // A wipe/full reparse drops the marker and with it the exemption.
    pDbSpInfo->Clear();
    BOOST_CHECK_EQUAL(pDbSpInfo->getSnapshotCutover(), -1);
}

BOOST_AUTO_TEST_CASE(snapshot_manifest_strict_integer_and_hash_parsing)
{
    PopulateState(*this);
    const CBlockIndex* tip = GetActiveChain().Tip();
    std::string error;
    BOOST_REQUIRE(ExportSnapshot(dir, tip, error));

    const fs::path manifestPath = dir / "manifest.txt";
    const std::vector<std::string> origLines = ReadLines(manifestPath);
    SnapshotManifest parsed;

    // 1. Trailing garbage in integer fields must fail closed (no silent std::stoi truncation).
    WriteLines(manifestPath, origLines);
    EditManifestValue(dir, "cutover_height", "100garbage");
    BOOST_CHECK(!ReadSnapshotManifest(dir, parsed, error));

    WriteLines(manifestPath, origLines);
    EditManifestValue(dir, "format_version", "1extra");
    BOOST_CHECK(!ReadSnapshotManifest(dir, parsed, error));

    // 2. Overflowing (> UINT32_MAX) or trailing-garbage property id in balances_hash.<id> must fail closed.
    WriteLines(manifestPath, origLines);
    {
        std::ofstream out(manifestPath, std::ios::app);
        out << "balances_hash.4294967296=" << std::string(64, 'a') << "\n";
    }
    BOOST_CHECK(!ReadSnapshotManifest(dir, parsed, error));

    WriteLines(manifestPath, origLines);
    {
        std::ofstream out(manifestPath, std::ios::app);
        out << "balances_hash.3abc=" << std::string(64, 'a') << "\n";
    }
    BOOST_CHECK(!ReadSnapshotManifest(dir, parsed, error));

    // 3. Short, oversized, or non-hex hashes must fail closed (no silent uint256S zero-padding).
    WriteLines(manifestPath, origLines);
    EditManifestValue(dir, "consensus_hash", "deadbeef");
    BOOST_CHECK(!ReadSnapshotManifest(dir, parsed, error));

    WriteLines(manifestPath, origLines);
    EditManifestValue(dir, "state_hash", std::string(64, 'z'));
    BOOST_CHECK(!ReadSnapshotManifest(dir, parsed, error));

    WriteLines(manifestPath, origLines);
    EditManifestValue(dir, "metadex_hash", "not-a-hash");
    BOOST_CHECK(!ReadSnapshotManifest(dir, parsed, error));

    WriteLines(manifestPath, origLines);
    EditManifestValue(dir, "file.spinfo.dat", "short");
    BOOST_CHECK(!ReadSnapshotManifest(dir, parsed, error));

    // Original manifest still parses cleanly.
    WriteLines(manifestPath, origLines);
    BOOST_CHECK(ReadSnapshotManifest(dir, parsed, error));
}

BOOST_AUTO_TEST_CASE(snapshot_spinfo_crlf_accepted_and_malformed_spinfo_preserves_live_state)
{
    const uint256 replayHash = PopulateState(*this);
    const uint256 oracleHash = GetSnapshotStateHash();
    const CBlockIndex* tip = GetActiveChain().Tip();
    std::string error;
    BOOST_REQUIRE(ExportSnapshot(dir, tip, error));

    const fs::path spinfoPath = dir / "spinfo.dat";
    const std::vector<std::string> origSpLines = ReadLines(spinfoPath);

    // 1. CRLF line endings in spinfo.dat must import cleanly when rehashed.
    {
        std::ofstream out(spinfoPath, std::ios::binary | std::ios::trunc);
        for (const std::string& l : origSpLines) out << l << "\r\n";
    }
    RehashManifestFileEntry(dir, "spinfo.dat");
    mp_tally_map.clear();
    pDbSpInfo->Clear();
    int importedHeight = -1;
    BOOST_REQUIRE_MESSAGE(ImportSnapshot(dir, oracleHash, true, tip->nHeight, importedHeight, error), error);
    BOOST_CHECK_EQUAL(importedHeight, tip->nHeight);
    BOOST_CHECK(GetConsensusHash() == replayHash);

    // 2. Malformed spinfo.dat (even with repaired hashes) must fail BEFORE pDbSpInfo->Clear(),
    //    leaving live pDbSpInfo and balances completely untouched.
    const std::vector<std::string> badPayloads = {
        "4294967299 7b7d",       // > UINT32_MAX property ID (would truncate to 3)
        "3abc 7b7d",             // trailing garbage after property ID
        "3 not-valid-hex!",      // non-hex payload
        "3 abc",                 // odd-length hex payload
    };
    for (const std::string& badLine : badPayloads) {
        std::vector<std::string> tampered = origSpLines;
        for (std::string& l : tampered) {
            if (!l.empty() && l[0] != '!' && l[0] != '#') {
                l = badLine;
                break;
            }
        }
        WriteLines(spinfoPath, tampered);
        RehashEmbedded(spinfoPath);
        RehashManifestFileEntry(dir, "spinfo.dat");

        int badHeight = -1;
        BOOST_CHECK(!ImportSnapshot(dir, oracleHash, true, tip->nHeight, badHeight, error));
        BOOST_CHECK_EQUAL(badHeight, -1);
        // Existing live state and SP database survived intact.
        BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 7000);
        CMPSPInfo::Entry liveSp;
        BOOST_REQUIRE(pDbSpInfo->getSP(g_property, liveSp));
        BOOST_CHECK_EQUAL(liveSp.name, "SnapshotTest");
    }
}

BOOST_AUTO_TEST_CASE(snapshot_export_refuses_symlink_destinations)
{
    PopulateState(*this);
    const CBlockIndex* tip = GetActiveChain().Tip();
    BOOST_REQUIRE(tip != nullptr);
    std::string error;
    // Normal directory succeeds.
    const fs::path normal = dir / "normal_export";
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(normal, tip, error), error);
    BOOST_CHECK(fs::exists(normal / "manifest.txt"));
    // Symlink, trailing slash, "/." and ancestor cases are refused.
    const fs::path realDir = dir / "real_target";
    fs::create_directories(realDir);
    const fs::path linkPath = dir / "link_target";
    std::error_code ec;
    std::filesystem::create_directory_symlink(realDir, linkPath, ec);
    if (!ec) {
        error.clear(); BOOST_CHECK(!ExportSnapshot(linkPath, tip, error)); BOOST_CHECK(error.find("symlink") != std::string::npos);
        error.clear(); BOOST_CHECK(!ExportSnapshot(fs::u8path(linkPath.string() + "/"), tip, error)); BOOST_CHECK(error.find("symlink") != std::string::npos);
        error.clear(); BOOST_CHECK(!ExportSnapshot(fs::u8path(linkPath.string() + "/."), tip, error)); BOOST_CHECK(error.find("symlink") != std::string::npos);
        error.clear(); BOOST_CHECK(!ExportSnapshot(linkPath / "child", tip, error)); BOOST_CHECK(error.find("symlink") != std::string::npos);
        // A pre-planted symlink payload file inside a normal dir is refused.
        const fs::path dest = dir / "planted"; fs::create_directories(dest);
        const fs::path victim = dir / "victim.txt"; { std::ofstream v(victim.string()); v << "victim\n"; }
        std::error_code ec2; std::filesystem::create_symlink(victim, dest / "manifest.txt", ec2);
        if (!ec2) { error.clear(); BOOST_CHECK(!ExportSnapshot(dest, tip, error)); }
    }
}

BOOST_AUTO_TEST_CASE(snapshot_export_refuses_relative_dotdot_symlink_paths)
{
    PopulateState(*this);
    const CBlockIndex* tip = GetActiveChain().Tip();
    BOOST_REQUIRE(tip != nullptr);
    std::string error;
    const fs::path base = dir / "dotdot_case";
    const fs::path parent = base / "parent";
    const fs::path work = parent / "work";
    const fs::path realDir = base / "real_target";
    fs::create_directories(work);
    fs::create_directories(realDir);
    { std::ofstream v((realDir / "sentinel.txt").string()); v << "victim\n"; }
    const fs::path linkPath = parent / "link";
    std::error_code ec;
    std::filesystem::create_directory_symlink(realDir, linkPath, ec);
    if (!ec) {
        CwdGuard guard(work);
        BOOST_REQUIRE(guard.changed);
        const std::vector<fs::path> attacks = {
            fs::u8path("../link"),
            fs::u8path("../link/"),
            fs::u8path("../link/."),
            fs::u8path("../link/child"),
            // Pops above its own relative prefix: resolves to parent/link.
            fs::u8path("sub/../../link"),
            fs::u8path("sub/../../link/child"),
        };
        for (const fs::path& attack : attacks) {
            BOOST_CHECK(HasSymlinkedPathComponent(attack));
            error.clear();
            BOOST_CHECK(!ExportSnapshot(attack, tip, error));
            BOOST_CHECK(error.find("symlink") != std::string::npos);
        }
        // Empty path fails closed.
        error.clear();
        BOOST_CHECK(!ExportSnapshot(fs::path{}, tip, error));
        // Symlink target remains untouched: only the sentinel, unchanged.
        BOOST_REQUIRE(fs::exists(realDir / "sentinel.txt"));
        const std::vector<std::string> sentinel = ReadLines(realDir / "sentinel.txt");
        BOOST_REQUIRE_EQUAL(sentinel.size(), 1u);
        BOOST_CHECK_EQUAL(sentinel[0], "victim");
        BOOST_CHECK(!fs::exists(realDir / "manifest.txt"));
        BOOST_CHECK(!fs::exists(realDir / "child"));
        size_t entries = 0;
        for (const auto& entry : std::filesystem::directory_iterator(realDir)) { (void)entry; ++entries; }
        BOOST_CHECK_EQUAL(entries, 1u);
        // Normal relative export still works from the same CWD.
        error.clear();
        BOOST_REQUIRE_MESSAGE(ExportSnapshot(fs::u8path("normal_rel"), tip, error), error);
        BOOST_CHECK(fs::exists(work / "normal_rel" / "manifest.txt"));
#ifdef __APPLE__
        // System /tmp and /var exception is preserved, and ".." after
        // them resolves under /private (checked as /private/tmp).
        BOOST_CHECK(!HasSymlinkedPathComponent(fs::path("/tmp")));
        BOOST_CHECK(!HasSymlinkedPathComponent(fs::path("/var")));
        BOOST_CHECK(!HasSymlinkedPathComponent(fs::u8path("/tmp/../tmp")));
#endif
    }
}

BOOST_AUTO_TEST_SUITE_END()
