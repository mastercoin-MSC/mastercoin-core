// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/consensushash.h>
#include <omnicore/dbbase.h>
#include <omnicore/dbspinfo.h>
#include <omnicore/omnicore.h>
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
    // A checkpoint carries only legacy consensus hash, so alone it cannot anchor full state.
    BOOST_CHECK(!VerifySnapshotAnchors(manifest, checkpoints, uint256(), false, "main", -1, error));
    // Matching checkpoint tuple plus oracle snapshot state hash anchors it.
    BOOST_CHECK(VerifySnapshotAnchors(manifest, checkpoints, manifest.state_hash, true, "main", -1, error));
    manifest.consensus_hash = uint256S("0000000000000000000000000000000000000000000000000000000000000001");
    BOOST_CHECK(!VerifySnapshotAnchors(manifest, checkpoints, manifest.state_hash, true, "main", -1, error));
}

BOOST_AUTO_TEST_SUITE_END()
