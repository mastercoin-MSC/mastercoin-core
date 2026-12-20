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
        // the extended consensus hash commits to. Drain the queue
        // before clearing state so every consensus hash computed in
        // a test case observes the same, settled block-100 state;
        // without this, a hash taken in PopulateState() and a hash
        // taken moments later (manifest at export, post-import
        // check) can legitimately differ and the tamper cases fail
        // for a timing reason instead of the attack under test.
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
    const CBlockIndex* tip = GetActiveChain().Tip();
    BOOST_REQUIRE(tip != nullptr);

    std::string error;
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(dir, tip, error), error);

    SnapshotManifest manifest;
    BOOST_REQUIRE(ReadSnapshotManifest(dir, manifest, error));
    BOOST_CHECK_EQUAL(manifest.cutover_height, tip->nHeight);
    BOOST_CHECK(manifest.block_hash == tip->GetBlockHash());
    BOOST_CHECK(manifest.consensus_hash == replayHash);
    BOOST_CHECK(manifest.balances_hashes.count(g_property));
    BOOST_CHECK(manifest.balances_hashes.at(g_property) == GetBalancesHash(g_property));

    // Verify-only pass against the replay-oracle hash (the hash the
    // in-memory "full replay" state produced above).
    SnapshotManifest verified;
    BOOST_REQUIRE_MESSAGE(VerifySnapshotFiles(dir, replayHash, true, tip->nHeight, verified, error), error);

    // Wipe the live state, then bootstrap from the snapshot. The
    // restored consensus hash must equal the replay hash: state via
    // snapshot at the cutover equals state via replay at that height.
    mp_tally_map.clear();
    pDbSpInfo->Clear();
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 0);

    int importedHeight = -1;
    BOOST_REQUIRE_MESSAGE(ImportSnapshot(dir, replayHash, true, tip->nHeight, importedHeight, error), error);
    BOOST_CHECK_EQUAL(importedHeight, tip->nHeight);
    BOOST_CHECK(GetConsensusHash() == replayHash);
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
    BOOST_CHECK(!ImportSnapshot(dir, replayHash, true, tip->nHeight, importedHeight, error));
    BOOST_CHECK_EQUAL(importedHeight, -1);
    // Rejection happens before any load: the live state is untouched
    // and no partial snapshot state was trusted.
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 7000);
    BOOST_CHECK(GetConsensusHash() == replayHash);
}

BOOST_AUTO_TEST_CASE(snapshot_import_rejects_wrong_oracle_and_unanchored)
{
    const uint256 replayHash = PopulateState(*this);
    const CBlockIndex* tip = GetActiveChain().Tip();
    std::string error;
    BOOST_REQUIRE(ExportSnapshot(dir, tip, error));

    int importedHeight = -1;
    const uint256 wrongOracle = uint256S("0000000000000000000000000000000000000000000000000000000000000001");
    BOOST_CHECK(!ImportSnapshot(dir, wrongOracle, true, tip->nHeight, importedHeight, error));
    // Regtest has no embedded checkpoints, so without an oracle hash
    // there is no trust anchor and the snapshot must be rejected.
    BOOST_CHECK(!ImportSnapshot(dir, uint256(), false, tip->nHeight, importedHeight, error));
    // A configured cutover height that differs is also rejected.
    BOOST_CHECK(!ImportSnapshot(dir, replayHash, true, tip->nHeight + 1, importedHeight, error));
    BOOST_CHECK(GetConsensusHash() == replayHash);
}

BOOST_AUTO_TEST_CASE(snapshot_checkpoint_anchor_uses_embedded_checkpoints)
{
    // The working cutover height is one of the mainnet checkpoints.
    const auto checkpoints = ConsensusParams("main").GetCheckpoints();
    BOOST_REQUIRE(!checkpoints.empty());
    const ConsensusCheckpoint* working = nullptr;
    for (const ConsensusCheckpoint& cp : checkpoints) {
        if (cp.blockHeight == SNAPSHOT_CUTOVER_WORKING_HEIGHT) working = &cp;
    }
    BOOST_REQUIRE(working != nullptr);

    SnapshotManifest manifest;
    manifest.format_version = SNAPSHOT_FORMAT_VERSION;
    manifest.network = "main";
    manifest.cutover_height = working->blockHeight;
    manifest.block_hash = working->blockHash;
    manifest.consensus_hash = working->consensusHash;
    std::string error;

    // Every checkpoint embedded before the hash extension is
    // legacy-only: it binds the block hash but does not commit to the
    // full restored property records, so it must not anchor a
    // snapshot on its own. (It still anchors together with a
    // replay-oracle hash over the extended definition.)
    BOOST_CHECK(working->extendedConsensusHash.IsNull());
    BOOST_CHECK_MESSAGE(!VerifySnapshotAnchors(manifest, checkpoints, uint256(), false, "main", -1, error),
            "legacy-only checkpoint anchored a snapshot alone; error: " + error);
    manifest.consensus_hash = uint256S("0000000000000000000000000000000000000000000000000000000000000002");
    BOOST_CHECK(VerifySnapshotAnchors(manifest, checkpoints, manifest.consensus_hash, true, "main", -1, error));

    // A checkpoint carrying an extended hash anchors on its own, and
    // binds both the consensus hash and the block hash.
    auto withExtended = checkpoints;
    for (ConsensusCheckpoint& cp : withExtended) {
        if (cp.blockHeight == SNAPSHOT_CUTOVER_WORKING_HEIGHT) cp.extendedConsensusHash = manifest.consensus_hash;
    }
    BOOST_CHECK(VerifySnapshotAnchors(manifest, withExtended, uint256(), false, "main", -1, error));
    manifest.consensus_hash = uint256S("0000000000000000000000000000000000000000000000000000000000000001");
    BOOST_CHECK(!VerifySnapshotAnchors(manifest, withExtended, uint256(), false, "main", -1, error));
    manifest.consensus_hash = uint256S("0000000000000000000000000000000000000000000000000000000000000002");
    manifest.block_hash = uint256S("0000000000000000000000000000000000000000000000000000000000000001");
    BOOST_CHECK(!VerifySnapshotAnchors(manifest, withExtended, uint256(), false, "main", -1, error));
}

BOOST_AUTO_TEST_CASE(snapshot_import_rejects_forged_property_record)
{
    // Forged smart-property state under a fully valid anchor: rewrite
    // the property's name and total supply in spinfo.dat (fields the
    // pre-extension consensus hash never sampled), repair both
    // self-consistency hash layers, and import with the genuine
    // replay-oracle hash at the true height. The anchored hash now
    // commits to the full property record, so the import must be
    // refused after load and the restored state discarded in full.
    const uint256 replayHash = PopulateState(*this);
    const CBlockIndex* tip = GetActiveChain().Tip();
    std::string error;
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(dir, tip, error), error);
    {
        CMPSPInfo::Entry entry;
        BOOST_REQUIRE(pDbSpInfo->getSP(g_property, entry));
        entry.name = "EvilTokenXYZ";
        entry.num_tokens = 999999999;
        const std::string serialized = ValueToString(entry);
        const std::string newLine = strprintf("%u %s", g_property,
                HexStr(Span<const unsigned char>(
                        reinterpret_cast<const unsigned char*>(serialized.data()), serialized.size())));
        const std::string prefix = strprintf("%u ", g_property);
        std::vector<std::string> lines = ReadLines(dir / "spinfo.dat");
        bool edited = false;
        for (std::string& l : lines) {
            if (l.rfind(prefix, 0) == 0) { l = newLine; edited = true; }
        }
        BOOST_REQUIRE(edited);
        WriteLines(dir / "spinfo.dat", lines);
    }
    RehashEmbedded(dir / "spinfo.dat");
    RehashManifestFileEntry(dir, "spinfo.dat");
    // Both file layers are self-consistent again, so file
    // verification passes; only the anchored hash can refuse this.
    SnapshotManifest m;
    BOOST_REQUIRE_MESSAGE(VerifySnapshotFiles(dir, replayHash, true, tip->nHeight, m, error), error);

    mp_tally_map.clear();
    pDbSpInfo->Clear();
    int importedHeight = -1;
    BOOST_CHECK_MESSAGE(!ImportSnapshot(dir, replayHash, true, tip->nHeight, importedHeight, error),
            "forged property record was accepted under a valid anchor");
    BOOST_TEST_MESSAGE("import error: " << error);
    BOOST_CHECK_EQUAL(importedHeight, -1);
    // No partial state survives: balances, the forged property and
    // the watermark are all gone.
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_BOB, g_property, BALANCE), 0);
    CMPSPInfo::Entry restored;
    BOOST_CHECK(!pDbSpInfo->getSP(g_property, restored));
    uint256 wmHash;
    int wmBlock = -2;
    BOOST_CHECK(!pDbSpInfo->getWatermark(wmHash, wmBlock));
}

BOOST_AUTO_TEST_CASE(snapshot_import_rejects_forged_height_label)
{
    // Genuine snapshot at the tip, relabelled in the unsigned
    // manifest with a false cutover height, imported with the
    // correct oracle hash and no configured cutover height. The
    // claimed height must be resolved against the node's own chain,
    // not trusted from the manifest.
    const uint256 replayHash = PopulateState(*this);
    const CBlockIndex* tip = GetActiveChain().Tip();
    std::string error;
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(dir, tip, error), error);

    EditManifestValue(dir, "cutover_height", std::to_string(tip->nHeight - 5));
    mp_tally_map.clear();
    pDbSpInfo->Clear();
    int importedHeight = -1;
    BOOST_CHECK_MESSAGE(!ImportSnapshot(dir, replayHash, true, -1, importedHeight, error),
            "forged cutover_height label was accepted");
    BOOST_TEST_MESSAGE("import error: " << error);
    BOOST_CHECK_EQUAL(importedHeight, -1);
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 0);

    // A claimed height beyond the node's chain, with no checkpoint
    // there, is equally unverifiable and must also be refused.
    EditManifestValue(dir, "cutover_height", std::to_string(tip->nHeight + 5));
    BOOST_CHECK_MESSAGE(!ImportSnapshot(dir, replayHash, true, -1, importedHeight, error),
            "cutover_height beyond the active chain was accepted");
    BOOST_TEST_MESSAGE("import error: " << error);
    BOOST_CHECK_EQUAL(importedHeight, -1);
}

BOOST_AUTO_TEST_CASE(snapshot_import_rejects_forged_blockhash_label)
{
    // Genuine snapshot at the tip, relabelled with the block hash of
    // a lower block: payloads renamed, manifest block_hash and file
    // keys rewritten to match, payload bytes and consensus hash
    // untouched. Import must resolve the claimed hash against the
    // chain block at the cutover height and refuse.
    const uint256 replayHash = PopulateState(*this);
    const CBlockIndex* tip = GetActiveChain().Tip();
    const CBlockIndex* low = GetActiveChain()[90];
    std::string error;
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(dir, tip, error), error);
    const std::string oldHash = tip->GetBlockHash().ToString();
    const std::string newHash = low->GetBlockHash().ToString();
    static const char* prefixes[] = {"balances", "offers", "accepts", "globals",
            "crowdsales", "mdexorders", "pegstate"};
    for (const char* prefix : prefixes) {
        fs::rename(dir / fs::u8path(strprintf("%s-%s.dat", prefix, oldHash)),
                dir / fs::u8path(strprintf("%s-%s.dat", prefix, newHash)));
    }
    {
        std::vector<std::string> lines = ReadLines(dir / "manifest.txt");
        for (std::string& l : lines) {
            if (l.rfind("block_hash=", 0) == 0 || l.rfind("file.", 0) == 0) {
                const size_t pos = l.find(oldHash);
                if (pos != std::string::npos) l.replace(pos, oldHash.size(), newHash);
            }
        }
        WriteLines(dir / "manifest.txt", lines);
    }
    mp_tally_map.clear();
    pDbSpInfo->Clear();
    int importedHeight = -1;
    BOOST_CHECK_MESSAGE(!ImportSnapshot(dir, replayHash, true, -1, importedHeight, error),
            "forged block_hash label was accepted");
    BOOST_TEST_MESSAGE("import error: " << error);
    BOOST_CHECK_EQUAL(importedHeight, -1);
    BOOST_CHECK_EQUAL(GetTokenBalance(ADDR_ALICE, g_property, BALANCE), 0);
    uint256 wmHash;
    int wmBlock = -2;
    BOOST_CHECK(!pDbSpInfo->getWatermark(wmHash, wmBlock));
}

BOOST_AUTO_TEST_SUITE_END()
