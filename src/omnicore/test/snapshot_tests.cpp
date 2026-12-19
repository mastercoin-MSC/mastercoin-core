// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/consensushash.h>
#include <omnicore/dbspinfo.h>
#include <omnicore/omnicore.h>
#include <omnicore/rules.h>
#include <omnicore/snapshot.h>
#include <omnicore/sp.h>
#include <omnicore/tally.h>
#include <omnicore/utilsbitcoin.h>

#include <chain.h>
#include <fs.h>
#include <tinyformat.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <fstream>
#include <string>

using namespace mastercore;

namespace {

class SnapshotTestingSetup : public TestChain100Setup
{
public:
    SnapshotTestingSetup()
    {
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
        std::ofstream out(dir / balancesName, std::ios::app);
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
    std::string error;
    BOOST_CHECK(VerifySnapshotAnchors(manifest, checkpoints, uint256(), false, "main", -1, error));
    manifest.consensus_hash = uint256S("0000000000000000000000000000000000000000000000000000000000000001");
    BOOST_CHECK(!VerifySnapshotAnchors(manifest, checkpoints, uint256(), false, "main", -1, error));
}

BOOST_AUTO_TEST_SUITE_END()
