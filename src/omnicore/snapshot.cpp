/**
 * @file snapshot.cpp
 *
 * Verified state snapshot export/import (Fast sync Phase 2, issue #425;
 * design: doc/mastercoin/design/FAST-SYNC-STATE-SNAPSHOT.md).
 *
 * A snapshot is a directory containing manifest.txt, the eight
 * MP_persist payload files for the cutover block (written by the
 * existing PersistInMemoryState() writers, each carrying its embedded
 * "!<hash>" line), and spinfo.dat, a versioned export of the full
 * CMPSPInfo entries. History databases are excluded with the explicit
 * verdicts in doc/mastercoin/design/FAST-SYNC-PHASE2-NOTES.md.
 */

#include <omnicore/snapshot.h>

#include <omnicore/consensushash.h>
#include <omnicore/dbbase.h>
#include <omnicore/dbspinfo.h>
#include <omnicore/dex.h>
#include <omnicore/log.h>
#include <omnicore/mdex.h>
#include <omnicore/omnicore.h>
#include <omnicore/peg.h>
#include <omnicore/persistence.h>
#include <omnicore/privatetransfer.h>
#include <omnicore/sp.h>
#include <omnicore/tally.h>
#include <omnicore/utilsbitcoin.h>
#include <omnicore/version.h>

#include <chain.h>
#include <chainparams.h>
#include <hash.h>
#include <tinyformat.h>
#include <util/strencodings.h>
#include <util/system.h>

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace mastercore;

extern fs::path pathStateFiles;

namespace mastercore
{

const int SNAPSHOT_FORMAT_VERSION = 1;
const int SNAPSHOT_CUTOVER_WORKING_HEIGHT = 562708;
const int SNAPSHOT_MAINNET_MIN_CUTOVER_HEIGHT = 627250;

// Must match statePrefix[] in persistence.cpp (enum FILETYPES order).
// Deliberately unsized: with an explicit [NUM_FILETYPES] bound a
// missing initializer is zero-filled to nullptr and the assert below
// passes vacuously (that is how FILETYPE_PRIVATEPOOL, issue #751,
// shipped without a prefix and broke ExportSnapshot on the null
// entry). Unsized, std::size counts the initializers actually given.
static const char* const SNAPSHOT_FILE_PREFIX[] = {
    "balances", "offers", "accepts", "globals", "crowdsales", "mdexorders", "pegstate", "privatepool",
};
// Guard the prefix table against FILETYPES growth: the loops below
// index SNAPSHOT_FILE_PREFIX[i] for every i < NUM_FILETYPES, so a new
// persist file type without a matching prefix would read past the
// table instead of failing this build.
static_assert(std::size(SNAPSHOT_FILE_PREFIX) == static_cast<std::size_t>(NUM_FILETYPES),
        "SNAPSHOT_FILE_PREFIX must name every MP_persist file type");
static const char* const SNAPSHOT_SPINFO_FILE = "spinfo.dat";
static const char* const SNAPSHOT_MANIFEST_FILE = "manifest.txt";

static std::string PersistFileName(const char* prefix, const uint256& blockHash)
{
    return strprintf("%s-%s.dat", prefix, blockHash.ToString());
}

bool HasSymlinkedPathComponent(const fs::path& path)
{
    // Fail closed on empty paths: std::filesystem::absolute("") would
    // silently turn it into the current working directory.
    if (path.empty()) return true;
    // Anchor relative paths to the current working directory before
    // walking, so leading ".." components are resolved against the
    // real parent directory (and symlinks in the CWD itself are
    // inspected) instead of being dropped or checked relative to an
    // unanchored empty prefix. Fail closed if anchoring fails.
    std::error_code absEc;
    const fs::path anchored{std::filesystem::absolute(path, absEc)};
    if (absEc || anchored.empty()) return true;
    // fs::path iteration ignores trailing separators, so "link/" and
    // "link/." still yield the symlink component itself. Walk the
    // components in order, resolving "." (skip) and ".." (pop) lexically:
    // popping is exact once every preceding component passed the symlink
    // check, because a non-symlink prefix resolves identically lexically
    // and on disk, whereas a symlinked prefix already returns true.
    fs::path current;
    bool haveCurrent = false;
    for (const fs::path& part : anchored) {
        const std::string name = part.filename().u8string();
        if (part == anchored.root_name() || part == anchored.root_directory() || part == anchored.root_path()) {
            current = anchored.root_path();
            haveCurrent = true;
        } else if (name == ".") {
            continue;
        } else if (name == "..") {
            if (haveCurrent) current = current.parent_path();
            continue;
        } else {
            current = haveCurrent ? (current / part) : part;
            haveCurrent = true;
        }
        std::error_code ec;
        const auto status = std::filesystem::symlink_status(current, ec);
        if (!ec && std::filesystem::exists(status) && std::filesystem::is_symlink(status)) {
#ifdef __APPLE__
            // Deliberate macOS exception: /tmp and /var are stock system
            // symlinks to /private/*. Refusing them would break normal
            // exports under the system temp dir; user-created symlinks
            // below them are still refused component by component.
            // Continue from the real /private location so a following
            // ".." pops to /private (where the OS resolves it), not /.
            const std::string curStr = current.u8string();
            if (curStr == "/tmp") { current = fs::path("/private/tmp"); continue; }
            if (curStr == "/var") { current = fs::path("/private/var"); continue; }
#endif
            return true;
        }
    }
    return false;
}

// Anchored absolute form of dir for export: the exact path that
// HasSymlinkedPathComponent checked, so the write cannot resolve
// differently from the check. Returns empty path on error.
static fs::path AnchoredSnapshotPath(const fs::path& dir)
{
    if (dir.empty()) return fs::path{};
    std::error_code ec;
    const fs::path anchored{std::filesystem::absolute(dir, ec)};
    if (ec) return fs::path{};
    // Callers run the symlink walk on this returned path, so a
    // component removed by normalising ".." is never traversed by
    // the write either, and any remaining component is checked.
    return fs::path{anchored.lexically_normal()};
}

static bool IsSymlinkPath(const fs::path& path)
{
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    return !ec && std::filesystem::exists(status) && std::filesystem::is_symlink(status);
}

static bool Sha256File(const fs::path& path, std::string& hexOut)
{
    std::ifstream file(path, std::ios::binary);
    if (!file) return false;
    CSHA256 hasher;
    char buf[8192];
    while (file.good()) {
        file.read(buf, sizeof(buf));
        const std::streamsize n = file.gcount();
        if (n > 0) hasher.Write(reinterpret_cast<const unsigned char*>(buf), n);
    }
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    hasher.Finalize(digest);
    hexOut = HexStr(Span<const unsigned char>(digest, CSHA256::OUTPUT_SIZE));
    return true;
}

// Recomputes the embedded "!<hash>" of an MP_persist-format file the
// same way RestoreInMemoryState(..., verifyHash=true) does, without
// loading anything.
static bool VerifyEmbeddedFileHash(const fs::path& path)
{
    std::ifstream file(path);
    if (!file) return false;
    CHash256 hasher;
    std::string fileHash;
    while (file.good()) {
        std::string line;
        std::getline(file, line);
        if (line.empty() || line[0] == '#') continue;
        line.erase(std::remove(line.begin(), line.end(), '\r'), line.end());
        if (!line.empty() && line[0] == '!') {
            fileHash = line.substr(1);
            continue;
        }
        hasher.Write(reinterpret_cast<const unsigned char*>(line.c_str()), line.length());
    }
    if (fileHash.empty()) return false;
    uint256 hash;
    hasher.Finalize(hash);
    return hash.ToString() == fileHash;
}

static void ClearRestoredState()
{
    mp_tally_map.clear();
    my_offers.clear();
    my_accepts.clear();
    my_crowds.clear();
    metadex.clear();
    ClearPegRuntimeState();
    ResetPrivatePool();
    if (pDbSpInfo) pDbSpInfo->Clear();
}

static bool ParseStrictInt32(std::string_view value, int& out)
{
    const auto parsed = ToIntegral<int32_t>(value);
    if (!parsed) return false;
    out = static_cast<int>(*parsed);
    return true;
}

static bool ParseStrictUInt32(std::string_view value, uint32_t& out)
{
    const auto parsed = ToIntegral<uint32_t>(value);
    if (!parsed) return false;
    out = *parsed;
    return true;
}

static bool ParseStrictUint256(std::string_view value, uint256& out)
{
    if (value.size() != 64 || !IsHex(value)) {
        return false;
    }
    out = uint256S(std::string(value));
    return true;
}

static bool ParseSpInfoFile(const fs::path& path,
        std::vector<std::pair<uint32_t, CMPSPInfo::Entry>>& entries,
        std::string& error)
{
    entries.clear();
    std::ifstream file(path);
    if (!file) {
        error = "cannot open snapshot spinfo.dat";
        return false;
    }
    std::string line;
    while (std::getline(file, line)) {
        line.erase(std::remove(line.begin(), line.end(), '\r'), line.end());
        if (line.empty() || line[0] == '!' || line[0] == '#') continue;
        const size_t sp = line.find(' ');
        if (sp == std::string::npos || sp == 0 || sp + 1 >= line.size()) {
            error = "malformed spinfo.dat line";
            return false;
        }
        uint32_t propertyId = 0;
        if (!ParseStrictUInt32(std::string_view(line).substr(0, sp), propertyId) || propertyId == 0) {
            error = "invalid property id in spinfo.dat";
            return false;
        }
        const std::string_view hexPart = std::string_view(line).substr(sp + 1);
        if (!IsHex(hexPart)) {
            error = "invalid hex payload in spinfo.dat";
            return false;
        }
        const std::vector<unsigned char> bytes = ParseHex(hexPart);
        if (bytes.size() * 2 != hexPart.size()) {
            error = "invalid hex payload length in spinfo.dat";
            return false;
        }
        CMPSPInfo::Entry entry;
        if (!StringToValue(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()), entry)) {
            error = "failed to decode smart property entry in spinfo.dat";
            return false;
        }
        entries.emplace_back(propertyId, std::move(entry));
    }
    if (file.bad()) {
        error = "I/O error while reading spinfo.dat";
        return false;
    }
    return true;
}

bool ReadSnapshotManifest(const fs::path& dir, SnapshotManifest& manifest, std::string& error)
{
    std::ifstream file(dir / SNAPSHOT_MANIFEST_FILE);
    if (!file) {
        error = "snapshot manifest not found";
        return false;
    }
    manifest = SnapshotManifest();
    while (file.good()) {
        std::string line;
        std::getline(file, line);
        line.erase(std::remove(line.begin(), line.end(), '\r'), line.end());
        if (line.empty() || line[0] == '#') continue;
        const size_t eq = line.find('=');
        if (eq == std::string::npos) {
            error = "malformed snapshot manifest line";
            return false;
        }
        const std::string key = line.substr(0, eq);
        const std::string value = line.substr(eq + 1);
        bool fieldOk = true;
        if (key == "format_version") {
            fieldOk = ParseStrictInt32(value, manifest.format_version);
        } else if (key == "network") {
            manifest.network = value;
        } else if (key == "cutover_height") {
            fieldOk = ParseStrictInt32(value, manifest.cutover_height);
        } else if (key == "block_hash") {
            fieldOk = ParseStrictUint256(value, manifest.block_hash);
        } else if (key == "consensus_hash") {
            fieldOk = ParseStrictUint256(value, manifest.consensus_hash);
        } else if (key == "state_hash") {
            fieldOk = ParseStrictUint256(value, manifest.state_hash);
        } else if (key == "metadex_hash") {
            fieldOk = ParseStrictUint256(value, manifest.metadex_hash);
        } else if (key == "build_version") {
            manifest.build_version = value;
        } else if (key == "genesis_block") {
            fieldOk = ParseStrictInt32(value, manifest.genesis_block);
        } else if (key.rfind("file.", 0) == 0) {
            fieldOk = (value.size() == 64 && IsHex(value));
            if (fieldOk) manifest.file_sha256[key.substr(5)] = value;
        } else if (key.rfind("balances_hash.", 0) == 0) {
            uint32_t propId = 0;
            uint256 balHash;
            fieldOk = ParseStrictUInt32(std::string_view(key).substr(14), propId) &&
                    ParseStrictUint256(value, balHash);
            if (fieldOk) manifest.balances_hashes[propId] = balHash;
        }
        if (!fieldOk) {
            error = "malformed snapshot manifest value for " + key;
            return false;
        }
    }
    if (manifest.cutover_height < 0 || manifest.block_hash.IsNull() ||
            manifest.consensus_hash.IsNull() || manifest.state_hash.IsNull()) {
        error = "snapshot manifest is missing cutover height or hashes";
        return false;
    }
    return true;
}

bool VerifySnapshotAnchors(const SnapshotManifest& manifest,
        const std::vector<ConsensusCheckpoint>& checkpoints,
        const uint256& oracleStateHash, bool hasOracle,
        const std::string& expectedNetwork, int expectedHeight,
        std::string& error)
{
    if (manifest.format_version != SNAPSHOT_FORMAT_VERSION) {
        error = strprintf("unsupported snapshot format version %d", manifest.format_version);
        return false;
    }
    if (!expectedNetwork.empty() && manifest.network != expectedNetwork) {
        error = strprintf("snapshot network %s does not match %s", manifest.network, expectedNetwork);
        return false;
    }
    if (expectedHeight >= 0 && manifest.cutover_height != expectedHeight) {
        error = strprintf("snapshot cutover height %d does not match configured %d",
                manifest.cutover_height, expectedHeight);
        return false;
    }
    // Mainnet cutover floor (CP-04): snapshots exclude the history
    // databases that carry dynamic Type-65534 feature activations
    // (MP_txlist) and non-fungible token state (OMNI_nftdb), and the
    // snapshot state hash does not yet commit to either. Until those
    // are included, a mainnet snapshot below block 627250 (the
    // FREEDEX on-chain activation height, the first dynamic
    // activation a snapshot-bootstrapped node cannot reconstruct
    // from the snapshot alone) is refused outright rather than
    // imported with silently incomplete activation/NFT state. This
    // also refuses the 562708 working height on mainnet. The floor
    // keys off the manifest's own network so it cannot be dodged by
    // omitting the expected network; other networks keep their
    // static consensus-parameter defaults and are unaffected.
    if (manifest.network == "main" &&
            manifest.cutover_height < SNAPSHOT_MAINNET_MIN_CUTOVER_HEIGHT) {
        error = strprintf("mainnet snapshot cutover height %d is below the minimum %d: "
                "snapshots do not yet carry dynamic feature activations or NFT state",
                manifest.cutover_height, SNAPSHOT_MAINNET_MIN_CUTOVER_HEIGHT);
        return false;
    }
    bool anchored = false;
    for (const ConsensusCheckpoint& cp : checkpoints) {
        if (cp.blockHeight != manifest.cutover_height) continue;
        // A checkpoint at the cutover height always binds the block
        // hash and the legacy consensus hash, but it does not anchor
        // the snapshot state on its own: the legacy consensus hash
        // commits to a smart property only as "propertyid|issuer", so
        // restored fields such as name and num_tokens could be forged
        // under a matching legacy hash. Anchoring the state requires
        // the oracle state-hash comparison below until an embedded
        // checkpoint carries a snapshot state hash.
        if (manifest.block_hash != cp.blockHash) {
            error = "snapshot block hash does not match embedded checkpoint";
            return false;
        }
        if (manifest.consensus_hash != cp.consensusHash) {
            error = "snapshot consensus hash does not match embedded checkpoint";
            return false;
        }
    }
    if (hasOracle) {
        anchored = true;
        if (manifest.state_hash != oracleStateHash) {
            error = "snapshot state hash does not match replay-oracle state hash";
            return false;
        }
    }
    if (!anchored) {
        error = "no trust anchor for snapshot: no replay-oracle state hash was supplied (embedded checkpoints bind only the legacy consensus hash, which does not commit to the full restored state)";
        return false;
    }
    return true;
}

// Resolves the manifest's claimed (cutover height, block hash) pair
// against chain data this node itself trusts, never against values
// derived from the manifest. The active chain is authoritative when
// it reaches the cutover height: the block at that height must hash
// to block_hash. Beyond the active chain, an embedded checkpoint at
// exactly that height must carry the same block hash. Anything else
// is refused, so a forged height or block-hash label cannot set the
// parse watermark to a block the snapshot state does not belong to.
static bool VerifySnapshotChainBinding(const SnapshotManifest& manifest, std::string& error)
{
    if (omniValidationInterface) {
        const CChainIndex& chain = GetActiveChain();
        if (manifest.cutover_height <= chain.Height()) {
            const CBlockIndex* pindex = chain[manifest.cutover_height];
            if (pindex == nullptr || pindex->GetBlockHash() != manifest.block_hash) {
                error = strprintf("snapshot block hash %s does not match the active chain block at cutover height %d",
                        manifest.block_hash.ToString(), manifest.cutover_height);
                return false;
            }
            return true;
        }
    }
    for (const ConsensusCheckpoint& cp : ConsensusParams().GetCheckpoints()) {
        if (cp.blockHeight != manifest.cutover_height) continue;
        if (manifest.block_hash != cp.blockHash) {
            error = "snapshot block hash does not match embedded checkpoint";
            return false;
        }
        return true;
    }
    error = strprintf("snapshot cutover height %d cannot be verified against trusted chain data: beyond the active chain and no embedded checkpoint at that height",
            manifest.cutover_height);
    return false;
}

bool VerifySnapshotFiles(const fs::path& dir, const uint256& oracleStateHash,
        bool hasOracle, int expectedHeight, SnapshotManifest& manifest, std::string& error)
{
    if (!ReadSnapshotManifest(dir, manifest, error)) return false;
    if (!VerifySnapshotAnchors(manifest, ConsensusParams().GetCheckpoints(),
            oracleStateHash, hasOracle, Params().NetworkIDString(), expectedHeight, error)) {
        return false;
    }
    if (!VerifySnapshotChainBinding(manifest, error)) {
        return false;
    }
    // Every required payload must be listed, present, and intact.
    std::vector<std::string> required;
    for (int i = 0; i < NUM_FILETYPES; ++i) {
        required.push_back(PersistFileName(SNAPSHOT_FILE_PREFIX[i], manifest.block_hash));
    }
    required.push_back(SNAPSHOT_SPINFO_FILE);
    for (const std::string& name : required) {
        const auto it = manifest.file_sha256.find(name);
        if (it == manifest.file_sha256.end()) {
            error = "snapshot manifest does not list " + name;
            return false;
        }
        std::string actual;
        if (!Sha256File(dir / fs::u8path(name), actual) || actual != it->second) {
            error = "snapshot file failed SHA-256 verification: " + name;
            return false;
        }
        if (!VerifyEmbeddedFileHash(dir / fs::u8path(name))) {
            error = "snapshot file failed embedded hash verification: " + name;
            return false;
        }
    }
    return true;
}

bool ExportSnapshot(const fs::path& dir, const CBlockIndex* pBlockIndex, std::string& error)
{
    if (pBlockIndex == nullptr) {
        error = "no block index to export at";
        return false;
    }
    // Write through the anchored path that was checked, so the
    // checked path and the actual write path always agree.
    const fs::path exportDir = AnchoredSnapshotPath(dir);
    if (exportDir.empty()) {
        error = "cannot resolve snapshot directory";
        return false;
    }
    if (HasSymlinkedPathComponent(exportDir)) {
        error = "snapshot directory must not be a symlink or pass through a symlink";
        return false;
    }
    // Reuse the existing MP_persist writers (spec section 4.1). A
    // failed dump (e.g. a private-pool snapshot error) must fail
    // the export closed instead of copying a stale or partial
    // payload set under this block's hash.
    if (PersistInMemoryState(pBlockIndex) < 0) {
        error = "failed to persist state for snapshot export";
        return false;
    }
    const uint256 blockHash = pBlockIndex->GetBlockHash();

    std::error_code ec;
    std::filesystem::create_directories(exportDir, ec);
    if (ec) {
        error = "cannot create snapshot directory";
        return false;
    }

    if (HasSymlinkedPathComponent(exportDir)) {
        error = "snapshot directory must not be a symlink or pass through a symlink";
        return false;
    }
    std::vector<std::string> written;
    for (int i = 0; i < NUM_FILETYPES; ++i) {
        const std::string name = PersistFileName(SNAPSHOT_FILE_PREFIX[i], blockHash);
        if (IsSymlinkPath(exportDir / fs::u8path(name))) {
            error = "snapshot destination file must not be a symlink: " + name;
            return false;
        }
        std::filesystem::copy_file(pathStateFiles / fs::u8path(name), exportDir / fs::u8path(name),
                std::filesystem::copy_options::overwrite_existing, ec);
        if (ec) {
            error = "cannot copy persisted state file " + name;
            return false;
        }
        written.push_back(name);
    }

    // Versioned export of the full smart-property entries (spec
    // section 3: restore the full CMPSPInfo entry, not only issuers).
    {
        if (IsSymlinkPath(exportDir / SNAPSHOT_SPINFO_FILE)) {
            error = "snapshot destination file must not be a symlink: spinfo.dat";
            return false;
        }
        std::ofstream file(exportDir / SNAPSHOT_SPINFO_FILE);
        if (!file) {
            error = "cannot write spinfo export";
            return false;
        }
        CHash256 hasher;
        for (uint8_t ecosystem = 1; ecosystem <= 2; ecosystem++) {
            const uint32_t start = (ecosystem == 1) ? 1 : TEST_ECO_PROPERTY_1;
            for (uint32_t propertyId = start; propertyId < pDbSpInfo->peekNextSPID(ecosystem); propertyId++) {
                if (propertyId == OMNI_PROPERTY_MSC || propertyId == OMNI_PROPERTY_TMSC) continue; // implied entries
                CMPSPInfo::Entry sp;
                if (!pDbSpInfo->getSP(propertyId, sp)) continue;
                const std::string serialized = ValueToString(sp);
                const std::string line = strprintf("%u %s", propertyId,
                        HexStr(Span<const unsigned char>(
                                reinterpret_cast<const unsigned char*>(serialized.data()),
                                serialized.size())));
                hasher.Write(reinterpret_cast<const unsigned char*>(line.c_str()), line.length());
                file << line << std::endl;
            }
        }
        uint256 hash;
        hasher.Finalize(hash);
        file << "!" << hash.ToString() << std::endl;
        written.push_back(SNAPSHOT_SPINFO_FILE);
    }

    SnapshotManifest manifest;
    manifest.format_version = SNAPSHOT_FORMAT_VERSION;
    manifest.network = Params().NetworkIDString();
    manifest.cutover_height = pBlockIndex->nHeight;
    manifest.block_hash = blockHash;
    manifest.consensus_hash = GetConsensusHash();
    manifest.state_hash = GetSnapshotStateHash();
    manifest.metadex_hash = GetMetaDExHash();
    manifest.build_version = OmniCoreVersion();
    manifest.genesis_block = ConsensusParams().GENESIS_BLOCK;
    for (uint8_t ecosystem = 1; ecosystem <= 2; ecosystem++) {
        const uint32_t start = (ecosystem == 1) ? 1 : TEST_ECO_PROPERTY_1;
        for (uint32_t propertyId = start; propertyId < pDbSpInfo->peekNextSPID(ecosystem); propertyId++) {
            manifest.balances_hashes[propertyId] = GetBalancesHash(propertyId);
        }
    }
    for (const std::string& name : written) {
        std::string hex;
        if (!Sha256File(exportDir / fs::u8path(name), hex)) {
            error = "cannot hash snapshot file " + name;
            return false;
        }
        manifest.file_sha256[name] = hex;
    }

    if (IsSymlinkPath(exportDir / SNAPSHOT_MANIFEST_FILE)) {
        error = "snapshot destination file must not be a symlink: manifest.txt";
        return false;
    }
    std::ofstream out(exportDir / SNAPSHOT_MANIFEST_FILE);
    if (!out) {
        error = "cannot write snapshot manifest";
        return false;
    }
    out << "format_version=" << manifest.format_version << "\n";
    out << "network=" << manifest.network << "\n";
    out << "cutover_height=" << manifest.cutover_height << "\n";
    out << "block_hash=" << manifest.block_hash.ToString() << "\n";
    out << "consensus_hash=" << manifest.consensus_hash.ToString() << "\n";
    out << "state_hash=" << manifest.state_hash.ToString() << "\n";
    out << "metadex_hash=" << manifest.metadex_hash.ToString() << "\n";
    out << "build_version=" << manifest.build_version << "\n";
    out << "genesis_block=" << manifest.genesis_block << "\n";
    for (const auto& kv : manifest.balances_hashes) {
        out << "balances_hash." << kv.first << "=" << kv.second.ToString() << "\n";
    }
    for (const auto& kv : manifest.file_sha256) {
        out << "file." << kv.first << "=" << kv.second << "\n";
    }
    return out.good();
}

bool ImportSnapshot(const fs::path& dir, const uint256& oracleStateHash,
        bool hasOracle, int expectedHeight, int& importedHeight, std::string& error)
{
    importedHeight = -1;
    SnapshotManifest manifest;
    // Verify first, serve after (spec section 8): nothing is loaded
    // until the manifest, anchors, and every file hash have passed.
    if (!VerifySnapshotFiles(dir, oracleStateHash, hasOracle, expectedHeight, manifest, error)) {
        return false;
    }
    if (pDbSpInfo == nullptr) {
        error = "smart property database is not open";
        return false;
    }
    // Parse and validate spinfo.dat completely in memory BEFORE clearing
    // pDbSpInfo or mutating any in-memory state, so a malformed spinfo.dat
    // fails closed without destroying existing live state.
    std::vector<std::pair<uint32_t, CMPSPInfo::Entry>> spEntries;
    if (!ParseSpInfoFile(dir / SNAPSHOT_SPINFO_FILE, spEntries, error)) {
        return false;
    }
    pDbSpInfo->Clear();
    for (int i = 0; i < NUM_FILETYPES; ++i) {
        const std::string name = PersistFileName(SNAPSHOT_FILE_PREFIX[i], manifest.block_hash);
        if (RestoreInMemoryState((dir / fs::u8path(name)).string(), i, true) < 0) {
            error = "failed to restore snapshot file " + name;
            ClearRestoredState();
            return false;
        }
    }
    for (const auto& [propertyId, entry] : spEntries) {
        if (!pDbSpInfo->RestoreSP(propertyId, entry, manifest.cutover_height)) {
            error = "failed to restore smart property entries";
            ClearRestoredState();
            return false;
        }
    }
    // Post-load verification over the restored state (spec section 5.1, 5.3).
    if (GetConsensusHash() != manifest.consensus_hash) {
        error = "restored state consensus hash does not match snapshot manifest";
        ClearRestoredState();
        return false;
    }
    // The state hash commits to the complete restored records (full
    // smart-property entries, globals, and the persisted fields the
    // legacy consensus hash only samples); the oracle anchor checked
    // above binds this value, so a forged record that the legacy hash
    // cannot see is refused here and the restored state discarded.
    if (GetSnapshotStateHash() != manifest.state_hash) {
        error = "restored state snapshot hash does not match snapshot manifest";
        ClearRestoredState();
        return false;
    }
    if (GetMetaDExHash() != manifest.metadex_hash) {
        error = "restored state MetaDEx hash does not match snapshot manifest";
        ClearRestoredState();
        return false;
    }
    for (const auto& kv : manifest.balances_hashes) {
        if (GetBalancesHash(kv.first) != kv.second) {
            error = strprintf("restored balances hash for property %u does not match snapshot manifest", kv.first);
            ClearRestoredState();
            return false;
        }
    }
    // Same watermark the persist path writes, plus the snapshot
    // cutover marker: a snapshot-bootstrapped node must remain
    // distinguishable on later restarts, because its MP_txlist has
    // no pre-cutover records and the boot-time transaction existence
    // check would otherwise wipe the imported state (CP-04). The
    // marker is written only here, after every verification above
    // has passed, and Clear() removes it on any wipe/full reparse.
    pDbSpInfo->setWatermark(manifest.block_hash, manifest.cutover_height);
    pDbSpInfo->setSnapshotCutover(manifest.cutover_height);
    importedHeight = manifest.cutover_height;
    return true;
}

} // namespace mastercore
