// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/dbspinfo.h>
#include <omnicore/nftdb.h>
#include <omnicore/dbtradelist.h>
#include <omnicore/dbtxlist.h>
#include <omnicore/omnicore.h>
#include <omnicore/rpc.h>
#include <omnicore/rules.h>
#include <omnicore/sp.h>
#include <omnicore/utilsbitcoin.h>
#include <omnicore/validationinterface.h>

#include <fs.h>
#include <node/context.h>
#include <rpc/server.h>
#include <test/util/setup_common.h>
#include <util/system.h>
#include <validationinterface.h>

#ifdef ENABLE_WALLET
#include <interfaces/wallet.h>
#include <wallet/wallet.h>
#endif

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <fstream>
#include <limits>
#include <stdexcept>
#include <string>

using namespace mastercore;

extern fs::path pathStateFiles;

namespace {

class OmniRpcAuditTestingSetup : public TestingSetup
{
public:
    OmniRpcAuditTestingSetup()
        : oldPathStateFiles(pathStateFiles),
          oldNftBlock(ConsensusParams().MSC_NFT_BLOCK)
    {
        if (!omniValidationInterface) {
            omniValidationInterface = std::make_shared<COmniValidationInterface>();
            createdValidationInterface = true;
        }
        if (pDbSpInfo == nullptr) {
            pDbSpInfo = new CMPSPInfo(gArgs.GetDataDirNet() / "MP_spinfo_rpc_audit", true);
            createdSpInfo = true;
        }
        if (pDbTransactionList == nullptr) {
            pDbTransactionList = new CMPTxList(gArgs.GetDataDirNet() / "MP_txlist_rpc_audit", true);
            createdTxList = true;
        }
        if (pDbTradeList == nullptr) {
            pDbTradeList = new CMPTradeList(gArgs.GetDataDirNet() / "MP_tradelist_rpc_audit", true);
            createdTradeList = true;
        }
        pathStateFiles = gArgs.GetDataDirNet() / "MP_persist_rpc_audit";
        fs::create_directories(pathStateFiles);

#ifdef ENABLE_WALLET
        m_wallet_loader = interfaces::MakeWalletLoader(*m_node.chain, *Assert(m_node.args));
        m_node.wallet_loader = m_wallet_loader.get();
        auto wallet = std::make_shared<wallet::CWallet>(
            m_node.chain.get(), "", m_args, wallet::CreateMockWalletDatabase());
        wallet->LoadWallet();
        wallet::AddWallet(*m_node.wallet_loader->context(), wallet);
        m_wallet = wallet;
#endif
        // Omni applies BlockConnected on the validation-interface thread, and
        // each connected block flushes the NFT block cache with a sanity check.
        // Drain the genesis callback queued by TestingSetup before a test case
        // writes NFT ranges straight into pDbNFT. Otherwise, when the callback
        // runs late, it sanity-checks ranges that no block issued (property
        // total 0 vs highest token id) and aborts the test process.
        SyncWithValidationInterfaceQueue();
    }

    ~OmniRpcAuditTestingSetup()
    {
#ifdef ENABLE_WALLET
        if (m_wallet && m_node.wallet_loader) {
            wallet::RemoveWallet(*m_node.wallet_loader->context(), m_wallet, /*load_on_start=*/std::nullopt);
            m_wallet.reset();
        }
        m_node.wallet_loader = nullptr;
        m_wallet_loader.reset();
#endif
        MutableConsensusParams().MSC_NFT_BLOCK = oldNftBlock;
        pathStateFiles = oldPathStateFiles;
        if (createdTradeList) {
            delete pDbTradeList;
            pDbTradeList = nullptr;
        }
        if (createdTxList) {
            delete pDbTransactionList;
            pDbTransactionList = nullptr;
        }
        if (createdSpInfo) {
            delete pDbSpInfo;
            pDbSpInfo = nullptr;
        }
        if (createdValidationInterface) {
            omniValidationInterface.reset();
        }
    }

    UniValue ExecRPC(const std::string& method, const UniValue& params)
    {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = params;
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        try {
            return tableRPC.execute(request);
        } catch (const UniValue& objError) {
            throw std::runtime_error(find_value(objError, "message").get_str());
        }
    }

    std::string ExpectRPCError(const std::string& method, const UniValue& params)
    {
        try {
            ExecRPC(method, params);
        } catch (const std::runtime_error& e) {
            return e.what();
        }
        BOOST_FAIL("Expected RPC error for " + method);
        return "";
    }

private:
    const fs::path oldPathStateFiles;
    const int oldNftBlock;
    bool createdValidationInterface{false};
    bool createdSpInfo{false};
    bool createdTxList{false};
    bool createdTradeList{false};
#ifdef ENABLE_WALLET
    std::unique_ptr<interfaces::WalletLoader> m_wallet_loader;
    std::shared_ptr<wallet::CWallet> m_wallet;
#endif
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(omnicore_rpc_audit_tests, OmniRpcAuditTestingSetup)

BOOST_AUTO_TEST_CASE(omni_hash_rpcs_fail_cleanly_on_null_tip)
{
    // Swap in a fresh empty COmniValidationInterface whose Tip() is nullptr,
    // then verify the hash RPCs throw a clean JSON-RPC error instead of
    // dereferencing nullptr.
    auto savedInterface = omniValidationInterface;
    omniValidationInterface = std::make_shared<COmniValidationInterface>();
    struct RestoreGuard {
        std::shared_ptr<COmniValidationInterface> saved;
        ~RestoreGuard() { omniValidationInterface = std::move(saved); }
    } restore{std::move(savedInterface)};

    BOOST_REQUIRE(GetActiveChain().Tip() == nullptr);

    UniValue empty(UniValue::VARR);
    BOOST_CHECK(ExpectRPCError("omni_getcurrentconsensushash", empty).find("No active chain tip") != std::string::npos);
    BOOST_CHECK(ExpectRPCError("omni_getmetadexhash", empty).find("No active chain tip") != std::string::npos);

    UniValue balParams(UniValue::VARR);
    balParams.push_back(1);
    BOOST_CHECK(ExpectRPCError("omni_getbalanceshash", balParams).find("No active chain tip") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(omni_exportsnapshot_and_verifysnapshot_path_guards)
{
    // Empty path rejected
    {
        UniValue p(UniValue::VARR);
        p.push_back("");
        BOOST_CHECK(ExpectRPCError("omni_exportsnapshot", p).find("non-empty path") != std::string::npos);
        BOOST_CHECK(ExpectRPCError("omni_verifysnapshot", p).find("non-empty path") != std::string::npos);
    }

    // Embedded NUL byte rejected
    {
        UniValue p(UniValue::VARR);
        p.push_back(std::string("/tmp/snap") + '\0' + "bad");
        BOOST_CHECK(ExpectRPCError("omni_exportsnapshot", p).find("NUL") != std::string::npos);
        BOOST_CHECK(ExpectRPCError("omni_verifysnapshot", p).find("NUL") != std::string::npos);
    }

    // Existing regular file rejected
    {
        const fs::path regFile = gArgs.GetDataDirNet() / "snap_regular_file";
        std::ofstream out(regFile.string());
        out << "not a dir\n";
        out.close();
        UniValue p(UniValue::VARR);
        p.push_back(regFile.string());
        BOOST_CHECK(ExpectRPCError("omni_exportsnapshot", p).find("not a directory") != std::string::npos);
    }

    // Live MP_persist directory rejected to prevent self-copy corruption
    {
        UniValue p(UniValue::VARR);
        p.push_back(pathStateFiles.string());
        BOOST_CHECK(ExpectRPCError("omni_exportsnapshot", p).find("MP_persist") != std::string::npos);
    }

    // Existing symlink rejected (skip if platform denies symlink creation)
    {
        const fs::path realDir = gArgs.GetDataDirNet() / "snap_real_dir";
        const fs::path linkPath = gArgs.GetDataDirNet() / "snap_link_dir";
        fs::create_directories(realDir);
        std::error_code ec;
        std::filesystem::create_directory_symlink(realDir, linkPath, ec);
        if (!ec) {
            UniValue p(UniValue::VARR);
            p.push_back(linkPath.string());
            BOOST_CHECK(ExpectRPCError("omni_exportsnapshot", p).find("symlink") != std::string::npos);
        }
    }

    // Explicit null oracle hash in omni_verifysnapshot treated as omitted (not hex parse error)
    {
        const fs::path missingDir = gArgs.GetDataDirNet() / "snap_missing_dir";
        UniValue p(UniValue::VARR);
        p.push_back(missingDir.string());
        p.push_back(NullUniValue);
        const std::string err = ExpectRPCError("omni_verifysnapshot", p);
        BOOST_CHECK(err.find("Snapshot verification failed") != std::string::npos);
    }
}

BOOST_AUTO_TEST_CASE(omni_trade_history_count_bounds_and_zero)
{
    // Negative count must be rejected rather than wrapping to UINT64_MAX.
    {
        UniValue p(UniValue::VARR);
        p.push_back("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
        p.push_back(-1);
        BOOST_CHECK(ExpectRPCError("omni_gettradehistoryforaddress", p).find("Negative count") != std::string::npos);
    }
    {
        UniValue p(UniValue::VARR);
        p.push_back(1);
        p.push_back(2);
        p.push_back(-1);
        BOOST_CHECK(ExpectRPCError("omni_gettradehistoryforpair", p).find("Negative count") != std::string::npos);
    }
    // Zero count must return an empty array immediately.
    {
        UniValue p(UniValue::VARR);
        p.push_back("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
        p.push_back(0);
        UniValue res = ExecRPC("omni_gettradehistoryforaddress", p);
        BOOST_CHECK(res.isArray());
        BOOST_CHECK_EQUAL(res.size(), 0U);
    }
    // Note: properties 1 and 2 are in different ecosystems, so pair test uses count=0 check only if same ecosystem.
}

BOOST_AUTO_TEST_CASE(omni_listblockstransactions_help_and_range_validation)
{
    // COHESION-AUDIT R-4: help text must name omni_listblockstransactions (plural).
    {
        JSONRPCRequest helpReq;
        helpReq.context = &m_node;
        const std::string helpStr = tableRPC.help("omni_listblockstransactions", helpReq);
        BOOST_CHECK(helpStr.rfind("omni_listblockstransactions ", 0) == 0);
    }

    // Negative block bounds rejected
    {
        UniValue p(UniValue::VARR);
        p.push_back(-1);
        p.push_back(10);
        BOOST_CHECK(ExpectRPCError("omni_listblockstransactions", p).find("negative") != std::string::npos);
    }
    {
        UniValue p(UniValue::VARR);
        p.push_back(0);
        p.push_back(-5);
        BOOST_CHECK(ExpectRPCError("omni_listblockstransactions", p).find("negative") != std::string::npos);
    }

    // Inverted range returns empty array cleanly
    {
        UniValue p(UniValue::VARR);
        p.push_back(100);
        p.push_back(50);
        UniValue res = ExecRPC("omni_listblockstransactions", p);
        BOOST_CHECK(res.isArray());
        BOOST_CHECK_EQUAL(res.size(), 0U);
    }
}

#ifdef ENABLE_WALLET
BOOST_AUTO_TEST_CASE(omni_sendtomany_rejects_empty_and_total_overflow)
{
    // Empty mapping rejected
    {
        UniValue p(UniValue::VARR);
        p.push_back("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
        p.push_back(1);
        p.push_back(UniValue(UniValue::VARR));
        BOOST_CHECK(ExpectRPCError("omni_sendtomany", p).find("must not be empty") != std::string::npos);
    }

    // Two outputs summing > INT64_MAX (10e18 > 9.22e18): previously wrapped negative
    // when passed to RequireBalance(int64_t), bypassing balance validation.
    {
        UniValue entry1(UniValue::VOBJ);
        entry1.pushKV("address", "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
        entry1.pushKV("amount", "50000000000.00000000");
        UniValue entry2(UniValue::VOBJ);
        entry2.pushKV("address", "1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh");
        entry2.pushKV("amount", "50000000000.00000000");
        UniValue mapping(UniValue::VARR);
        mapping.push_back(entry1);
        mapping.push_back(entry2);

        UniValue p(UniValue::VARR);
        p.push_back("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
        p.push_back(1);
        p.push_back(mapping);
        BOOST_CHECK(ExpectRPCError("omni_sendtomany", p).find("exceeds maximum limit") != std::string::npos);
    }

    // Three outputs wrapping uint64_t modulo 2^64 (3 * 6.5e18 = 19.5e18 > UINT64_MAX).
    {
        UniValue mapping(UniValue::VARR);
        for (int i = 0; i < 3; ++i) {
            UniValue entry(UniValue::VOBJ);
            entry.pushKV("address", "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
            entry.pushKV("amount", "65000000000.00000000");
            mapping.push_back(entry);
        }
        UniValue p(UniValue::VARR);
        p.push_back("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
        p.push_back(1);
        p.push_back(mapping);
        BOOST_CHECK(ExpectRPCError("omni_sendtomany", p).find("exceeds maximum limit") != std::string::npos);
    }
}

BOOST_AUTO_TEST_CASE(omni_sendnonfungible_range_checked_before_arithmetic)
{
    MutableConsensusParams().MSC_NFT_BLOCK = 0;

    // tokenStart = -1, tokenEnd = INT64_MAX previously caused signed overflow UB
    // in (tokenEnd - tokenStart) + 1 before RequireSaneNonFungibleRange ran.
    {
        UniValue p(UniValue::VARR);
        p.push_back("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
        p.push_back("1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh");
        p.push_back(1);
        p.push_back(-1);
        p.push_back(std::numeric_limits<int64_t>::max());
        BOOST_CHECK(ExpectRPCError("omni_sendnonfungible", p).find("zero or negative") != std::string::npos);
    }

    // Inverted range must fail range check before balance/ownership checks.
    {
        UniValue p(UniValue::VARR);
        p.push_back("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
        p.push_back("1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh");
        p.push_back(1);
        p.push_back(10);
        p.push_back(5);
        BOOST_CHECK(ExpectRPCError("omni_sendnonfungible", p).find("higher than non-fungible range end") != std::string::npos);
    }
}

BOOST_AUTO_TEST_CASE(omni_activation_rpcs_reject_out_of_range_integers)
{
    {
        UniValue p(UniValue::VARR);
        p.push_back("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
        p.push_back(-1);
        p.push_back(100);
        p.push_back(1000);
        BOOST_CHECK(ExpectRPCError("omni_sendactivation", p).find("Feature identifier is out of range") != std::string::npos);
    }
    {
        UniValue p(UniValue::VARR);
        p.push_back("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
        p.push_back(70000);
        p.push_back(100);
        p.push_back(1000);
        BOOST_CHECK(ExpectRPCError("omni_sendactivation", p).find("Feature identifier is out of range") != std::string::npos);
    }
    {
        UniValue p(UniValue::VARR);
        p.push_back("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
        p.push_back(1);
        p.push_back(-5);
        p.push_back(1000);
        BOOST_CHECK(ExpectRPCError("omni_sendactivation", p).find("Activation block is out of range") != std::string::npos);
    }
    {
        UniValue p(UniValue::VARR);
        p.push_back("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
        p.push_back(1);
        p.push_back(100);
        p.push_back(-1);
        BOOST_CHECK(ExpectRPCError("omni_sendactivation", p).find("Minimum client version is out of range") != std::string::npos);
    }
    {
        UniValue p(UniValue::VARR);
        p.push_back("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
        p.push_back(-1);
        BOOST_CHECK(ExpectRPCError("omni_senddeactivation", p).find("Feature identifier is out of range") != std::string::npos);
    }
    {
        UniValue p(UniValue::VARR);
        p.push_back("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
        p.push_back(65536);
        BOOST_CHECK(ExpectRPCError("omni_senddeactivation", p).find("Feature identifier is out of range") != std::string::npos);
    }
}
#endif // ENABLE_WALLET

BOOST_AUTO_TEST_CASE(omni_getnonfungibletokendata_max_and_split_ranges)
{
    MutableConsensusParams().MSC_NFT_BLOCK = 0;
    const bool createdNft = (pDbNFT == nullptr);
    if (createdNft) pDbNFT = new CMPNonFungibleTokensDB(gArgs.GetDataDirNet() / "OMNI_nftdb_rpc_audit2", true);
    struct NftGuard { bool created; ~NftGuard() { if (created) { delete pDbNFT; pDbNFT = nullptr; } } } guard{createdNft};
    const std::string alice = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
    const std::string bob = "1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh";
    auto makeProp = [&]() {
        CMPSPInfo::Entry sp; sp.issuer = alice; sp.unique = true; sp.fixed = true; sp.name = "NFTAudit";
        sp.txid = uint256S("00000000000000000000000000000000000000000000000000000000000000ab");
        return pDbSpInfo->putSP(OMNI_PROPERTY_MSC, sp, 10);
    };
    // INT64_MAX single token terminates and returns that token.
    {
        const uint32_t prop = makeProp();
        pDbNFT->CreateNonFungibleTokens(prop, std::numeric_limits<int64_t>::max(), alice, "");
        UniValue p(UniValue::VARR); p.push_back(static_cast<uint64_t>(prop)); p.push_back(std::numeric_limits<int64_t>::max());
        UniValue res = ExecRPC("omni_getnonfungibletokendata", p);
        BOOST_REQUIRE_EQUAL(res.size(), 1U);
        BOOST_CHECK_EQUAL(find_value(res[0], "index").getInt<int64_t>(), std::numeric_limits<int64_t>::max());
        BOOST_CHECK_EQUAL(find_value(res[0], "owner").get_str(), alice);
    }
    // Split ranges: token 300 belongs to Bob, not Alice's last LevelDB-ordered range.
    {
        const uint32_t prop = makeProp();
        pDbNFT->CreateNonFungibleTokens(prop, 255, alice, "");
        pDbNFT->CreateNonFungibleTokens(prop, 3745, bob, "");
        UniValue p(UniValue::VARR); p.push_back(static_cast<uint64_t>(prop)); p.push_back(300);
        UniValue res = ExecRPC("omni_getnonfungibletokendata", p);
        BOOST_REQUIRE_EQUAL(res.size(), 1U);
        BOOST_CHECK_EQUAL(find_value(res[0], "owner").get_str(), bob);
    }
    // Split large range: omitted bounds must hit the 10000-token limit.
    {
        const uint32_t prop = makeProp();
        pDbNFT->CreateNonFungibleTokens(prop, 255, alice, "");
        pDbNFT->CreateNonFungibleTokens(prop, 19745, bob, "");
        UniValue p(UniValue::VARR); p.push_back(static_cast<uint64_t>(prop));
        BOOST_CHECK(ExpectRPCError("omni_getnonfungibletokendata", p).find("exceeds maximum") != std::string::npos);
    }
    // Trailing-slash and ancestor symlink snapshot destinations are refused.
    {
        const fs::path realDir = gArgs.GetDataDirNet() / "snap_real2";
        const fs::path linkPath = gArgs.GetDataDirNet() / "snap_link2";
        fs::create_directories(realDir);
        std::error_code ec; std::filesystem::create_directory_symlink(realDir, linkPath, ec);
        if (!ec) {
            UniValue p(UniValue::VARR); p.push_back(linkPath.string() + "/");
            BOOST_CHECK(ExpectRPCError("omni_exportsnapshot", p).find("symlink") != std::string::npos);
            UniValue q(UniValue::VARR); q.push_back((linkPath / "child").string());
            BOOST_CHECK(ExpectRPCError("omni_exportsnapshot", q).find("symlink") != std::string::npos);
            UniValue r(UniValue::VARR); r.push_back(linkPath.string() + "/.");
            BOOST_CHECK(ExpectRPCError("omni_exportsnapshot", r).find("symlink") != std::string::npos);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
