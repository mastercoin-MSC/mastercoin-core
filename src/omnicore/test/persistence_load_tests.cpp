// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Regression tests for the state-file load boundary: a corrupt,
// truncated, or version-skewed state file must make
// RestoreInMemoryState return -1 (the clean "state load failed /
// reindex needed" outcome), never throw or crash. Before the fix,
// the per-type parsers' boost::lexical_cast conversions on file
// content threw boost::bad_lexical_cast across the load boundary.

#include <omnicore/persistence.h>

#include <fs.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <fstream>
#include <string>

BOOST_FIXTURE_TEST_SUITE(omnicore_persistence_load_tests, BasicTestingSetup)

namespace {

// Writes `contents` to a fresh temporary file and returns its path.
fs::path WriteStateFile(const std::string& contents)
{
    static int counter = 0;
    fs::path path = fs::temp_directory_path() / ("omnicore_persistence_load-" + std::to_string(++counter) + ".dat");
    std::ofstream file(path.string().c_str());
    file << contents;
    file.close();
    return path;
}

// Loads one state file and returns the RestoreInMemoryState result.
// Fails the test (rather than crashing the suite) if anything throws.
int LoadNoThrow(const fs::path& path, int what)
{
    int res = 0;
    BOOST_CHECK_NO_THROW(res = RestoreInMemoryState(path.string(), what, false));
    return res;
}

} // namespace

BOOST_AUTO_TEST_CASE(balances_garbage_field_fails_cleanly)
{
    // Correct shape, non-numeric balance: lexical_cast throws pre-fix.
    fs::path path = WriteStateFile("3CwZ7FiQ4MqBenRdCkjjc41M5bnoKQGC2b=3:garbage,0,0,0\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(path, FILETYPE_BALANCES));
    fs::remove(path);
}

BOOST_AUTO_TEST_CASE(balances_truncated_line_fails_cleanly)
{
    fs::path path = WriteStateFile("3CwZ7FiQ4MqBenRdCkjjc41M5bnoKQGC2b=3:100,0\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(path, FILETYPE_BALANCES));
    fs::remove(path);
}

BOOST_AUTO_TEST_CASE(balances_version_skewed_line_fails_cleanly)
{
    // Five balance columns is neither the legacy 4-column nor the
    // current 6-column record: a version-skewed file fails cleanly.
    fs::path path = WriteStateFile("3CwZ7FiQ4MqBenRdCkjjc41M5bnoKQGC2b=3:100,0,0,0,0\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(path, FILETYPE_BALANCES));
    fs::remove(path);
}

BOOST_AUTO_TEST_CASE(balances_well_formed_line_still_loads)
{
    // Zero behavior change for well-formed state files.
    fs::path path = WriteStateFile("3CwZ7FiQ4MqBenRdCkjjc41M5bnoKQGC2b=3:100,0,0,0\n");
    BOOST_CHECK_EQUAL(0, LoadNoThrow(path, FILETYPE_BALANCES));
    fs::remove(path);
}

BOOST_AUTO_TEST_CASE(offers_garbage_field_fails_cleanly)
{
    fs::path path = WriteStateFile("13z1JFtDMGTYQvtMq5gs4LmCztK3rmEZga,garbage,76375000,1,6415500,0,10000,6,0000000000000000000000000000000000000000000000000000000000000000\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(path, FILETYPE_OFFERS));
    fs::remove(path);
}

BOOST_AUTO_TEST_CASE(accepts_garbage_field_fails_cleanly)
{
    fs::path path = WriteStateFile("13z1JFtDMGTYQvtMq5gs4LmCztK3rmEZga,garbage,148EFCFXbk2LrUhEHDfs9y3A5dJ4tttKVd,299126,100000,100000,6,100000,11000,0000000000000000000000000000000000000000000000000000000000000000\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(path, FILETYPE_ACCEPTS));
    fs::remove(path);
}

BOOST_AUTO_TEST_CASE(globals_garbage_field_fails_cleanly)
{
    fs::path path = WriteStateFile("garbage,3,4\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(path, FILETYPE_GLOBALS));
    fs::remove(path);
}

BOOST_AUTO_TEST_CASE(crowdsales_garbage_field_fails_cleanly)
{
    fs::path path = WriteStateFile("13z1JFtDMGTYQvtMq5gs4LmCztK3rmEZga,garbage,100,1,123456,0,0,0,0\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(path, FILETYPE_CROWDSALES));
    fs::remove(path);
}

BOOST_AUTO_TEST_CASE(mdexorders_garbage_field_fails_cleanly)
{
    fs::path path = WriteStateFile("13z1JFtDMGTYQvtMq5gs4LmCztK3rmEZga,garbage,100,1,100,1,1,0,0000000000000000000000000000000000000000000000000000000000000000,100\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(path, FILETYPE_MDEXORDERS));
    fs::remove(path);
}

BOOST_AUTO_TEST_CASE(accepts_garbage_block_and_timelimit_fail_cleanly)
{
    // Previously nBlock and blocktimelimit used atoi(), silently decoding garbage to 0.
    fs::path badBlock = WriteStateFile("13z1JFtDMGTYQvtMq5gs4LmCztK3rmEZga,1,148EFCFXbk2LrUhEHDfs9y3A5dJ4tttKVd,garbage,100000,100000,6,100000,11000,0000000000000000000000000000000000000000000000000000000000000000\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(badBlock, FILETYPE_ACCEPTS));
    fs::remove(badBlock);

    fs::path badLimit = WriteStateFile("13z1JFtDMGTYQvtMq5gs4LmCztK3rmEZga,1,148EFCFXbk2LrUhEHDfs9y3A5dJ4tttKVd,299126,100000,100000,garbage,100000,11000,0000000000000000000000000000000000000000000000000000000000000000\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(badLimit, FILETYPE_ACCEPTS));
    fs::remove(badLimit);

    fs::path overLimit = WriteStateFile("13z1JFtDMGTYQvtMq5gs4LmCztK3rmEZga,1,148EFCFXbk2LrUhEHDfs9y3A5dJ4tttKVd,299126,100000,100000,256,100000,11000,0000000000000000000000000000000000000000000000000000000000000000\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(overLimit, FILETYPE_ACCEPTS));
    fs::remove(overLimit);

    // amountOriginal > INT64_MAX previously parsed as uint64_t and wrapped negative.
    fs::path overAmount = WriteStateFile("13z1JFtDMGTYQvtMq5gs4LmCztK3rmEZga,1,148EFCFXbk2LrUhEHDfs9y3A5dJ4tttKVd,299126,100000,9223372036854775808,6,100000,11000,0000000000000000000000000000000000000000000000000000000000000000\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(overAmount, FILETYPE_ACCEPTS));
    fs::remove(overAmount);
}

BOOST_AUTO_TEST_CASE(uint8_narrowing_overflow_fields_fail_cleanly)
{
    // Offers blocktimelimit > 255
    fs::path offerPath = WriteStateFile("13z1JFtDMGTYQvtMq5gs4LmCztK3rmEZga,299076,76375000,1,6415500,0,10000,256,0000000000000000000000000000000000000000000000000000000000000000\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(offerPath, FILETYPE_OFFERS));
    fs::remove(offerPath);

    // Crowdsale early_bird / percentage > 255
    fs::path crowdPath = WriteStateFile("13z1JFtDMGTYQvtMq5gs4LmCztK3rmEZga,3,100,1,123456,256,0,0,0\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(crowdPath, FILETYPE_CROWDSALES));
    fs::remove(crowdPath);

    // MetaDEx subaction > 255
    fs::path mdexPath = WriteStateFile("13z1JFtDMGTYQvtMq5gs4LmCztK3rmEZga,300000,100,1,100,2,256,0,0000000000000000000000000000000000000000000000000000000000000000,100\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(mdexPath, FILETYPE_MDEXORDERS));
    fs::remove(mdexPath);
}

BOOST_AUTO_TEST_CASE(crlf_blank_lines_and_globals_line_count)
{
    // Blank CRLF lines must be skipped cleanly instead of failing parsing.
    fs::path crlfPath = WriteStateFile("\r\n3CwZ7FiQ4MqBenRdCkjjc41M5bnoKQGC2b=3:100,0,0,0\r\n\r\n");
    BOOST_CHECK_EQUAL(0, LoadNoThrow(crlfPath, FILETYPE_BALANCES));
    fs::remove(crlfPath);

    // Empty globals file must fail closed instead of leaving globals uninitialized.
    fs::path emptyGlobals = WriteStateFile("# empty\n");
    BOOST_CHECK_EQUAL(-1, LoadNoThrow(emptyGlobals, FILETYPE_GLOBALS));
    fs::remove(emptyGlobals);
}

BOOST_AUTO_TEST_SUITE_END()
