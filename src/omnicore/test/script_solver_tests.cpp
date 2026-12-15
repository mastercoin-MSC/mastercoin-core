#include <omnicore/script.h>

#include <script/script.h>
#include <policy/policy.h>
#include <test/util/setup_common.h>
#include <test/util/common.h>
#include <common/args.h>
#include <common/system.h>

#include <boost/test/unit_test.hpp>

#include <vector>

/** To be set in the tests. */
// Core 32 port (slice40): there is no nMaxDatacarrierBytes global anymore;
// OmniCore_Encode_ClassC / the solver read the -datacarriersize arg via gArgs.
static unsigned GetMaxDatacarrierBytes()
{
    return static_cast<unsigned>(gArgs.GetIntArg("-datacarriersize", MAX_OP_RETURN_RELAY));
}
static void SetMaxDatacarrierBytes(unsigned n)
{
    gArgs.ForceSetArg("-datacarriersize", std::to_string(n));
}

BOOST_FIXTURE_TEST_SUITE(omnicore_script_solver_tests, BasicTestingSetup)

/** Checks whether the custom solver is unaffected by user settings. */
static void CheckOutputType(const CScript& script, TxoutType outTypeExpected)
{
    // Explicit check via SafeSolver
    TxoutType outTypeExplicit;
    std::vector<std::vector<unsigned char> > vSolutions;
    BOOST_CHECK(SafeSolver(script, outTypeExplicit, vSolutions));
    BOOST_CHECK_EQUAL(outTypeExplicit, outTypeExpected);

    // Implicit check via GetOutputType
    TxoutType outTypeImplicit;
    BOOST_CHECK(GetOutputType(script, outTypeImplicit));
    BOOST_CHECK_EQUAL(outTypeImplicit, outTypeExpected);
}

BOOST_AUTO_TEST_CASE(solve_op_return_test)
{
    // Store initial data carrier size
    unsigned nMaxDatacarrierBytesOriginal = GetMaxDatacarrierBytes();

    // Empty data script without payload
    CScript scriptNoData;
    scriptNoData << OP_RETURN;

    // Data script with standard sized 40 byte payload
    CScript scriptDefault;
    scriptDefault << OP_RETURN << std::vector<unsigned char>(40, 0x40);

    // Data script with large 80 byte payload
    CScript scriptLarge;
    scriptLarge << OP_RETURN << std::vector<unsigned char>(80, 0x80);

    // Data script with extremely large 2500 byte payload
    CScript scriptExtreme;
    scriptExtreme << OP_RETURN << std::vector<unsigned char>(2500, 0x07);

    // Default settings
    CheckOutputType(scriptNoData, TxoutType::NULL_DATA);
    CheckOutputType(scriptDefault, TxoutType::NULL_DATA);
    CheckOutputType(scriptLarge, TxoutType::NULL_DATA);
    CheckOutputType(scriptExtreme, TxoutType::NULL_DATA);

    // Tests with different data carrier size settings following ...
    SetMaxDatacarrierBytes(0);
    CheckOutputType(scriptNoData, TxoutType::NULL_DATA);
    CheckOutputType(scriptDefault, TxoutType::NULL_DATA);
    CheckOutputType(scriptLarge, TxoutType::NULL_DATA);
    CheckOutputType(scriptExtreme, TxoutType::NULL_DATA);

    SetMaxDatacarrierBytes(40);
    CheckOutputType(scriptNoData, TxoutType::NULL_DATA);
    CheckOutputType(scriptDefault, TxoutType::NULL_DATA);
    CheckOutputType(scriptLarge, TxoutType::NULL_DATA);
    CheckOutputType(scriptExtreme, TxoutType::NULL_DATA);

    SetMaxDatacarrierBytes(120);
    CheckOutputType(scriptNoData, TxoutType::NULL_DATA);
    CheckOutputType(scriptDefault, TxoutType::NULL_DATA);
    CheckOutputType(scriptLarge, TxoutType::NULL_DATA);
    CheckOutputType(scriptExtreme, TxoutType::NULL_DATA);

    SetMaxDatacarrierBytes(2500);
    CheckOutputType(scriptNoData, TxoutType::NULL_DATA);
    CheckOutputType(scriptDefault, TxoutType::NULL_DATA);
    CheckOutputType(scriptLarge, TxoutType::NULL_DATA);
    CheckOutputType(scriptExtreme, TxoutType::NULL_DATA);

    // Restore original data carrier size settings
    SetMaxDatacarrierBytes(nMaxDatacarrierBytesOriginal);
}


BOOST_AUTO_TEST_SUITE_END()
