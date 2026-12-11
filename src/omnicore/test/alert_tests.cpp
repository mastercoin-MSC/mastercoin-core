#include <omnicore/activation.h>
#include <omnicore/notifications.h>
#include <omnicore/rules.h>
#include <omnicore/version.h>

#include <util/system.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>

#include <boost/test/unit_test.hpp>

#include <stdint.h>
#include <map>
#include <string>
#include <vector>

using namespace mastercore;

BOOST_FIXTURE_TEST_SUITE(omnicore_alert_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(alert_positive_authorization)
{
    // Confirm authorized sources for mainnet below the authority rotation
    // block (AUTHORITY_ROTATION_BLOCK is never on mainnet by default)
    BOOST_CHECK(CheckAlertAuthorization("17xr7sbehYY4YSZX9yuJe6gK9rrdRrZx26", 0));  // Craig   <craig@omni.foundation>
    BOOST_CHECK(CheckAlertAuthorization("1883ZMsRJfzKNozUBJBTCxQ7EaiNioNDWz", 0));  // Zathras <zathras@omni.foundation>
    BOOST_CHECK(CheckAlertAuthorization("1HHv91gRxqBzQ3gydMob3LU8hqXcWoLfvd", 0));  // dexX7   <dexx@bitwatch.co>
    BOOST_CHECK(CheckAlertAuthorization("16oDZYCspsczfgKXVj3xyvsxH21NpEj94F", 0));  // Adam    <adam@omni.foundation>
    BOOST_CHECK(CheckAlertAuthorization("34kwkVRSvFVEoUwcQSgpQ4ZUasuZ54DJLD", 0));  // legacy multisig
}

BOOST_AUTO_TEST_CASE(alert_unauthorized_source)
{
    // Confirm unauthorized sources are not accepted
    BOOST_CHECK(!CheckAlertAuthorization("1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T", 0));
}

BOOST_AUTO_TEST_CASE(alert_manual_sources)
{
    // Add 1JwSSu as allowed source for alerts
    gArgs.ForceSetArg("-omnialertallowsender", "1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T");
    BOOST_CHECK_EQUAL(gArgs.GetArgs("-omnialertallowsender").size(), 1);
    BOOST_CHECK(CheckAlertAuthorization("1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T", 0));

    // Then ignore some sources explicitly
    gArgs.ForceSetArg("-omnialertignoresender", "1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T");
    BOOST_CHECK(CheckAlertAuthorization("1HHv91gRxqBzQ3gydMob3LU8hqXcWoLfvd", 0)); // should still be authorized
    BOOST_CHECK(!CheckAlertAuthorization("1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T", 0));
    gArgs.ForceSetArg("-omnialertignoresender", "16oDZYCspsczfgKXVj3xyvsxH21NpEj94F");
    BOOST_CHECK(!CheckAlertAuthorization("16oDZYCspsczfgKXVj3xyvsxH21NpEj94F", 0));

    gArgs.ForceSetArg("-omnialertallowsender", "");
    gArgs.ForceSetArg("-omnialertignoresender", "");
}

BOOST_AUTO_TEST_CASE(alert_authorize_any_source)
{
    // Allow any source (e.g. for tests!)
    gArgs.ForceSetArg("-omnialertallowsender", "any");
    BOOST_CHECK(CheckAlertAuthorization("1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T", 0));
    BOOST_CHECK(CheckAlertAuthorization("137uFtQ5EgMsreg4FVvL3xuhjkYGToVPqs", 0));
    BOOST_CHECK(CheckAlertAuthorization("16oDZYCspsczfgKXVj3xyvsxH21NpEj94F", 0));

    gArgs.ForceSetArg("-omnialertallowsender", "");
}

BOOST_AUTO_TEST_CASE(alert_authority_rotation)
{
    // Schedule the authority rotation at a test height
    const int rotationBlock = 500000;
    const int oldRotationBlock = MutableConsensusParams().AUTHORITY_ROTATION_BLOCK;
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = rotationBlock;

    // Below the rotation block only the legacy set is authorized
    BOOST_CHECK(CheckAlertAuthorization("17xr7sbehYY4YSZX9yuJe6gK9rrdRrZx26", rotationBlock - 1)); // Craig (legacy)
    BOOST_CHECK(CheckAlertAuthorization("34kwkVRSvFVEoUwcQSgpQ4ZUasuZ54DJLD", rotationBlock - 1)); // legacy multisig
    BOOST_CHECK(!CheckAlertAuthorization(STEWARD_DEACTIVATION_SENDER, rotationBlock - 1));
    BOOST_CHECK(!CheckAlertAuthorization(STEWARD_ALERT_SENDER, rotationBlock - 1));

    // At and above the rotation block only the steward set is authorized
    BOOST_CHECK(!CheckAlertAuthorization("17xr7sbehYY4YSZX9yuJe6gK9rrdRrZx26", rotationBlock)); // Craig (legacy)
    BOOST_CHECK(!CheckAlertAuthorization("34kwkVRSvFVEoUwcQSgpQ4ZUasuZ54DJLD", rotationBlock)); // legacy multisig
    BOOST_CHECK(CheckAlertAuthorization(STEWARD_DEACTIVATION_SENDER, rotationBlock));
    BOOST_CHECK(CheckAlertAuthorization(STEWARD_ALERT_SENDER, rotationBlock));
    BOOST_CHECK(CheckAlertAuthorization(STEWARD_ALERT_SENDER, rotationBlock + 1));
    BOOST_CHECK(!CheckAlertAuthorization("1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T", rotationBlock));

    // Restore original
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = oldRotationBlock;
}

BOOST_AUTO_TEST_SUITE_END()
