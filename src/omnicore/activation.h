#ifndef BITCOIN_OMNICORE_ACTIVATION_H
#define BITCOIN_OMNICORE_ACTIVATION_H

#include <stdint.h>
#include <string>
#include <vector>

namespace mastercore
{
/** A structure to represent a feature activation
 */
struct FeatureActivation
{
    uint16_t featureId;
    int activationBlock;
    uint32_t minClientVersion;
    std::string featureName;
};

//! PLACEHOLDER — replace with the fork steward multisig address before release
extern const char* const STEWARD_ACTIVATION_SENDER;
//! PLACEHOLDER — replace with the fork steward multisig address before release
extern const char* const STEWARD_DEACTIVATION_SENDER;
//! PLACEHOLDER — replace with the fork steward multisig address before release
extern const char* const STEWARD_ALERT_SENDER;

/** Determines whether the sender is an authorized source for Omni Core activations at the given block height. */
bool CheckActivationAuthorization(const std::string& sender, int blockHeight);
/** Determines whether the sender is an authorized source to deactivate features at the given block height. */
bool CheckDeactivationAuthorization(const std::string& sender, int blockHeight);
/** Returns the sender authorized to force a client shutdown via a client-version-expiry alert at the given block height. */
std::string GetClientExpiryShutdownSender(int blockHeight);
/** Returns the vector of pending activations */
std::vector<FeatureActivation> GetPendingActivations();
/** Returns the vector of completed activations */
std::vector<FeatureActivation> GetCompletedActivations();
/** Removes all pending or completed activations. */
void ClearActivations();
/** Checks if any activations went live in the block */
void CheckLiveActivations(int blockHeight);
/** Adds a pending activation */
void AddPendingActivation(uint16_t featureId, int activationBlock, uint32_t minClientVersion, const std::string& featureName);
}

#endif // BITCOIN_OMNICORE_ACTIVATION_H
