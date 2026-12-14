#include <omnicore/savings.h>

namespace mastercore
{
std::map<std::string, SavingsMark> mapSavingsMarks;
std::map<uint256, PendingReversibleSend> mapPendingReversibleSends;

void ClearSavingsState()
{
    mapSavingsMarks.clear();
    mapPendingReversibleSends.clear();
}

} // namespace mastercore
