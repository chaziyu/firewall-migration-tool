#pragma once

#include "../app_context.h"

#include <cstdint>
#include <string>

namespace fwmigrate::launcher {

void PostUpdateProgress(AppState& app, const std::string& state, uint64_t received, uint64_t total,
                        const std::string& message = {});
bool StartNativeUpdateWork(AppState& app, int64_t callId, bool download);
bool LaunchPendingUpdateRecovery();

}  // namespace fwmigrate::launcher
