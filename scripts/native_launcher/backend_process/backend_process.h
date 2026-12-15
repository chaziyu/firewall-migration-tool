#pragma once

#include "../app_context.h"

#include <cstdint>
#include <string>

namespace fwmigrate::launcher {

bool ParseReadyUrl(const std::string& line, std::string& outUrl, uint16_t& outPort);
void RefreshBackendPolicy(AppState& app, bool forceNormal = false);
bool SpawnBackendProcess(AppState& app, bool browserMode);
void ShutdownBackend(AppState& app);
void StartBackendHealthProbe(AppState& app);
void FailBackendRecovery(AppState& app);
void ScheduleBackendRecovery(AppState& app, uint64_t generation);
void AttemptBackendRecovery(AppState& app);

}  // namespace fwmigrate::launcher
