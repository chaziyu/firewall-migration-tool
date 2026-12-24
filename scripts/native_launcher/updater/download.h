#pragma once

#include "../app_context.h"
#include "../utilities/json.h"

#include <cstdint>
#include <filesystem>
#include <string>

namespace fwmigrate::launcher {

namespace fs = std::filesystem;

bool DownloadNativeAsset(AppState& app, const std::string& path, const fs::path& target,
                         uint64_t expectedSize, uint64_t& finalSize);
std::string NewUpdateAttemptId();
bool DownloadNativeUpdate(AppState& app, JsonValue& result, std::string& error);

}  // namespace fwmigrate::launcher
