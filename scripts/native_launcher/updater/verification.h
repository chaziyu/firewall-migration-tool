#pragma once

#include <filesystem>
#include <string>

namespace fwmigrate::launcher {

namespace fs = std::filesystem;

bool VerifyFileSha256(const fs::path& path, const std::string& expected);
bool VerifyAuthenticode(const fs::path& file);

}  // namespace fwmigrate::launcher
