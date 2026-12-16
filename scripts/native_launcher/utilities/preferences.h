#pragma once

#include "json.h"

#include <string>

namespace fwmigrate::launcher {

JsonValue LoadDesktopPreferences();
bool UpdateDesktopPreferences(const JsonValue& patch, std::string& error);
bool ResetDesktopPreference(const std::string& key, std::string& error);

std::wstring LoadPrefDir(const std::string& key);
void SavePrefDir(const std::string& key, const std::wstring& dir);

}  // namespace fwmigrate::launcher
