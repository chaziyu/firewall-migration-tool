#pragma once

#include "../app_context.h"
#include "../utilities/json.h"

#include <windows.h>

#include <cstddef>
#include <string>

namespace fwmigrate::launcher {

bool IsNewerVersionNative(const std::string& latest, const std::string& current);
bool IsSafeReleaseSegment(const std::string& value);
#ifdef FWMIGRATE_TEST_UPDATE_FIXTURE
bool ReadUpdateFixtureFile(const std::string& path, size_t maximum, std::string& body);
#endif
bool NativeUpdateGet(const std::string& path, size_t maximum, std::string& body,
                     DWORD* statusOut = nullptr, DWORD* errorOut = nullptr);
std::string NativeRequestFailure(const char* stage, DWORD status, DWORD error);
bool CheckNativeRelease(AppState& app, JsonValue& result, std::string& error);
std::string FindManifestDigest(const std::string& manifest, const std::string& filename);

}  // namespace fwmigrate::launcher
