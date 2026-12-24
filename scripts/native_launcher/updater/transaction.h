#pragma once

#include "updater_context.h"

#include <filesystem>
#include <string>

namespace fwmigrate::updater {

namespace fs = std::filesystem;

std::wstring ArgValue(int argc, wchar_t** argv, const wchar_t* key);
bool HasArgument(int argc, wchar_t** argv, const wchar_t* key);
std::string ReadText(const fs::path& path);
bool ValidAttempt(const std::wstring& id);
std::wstring JsonString(const std::string& json, const char* name);
std::string AsciiFromWide(const std::wstring& value);

void RecordUpdaterDiagnosticEvent(const std::string& state, const std::string& stage);
bool WriteTransactionState(const std::wstring& state, DWORD setupExitCode = 0);

bool VerifyDigest(const fs::path& file, const std::wstring& expected);
std::string ManifestDigest(const std::string& manifest, const std::string& filename);
bool VerifyTrustedAuthenticode(const fs::path& file);

}  // namespace fwmigrate::updater
