#pragma once

#include "../app_context.h"
#include "../utilities/json.h"

#include <shobjidl.h>

#include <cstdint>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace fwmigrate::launcher {

namespace fs = std::filesystem;

struct FilterSpecW {
    std::wstring name;
    std::wstring spec;
};

std::vector<FilterSpecW> AcceptToFileFilters(const std::string& accept);
std::pair<std::wstring, std::vector<FilterSpecW>> SaveFileTypesForName(const std::wstring& filename);
fs::path UniqueExportPath(const fs::path& dir, const std::wstring& stem, const std::wstring& ext);
void ApplyShellInitialFolder(IFileDialog* dialog, const std::wstring& folderPath);
void ApplyShellFileTypes(IFileDialog* dialog, const std::vector<FilterSpecW>& filters);

JsonValue HandleOpenFile(AppState& app, const JsonValue& params);
JsonValue HandleSaveFile(AppState& app, const JsonValue& params);
JsonValue HandleDownloadFile(const JsonValue& params);
void StartNativeTransferSave(AppState& app, int64_t callId, const JsonValue& params);

}  // namespace fwmigrate::launcher
