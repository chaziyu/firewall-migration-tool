#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "paths.h"

#include "desktop_version.h"
#include "encoding.h"
#include "json.h"

#include <windows.h>
#include <knownfolders.h>
#include <objbase.h>
#include <shlobj.h>

#include <cstdlib>
#include <fstream>
#include <sstream>

namespace fwmigrate::launcher {

fs::path GetExeDir() {
    std::wstring buf(MAX_PATH, L'\0');
    DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    while (len == buf.size()) {
        buf.resize(buf.size() * 2);
        len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    }
    buf.resize(len);
    return fs::path(buf).parent_path();
}

fs::path GetAppDataDir() {
    wchar_t* localAppData = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localAppData)) && localAppData) {
        fs::path p(localAppData);
        CoTaskMemFree(localAppData);
        return p / kAppDataFolder;
    }
    wchar_t buf[MAX_PATH];
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH) > 0) {
        return fs::path(buf) / kAppDataFolder;
    }
    return GetExeDir();
}

fs::path GetLauncherLogPath() {
    fs::path logDir = GetAppDataDir() / L"logs";
    std::error_code ec;
    fs::create_directories(logDir, ec);
    return logDir / L"launcher.log";
}

fs::path GetDownloadsDir() {
    wchar_t* downloads = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Downloads, 0, nullptr, &downloads)) && downloads) {
        fs::path p(downloads);
        CoTaskMemFree(downloads);
        return p;
    }
    wchar_t* profile = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Profile, 0, nullptr, &profile)) && profile) {
        fs::path p = fs::path(profile) / L"Downloads";
        CoTaskMemFree(profile);
        return p;
    }
    return GetAppDataDir();
}

bool ReadTextFileUtf8(const fs::path& path, std::string& out) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    out = oss.str();
    return true;
}

bool WriteTextFileUtf8(const fs::path& path, const std::string& data) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
    return ofs.good();
}

std::wstring LoadPrefDir(const std::string& key) {
    std::string text;
    if (!ReadTextFileUtf8(GetAppDataDir() / L"desktop_prefs.json", text)) return {};
    JsonValue root;
    if (!JsonParser(text).Parse(root) || root.type != JsonValue::Type::Object) return {};
    std::string dir = TrimAscii(root.GetString(key));
    if (dir.empty()) return {};
    std::wstring wdir = Utf8ToWide(dir);
    std::error_code ec;
    if (fs::is_directory(fs::path(wdir), ec)) return wdir;
    return {};
}

void SavePrefDir(const std::string& key, const std::wstring& dir) {
    if (dir.empty()) return;
    fs::path prefsPath = GetAppDataDir() / L"desktop_prefs.json";
    JsonValue root = JsonValue::MakeObject();
    std::string text;
    if (ReadTextFileUtf8(prefsPath, text)) {
        JsonValue parsed;
        if (JsonParser(text).Parse(parsed) && parsed.type == JsonValue::Type::Object) {
            root = std::move(parsed);
        }
    }
    root.obj_val[key] = JsonValue::MakeString(WideToUtf8(dir));
    WriteTextFileUtf8(prefsPath, JsonSerialize(root, 2) + "\n");
}

uint64_t GetMaxDesktopOpenBytes() {
    wchar_t buf[32] = {};
    DWORD len = GetEnvironmentVariableW(L"FWMIGRATE_TSF_MAX_ZIP_MB", buf, 32);
    uint64_t mb = 500;
    if (len > 0 && len < 32) {
        wchar_t* endPtr = nullptr;
        unsigned long parsed = wcstoul(buf, &endPtr, 10);
        if (endPtr && *endPtr == L'\0' && parsed > 500) {
            mb = parsed;
        }
    }
    return mb * 1024ULL * 1024ULL;
}

std::string GetExecutableVersion() {
    return FWMIGRATE_VERSION_STRING;
}

}  // namespace fwmigrate::launcher
