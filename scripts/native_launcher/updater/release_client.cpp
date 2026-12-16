#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "release_client.h"

#include "../diagnostics/trace.h"
#include "../http/winhttp_client.h"
#include "../utilities/encoding.h"
#include "../utilities/paths.h"

#include <winhttp.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iterator>
#include <sstream>
#include <vector>

namespace fwmigrate::launcher {

namespace {

std::vector<unsigned long long> ParseVersionParts(const std::string& value) {
    std::vector<unsigned long long> parts;
    size_t begin = !value.empty() && (value[0] == 'v' || value[0] == 'V') ? 1 : 0;
    const size_t versionEnd = value.find('-', begin) == std::string::npos ? value.size() : value.find('-', begin);
    while (begin < versionEnd) {
        size_t end = value.find('.', begin);
        if (end == std::string::npos || end > versionEnd) end = versionEnd;
        unsigned long long number = 0;
        if (end == begin) return {};
        for (size_t i = begin; i < end; ++i) {
            if (!std::isdigit(static_cast<unsigned char>(value[i]))) return {};
            number = number * 10 + static_cast<unsigned long long>(value[i] - '0');
        }
        parts.push_back(number);
        begin = end + 1;
    }
    return parts;
}

}  // namespace

bool IsNewerVersionNative(const std::string& latest, const std::string& current) {
    auto left = ParseVersionParts(latest);
    auto right = ParseVersionParts(current);
    if (left.empty() || right.empty()) return false;
    const size_t count = (std::max)(left.size(), right.size());
    left.resize(count, 0);
    right.resize(count, 0);
    return left > right;
}

bool IsSafeReleaseSegment(const std::string& value) {
    if (value.empty() || value.size() > 160) return false;
    return std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return std::isalnum(ch) || ch == '.' || ch == '_' || ch == '+' || ch == '-';
    });
}

#ifdef FWMIGRATE_TEST_UPDATE_FIXTURE
bool ReadUpdateFixtureFile(const std::string& path, size_t maximum, std::string& body) {
    const wchar_t* valueName = L"FWMIGRATE_TEST_UPDATE_FIXTURE_DIR";
    DWORD length = GetEnvironmentVariableW(valueName, nullptr, 0);
    if (!length || length > 32768) return false;
    std::wstring root(length, L'\0');
    length = GetEnvironmentVariableW(valueName, root.data(), length);
    if (!length || length >= root.size()) return false;
    root.resize(length);
    if (path.empty() || path[0] != '/' || path.find("..") != std::string::npos ||
        !std::all_of(path.begin() + 1, path.end(), [](unsigned char ch) {
            return std::isalnum(ch) || ch == '/' || ch == '.' || ch == '_' || ch == '+' || ch == '-';
        })) return false;
    const std::string relative = path == "/latest" ? "latest.json" : path.substr(1);
    const fs::path file = fs::path(root) / Utf8ToWide(relative);
    std::error_code ec;
    const auto size = fs::file_size(file, ec);
    if (ec || size > maximum || !fs::is_regular_file(file, ec) || ec) return false;
    std::ifstream input(file, std::ios::binary);
    if (!input) return false;
    body.assign(std::istreambuf_iterator<char>(input), {});
    return !input.bad() && body.size() == size;
}
#endif

bool NativeUpdateGet(const std::string& path, size_t maximum, std::string& body,
                     DWORD* statusOut, DWORD* errorOut) {
    if (statusOut) *statusOut = 0;
    if (errorOut) *errorOut = 0;
#ifdef FWMIGRATE_TEST_UPDATE_FIXTURE
    if (ReadUpdateFixtureFile(path, maximum, body)) {
        if (statusOut) *statusOut = HTTP_STATUS_OK;
        return true;
    }
    if (errorOut) *errorOut = ERROR_FILE_NOT_FOUND;
    return false;
#else
    if (path.empty() || path[0] != '/' || path.find("..") != std::string::npos) {
        if (errorOut) *errorOut = ERROR_INVALID_PARAMETER;
        return false;
    }
    HINTERNET session = WinHttpOpen(L"FirewallMigrationToolUpdater/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) { if (errorOut) *errorOut = GetLastError(); return false; }
    WinHttpSetTimeouts(session, 5000, 5000, 10000, 30000);
    HINTERNET connection = WinHttpConnect(session, kUpdateHost, INTERNET_DEFAULT_HTTPS_PORT, 0);
    HINTERNET request = connection ? WinHttpOpenRequest(connection, L"GET", Utf8ToWide(path).c_str(), nullptr,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) : nullptr;
    if (request) {
        DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(request, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy));
    }
    bool ok = false;
    if (!connection || !request) {
        if (errorOut) *errorOut = GetLastError();
    } else if (!WinHttpSendRequest(request, L"Accept: application/json\r\n", -1,
        WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
        if (errorOut) *errorOut = GetLastError();
    } else if (!WinHttpReceiveResponse(request, nullptr)) {
        if (errorOut) *errorOut = GetLastError();
    } else {
        DWORD status = 0, bytes = sizeof(status);
        if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &status, &bytes, WINHTTP_NO_HEADER_INDEX)) {
            if (errorOut) *errorOut = GetLastError();
        } else {
            if (statusOut) *statusOut = status;
            ok = status == HTTP_STATUS_OK && HttpReadBounded(request, maximum, body);
            if (!ok && status == HTTP_STATUS_OK && errorOut) {
                const DWORD readError = GetLastError();
                *errorOut = readError ? readError : ERROR_WINHTTP_INVALID_SERVER_RESPONSE;
            }
        }
    }
    if (request) WinHttpCloseHandle(request);
    if (connection) WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);
    return ok;
#endif
}

std::string NativeRequestFailure(const char* stage, DWORD status, DWORD error) {
    std::string message(stage);
    if (status) return message + " failed with HTTP status " + std::to_string(status) + ".";
    if (error == ERROR_WINHTTP_TIMEOUT) return message + " timed out.";
    if (error) return message + " failed (Windows error " + std::to_string(error) + ").";
    return message + " could not connect to the release service.";
}

bool CheckNativeRelease(AppState& app, JsonValue& result, std::string& error) {
    RecordDiagnosticEvent("update_metadata_start");
    std::string body;
    bool fetched = false;
    DWORD status = 0, requestError = 0;
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (NativeUpdateGet("/latest", kMaxReleaseMetadataBytes, body, &status, &requestError)) { fetched = true; break; }
        if (attempt < 2) Sleep(250 * (attempt + 1));
    }
    if (!fetched) {
        error = NativeRequestFailure("Release metadata request", status, requestError);
        RecordDiagnosticEvent("update_metadata_failed", status ? status : requestError);
        return false;
    }
    JsonValue release;
    if (!JsonParser(body).Parse(release) || release.type != JsonValue::Type::Object) {
        error = "Release metadata is invalid.";
        RecordDiagnosticEvent("update_metadata_invalid");
        return false;
    }
    const std::string tag = release.GetString("tag_name");
    const std::string latest = !tag.empty() && (tag[0] == 'v' || tag[0] == 'V') ? tag.substr(1) : tag;
    if (!IsSafeReleaseSegment(tag) || !IsSafeReleaseSegment(latest)) {
        error = "Release metadata contains an invalid version tag.";
        RecordDiagnosticEvent("update_metadata_invalid");
        return false;
    }
    const JsonValue* assets = release.Get("assets");
    if (!assets || assets->type != JsonValue::Type::Array) {
        error = "Release metadata is missing its asset list.";
        RecordDiagnosticEvent("update_metadata_invalid");
        return false;
    }
    std::string installerName;
    int64_t installerSize = 0;
    bool sumsFound = false;
    bool signatureFound = false;
    for (const auto& asset : assets->arr_val) {
        if (asset.type != JsonValue::Type::Object) continue;
        const std::string name = asset.GetString("name");
        if (name == "SHA256SUMS.txt") sumsFound = true;
        if (name == "SHA256SUMS.txt.sig") signatureFound = true;
        const bool acceptedInstaller = name.rfind("FirewallMigrationTool-Setup-", 0) == 0
#ifdef FWMIGRATE_TEST_UPDATE_FIXTURE
            || name.rfind("FirewallMigrationTool-Acceptance-Setup-", 0) == 0
#endif
            ;
        if (acceptedInstaller && name.size() > 4 &&
            name.substr(name.size() - 4) == ".exe" && IsSafeReleaseSegment(name)) {
            installerName = name;
            installerSize = asset.GetInt("size", 0);
        }
    }
    const std::string current = GetExecutableVersion();
    const bool newer = IsNewerVersionNative(latest, current);
    const bool installable = newer && !installerName.empty() && sumsFound && signatureFound && installerSize > 0 &&
        static_cast<uint64_t>(installerSize) <= kMaxInstallerBytes;
    if (newer && !installable) error = "The latest release is missing a valid installer, checksum manifest, or signature asset.";
    RecordDiagnosticEvent(installable ? "update_metadata_installable" : "update_metadata_checked");
    {
        std::lock_guard<std::mutex> guard(app.update_mutex);
        if (app.update_latest_version != latest || app.update_installer_name != installerName) app.update_attempt_id.clear();
        app.update_latest_version = latest;
        app.update_installer_name = installerName;
        app.update_asset_path = "/" + tag + "/" + installerName;
        app.update_sums_path = "/" + tag + "/SHA256SUMS.txt";
        app.update_is_available = installable;
        app.update_installer_size = static_cast<uint64_t>((std::max)(installerSize, int64_t{0}));
    }
    result = JsonValue::MakeObject();
    result.obj_val["mode"] = JsonValue::MakeString("desktop");
    result.obj_val["checked"] = JsonValue::MakeBool(true);
    result.obj_val["current_version"] = JsonValue::MakeString(current);
    result.obj_val["latest_version"] = JsonValue::MakeString(latest);
    result.obj_val["update_available"] = JsonValue::MakeBool(newer);
    result.obj_val["can_auto_install"] = JsonValue::MakeBool(installable);
    result.obj_val["native_update_staging"] = JsonValue::MakeBool(installable);
    result.obj_val["install_method"] = installable ? JsonValue::MakeString("installer") : JsonValue::MakeNull();
    const std::string releaseUrl = release.GetString("html_url");
    if (releaseUrl.rfind("https://github.com/chaziyu/firewall-migration-tool/releases/", 0) == 0) {
        result.obj_val["release_url"] = JsonValue::MakeString(releaseUrl);
    }
    const std::string notes = release.GetString("body");
    result.obj_val["release_notes"] = JsonValue::MakeString(notes.substr(0, 1000));
    if (newer && !installable) result.obj_val["error"] = JsonValue::MakeString("This release does not include a signed installer and SHA-256 manifest.");
    return true;
}

std::string FindManifestDigest(const std::string& manifest, const std::string& filename) {
    std::istringstream input(manifest);
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty() && static_cast<unsigned char>(line[0]) == 0xEF && line.size() >= 3 &&
            static_cast<unsigned char>(line[1]) == 0xBB && static_cast<unsigned char>(line[2]) == 0xBF) line.erase(0, 3);
        std::istringstream fields(line);
        std::string digest, name;
        if (!(fields >> digest >> name)) continue;
        if (!name.empty() && name[0] == '*') name.erase(0, 1);
        if (name != filename || digest.size() != 64 || !std::all_of(digest.begin(), digest.end(), [](unsigned char c) { return std::isxdigit(c) != 0; })) continue;
        return digest;
    }
    return {};
}

}  // namespace fwmigrate::launcher
