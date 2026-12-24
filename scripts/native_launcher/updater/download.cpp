#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "download.h"

#include "coordinator.h"
#include "release_client.h"
#include "verification.h"
#include "../diagnostics/trace.h"
#include "../update_manifest_signature.h"
#include "../utilities/encoding.h"
#include "../utilities/paths.h"

#include <windows.h>
#include <bcrypt.h>
#include <winhttp.h>

#include <algorithm>
#include <fstream>
#include <string_view>
#include <vector>

namespace fwmigrate::launcher {

bool DownloadNativeAsset(AppState& app, const std::string& path, const fs::path& target,
                         uint64_t expectedSize, uint64_t& finalSize) {
#ifdef FWMIGRATE_TEST_UPDATE_FIXTURE
    std::string bytes;
    if (app.update_cancelled.load() || !ReadUpdateFixtureFile(path, static_cast<size_t>(kMaxInstallerBytes), bytes) ||
        (expectedSize && bytes.size() != expectedSize)) return false;
    const fs::path partial = target.wstring() + L".part";
    std::ofstream output(partial, std::ios::binary | std::ios::trunc);
    if (!output) return false;
    constexpr size_t kChunkBytes = 1024 * 1024;
    for (size_t offset = 0; offset < bytes.size(); offset += kChunkBytes) {
        if (app.update_cancelled.load()) { output.close(); DeleteFileW(partial.c_str()); return false; }
        const size_t count = (std::min)(kChunkBytes, bytes.size() - offset);
        output.write(bytes.data() + offset, static_cast<std::streamsize>(count));
        if (!output) { output.close(); DeleteFileW(partial.c_str()); return false; }
        PostUpdateProgress(app, "downloading", offset + count, bytes.size());
    }
    output.flush();
    if (!output) { output.close(); DeleteFileW(partial.c_str()); return false; }
    output.close();
    finalSize = bytes.size();
    return MoveFileExW(partial.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
#else
    const fs::path partial = target.wstring() + L".part";
    for (int attempt = 0; attempt < 3 && !app.update_cancelled.load(); ++attempt) {
        uint64_t offset = 0;
        std::error_code ec;
        if (fs::is_regular_file(partial, ec)) offset = fs::file_size(partial, ec);
        if (ec || offset > kMaxInstallerBytes || (expectedSize && offset > expectedSize)) {
            fs::remove(partial, ec);
            offset = 0;
        }
        HINTERNET session = WinHttpOpen(L"FirewallMigrationToolUpdater/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!session) continue;
        WinHttpSetTimeouts(session, 5000, 5000, 10000, 30000);
        HINTERNET connection = WinHttpConnect(session, kUpdateHost, INTERNET_DEFAULT_HTTPS_PORT, 0);
        HINTERNET request = connection ? WinHttpOpenRequest(connection, L"GET", Utf8ToWide(path).c_str(), nullptr,
            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) : nullptr;
        if (request) {
            DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
            WinHttpSetOption(request, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy));
        }
        std::wstring headers = L"Accept: application/octet-stream\r\n";
        if (offset) headers += L"Range: bytes=" + std::to_wstring(offset) + L"-\r\n";
        bool ok = false;
        if (request && WinHttpSendRequest(request, headers.c_str(), static_cast<DWORD>(headers.size()),
            WINHTTP_NO_REQUEST_DATA, 0, 0, 0) && WinHttpReceiveResponse(request, nullptr)) {
            DWORD status = 0, bytes = sizeof(status);
            WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX, &status, &bytes, WINHTTP_NO_HEADER_INDEX);
            bool append = offset && status == HTTP_STATUS_PARTIAL_CONTENT;
            if (append) {
                wchar_t contentRange[128] = {};
                DWORD rangeBytes = sizeof(contentRange);
                const std::wstring expectedPrefix = L"bytes " + std::to_wstring(offset) + L"-";
                if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_CONTENT_RANGE, WINHTTP_HEADER_NAME_BY_INDEX,
                    contentRange, &rangeBytes, WINHTTP_NO_HEADER_INDEX) ||
                    std::wstring_view(contentRange).compare(0, expectedPrefix.size(), expectedPrefix) != 0) status = 0;
            }
            if (offset && status == HTTP_STATUS_OK) offset = 0;
            if (!offset && status == HTTP_STATUS_PARTIAL_CONTENT) status = 0;
            if (status == HTTP_STATUS_OK || status == HTTP_STATUS_PARTIAL_CONTENT) {
                DWORD length = 0, lengthBytes = sizeof(length);
                uint64_t total = expectedSize;
                if (WinHttpQueryHeaders(request, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
                    WINHTTP_HEADER_NAME_BY_INDEX, &length, &lengthBytes, WINHTTP_NO_HEADER_INDEX)) {
                    total = (append ? offset : 0) + length;
                }
                if (total && total > kMaxInstallerBytes) status = 0;
                HANDLE file = status ? CreateFileW(partial.c_str(), append ? FILE_APPEND_DATA : GENERIC_WRITE,
                    FILE_SHARE_READ, nullptr, append ? OPEN_ALWAYS : CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr) : INVALID_HANDLE_VALUE;
                if (file != INVALID_HANDLE_VALUE) {
                    uint64_t received = append ? offset : 0;
                    ok = true;
                    for (;;) {
                        if (app.update_cancelled.load()) { ok = false; break; }
                        DWORD available = 0;
                        if (!WinHttpQueryDataAvailable(request, &available)) { ok = false; break; }
                        if (!available) break;
                        std::vector<BYTE> chunk((std::min)(available, static_cast<DWORD>(1024 * 1024)));
                        DWORD read = 0, written = 0;
                        if (!WinHttpReadData(request, chunk.data(), static_cast<DWORD>(chunk.size()), &read) || !read ||
                            !WriteFile(file, chunk.data(), read, &written, nullptr) || written != read) { ok = false; break; }
                        received += read;
                        if (received > kMaxInstallerBytes || (expectedSize && received > expectedSize)) { ok = false; break; }
                        PostUpdateProgress(app, "downloading", received, total ? total : expectedSize);
                    }
                    FlushFileBuffers(file);
                    CloseHandle(file);
                    finalSize = received;
                    if (ok && expectedSize && received != expectedSize) ok = false;
                }
            }
        }
        if (request) WinHttpCloseHandle(request);
        if (connection) WinHttpCloseHandle(connection);
        WinHttpCloseHandle(session);
        if (ok) {
            if (MoveFileExW(partial.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return true;
            return false;
        }
        if (app.update_cancelled.load()) break;
    }
    return false;
#endif
}

std::string NewUpdateAttemptId() {
    BYTE bytes[16] = {};
    if (BCryptGenRandom(nullptr, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return {};
    static constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(32);
    for (BYTE byte : bytes) { result.push_back(hex[byte >> 4]); result.push_back(hex[byte & 15]); }
    return result;
}

bool DownloadNativeUpdate(AppState& app, JsonValue& result, std::string& error) {
    RecordDiagnosticEvent("update_stage_start");
    std::string installerPath, sumsPath, installerName, version, attemptId;
    uint64_t expectedSize = 0;
    {
        std::lock_guard<std::mutex> guard(app.update_mutex);
        if (!app.update_is_available) { error = "Check for an available update before downloading."; return false; }
        installerPath = app.update_asset_path;
        sumsPath = app.update_sums_path;
        installerName = app.update_installer_name;
        version = app.update_latest_version;
        expectedSize = app.update_installer_size;
        attemptId = app.update_attempt_id;
        if (attemptId.empty()) {
            attemptId = NewUpdateAttemptId();
            app.update_attempt_id = attemptId;
        }
    }
    if (attemptId.size() != 32) { error = "Could not create a secure update attempt ID."; return false; }
    fs::path attemptDir = GetAppDataDir() / L"updates" / Utf8ToWide(attemptId);
    std::error_code ec;
    fs::create_directories(attemptDir, ec);
    if (ec) { error = "Could not create the update staging directory."; return false; }

    PostUpdateProgress(app, "verifying", 0, 0, "Checking release manifest signature…");
    std::string manifest;
    DWORD status = 0, requestError = 0;
    if (!NativeUpdateGet(sumsPath, kMaxChecksumManifestBytes, manifest, &status, &requestError)) {
        error = NativeRequestFailure("Checksum manifest download", status, requestError);
        RecordDiagnosticEvent("update_manifest_download_failed", status ? status : requestError);
        return false;
    }
    std::string manifestSignature;
    status = requestError = 0;
    if (!NativeUpdateGet(sumsPath + ".sig", 8192, manifestSignature, &status, &requestError)) {
        error = NativeRequestFailure("Manifest signature download", status, requestError);
        RecordDiagnosticEvent("update_signature_download_failed", status ? status : requestError);
        return false;
    }
    if (!VerifySignedUpdateManifest(manifest, manifestSignature)) {
        error = "The release manifest signature is invalid or untrusted.";
        RecordDiagnosticEvent("update_signature_rejected");
        return false;
    }
    std::string expected = FindManifestDigest(manifest, installerName);
    if (expected.empty()) {
        error = "The release checksum manifest does not contain the installer.";
        RecordDiagnosticEvent("update_manifest_missing_asset");
        return false;
    }
    if (!WriteTextFileUtf8(attemptDir / L"SHA256SUMS.txt", manifest)) {
        error = "Could not persist the release checksum manifest.";
        return false;
    }
    if (!WriteTextFileUtf8(attemptDir / L"SHA256SUMS.txt.sig", manifestSignature)) {
        error = "Could not persist the signed release manifest.";
        return false;
    }
    if (app.update_cancelled.load()) { error = "Update download cancelled."; return false; }

    const fs::path installer = attemptDir / Utf8ToWide(installerName);
    uint64_t received = 0;
    if (!DownloadNativeAsset(app, installerPath, installer, expectedSize, received)) {
        error = app.update_cancelled.load() ? "Update download cancelled. You can resume it later." : "Could not finish downloading the installer.";
        return false;
    }
    PostUpdateProgress(app, "verifying", received, received, "Verifying installer checksum and signature…");
    if (!VerifyFileSha256(installer, expected)) {
        error = "Installer SHA-256 verification failed.";
        RecordDiagnosticEvent("update_checksum_rejected");
        return false;
    }
    if (!VerifyAuthenticode(installer)) {
        error = "Installer Authenticode signature is invalid or from an untrusted publisher.";
        RecordDiagnosticEvent("update_authenticode_rejected");
        return false;
    }

    JsonValue record = JsonValue::MakeObject();
    record.obj_val["schema_version"] = JsonValue::MakeInt(1);
    record.obj_val["attempt_id"] = JsonValue::MakeString(attemptId);
    record.obj_val["target_version"] = JsonValue::MakeString(version);
    record.obj_val["installer_basename"] = JsonValue::MakeString(installerName);
    record.obj_val["sha256"] = JsonValue::MakeString(expected);
    if (!WriteTextFileUtf8(attemptDir / L"handoff.json", JsonSerialize(record))) {
        error = "Could not persist the verified update handoff.";
        return false;
    }
    result = JsonValue::MakeObject();
    result.obj_val["ok"] = JsonValue::MakeBool(true);
    result.obj_val["staged"] = JsonValue::MakeBool(true);
    result.obj_val["attempt_id"] = JsonValue::MakeString(attemptId);
    result.obj_val["message"] = JsonValue::MakeString("The update is verified and ready to install.");
    PostUpdateProgress(app, "ready", received, received, "Update verified and ready to install.");
    RecordDiagnosticEvent("update_staged");
    return true;
}

}  // namespace fwmigrate::launcher
