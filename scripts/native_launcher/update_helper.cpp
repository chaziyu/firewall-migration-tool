#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <commctrl.h>
#include <uxtheme.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <shellapi.h>
#include <shlobj.h>
#include <winver.h>
#pragma comment(lib, "version.lib")
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <regex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "update_manifest_signature.h"

#ifndef FWMIGRATE_TRUSTED_PUBLISHER_SHA1
#define FWMIGRATE_TRUSTED_PUBLISHER_SHA1 0
#endif
#define FWMIGRATE_STRINGIFY_VALUE(value) #value
#define FWMIGRATE_STRINGIFY(value) FWMIGRATE_STRINGIFY_VALUE(value)

namespace fs = std::filesystem;
namespace {
#ifdef FWMIGRATE_ACCEPTANCE_BUILD
constexpr wchar_t kAppDataFolder[] = L"FirewallMigrationToolAcceptance";
constexpr wchar_t kUninstallSubkey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{2D73103D-8AB9-4D7A-95E4-2FE3C069A8F1}_is1";
constexpr wchar_t kUpdateMutexName[] = L"Local\\FirewallMigrationTool_Acceptance_UpdateInProgress";
constexpr wchar_t kUpdaterWindowClass[] = L"FirewallMigrationToolAcceptanceUpdater";
constexpr wchar_t kRenderEventPrefix[] = L"Local\\FirewallMigrationToolAcceptanceRender_";
#else
constexpr wchar_t kAppDataFolder[] = L"FirewallMigrationTool";
constexpr wchar_t kUninstallSubkey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{8F6A2E54-9C1D-4E7A-B3C2-5A4D7E9F1B02}_is1";
constexpr wchar_t kUpdateMutexName[] = L"Local\\FirewallMigrationTool_UpdateInProgress";
constexpr wchar_t kUpdaterWindowClass[] = L"FirewallMigrationToolUpdater";
constexpr wchar_t kRenderEventPrefix[] = L"Local\\FirewallMigrationToolRender_";
#endif
constexpr UINT WM_APP_UI_UPDATE = WM_APP + 1;
constexpr UINT_PTR kProgressTimerId = 1;
constexpr int kLogButtonId = 1;
constexpr int kCloseButtonId = 2;

HWND g_window = nullptr;
HWND g_log = nullptr;
HWND g_close = nullptr;
HFONT g_font_heading = nullptr;
HFONT g_font_body = nullptr;
HBRUSH g_bg_brush = nullptr;
UINT g_window_dpi = 96;
bool g_dark_mode = false;
float g_progress_phase = 0.0f;
std::mutex g_ui_mutex;
std::wstring g_status_text = L"Closing Firewall Migration Tool…";
std::atomic<bool> g_can_close{false};
std::atomic<bool> g_failed{false};
std::wstring g_log_path;
std::wstring g_setup_path;
std::wstring g_attempt_dir;
std::wstring g_attempt_id;
std::wstring g_ready_event;
std::wstring g_target_version;
HANDLE g_update_mutex = nullptr;
DWORD g_launcher_pid = 0;
DWORD g_backend_pid = 0;
std::wstring g_requested_install_dir;
std::wstring g_update_stage = L"startup";
bool g_recovery_mode = false;
bool g_rollback_recovery_mode = false;
std::wstring g_failure_state = L"failed";

std::wstring ArgValue(int argc, wchar_t** argv, const wchar_t* key) {
    for (int i = 1; i + 1 < argc; ++i) if (_wcsicmp(argv[i], key) == 0) return argv[i + 1];
    return {};
}

bool HasArgument(int argc, wchar_t** argv, const wchar_t* key) {
    for (int i = 1; i < argc; ++i) if (_wcsicmp(argv[i], key) == 0) return true;
    return false;
}

bool ProcessImageMatches(HANDLE process, const std::wstring& expected) {
    std::wstring actual(32768, L'\0');
    DWORD length = static_cast<DWORD>(actual.size());
    if (!QueryFullProcessImageNameW(process, 0, actual.data(), &length)) return false;
    actual.resize(length);
    std::wstring normalizedExpected(32768, L'\0');
    DWORD expectedLength = GetFullPathNameW(expected.c_str(), static_cast<DWORD>(normalizedExpected.size()), normalizedExpected.data(), nullptr);
    if (!expectedLength || expectedLength >= normalizedExpected.size()) return false;
    normalizedExpected.resize(expectedLength);
    return CompareStringOrdinal(actual.c_str(), -1, normalizedExpected.c_str(), -1, TRUE) == CSTR_EQUAL;
}

HANDLE OpenVerifiedProcess(DWORD pid, const std::wstring& expected) {
    if (!pid) return nullptr;
    HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, pid);
    if (!process) return nullptr;  // The process may already have exited.
    if (!ProcessImageMatches(process, expected)) {
        CloseHandle(process);
        return nullptr;
    }
    return process;
}

bool ProcessHasExitedOrDoesNotExist(DWORD pid) {
    if (!pid) return true;
    HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) return GetLastError() == ERROR_INVALID_PARAMETER;
    const bool exited = WaitForSingleObject(process, 0) == WAIT_OBJECT_0;
    CloseHandle(process);
    return exited;
}

std::string ReadText(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream out;
    out << in.rdbuf();
    return in ? out.str() : std::string{};
}

bool ValidAttempt(const std::wstring& id) {
    return id.size() == 32 && std::all_of(id.begin(), id.end(), [](wchar_t c) { return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'); });
}

std::wstring JsonString(const std::string& json, const char* name) {
    const std::regex field(std::string("\\\"") + name + "\\\"\\s*:\\s*\\\"([^\\\"]*)\\\"");
    std::smatch match;
    return std::regex_search(json, match, field) ? std::wstring(match[1].first, match[1].second) : std::wstring{};
}

void RecordUpdaterDiagnosticEvent(const std::string& state, const std::string& stage) {
    auto safeToken = [](const std::string& value) {
        return !value.empty() && value.size() <= 64 && std::all_of(value.begin(), value.end(), [](unsigned char c) {
            return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
        });
    };
    if (!safeToken(state) || !safeToken(stage)) return;
    wchar_t local[MAX_PATH] = {};
    const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
    if (!length || length >= MAX_PATH) return;
    const fs::path dir = fs::path(local) / kAppDataFolder / L"logs";
    const fs::path logPath = dir / L"desktop-events.jsonl";
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) return;
    constexpr uintmax_t kMaxBytes = 256 * 1024;
    const uintmax_t currentSize = fs::file_size(logPath, ec);
    if (!ec && currentSize >= kMaxBytes) {
        fs::remove(dir / L"desktop-events.2.jsonl", ec);
        ec.clear();
        fs::rename(dir / L"desktop-events.1.jsonl", dir / L"desktop-events.2.jsonl", ec);
        ec.clear();
        fs::rename(logPath, dir / L"desktop-events.1.jsonl", ec);
        if (ec) return;
    }
    static const ULONGLONG started = GetTickCount64();
    std::ofstream log(logPath, std::ios::binary | std::ios::app);
    if (log) log << "{\"elapsed_ms\":" << (GetTickCount64() - started) << ",\"process\":\"updater\",\"state\":\""
        << state << "\",\"stage\":\"" << stage << "\"}\n";
}

std::string AsciiFromWide(const std::wstring& value) {
    std::string result;
    result.reserve(value.size());
    for (wchar_t ch : value) {
        if (ch < 0 || ch > 0x7f) return {};
        result.push_back(static_cast<char>(ch));
    }
    return result;
}

bool WriteTransactionState(const std::wstring& state, DWORD setupExitCode = 0) {
    const std::string attemptId = AsciiFromWide(g_attempt_id);
    const std::string targetVersion = AsciiFromWide(g_target_version);
    const std::string stateAscii = AsciiFromWide(state);
    const std::string stageAscii = AsciiFromWide(g_update_stage);
    if (attemptId.empty() || targetVersion.empty() || stateAscii.empty() || stageAscii.empty()) return false;
    const fs::path root(g_attempt_dir);
    const fs::path tempPath = root / L"transaction.json.tmp";
    const fs::path statePath = root / L"transaction.json";
    const std::string body = "{\"schema_version\":1,\"attempt_id\":\"" +
        attemptId + "\",\"target_version\":\"" + targetVersion + "\",\"state\":\"" +
        stateAscii + "\",\"failure_stage\":\"" + stageAscii + "\",\"setup_exit_code\":" +
        std::to_string(setupExitCode) + "}\n";
    HANDLE file = CreateFileW(tempPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = WriteFile(file, body.data(), static_cast<DWORD>(body.size()), &written, nullptr) &&
        written == body.size() && FlushFileBuffers(file);
    CloseHandle(file);
    if (!ok || !MoveFileExW(tempPath.c_str(), statePath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tempPath.c_str());
        return false;
    }
    RecordUpdaterDiagnosticEvent(stateAscii, stageAscii);
    return true;
}

std::wstring GetInstalledExecutableVersion(const fs::path& executable) {
    DWORD ignored = 0;
    const DWORD size = GetFileVersionInfoSizeW(executable.c_str(), &ignored);
    if (!size) return {};
    std::vector<BYTE> data(size);
    if (!GetFileVersionInfoW(executable.c_str(), 0, size, data.data())) return {};
    VS_FIXEDFILEINFO* info = nullptr;
    UINT infoSize = 0;
    if (!VerQueryValueW(data.data(), L"\\", reinterpret_cast<void**>(&info), &infoSize) ||
        !info || infoSize < sizeof(VS_FIXEDFILEINFO) || info->dwSignature != 0xFEEF04BD) return {};
    std::wstring version = std::to_wstring(HIWORD(info->dwProductVersionMS)) + L"." +
        std::to_wstring(LOWORD(info->dwProductVersionMS)) + L"." +
        std::to_wstring(HIWORD(info->dwProductVersionLS)) + L"." +
        std::to_wstring(LOWORD(info->dwProductVersionLS));
    if (version.size() >= 2 && version.compare(version.size() - 2, 2, L".0") == 0) version.resize(version.size() - 2);
    return version;
}

std::wstring GetInstalledVersion(bool allUsers, const fs::path& installDir) {
    const std::wstring executableVersion = GetInstalledExecutableVersion(installDir / L"FirewallMigrationTool.exe");
    if (!executableVersion.empty()) return executableVersion;
    const wchar_t* subkey = kUninstallSubkey;
    HKEY key = nullptr;
    HKEY root = allUsers ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
    if (RegOpenKeyExW(root, subkey, 0, KEY_QUERY_VALUE, &key) == ERROR_SUCCESS) {
        wchar_t value[128] = {};
        DWORD bytes = sizeof(value);
        DWORD type = 0;
        const bool ok = RegQueryValueExW(key, L"DisplayVersion", nullptr, &type,
            reinterpret_cast<BYTE*>(value), &bytes) == ERROR_SUCCESS && type == REG_SZ;
        RegCloseKey(key);
        if (ok) return value;
    }
    return {};
}

bool SamePath(const std::wstring& left, const std::wstring& right) {
    auto fullPath = [](const std::wstring& value) {
        std::wstring full(32768, L'\0');
        DWORD length = GetFullPathNameW(value.c_str(), static_cast<DWORD>(full.size()), full.data(), nullptr);
        if (!length || length >= full.size()) return std::wstring{};
        full.resize(length);
        while (full.size() > 3 && (full.back() == L'\\' || full.back() == L'/')) full.pop_back();
        return full;
    };
    const std::wstring normalizedLeft = fullPath(left);
    const std::wstring normalizedRight = fullPath(right);
    return !normalizedLeft.empty() && !normalizedRight.empty() &&
        CompareStringOrdinal(normalizedLeft.c_str(), -1, normalizedRight.c_str(), -1, TRUE) == CSTR_EQUAL;
}

std::wstring GetInstallDir(bool& allUsers, const std::wstring& requested = {}) {
    wchar_t path[MAX_PATH] = {};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", path, MAX_PATH);
    if (!n || n >= MAX_PATH) return {};
    bool registryKeyFound = false;
    bool registryPathMismatch = false;
    HKEY key = nullptr;
    const wchar_t* subkey = kUninstallSubkey;
    REGSAM views[] = {KEY_WOW64_64KEY, 0};
    for (HKEY root : {HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE}) {
        for (REGSAM view : views) {
            if (RegOpenKeyExW(root, subkey, 0, KEY_QUERY_VALUE | view, &key) == ERROR_SUCCESS) {
                registryKeyFound = true;
                wchar_t value[MAX_PATH] = {};
                DWORD bytes = sizeof(value);
                DWORD type = 0;
                const bool ok = RegQueryValueExW(key, L"InstallLocation", nullptr, &type, reinterpret_cast<BYTE*>(value), &bytes) == ERROR_SUCCESS && type == REG_SZ;
                RegCloseKey(key);
                if (ok && value[0]) {
                    if (requested.empty() || SamePath(value, requested)) {
                        RecordUpdaterDiagnosticEvent("install_dir_registry_match", "resolve_install_directory");
                        allUsers = root == HKEY_LOCAL_MACHINE;
                        return value;
                    }
                    registryPathMismatch = true;
                }
            }
        }
    }
    if (!requested.empty()) {
        const std::wstring localRoot = std::wstring(path) + L"\\";
        std::wstring normalizedRequested(32768, L'\0');
        DWORD requestedLength = GetFullPathNameW(requested.c_str(), static_cast<DWORD>(normalizedRequested.size()), normalizedRequested.data(), nullptr);
        if (requestedLength && requestedLength < normalizedRequested.size()) {
            normalizedRequested.resize(requestedLength);
            std::wstring normalizedLocal(32768, L'\0');
            DWORD localLength = GetFullPathNameW(localRoot.c_str(), static_cast<DWORD>(normalizedLocal.size()), normalizedLocal.data(), nullptr);
            if (localLength && localLength < normalizedLocal.size()) {
                normalizedLocal.resize(localLength);
                if (normalizedLocal.back() != L'\\') normalizedLocal.push_back(L'\\');
                if (normalizedRequested.size() > normalizedLocal.size() &&
                    CompareStringOrdinal(normalizedRequested.c_str(), static_cast<int>(normalizedLocal.size()),
                        normalizedLocal.c_str(), static_cast<int>(normalizedLocal.size()), TRUE) == CSTR_EQUAL) {
                    RecordUpdaterDiagnosticEvent("install_dir_localappdata_match", "resolve_install_directory");
                    allUsers = false;
                    return normalizedRequested;
                }
            }
        }
    }
    RecordUpdaterDiagnosticEvent(registryPathMismatch ? "install_dir_registry_path_mismatch" :
        (registryKeyFound ? "install_dir_registry_value_missing" : "install_dir_registry_key_missing"),
        "resolve_install_directory");
    RecordUpdaterDiagnosticEvent("install_dir_localappdata_mismatch", "resolve_install_directory");
    return {};
}

bool CopyInstallTree(const fs::path& source, const fs::path& destination) {
    std::error_code ec;
    if (!fs::is_directory(source, ec) || fs::is_symlink(source, ec)) return false;
    fs::remove_all(destination, ec);
    if (ec) return false;
    fs::create_directories(destination, ec);
    if (ec) return false;
    for (fs::recursive_directory_iterator it(source, ec), end; it != end; it.increment(ec)) {
        if (ec) return false;
        const fs::file_status status = it->symlink_status(ec);
        if (ec || fs::is_symlink(status)) return false;
        const fs::path target = destination / it->path().lexically_relative(source);
        if (fs::is_directory(status)) {
            fs::create_directories(target, ec);
            if (ec) return false;
        } else if (fs::is_regular_file(status)) {
            fs::create_directories(target.parent_path(), ec);
            if (ec || !fs::copy_file(it->path(), target, fs::copy_options::overwrite_existing, ec) || ec) return false;
        } else {
            return false;
        }
    }
    return !ec;
}

bool IsProcessElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elevation{};
    DWORD bytes = 0;
    const bool elevated = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &bytes) && elevation.TokenIsElevated != 0;
    CloseHandle(token);
    return elevated;
}

int RunMaintenanceMode(int argc, wchar_t** argv, const std::wstring& attemptId,
    const std::wstring& requestedInstallDir, const std::wstring& requestedAttemptDir) {
    if (attemptId.size() != 32 || !std::all_of(attemptId.begin(), attemptId.end(), [](wchar_t c) {
        return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f');
    })) return 10;
    bool allUsers = false;
    const std::wstring installDir = GetInstallDir(allUsers, requestedInstallDir);
    if (installDir.empty() || !SamePath(installDir, requestedInstallDir)) return 11;
    const fs::path attemptDir(requestedAttemptDir);
    if (attemptDir.empty() || attemptDir.filename() != attemptId || attemptDir.parent_path().filename() != L"updates" ||
        attemptDir.parent_path().parent_path().filename() != kAppDataFolder || fs::is_symlink(attemptDir)) return 12;
    const fs::path backup = attemptDir / L"previous_install";
    const fs::path marker = attemptDir / L"backup_complete";
    const bool restore = HasArgument(argc, argv, L"--maintenance-restore");
    if (restore) {
        if (!fs::is_regular_file(marker) || !fs::is_directory(backup)) return 13;
        std::error_code ec;
        fs::remove_all(installDir, ec);
        if (ec || !CopyInstallTree(backup, installDir)) return 14;
        return 0;
    }
    if (!HasArgument(argc, argv, L"--maintenance-backup")) return 15;
    if (fs::is_regular_file(marker) && fs::is_directory(backup)) return 0;
    if (!CopyInstallTree(installDir, backup)) return 16;
    HANDLE markerFile = CreateFileW(marker.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (markerFile == INVALID_HANDLE_VALUE) return 17;
    const char complete[] = "complete\n";
    DWORD written = 0;
    const bool ok = WriteFile(markerFile, complete, sizeof(complete) - 1, &written, nullptr) && written == sizeof(complete) - 1 && FlushFileBuffers(markerFile);
    CloseHandle(markerFile);
    return ok ? 0 : 18;
}

bool RunElevatedMaintenance(bool restore, const std::wstring& installDir) {
    std::vector<wchar_t> exe(32768);
    DWORD length = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
    if (!length || length >= exe.size()) return false;
    const std::wstring mode = restore ? L"--maintenance-restore" : L"--maintenance-backup";
    const std::wstring args = L"--attempt-id " + g_attempt_id + L" --install-dir \"" + installDir +
        L"\" --attempt-dir \"" + g_attempt_dir + L"\" " + mode;
    SHELLEXECUTEINFOW launch{};
    launch.cbSize = sizeof(launch);
    launch.fMask = SEE_MASK_NOCLOSEPROCESS;
    launch.lpVerb = L"runas";
    launch.lpFile = exe.data();
    launch.lpParameters = args.c_str();
    launch.nShow = SW_HIDE;
    if (!ShellExecuteExW(&launch) || !launch.hProcess) return false;
    WaitForSingleObject(launch.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(launch.hProcess, &code);
    CloseHandle(launch.hProcess);
    return code == 0;
}

bool BackupInstalledVersion(const std::wstring& installDir, bool allUsers) {
    const fs::path backup = fs::path(g_attempt_dir) / L"previous_install";
    const fs::path marker = fs::path(g_attempt_dir) / L"backup_complete";
    if (fs::is_regular_file(marker) && fs::is_directory(backup)) return true;
    if (allUsers && !IsProcessElevated()) return RunElevatedMaintenance(false, installDir);
    if (!CopyInstallTree(installDir, backup)) return false;
    HANDLE markerFile = CreateFileW(marker.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (markerFile == INVALID_HANDLE_VALUE) return false;
    const char complete[] = "complete\n";
    DWORD written = 0;
    const bool ok = WriteFile(markerFile, complete, sizeof(complete) - 1, &written, nullptr) && written == sizeof(complete) - 1 && FlushFileBuffers(markerFile);
    CloseHandle(markerFile);
    return ok;
}

bool RestoreInstalledVersion(const std::wstring& installDir, bool allUsers) {
    if (allUsers && !IsProcessElevated()) return RunElevatedMaintenance(true, installDir);
    const fs::path marker = fs::path(g_attempt_dir) / L"backup_complete";
    const fs::path backup = fs::path(g_attempt_dir) / L"previous_install";
    if (!fs::is_regular_file(marker) || !fs::is_directory(backup)) {
        g_update_stage = L"rollback_backup_missing";
        RecordUpdaterDiagnosticEvent("rollback_failed", "rollback_backup_missing");
        return false;
    }
    std::error_code ec;
    fs::remove_all(installDir, ec);
    if (ec) {
        g_update_stage = L"rollback_remove_install_failed";
        RecordUpdaterDiagnosticEvent("rollback_failed", "rollback_remove_install_failed");
        return false;
    }
    if (!CopyInstallTree(backup, installDir)) {
        g_update_stage = L"rollback_copy_install_failed";
        RecordUpdaterDiagnosticEvent("rollback_failed", "rollback_copy_install_failed");
        return false;
    }
    const std::wstring restoredVersion = GetInstalledExecutableVersion(fs::path(installDir) / L"FirewallMigrationTool.exe");
    if (restoredVersion.empty()) {
        g_update_stage = L"rollback_restored_version_missing";
        RecordUpdaterDiagnosticEvent("rollback_failed", "rollback_restored_version_missing");
        return false;
    }
    HKEY root = allUsers ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, kUninstallSubkey, 0, KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
        g_update_stage = L"rollback_registry_open_failed";
        RecordUpdaterDiagnosticEvent("rollback_failed", "rollback_registry_open_failed");
        return false;
    }
    const DWORD bytes = static_cast<DWORD>((restoredVersion.size() + 1) * sizeof(wchar_t));
    const LONG status = RegSetValueExW(key, L"DisplayVersion", 0, REG_SZ,
        reinterpret_cast<const BYTE*>(restoredVersion.c_str()), bytes);
    RegCloseKey(key);
    if (status != ERROR_SUCCESS) {
        g_update_stage = L"rollback_registry_write_failed";
        RecordUpdaterDiagnosticEvent("rollback_failed", "rollback_registry_write_failed");
        return false;
    }
    g_update_stage = L"rollback_complete";
    return true;
}

bool VerifyDigest(const fs::path& file, const std::wstring& expected) {
    HANDLE h = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD object_len = 0, got = 0, hash_len = 0;
    bool ok = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_len), sizeof(object_len), &got, 0) == 0 &&
        BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hash_len), sizeof(hash_len), &got, 0) == 0;
    std::string object(object_len, '\0'), digest(hash_len, '\0');
    if (ok) ok = BCryptCreateHash(alg, &hash, reinterpret_cast<PUCHAR>(object.data()), object_len, nullptr, 0, 0) == 0;
    std::vector<char> buffer(1024 * 1024);
    DWORD read = 0;
    while (ok) {
        if (!ReadFile(h, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) { ok = false; break; }
        if (!read) break;
        ok = BCryptHashData(hash, reinterpret_cast<PUCHAR>(buffer.data()), read, 0) == 0;
    }
    if (ok) ok = BCryptFinishHash(hash, reinterpret_cast<PUCHAR>(digest.data()), hash_len, 0) == 0;
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(h);
    static constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring actual;
    for (unsigned char c : digest) { actual += hex[c >> 4]; actual += hex[c & 15]; }
    return ok && _wcsicmp(actual.c_str(), expected.c_str()) == 0;
}

std::string ManifestDigest(const std::string& manifest, const std::string& filename) {
    std::istringstream input(manifest);
    std::string line;
    while (std::getline(input, line)) {
        if (line.size() >= 3 && static_cast<unsigned char>(line[0]) == 0xEF &&
            static_cast<unsigned char>(line[1]) == 0xBB && static_cast<unsigned char>(line[2]) == 0xBF) line.erase(0, 3);
        std::istringstream fields(line);
        std::string digest, name;
        if (!(fields >> digest >> name)) continue;
        if (!name.empty() && name[0] == '*') name.erase(0, 1);
        if (name != filename || digest.size() != 64 ||
            !std::all_of(digest.begin(), digest.end(), [](unsigned char c) { return std::isxdigit(c) != 0; })) continue;
        return digest;
    }
    return {};
}

bool VerifyTrustedAuthenticode(const fs::path& file) {
    std::wstring expected(FWMIGRATE_STRINGIFY(FWMIGRATE_TRUSTED_PUBLISHER_SHA1),
        FWMIGRATE_STRINGIFY(FWMIGRATE_TRUSTED_PUBLISHER_SHA1) + strlen(FWMIGRATE_STRINGIFY(FWMIGRATE_TRUSTED_PUBLISHER_SHA1)));
    wchar_t configured[128] = {};
    DWORD length = GetEnvironmentVariableW(L"FWMIGRATE_TRUSTED_PUBLISHER_SHA1", configured, _countof(configured));
    if (length) {
        if (length >= _countof(configured)) return false;
        expected.assign(configured, length);
    }
    if (expected == L"0" || expected.empty()) return true;
    if (expected.size() != 40 || !std::all_of(expected.begin(), expected.end(), [](wchar_t c) {
        return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F');
    })) return false;
    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = file.c_str();
    WINTRUST_DATA trust{};
    trust.cbStruct = sizeof(trust);
    trust.dwUIChoice = WTD_UI_NONE;
    trust.fdwRevocationChecks = WTD_REVOKE_NONE;
    trust.dwUnionChoice = WTD_CHOICE_FILE;
    trust.pFile = &fileInfo;
    trust.dwStateAction = WTD_STATEACTION_VERIFY;
    trust.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &policy, &trust);
    if (status != ERROR_SUCCESS) {
        trust.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nullptr, &policy, &trust);
        return false;
    }
    CRYPT_PROVIDER_DATA* provider = WTHelperProvDataFromStateData(trust.hWVTStateData);
    CRYPT_PROVIDER_SGNR* signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : nullptr;
    CRYPT_PROVIDER_CERT* certificate = signer ? WTHelperGetProvCertFromChain(signer, 0) : nullptr;
    BYTE thumbprint[20] = {};
    DWORD thumbprintSize = sizeof(thumbprint);
    bool ok = certificate && CertGetCertificateContextProperty(certificate->pCert, CERT_SHA1_HASH_PROP_ID,
        thumbprint, &thumbprintSize) && thumbprintSize == sizeof(thumbprint);
    trust.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &trust);

    static constexpr wchar_t hex[] = L"0123456789ABCDEF";
    std::wstring actual;
    if (ok) for (BYTE byte : thumbprint) { actual += hex[byte >> 4]; actual += hex[byte & 15]; }
    return ok && _wcsicmp(actual.c_str(), expected.c_str()) == 0;
}

void SetStatusText(const wchar_t* message) {
    {
        std::lock_guard<std::mutex> lock(g_ui_mutex);
        g_status_text = message ? message : L"";
    }
    if (g_window) PostMessageW(g_window, WM_APP_UI_UPDATE, 0, 0);
}

void ShowFailure(const wchar_t* message, DWORD setupExitCode = 0) {
    WriteTransactionState(g_failure_state, setupExitCode);
    g_can_close = true;
    g_failed = true;
    SetStatusText(message);
}

void RunUpdate() {
    const fs::path installer = fs::path(g_attempt_dir) / fs::path(g_setup_path);
    g_log_path = fs::path(g_attempt_dir).append(L"setup.log").wstring();
    g_update_stage = L"verify_installer_digest";
    const std::string handoff = ReadText(fs::path(g_attempt_dir) / L"handoff.json");
    const std::wstring recordedDigest = JsonString(handoff, "sha256");
    const std::string manifest = ReadText(fs::path(g_attempt_dir) / L"SHA256SUMS.txt");
    const std::string manifestSignature = ReadText(fs::path(g_attempt_dir) / L"SHA256SUMS.txt.sig");
    if (manifest.empty() || manifest.size() > 1024 * 1024 || !VerifySignedUpdateManifest(manifest, manifestSignature)) {
        ShowFailure(L"Update verification failed."); return;
    }
    const std::string manifestDigest = ManifestDigest(manifest, AsciiFromWide(fs::path(g_setup_path).filename().wstring()));
    if (manifestDigest.empty() ||
        _stricmp(AsciiFromWide(recordedDigest).c_str(), manifestDigest.c_str()) != 0 ||
        !VerifyDigest(installer, recordedDigest) || !VerifyTrustedAuthenticode(installer)) {
        ShowFailure(L"Update verification failed."); return;
    }
    g_update_stage = L"resolve_install_directory";
    if (!WriteTransactionState(L"waiting_for_shutdown")) {
        ShowFailure(L"Could not record update status. Update setup was not started."); return;
    }
    SetStatusText(L"Closing Firewall Migration Tool…");
    bool allUsers = false;
    const std::wstring installDir = GetInstallDir(allUsers, g_requested_install_dir);
    if (installDir.empty()) { ShowFailure(L"Could not find the installed application. View the setup log."); return; }
    const std::wstring launcherPath = (fs::path(installDir) / L"FirewallMigrationTool.exe").wstring();
    const std::wstring backendPath = (fs::path(installDir) / L"backend" / L"fwmigrate-server.exe").wstring();
    g_update_stage = L"verify_application_processes";
    HANDLE launcherWaitHandle = OpenVerifiedProcess(g_launcher_pid, launcherPath);
    HANDLE backend = OpenVerifiedProcess(g_backend_pid, backendPath);
    if ((g_launcher_pid && !launcherWaitHandle && !ProcessHasExitedOrDoesNotExist(g_launcher_pid)) ||
        (g_backend_pid && !backend && !ProcessHasExitedOrDoesNotExist(g_backend_pid))) {
        if (launcherWaitHandle) CloseHandle(launcherWaitHandle);
        if (backend) CloseHandle(backend);
        ShowFailure(L"Could not verify the running application processes. Update setup was not started."); return;
    }
    if (launcherWaitHandle && WaitForSingleObject(launcherWaitHandle, 30000) == WAIT_TIMEOUT) {
        g_update_stage = L"terminate_verified_launcher";
        if (!TerminateProcess(launcherWaitHandle, ERROR_PROCESS_ABORTED) ||
            WaitForSingleObject(launcherWaitHandle, 5000) != WAIT_OBJECT_0) {
            CloseHandle(launcherWaitHandle);
            if (backend) CloseHandle(backend);
            ShowFailure(L"The verified app process could not be stopped. Update setup was not started."); return;
        }
    }
    if (backend && WaitForSingleObject(backend, 5000) == WAIT_TIMEOUT) {
        // The launcher Job Object normally closes and reaps its backend. This is a
        // final bounded fallback against the already path-verified backend handle.
        g_update_stage = L"terminate_verified_backend";
        if (!TerminateProcess(backend, ERROR_PROCESS_ABORTED) ||
            WaitForSingleObject(backend, 5000) != WAIT_OBJECT_0) {
            if (launcherWaitHandle) CloseHandle(launcherWaitHandle);
            CloseHandle(backend);
            ShowFailure(L"The verified backend process could not be stopped. Update setup was not started."); return;
        }
    }
    if ((launcherWaitHandle && WaitForSingleObject(launcherWaitHandle, 0) != WAIT_OBJECT_0) ||
        (backend && WaitForSingleObject(backend, 0) != WAIT_OBJECT_0)) {
        if (launcherWaitHandle) CloseHandle(launcherWaitHandle);
        if (backend) CloseHandle(backend);
        ShowFailure(L"The app did not close in time. Update setup was not started."); return;
    }
    if (launcherWaitHandle) CloseHandle(launcherWaitHandle);
    if (backend) CloseHandle(backend);
    g_update_stage = L"backup_previous_installation";
    if (!BackupInstalledVersion(installDir, allUsers)) {
        ShowFailure(L"Could not preserve the current installation. Update setup was not started."); return;
    }
    if (!WriteTransactionState(L"backed_up")) {
        ShowFailure(L"Could not record the installation backup. Update setup was not started."); return;
    }
    auto rollback = [&](const wchar_t* successMessage, const wchar_t* failureMessage, DWORD exitCode = 0) {
        g_update_stage = L"rollback_previous_installation";
        WriteTransactionState(L"rollback_started", exitCode);
        const bool restored = RestoreInstalledVersion(installDir, allUsers);
        g_failure_state = restored ? L"rolled_back" : L"rollback_failed";
        ShowFailure(restored ? successMessage : failureMessage, exitCode);
    };
    g_update_stage = L"record_installing_state";
    fs::path launcherExe = fs::path(installDir) / L"FirewallMigrationTool.exe";
    SetStatusText(L"Installing update…");
    if (!WriteTransactionState(L"installing")) {
        ShowFailure(L"Could not record update status. Update setup was not started."); return;
    }
    std::wstring args = (allUsers ? L"/ALLUSERS " : L"/CURRENTUSER ") + std::wstring(L"/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /NORESTARTAPPLICATIONS /FORCECLOSEAPPLICATIONS /DIR=\"") + installDir + L"\" /LOG=\"" + g_log_path + L"\"";
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei); sei.fMask = SEE_MASK_NOCLOSEPROCESS; sei.lpVerb = allUsers ? L"runas" : nullptr; sei.lpFile = installer.c_str(); sei.lpParameters = args.c_str(); sei.nShow = SW_SHOWNORMAL;
    g_update_stage = L"start_installer";
    if (!ShellExecuteExW(&sei) || !sei.hProcess) { ShowFailure(L"Setup was cancelled or could not start. View the setup log."); return; }
    WaitForSingleObject(sei.hProcess, INFINITE);
    DWORD code = 1; GetExitCodeProcess(sei.hProcess, &code); CloseHandle(sei.hProcess);
    if (code != 0) {
        rollback(L"Update setup failed. The previous version was restored.", L"Update setup failed and the previous version could not be restored.", code); return;
    }
    g_update_stage = L"verify_installed_version";
    if (!WriteTransactionState(L"installed") || _wcsicmp(GetInstalledVersion(allUsers, installDir).c_str(), g_target_version.c_str()) != 0) {
        rollback(L"Installed version verification failed. The previous version was restored.", L"Installed version verification failed and rollback could not restore the previous version."); return;
    }
    SetStatusText(L"Opening Firewall Migration Tool…");
    g_update_stage = L"record_health_check_state";
    if (!WriteTransactionState(L"health_check")) {
        ShowFailure(L"Could not record update status. The app was installed but readiness is unverified."); return;
    }
    const std::wstring app = launcherExe.wstring();
    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
    g_ready_event = std::wstring(kRenderEventPrefix) + g_attempt_id;
    HANDLE renderReady = CreateEventW(nullptr, TRUE, FALSE, g_ready_event.c_str());
    if (!renderReady) {
        rollback(L"App readiness monitoring failed. The previous version was restored.", L"App readiness monitoring failed and rollback could not restore the previous version."); return;
    }
    std::wstring cmd = L"\"" + app + L"\" --render-ready-event \"" + g_ready_event + L"\"";
    std::vector<wchar_t> buf(cmd.begin(), cmd.end()); buf.push_back(0);
    g_update_stage = L"launch_updated_app";
    if (!CreateProcessW(launcherExe.c_str(), buf.data(), nullptr, nullptr, FALSE, 0, nullptr, installDir.c_str(), &si, &pi)) {
        CloseHandle(renderReady);
        rollback(L"The updated app could not reopen. The previous version was restored.", L"The updated app could not reopen and rollback could not restore the previous version."); return;
    }
    CloseHandle(pi.hThread);
    HANDLE waits[] = {renderReady, pi.hProcess};
    DWORD ready = WaitForMultipleObjects(2, waits, FALSE, 60000);
    CloseHandle(renderReady);
    if (ready != WAIT_OBJECT_0) {
        g_update_stage = L"wait_for_render_readiness";
        bool processStopped = WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0;
        HANDLE verifiedLauncher = processStopped ? nullptr : OpenVerifiedProcess(pi.dwProcessId, launcherExe.wstring());
        if (verifiedLauncher) {
            processStopped = TerminateProcess(verifiedLauncher, ERROR_PROCESS_ABORTED) &&
                WaitForSingleObject(verifiedLauncher, 5000) == WAIT_OBJECT_0;
            CloseHandle(verifiedLauncher);
        }
        CloseHandle(pi.hProcess);
        if (!processStopped) {
            g_failure_state = L"rollback_failed";
            ShowFailure(L"The updated app did not become ready and could not be stopped safely. The previous version remains backed up."); return;
        }
        rollback(L"The updated app failed its readiness check. The previous version was restored.", L"The updated app failed its readiness check and rollback could not restore the previous version."); return;
    }
    CloseHandle(pi.hProcess);
    g_update_stage = L"healthy";
    if (!WriteTransactionState(L"healthy")) {
        ShowFailure(L"The app opened, but update completion could not be recorded."); return;
    }
    std::error_code cleanupError;
    fs::remove_all(fs::path(g_attempt_dir) / L"previous_install", cleanupError);
    DeleteFileW((fs::path(g_attempt_dir) / L"backup_complete").c_str());
    DeleteFileW(installer.c_str());
    DeleteFileW((fs::path(g_attempt_dir) / L"handoff.json").c_str());
    g_can_close = true;
    PostMessageW(g_window, WM_CLOSE, 0, 0);
}

void RunRollbackRecovery() {
    g_update_stage = L"recover_rollback";
    bool allUsers = false;
    const std::wstring installDir = GetInstallDir(allUsers, g_requested_install_dir);
    const bool restored = !installDir.empty() && RestoreInstalledVersion(installDir, allUsers);
    g_failure_state = restored ? L"rolled_back" : L"rollback_failed";
    ShowFailure(restored ? L"The previous version was restored after an interrupted rollback." :
        L"Interrupted rollback could not restore the previous version. Keep this window open and review the update files.");
}

struct ThemeColors {
    COLORREF surface;
    COLORREF surfaceMuted;
    COLORREF textHeading;
    COLORREF textMain;
    COLORREF textMuted;
    COLORREF primary;
    COLORREF danger;
    COLORREF line;
};

ThemeColors GetThemeColors(bool dark) {
    if (dark) {
        return {
            RGB(0x0F, 0x17, 0x2A), // --surface (#0f172a)
            RGB(0x1E, 0x29, 0x3B), // --surface-muted (#1e293b)
            RGB(0xF8, 0xFA, 0xFC), // --text-heading (#f8fafc)
            RGB(0xE2, 0xE8, 0xF0), // --text-main (#e2e8f0)
            RGB(0x94, 0xA3, 0xB8), // --text-muted (#94a3b8)
            RGB(0x3B, 0x82, 0xF6), // --color-primary (#3b82f6)
            RGB(0xEF, 0x44, 0x44), // --danger (#ef4444)
            RGB(0x33, 0x41, 0x55), // --line-divider (#334155)
        };
    }
    return {
        RGB(0xFF, 0xFF, 0xFF), // --surface (#ffffff)
        RGB(0xF1, 0xF5, 0xF9), // --surface-muted (#f1f5f9)
        RGB(0x0F, 0x17, 0x2A), // --text-heading (#0f172a)
        RGB(0x1E, 0x29, 0x3B), // --text-main (#1e293b)
        RGB(0x64, 0x74, 0x8B), // --text-muted (#64748b)
        RGB(0x25, 0x63, 0xEB), // --color-primary (#2563eb)
        RGB(0xDC, 0x26, 0x26), // --danger (#dc2626)
        RGB(0xE2, 0xE8, 0xF0), // subtle track border (#e2e8f0)
    };
}

bool IsSystemDarkMode() {
    DWORD value = 1;
    DWORD size = sizeof(value);
    if (RegGetValueW(
            HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
            L"AppsUseLightTheme",
            RRF_RT_REG_DWORD,
            nullptr,
            &value,
            &size) == ERROR_SUCCESS) {
        return value == 0;
    }
    return false;
}

void ApplyDwmDarkMode(HWND hwnd, bool useDark) {
    HMODULE dwmapi = LoadLibraryW(L"dwmapi.dll");
    if (!dwmapi) return;
    using DwmSetWindowAttributeFn = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
    auto set_attr = reinterpret_cast<DwmSetWindowAttributeFn>(
        GetProcAddress(dwmapi, "DwmSetWindowAttribute"));
    if (set_attr) {
        BOOL dark = useDark ? TRUE : FALSE;
        constexpr DWORD kDwmwaUseImmersiveDarkMode = 20;
        constexpr DWORD kDwmwaUseImmersiveDarkModeBefore20H1 = 19;
        if (FAILED(set_attr(hwnd, kDwmwaUseImmersiveDarkMode, &dark, sizeof(dark)))) {
            set_attr(hwnd, kDwmwaUseImmersiveDarkModeBefore20H1, &dark, sizeof(dark));
        }
    }
    FreeLibrary(dwmapi);
}

int ScaleDpi(int value, UINT dpi) {
    return MulDiv(value, static_cast<int>(dpi ? dpi : 96), 96);
}

void RebuildFontsAndBrushes(HWND hwnd, UINT dpi) {
    g_window_dpi = dpi ? dpi : 96;
    if (g_font_heading) { DeleteObject(g_font_heading); g_font_heading = nullptr; }
    if (g_font_body) { DeleteObject(g_font_body); g_font_body = nullptr; }
    if (g_bg_brush) { DeleteObject(g_bg_brush); g_bg_brush = nullptr; }

    g_font_heading = CreateFontW(
        -MulDiv(11, static_cast<int>(g_window_dpi), 72), 0, 0, 0, FW_SEMIBOLD,
        FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    g_font_body = CreateFontW(
        -MulDiv(10, static_cast<int>(g_window_dpi), 72), 0, 0, 0, FW_NORMAL,
        FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");

    const ThemeColors theme = GetThemeColors(g_dark_mode);
    g_bg_brush = CreateSolidBrush(theme.surface);
    if (g_log) {
        SendMessageW(g_log, WM_SETFONT, reinterpret_cast<WPARAM>(g_font_body), TRUE);
        SetWindowTheme(g_log, g_dark_mode ? L"DarkMode_Explorer" : L"Explorer", nullptr);
    }
    if (g_close) {
        SendMessageW(g_close, WM_SETFONT, reinterpret_cast<WPARAM>(g_font_body), TRUE);
        SetWindowTheme(g_close, g_dark_mode ? L"DarkMode_Explorer" : L"Explorer", nullptr);
    }
    if (hwnd) ApplyDwmDarkMode(hwnd, g_dark_mode);
}

RECT GetActiveWorkArea(HWND hwnd) {
    RECT workArea{0, 0, 1440, 900};
    HMONITOR mon = hwnd
        ? MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST)
        : MonitorFromPoint(POINT{0, 0}, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (GetMonitorInfoW(mon, &mi)) {
        workArea = mi.rcWork;
    } else {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);
    }
    return workArea;
}

std::wstring GetHeadingText() {
    if (g_failed) return L"Update did not complete";
    if (!g_target_version.empty()) {
        return L"Updating Firewall Migration Tool  \x00B7  v" + g_target_version;
    }
    return L"Updating Firewall Migration Tool";
}

struct UpdaterLayout {
    RECT headingRect{};
    RECT statusRect{};
    RECT progressRect{};
    RECT logBtnRect{};
    RECT closeBtnRect{};
    int requiredClientH = 0;
};

UpdaterLayout ComputeUpdaterLayout(HWND hwnd, int clientW, int clientH, UINT dpi) {
    UpdaterLayout layout{};
    const int padX = std::max(ScaleDpi(18, dpi), clientW / 18);
    const int padY = std::max(ScaleDpi(16, dpi), clientH / 8);
    const int contentW = std::max(ScaleDpi(120, dpi), clientW - 2 * padX);
    const int gapSmall = ScaleDpi(6, dpi);
    const int gapMedium = ScaleDpi(14, dpi);

    std::wstring statusCopy;
    {
        std::lock_guard<std::mutex> lock(g_ui_mutex);
        statusCopy = g_status_text;
    }
    const std::wstring heading = GetHeadingText();

    HDC hdc = GetDC(hwnd);
    HGDIOBJ oldFont = nullptr;
    RECT headMeasure{0, 0, contentW, 0};
    if (hdc) {
        if (g_font_heading) oldFont = SelectObject(hdc, g_font_heading);
        DrawTextW(hdc, heading.c_str(), -1, &headMeasure, DT_LEFT | DT_SINGLELINE | DT_CALCRECT | DT_NOPREFIX);
        if (g_font_body) SelectObject(hdc, g_font_body);
    }
    const int headH = std::max(ScaleDpi(20, dpi), static_cast<int>(headMeasure.bottom - headMeasure.top));

    RECT statusMeasure{0, 0, contentW, 0};
    if (hdc && !statusCopy.empty()) {
        DrawTextW(hdc, statusCopy.c_str(), -1, &statusMeasure, DT_LEFT | DT_WORDBREAK | DT_CALCRECT | DT_NOPREFIX);
    }
    if (hdc) {
        if (oldFont) SelectObject(hdc, oldFont);
        ReleaseDC(hwnd, hdc);
    }
    const int statusH = std::max(ScaleDpi(18, dpi), static_cast<int>(statusMeasure.bottom - statusMeasure.top));

    int y = padY;
    layout.headingRect = {padX, y, padX + contentW, y + headH};
    y += headH + gapSmall;

    layout.statusRect = {padX, y, padX + contentW, y + statusH};
    y += statusH + gapMedium;

    const int trackH = std::max(ScaleDpi(6, dpi), clientH / 22);
    layout.progressRect = {padX, y, padX + contentW, y + trackH};

    if (g_failed) {
        const int btnH = ScaleDpi(30, dpi);
        const int logBtnW = std::min(contentW / 2, ScaleDpi(136, dpi));
        const int closeBtnW = std::min(contentW / 3, ScaleDpi(88, dpi));
        const int btnGap = ScaleDpi(8, dpi);
        const int btnY = y + ScaleDpi(4, dpi);
        layout.logBtnRect = {padX, btnY, padX + logBtnW, btnY + btnH};
        layout.closeBtnRect = {padX + logBtnW + btnGap, btnY, padX + logBtnW + btnGap + closeBtnW, btnY + btnH};
        layout.requiredClientH = btnY + btnH + padY;
    } else {
        layout.requiredClientH = y + trackH + padY;
    }
    return layout;
}

void ComputeRelativeWindowRect(HWND hwnd, UINT dpi, int minClientH, RECT& outWinRect, bool recenter) {
    const RECT workArea = GetActiveWorkArea(hwnd);
    const int workW = std::max(1, static_cast<int>(workArea.right - workArea.left));
    const int workH = std::max(1, static_cast<int>(workArea.bottom - workArea.top));

    const int clientW = std::min(
        static_cast<int>(workW * 0.90),
        std::clamp(static_cast<int>(workW * 0.28), ScaleDpi(380, dpi), ScaleDpi(520, dpi)));
    const int baseClientH = std::clamp(
        static_cast<int>(workH * 0.16), ScaleDpi(126, dpi), ScaleDpi(176, dpi));
    const int clientH = std::min(
        static_cast<int>(workH * 0.85),
        std::max(baseClientH, minClientH));

    RECT winRect{0, 0, clientW, clientH};
    constexpr DWORD kStyle = WS_CAPTION | WS_SYSMENU;
    constexpr DWORD kExStyle = WS_EX_TOPMOST;
    if (!AdjustWindowRectExForDpi(&winRect, kStyle, FALSE, kExStyle, dpi)) {
        AdjustWindowRectEx(&winRect, kStyle, FALSE, kExStyle);
    }
    const int winW = std::min(workW, static_cast<int>(winRect.right - winRect.left));
    const int winH = std::min(workH, static_cast<int>(winRect.bottom - winRect.top));

    if (recenter || !hwnd) {
        const int posX = workArea.left + std::max(0, (workW - winW) / 2);
        const int posY = workArea.top + std::max(0, (workH - winH) / 2);
        outWinRect = {posX, posY, posX + winW, posY + winH};
    } else {
        RECT cur{};
        GetWindowRect(hwnd, &cur);
        const int posX = std::clamp(static_cast<int>(cur.left), static_cast<int>(workArea.left), static_cast<int>(workArea.right - winW));
        const int posY = std::clamp(static_cast<int>(cur.top), static_cast<int>(workArea.top), static_cast<int>(workArea.bottom - winH));
        outWinRect = {posX, posY, posX + winW, posY + winH};
    }
}

void LayoutUpdaterWindow(HWND hwnd, bool resizeIfNeeded) {
    RECT client{};
    GetClientRect(hwnd, &client);
    const int clientW = std::max(1, static_cast<int>(client.right - client.left));
    const int clientH = std::max(1, static_cast<int>(client.bottom - client.top));
    UpdaterLayout layout = ComputeUpdaterLayout(hwnd, clientW, clientH, g_window_dpi);

    if (resizeIfNeeded && layout.requiredClientH > clientH) {
        RECT newWin{};
        ComputeRelativeWindowRect(hwnd, g_window_dpi, layout.requiredClientH, newWin, true);
        SetWindowPos(hwnd, nullptr, newWin.left, newWin.top,
            newWin.right - newWin.left, newWin.bottom - newWin.top,
            SWP_NOZORDER | SWP_NOACTIVATE);
        GetClientRect(hwnd, &client);
        layout = ComputeUpdaterLayout(
            hwnd,
            std::max(1, static_cast<int>(client.right - client.left)),
            std::max(1, static_cast<int>(client.bottom - client.top)),
            g_window_dpi);
    }

    if (g_log) {
        SetWindowPos(g_log, nullptr,
            layout.logBtnRect.left, layout.logBtnRect.top,
            layout.logBtnRect.right - layout.logBtnRect.left,
            layout.logBtnRect.bottom - layout.logBtnRect.top,
            SWP_NOZORDER | SWP_NOACTIVATE);
        ShowWindow(g_log, g_failed ? SW_SHOW : SW_HIDE);
    }
    if (g_close) {
        SetWindowPos(g_close, nullptr,
            layout.closeBtnRect.left, layout.closeBtnRect.top,
            layout.closeBtnRect.right - layout.closeBtnRect.left,
            layout.closeBtnRect.bottom - layout.closeBtnRect.top,
            SWP_NOZORDER | SWP_NOACTIVATE);
        ShowWindow(g_close, g_failed ? SW_SHOW : SW_HIDE);
    }
    InvalidateRect(hwnd, nullptr, FALSE);
}

void PaintUpdaterWindow(HWND hwnd) {
    PAINTSTRUCT ps{};
    HDC hdc = BeginPaint(hwnd, &ps);
    RECT client{};
    GetClientRect(hwnd, &client);
    const int clientW = std::max(1, static_cast<int>(client.right - client.left));
    const int clientH = std::max(1, static_cast<int>(client.bottom - client.top));

    HDC memDc = CreateCompatibleDC(hdc);
    HBITMAP memBmp = CreateCompatibleBitmap(hdc, clientW, clientH);
    HGDIOBJ oldBmp = memDc ? SelectObject(memDc, memBmp) : nullptr;
    HDC drawDc = memDc ? memDc : hdc;

    const ThemeColors theme = GetThemeColors(g_dark_mode);
    HBRUSH bg = CreateSolidBrush(theme.surface);
    FillRect(drawDc, &client, bg);
    DeleteObject(bg);

    const UpdaterLayout layout = ComputeUpdaterLayout(hwnd, clientW, clientH, g_window_dpi);
    SetBkMode(drawDc, TRANSPARENT);

    HGDIOBJ oldFont = nullptr;
    if (g_font_heading) oldFont = SelectObject(drawDc, g_font_heading);
    SetTextColor(drawDc, g_failed ? theme.danger : theme.textHeading);
    const std::wstring heading = GetHeadingText();
    RECT headRect = layout.headingRect;
    DrawTextW(drawDc, heading.c_str(), -1, &headRect, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

    std::wstring statusCopy;
    {
        std::lock_guard<std::mutex> lock(g_ui_mutex);
        statusCopy = g_status_text;
    }
    if (g_font_body) SelectObject(drawDc, g_font_body);
    SetTextColor(drawDc, g_failed ? theme.textMain : theme.textMuted);
    RECT statusRect = layout.statusRect;
    DrawTextW(drawDc, statusCopy.c_str(), -1, &statusRect, DT_LEFT | DT_TOP | DT_WORDBREAK | DT_NOPREFIX);

    if (!g_failed) {
        const RECT& tr = layout.progressRect;
        const int radius = static_cast<int>(tr.bottom - tr.top);
        HBRUSH trackBrush = CreateSolidBrush(theme.surfaceMuted);
        HPEN trackPen = CreatePen(PS_SOLID, 1, theme.line);
        HGDIOBJ oldBrush = SelectObject(drawDc, trackBrush);
        HGDIOBJ oldPen = SelectObject(drawDc, trackPen);
        RoundRect(drawDc, tr.left, tr.top, tr.right, tr.bottom, radius, radius);

        const int trackW = std::max(1, static_cast<int>(tr.right - tr.left));
        const int pillW = std::max(ScaleDpi(48, g_window_dpi), (trackW * 30) / 100);
        const float eased = 0.5f - 0.5f * std::cos(g_progress_phase * 3.14159265f);
        const int travel = std::max(0, trackW - pillW);
        const int pillLeft = tr.left + static_cast<int>(eased * static_cast<float>(travel));

        HBRUSH pillBrush = CreateSolidBrush(theme.primary);
        HPEN pillPen = CreatePen(PS_SOLID, 1, theme.primary);
        SelectObject(drawDc, pillBrush);
        SelectObject(drawDc, pillPen);
        RoundRect(drawDc, pillLeft, tr.top, pillLeft + pillW, tr.bottom, radius, radius);

        SelectObject(drawDc, oldBrush);
        SelectObject(drawDc, oldPen);
        DeleteObject(pillBrush);
        DeleteObject(pillPen);
        DeleteObject(trackBrush);
        DeleteObject(trackPen);
    }

    if (oldFont) SelectObject(drawDc, oldFont);
    if (memDc) {
        BitBlt(hdc, 0, 0, clientW, clientH, memDc, 0, 0, SRCCOPY);
        SelectObject(memDc, oldBmp);
        DeleteObject(memBmp);
        DeleteDC(memDc);
    }
    EndPaint(hwnd, &ps);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_CREATE) {
        g_dark_mode = IsSystemDarkMode();
        g_window_dpi = GetDpiForWindow(hwnd);
        if (!g_window_dpi) g_window_dpi = 96;
        g_log = CreateWindowW(L"BUTTON", L"View setup log", WS_CHILD | BS_PUSHBUTTON,
            0, 0, 0, 0, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kLogButtonId)), nullptr, nullptr);
        g_close = CreateWindowW(L"BUTTON", L"Close", WS_CHILD | BS_PUSHBUTTON,
            0, 0, 0, 0, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kCloseButtonId)), nullptr, nullptr);
        RebuildFontsAndBrushes(hwnd, g_window_dpi);
        ShowWindow(g_log, SW_HIDE);
        ShowWindow(g_close, SW_HIDE);
        LayoutUpdaterWindow(hwnd, false);
        SetTimer(hwnd, kProgressTimerId, 20, nullptr);
        return 0;
    }
    if (msg == WM_TIMER && wp == kProgressTimerId) {
        if (!g_failed) {
            g_progress_phase += 0.028f;
            if (g_progress_phase >= 2.0f) g_progress_phase -= 2.0f;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    if (msg == WM_APP_UI_UPDATE) {
        if (g_failed) KillTimer(hwnd, kProgressTimerId);
        LayoutUpdaterWindow(hwnd, true);
        return 0;
    }
    if (msg == WM_DPICHANGED) {
        const UINT newDpi = HIWORD(wp);
        RebuildFontsAndBrushes(hwnd, newDpi);
        const RECT* suggested = reinterpret_cast<const RECT*>(lp);
        if (suggested) {
            SetWindowPos(hwnd, nullptr, suggested->left, suggested->top,
                suggested->right - suggested->left, suggested->bottom - suggested->top,
                SWP_NOZORDER | SWP_NOACTIVATE);
        }
        LayoutUpdaterWindow(hwnd, true);
        return 0;
    }
    if (msg == WM_SETTINGCHANGE) {
        const bool nextDark = IsSystemDarkMode();
        if (nextDark != g_dark_mode) {
            g_dark_mode = nextDark;
            RebuildFontsAndBrushes(hwnd, g_window_dpi);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    if (msg == WM_SIZE) {
        LayoutUpdaterWindow(hwnd, false);
        return 0;
    }
    if (msg == WM_ERASEBKGND) {
        return 1;
    }
    if (msg == WM_PAINT) {
        PaintUpdaterWindow(hwnd);
        return 0;
    }
    if (msg == WM_COMMAND && LOWORD(wp) == kLogButtonId) {
        ShellExecuteW(hwnd, L"open", g_log_path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        return 0;
    }
    if (msg == WM_COMMAND && LOWORD(wp) == kCloseButtonId) {
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
        return 0;
    }
    if (msg == WM_CLOSE) { if (g_can_close) DestroyWindow(hwnd); return 0; }
    if (msg == WM_DESTROY) {
        KillTimer(hwnd, kProgressTimerId);
        if (g_font_heading) { DeleteObject(g_font_heading); g_font_heading = nullptr; }
        if (g_font_body) { DeleteObject(g_font_body); g_font_body = nullptr; }
        if (g_bg_brush) { DeleteObject(g_bg_brush); g_bg_brush = nullptr; }
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int) {
    int argc = 0; wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    g_attempt_id = ArgValue(argc, argv, L"--attempt-id"); g_ready_event = ArgValue(argc, argv, L"--ready-event");
    g_launcher_pid = wcstoul(ArgValue(argc, argv, L"--launcher-pid").c_str(), nullptr, 10);
    g_backend_pid = wcstoul(ArgValue(argc, argv, L"--backend-pid").c_str(), nullptr, 10);
    g_requested_install_dir = ArgValue(argc, argv, L"--install-dir");
    g_recovery_mode = HasArgument(argc, argv, L"--recovery");
    if (HasArgument(argc, argv, L"--maintenance-backup") || HasArgument(argc, argv, L"--maintenance-restore")) {
        const int code = RunMaintenanceMode(argc, argv, g_attempt_id, g_requested_install_dir,
            ArgValue(argc, argv, L"--attempt-dir"));
        if (argv) LocalFree(argv);
        return code;
    }
    if (argv) LocalFree(argv);
    if (!ValidAttempt(g_attempt_id)) return 2;
    g_update_mutex = CreateMutexW(nullptr, TRUE, kUpdateMutexName);
    if (!g_update_mutex || GetLastError() == ERROR_ALREADY_EXISTS) { if (g_update_mutex) CloseHandle(g_update_mutex); return 3; }
    wchar_t local[MAX_PATH] = {}; DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
    if (!n || n >= MAX_PATH) return 2;
    g_attempt_dir = (fs::path(local) / kAppDataFolder / L"updates" / g_attempt_id).wstring();
    const std::string record = ReadText(fs::path(g_attempt_dir) / L"handoff.json");
    const std::string transaction = ReadText(fs::path(g_attempt_dir) / L"transaction.json");
    g_rollback_recovery_mode = g_recovery_mode && JsonString(transaction, "state") == L"rollback_started";
    const std::wstring recordedId = JsonString(record, "attempt_id");
    g_setup_path = JsonString(record, "installer_basename");
    g_target_version = JsonString(record, "target_version");
    if (recordedId != g_attempt_id || record.find("\"schema_version\":1") == std::string::npos || g_setup_path.empty() ||
        g_target_version.empty() || !std::all_of(g_target_version.begin(), g_target_version.end(), [](wchar_t ch) {
            return (ch >= L'0' && ch <= L'9') || (ch >= L'a' && ch <= L'z') ||
                (ch >= L'A' && ch <= L'Z') || ch == L'.' || ch == L'+' || ch == L'-';
        }) || fs::path(g_setup_path).filename() != g_setup_path) return 2;
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    INITCOMMONCONTROLSEX controls{sizeof(INITCOMMONCONTROLSEX), ICC_STANDARD_CLASSES}; InitCommonControlsEx(&controls);
    WNDCLASSEXW wc{}; wc.cbSize = sizeof(wc); wc.lpfnWndProc = WndProc; wc.hInstance = instance;
    wc.lpszClassName = kUpdaterWindowClass;
    wc.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(1));
    wc.hIconSm = wc.hIcon;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassExW(&wc);
    UINT sysDpi = GetDpiForSystem();
    if (!sysDpi) sysDpi = 96;
    RECT initialWin{};
    ComputeRelativeWindowRect(nullptr, sysDpi, 0, initialWin, true);
    g_window = CreateWindowExW(
        WS_EX_TOPMOST, wc.lpszClassName, L"Firewall Migration Tool Update",
        WS_CAPTION | WS_SYSMENU,
        initialWin.left, initialWin.top,
        initialWin.right - initialWin.left, initialWin.bottom - initialWin.top,
        nullptr, nullptr, instance, nullptr);
    if (!g_window) return 2;
    ShowWindow(g_window, SW_SHOWNORMAL); UpdateWindow(g_window);
    if (g_recovery_mode) {
        HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, g_ready_event.c_str());
        if (!ready) ShowFailure(L"Native updater recovery could not acknowledge startup.");
        else {
            if (!g_rollback_recovery_mode && !WriteTransactionState(L"recovery_started")) ShowFailure(L"Could not record update recovery status.");
            else {
                SetEvent(ready);
                std::thread(g_rollback_recovery_mode ? RunRollbackRecovery : RunUpdate).detach();
            }
            CloseHandle(ready);
        }
    } else {
        HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, g_ready_event.c_str());
        if (!ready) ShowFailure(L"Native updater could not acknowledge startup.");
        else {
        if (!WriteTransactionState(L"started")) { ShowFailure(L"Could not record update status."); }
        else { SetEvent(ready); std::thread(RunUpdate).detach(); }
        CloseHandle(ready);
        }
    }
    MSG msg{}; while (GetMessageW(&msg, nullptr, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    if (g_update_mutex) { ReleaseMutex(g_update_mutex); CloseHandle(g_update_mutex); }
    return 0;
}
