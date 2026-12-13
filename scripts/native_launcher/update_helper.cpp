#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <commctrl.h>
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
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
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
HWND g_window = nullptr;
HWND g_status = nullptr;
HWND g_log = nullptr;
std::atomic<bool> g_can_close{false};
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

void ShowFailure(const wchar_t* message, DWORD setupExitCode = 0) {
    WriteTransactionState(g_failure_state, setupExitCode);
    g_can_close = true;
    SetWindowTextW(g_status, message);
    ShowWindow(g_log, SW_SHOW);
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
    SetWindowTextW(g_status, L"Closing Firewall Migration Tool…");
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
    SetWindowTextW(g_status, L"Installing update…");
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
    SetWindowTextW(g_status, L"Opening Firewall Migration Tool…");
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

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_CREATE) {
        g_status = CreateWindowW(L"STATIC", L"Closing Firewall Migration Tool…", WS_CHILD | WS_VISIBLE, 24, 24, 440, 28, hwnd, nullptr, nullptr, nullptr);
        CreateWindowW(PROGRESS_CLASSW, L"", WS_CHILD | WS_VISIBLE | PBS_MARQUEE, 24, 64, 440, 20, hwnd, nullptr, nullptr, nullptr);
        g_log = CreateWindowW(L"BUTTON", L"View setup log", WS_CHILD | BS_PUSHBUTTON, 24, 104, 140, 30, hwnd, reinterpret_cast<HMENU>(1), nullptr, nullptr);
        ShowWindow(g_log, SW_HIDE);
        return 0;
    }
    if (msg == WM_COMMAND && LOWORD(wp) == 1) { ShellExecuteW(hwnd, L"open", g_log_path.c_str(), nullptr, nullptr, SW_SHOWNORMAL); return 0; }
    if (msg == WM_CLOSE) { if (g_can_close) DestroyWindow(hwnd); return 0; }
    if (msg == WM_DESTROY) { PostQuitMessage(0); return 0; }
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
    INITCOMMONCONTROLSEX controls{sizeof(INITCOMMONCONTROLSEX), ICC_PROGRESS_CLASS}; InitCommonControlsEx(&controls);
    WNDCLASSW wc{}; wc.lpfnWndProc = WndProc; wc.hInstance = instance; wc.lpszClassName = kUpdaterWindowClass; RegisterClassW(&wc);
    g_window = CreateWindowExW(WS_EX_TOPMOST, wc.lpszClassName, L"Firewall Migration Tool Update", WS_CAPTION | WS_SYSMENU, CW_USEDEFAULT, CW_USEDEFAULT, 510, 190, nullptr, nullptr, instance, nullptr);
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
