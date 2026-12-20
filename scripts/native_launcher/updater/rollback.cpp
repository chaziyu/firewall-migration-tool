#include "rollback.h"

#include "transaction.h"
#include "updater_window.h"

#include <shellapi.h>
#include <winver.h>

#include <algorithm>
#include <utility>
#include <vector>

namespace fwmigrate::updater {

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

namespace {

std::wstring NormalizeInstallPath(std::wstring value) {
    // The launcher may have been opened through an extended-length or short
    // DOS path, while Inno Setup stores the ordinary long path in the registry.
    if (value.rfind(L"\\\\?\\UNC\\", 0) == 0) {
        value = L"\\\\" + value.substr(8);
    } else if (value.rfind(L"\\\\?\\", 0) == 0) {
        value.erase(0, 4);
    }
    std::replace(value.begin(), value.end(), L'/', L'\\');
    if (value.empty() || value.rfind(L"\\\\.\\", 0) == 0 ||
        !fs::path(value).is_absolute()) return {};
    std::wstring full(32768, L'\0');
    const DWORD length = GetFullPathNameW(value.c_str(), static_cast<DWORD>(full.size()), full.data(), nullptr);
    if (!length || length >= full.size()) return {};
    full.resize(length);
    std::wstring longPath(32768, L'\0');
    const DWORD longLength = GetLongPathNameW(full.c_str(), longPath.data(), static_cast<DWORD>(longPath.size()));
    if (longLength && longLength < longPath.size()) {
        longPath.resize(longLength);
        full = std::move(longPath);
    }
    while (full.size() > 3 && full.back() == L'\\') full.pop_back();
    return full;
}

bool EqualInstallPath(const std::wstring& left, const std::wstring& right) {
    return !left.empty() && !right.empty() &&
        CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
}

std::wstring ExistingDirectoryPath(const std::wstring& normalized) {
    if (normalized.empty()) return {};
    HANDLE directory = CreateFileW(normalized.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (directory == INVALID_HANDLE_VALUE) return {};
    BY_HANDLE_FILE_INFORMATION info{};
    std::wstring finalPath(32768, L'\0');
    const DWORD length = GetFileInformationByHandle(directory, &info) &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
        ? GetFinalPathNameByHandleW(directory, finalPath.data(), static_cast<DWORD>(finalPath.size()),
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS)
        : 0;
    CloseHandle(directory);
    if (!length || length >= finalPath.size()) return {};
    finalPath.resize(length);
    return NormalizeInstallPath(finalPath);
}

std::wstring ReadRegistryInstallLocation(HKEY key) {
    DWORD bytes = 0;
    DWORD type = 0;
    if (RegQueryValueExW(key, L"InstallLocation", nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS ||
        type != REG_SZ || bytes < sizeof(wchar_t) || bytes > 32768 * sizeof(wchar_t) ||
        bytes % sizeof(wchar_t)) return {};
    std::vector<wchar_t> value(bytes / sizeof(wchar_t) + 1, L'\0');
    if (RegQueryValueExW(key, L"InstallLocation", nullptr, &type,
            reinterpret_cast<BYTE*>(value.data()), &bytes) != ERROR_SUCCESS || type != REG_SZ) return {};
    return NormalizeInstallPath(value.data());
}

std::wstring LocalAppDataPath() {
    const DWORD size = GetEnvironmentVariableW(L"LOCALAPPDATA", nullptr, 0);
    if (!size || size > 32768) return {};
    std::wstring value(size, L'\0');
    const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", value.data(), size);
    if (!length || length >= size) return {};
    value.resize(length);
    return NormalizeInstallPath(value);
}

}  // namespace

bool SamePath(const std::wstring& left, const std::wstring& right) {
    const std::wstring normalizedLeft = NormalizeInstallPath(left);
    const std::wstring normalizedRight = NormalizeInstallPath(right);
    if (EqualInstallPath(normalizedLeft, normalizedRight)) return true;
    // Resolve aliases only when both directories exist. Lexical equality above
    // still supports recovery when a partially removed installation is missing.
    return EqualInstallPath(ExistingDirectoryPath(normalizedLeft), ExistingDirectoryPath(normalizedRight));
}

std::wstring GetInstallDir(bool& allUsers, const std::wstring& requested) {
    allUsers = false;
    const std::wstring normalizedRequested = NormalizeInstallPath(requested);
    if (!requested.empty() && normalizedRequested.empty()) {
        RecordUpdaterDiagnosticEvent("install_dir_requested_invalid", "resolve_install_directory");
        return {};
    }
    bool registryKeyFound = false;
    bool registryPathMismatch = false;
    HKEY key = nullptr;
    const wchar_t* subkey = kUninstallSubkey;
    // Explicitly check both registry views; the native updater is a 64-bit
    // executable and its default view is not the 32-bit installer view.
    const REGSAM views[] = {KEY_WOW64_64KEY, KEY_WOW64_32KEY};
    for (HKEY root : {HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE}) {
        for (REGSAM view : views) {
            if (RegOpenKeyExW(root, subkey, 0, KEY_QUERY_VALUE | view, &key) != ERROR_SUCCESS) continue;
            registryKeyFound = true;
            const std::wstring value = ReadRegistryInstallLocation(key);
            RegCloseKey(key);
            if (value.empty()) continue;
            if (requested.empty() || SamePath(value, normalizedRequested)) {
                RecordUpdaterDiagnosticEvent("install_dir_registry_match", "resolve_install_directory");
                allUsers = root == HKEY_LOCAL_MACHINE;
                return value;  // No trailing separator to escape a closing command-line quote.
            }
            registryPathMismatch = true;
        }
    }
    // Preserve the per-user fallback, but do not let a conflicting registered
    // path or an alias outside LocalAppData silently redirect an update.
    if (!registryPathMismatch && !normalizedRequested.empty()) {
        const std::wstring local = ExistingDirectoryPath(LocalAppDataPath());
        const std::wstring candidate = ExistingDirectoryPath(normalizedRequested);
        if (!local.empty() && !candidate.empty()) {
            const std::wstring prefix = local + L"\\";
            if (candidate.size() > prefix.size() &&
                CompareStringOrdinal(candidate.c_str(), static_cast<int>(prefix.size()),
                    prefix.c_str(), static_cast<int>(prefix.size()), TRUE) == CSTR_EQUAL) {
                RecordUpdaterDiagnosticEvent("install_dir_localappdata_match", "resolve_install_directory");
                return candidate;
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
    const std::wstring args = L"--attempt-id " + g_state.attempt_id + L" --install-dir \"" + installDir +
        L"\" --attempt-dir \"" + g_state.attempt_dir + L"\" " + mode;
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
    const fs::path backup = fs::path(g_state.attempt_dir) / L"previous_install";
    const fs::path marker = fs::path(g_state.attempt_dir) / L"backup_complete";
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
    const fs::path marker = fs::path(g_state.attempt_dir) / L"backup_complete";
    const fs::path backup = fs::path(g_state.attempt_dir) / L"previous_install";
    if (!fs::is_regular_file(marker) || !fs::is_directory(backup)) {
        g_state.update_stage = L"rollback_backup_missing";
        RecordUpdaterDiagnosticEvent("rollback_failed", "rollback_backup_missing");
        return false;
    }
    std::error_code ec;
    // A just-exited installer or scanner can briefly hold the new files open.
    for (int attempt = 0; attempt < 21; ++attempt) {
        fs::remove_all(installDir, ec);
        if (!ec || (ec.value() != ERROR_SHARING_VIOLATION &&
                    ec.value() != ERROR_ACCESS_DENIED && ec.value() != ERROR_DIR_NOT_EMPTY)) break;
        if (attempt < 20) Sleep(250);
    }
    if (ec) {
        g_state.update_stage = L"rollback_remove_install_failed";
        RecordUpdaterDiagnosticEvent("rollback_failed", "rollback_remove_install_failed");
        return false;
    }
    if (!CopyInstallTree(backup, installDir)) {
        g_state.update_stage = L"rollback_copy_install_failed";
        RecordUpdaterDiagnosticEvent("rollback_failed", "rollback_copy_install_failed");
        return false;
    }
    const std::wstring restoredVersion = GetInstalledExecutableVersion(fs::path(installDir) / L"FirewallMigrationTool.exe");
    if (restoredVersion.empty()) {
        g_state.update_stage = L"rollback_restored_version_missing";
        RecordUpdaterDiagnosticEvent("rollback_failed", "rollback_restored_version_missing");
        return false;
    }
    HKEY root = allUsers ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, kUninstallSubkey, 0, KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
        g_state.update_stage = L"rollback_registry_open_failed";
        RecordUpdaterDiagnosticEvent("rollback_failed", "rollback_registry_open_failed");
        return false;
    }
    const DWORD bytes = static_cast<DWORD>((restoredVersion.size() + 1) * sizeof(wchar_t));
    const LONG status = RegSetValueExW(key, L"DisplayVersion", 0, REG_SZ,
        reinterpret_cast<const BYTE*>(restoredVersion.c_str()), bytes);
    RegCloseKey(key);
    if (status != ERROR_SUCCESS) {
        g_state.update_stage = L"rollback_registry_write_failed";
        RecordUpdaterDiagnosticEvent("rollback_failed", "rollback_registry_write_failed");
        return false;
    }
    g_state.update_stage = L"rollback_complete";
    return true;
}

void RunRollbackRecovery() {
    g_state.update_stage = L"recover_rollback";
    bool allUsers = false;
    const std::wstring installDir = GetInstallDir(allUsers, g_state.requested_install_dir);
    const bool restored = !installDir.empty() && RestoreInstalledVersion(installDir, allUsers);
    g_state.failure_state = restored ? L"rolled_back" : L"rollback_failed";
    ShowFailure(restored ? L"The previous version was restored after an interrupted rollback." :
        L"Interrupted rollback could not restore the previous version. Keep this window open and review the update files.");
}

}  // namespace fwmigrate::updater
