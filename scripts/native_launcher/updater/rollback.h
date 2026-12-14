#pragma once

#include "updater_context.h"

#include <filesystem>
#include <string>

namespace fwmigrate::updater {

namespace fs = std::filesystem;

bool ProcessImageMatches(HANDLE process, const std::wstring& expected);
HANDLE OpenVerifiedProcess(DWORD pid, const std::wstring& expected);
bool ProcessHasExitedOrDoesNotExist(DWORD pid);

std::wstring GetInstalledExecutableVersion(const fs::path& executable);
std::wstring GetInstalledVersion(bool allUsers, const fs::path& installDir);
bool SamePath(const std::wstring& left, const std::wstring& right);
std::wstring GetInstallDir(bool& allUsers, const std::wstring& requested = {});
bool CopyInstallTree(const fs::path& source, const fs::path& destination);
bool IsProcessElevated();

int RunMaintenanceMode(int argc, wchar_t** argv, const std::wstring& attemptId,
                       const std::wstring& requestedInstallDir, const std::wstring& requestedAttemptDir);
bool RunElevatedMaintenance(bool restore, const std::wstring& installDir);
bool BackupInstalledVersion(const std::wstring& installDir, bool allUsers);
bool RestoreInstalledVersion(const std::wstring& installDir, bool allUsers);
void RunRollbackRecovery();

}  // namespace fwmigrate::updater
