#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace fwmigrate::launcher {

namespace fs = std::filesystem;

#ifdef FWMIGRATE_ACCEPTANCE_BUILD
inline constexpr wchar_t kWindowClassName[] = L"FirewallMigrationToolAcceptanceMainWindow";
inline constexpr wchar_t kWindowTitle[] = L"Firewall Migration Tool Acceptance";
inline constexpr wchar_t kAppUserModelId[] = L"FirewallMigrationTool.Acceptance";
inline constexpr wchar_t kAppDataFolder[] = L"FirewallMigrationToolAcceptance";
inline constexpr wchar_t kUpdateMutexName[] = L"Local\\FirewallMigrationTool_Acceptance_UpdateInProgress";
inline constexpr wchar_t kUpdaterRecoveryEventPrefix[] = L"Local\\FirewallMigrationToolAcceptanceUpdaterRecovery_";
inline constexpr wchar_t kUpdaterReadyEventPrefix[] = L"Local\\FirewallMigrationToolAcceptanceUpdaterReady_";
#else
inline constexpr wchar_t kWindowClassName[] = L"FirewallMigrationToolMainWindow";
inline constexpr wchar_t kWindowTitle[] = L"Firewall Migration Tool";
inline constexpr wchar_t kAppUserModelId[] = L"FirewallMigrationTool.Desktop";
inline constexpr wchar_t kAppDataFolder[] = L"FirewallMigrationTool";
inline constexpr wchar_t kUpdateMutexName[] = L"Local\\FirewallMigrationTool_UpdateInProgress";
inline constexpr wchar_t kUpdaterRecoveryEventPrefix[] = L"Local\\FirewallMigrationToolUpdaterRecovery_";
inline constexpr wchar_t kUpdaterReadyEventPrefix[] = L"Local\\FirewallMigrationToolUpdaterReady_";
#endif

fs::path GetExeDir();
fs::path GetAppDataDir();
fs::path GetLauncherLogPath();
fs::path GetDownloadsDir();

bool ReadTextFileUtf8(const fs::path& path, std::string& out);
bool WriteTextFileUtf8(const fs::path& path, const std::string& data);

std::wstring LoadPrefDir(const std::string& key);
void SavePrefDir(const std::string& key, const std::wstring& dir);
uint64_t GetMaxDesktopOpenBytes();

std::string GetExecutableVersion();

}  // namespace fwmigrate::launcher
