#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <algorithm>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <regex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
namespace {
HWND g_window = nullptr;
HWND g_status = nullptr;
HWND g_log = nullptr;
std::atomic<bool> g_can_close{false};
std::wstring g_log_path;
std::wstring g_setup_path;
std::wstring g_attempt_dir;
std::wstring g_attempt_id;
std::wstring g_ready_event;
HANDLE g_update_mutex = nullptr;
DWORD g_launcher_pid = 0;
DWORD g_backend_pid = 0;

std::wstring ArgValue(int argc, wchar_t** argv, const wchar_t* key) {
    for (int i = 1; i + 1 < argc; ++i) if (_wcsicmp(argv[i], key) == 0) return argv[i + 1];
    return {};
}

HANDLE OpenProcessForWait(DWORD pid) {
    return pid ? OpenProcess(SYNCHRONIZE, FALSE, pid) : nullptr;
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

std::wstring GetInstallDir(bool& allUsers) {
    wchar_t path[MAX_PATH] = {};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", path, MAX_PATH);
    if (!n || n >= MAX_PATH) return {};
    HKEY key = nullptr;
    const wchar_t subkey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{8F6A2E54-9C1D-4E7A-B3C2-5A4D7E9F1B02}_is1";
    REGSAM views[] = {KEY_WOW64_64KEY, 0};
    for (HKEY root : {HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE}) {
        for (REGSAM view : views) {
            if (RegOpenKeyExW(root, subkey, 0, KEY_QUERY_VALUE | view, &key) == ERROR_SUCCESS) {
                wchar_t value[MAX_PATH] = {};
                DWORD bytes = sizeof(value);
                DWORD type = 0;
                const bool ok = RegQueryValueExW(key, L"InstallLocation", nullptr, &type, reinterpret_cast<BYTE*>(value), &bytes) == ERROR_SUCCESS && type == REG_SZ;
                RegCloseKey(key);
                if (ok && value[0]) { allUsers = root == HKEY_LOCAL_MACHINE; return value; }
            }
        }
    }
    return {};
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

void ShowFailure(const wchar_t* message) {
    g_can_close = true;
    SetWindowTextW(g_status, message);
    ShowWindow(g_log, SW_SHOW);
}

void RunUpdate() {
    const fs::path installer = fs::path(g_attempt_dir) / fs::path(g_setup_path);
    g_log_path = fs::path(g_attempt_dir).append(L"setup.log").wstring();
    if (!VerifyDigest(installer, JsonString(ReadText(fs::path(g_attempt_dir) / L"handoff.json"), "sha256"))) {
        ShowFailure(L"Update verification failed."); return;
    }
    SetWindowTextW(g_status, L"Closing Firewall Migration Tool…");
    HANDLE launcherWaitHandle = OpenProcessForWait(g_launcher_pid);
    HANDLE backend = OpenProcessForWait(g_backend_pid);
    if (launcherWaitHandle) WaitForSingleObject(launcherWaitHandle, 30000);
    if (backend) WaitForSingleObject(backend, 30000);
    if ((launcherWaitHandle && WaitForSingleObject(launcherWaitHandle, 0) != WAIT_OBJECT_0) || (backend && WaitForSingleObject(backend, 0) != WAIT_OBJECT_0)) {
        if (launcherWaitHandle) CloseHandle(launcherWaitHandle); if (backend) CloseHandle(backend);
        ShowFailure(L"The app did not close in time. Update setup was not started."); return;
    }
    if (launcherWaitHandle) CloseHandle(launcherWaitHandle); if (backend) CloseHandle(backend);
    bool allUsers = false;
    const std::wstring installDir = GetInstallDir(allUsers);
    if (installDir.empty()) { ShowFailure(L"Could not find the installed application. View the setup log."); return; }
    fs::path launcherExe = fs::path(installDir) / L"FirewallMigrationTool.exe";
    SetWindowTextW(g_status, L"Installing update…");
    std::wstring args = (allUsers ? L"/ALLUSERS " : L"/CURRENTUSER ") + std::wstring(L"/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /NORESTARTAPPLICATIONS /CLOSEAPPLICATIONS /DIR=\"") + installDir + L"\" /LOG=\"" + g_log_path + L"\"";
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei); sei.fMask = SEE_MASK_NOCLOSEPROCESS; sei.lpVerb = allUsers ? L"runas" : nullptr; sei.lpFile = installer.c_str(); sei.lpParameters = args.c_str(); sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei) || !sei.hProcess) { ShowFailure(L"Setup was cancelled or could not start. View the setup log."); return; }
    WaitForSingleObject(sei.hProcess, INFINITE);
    DWORD code = 1; GetExitCodeProcess(sei.hProcess, &code); CloseHandle(sei.hProcess);
    if (code != 0 && code != 2) { ShowFailure(L"Update setup failed. View the setup log."); return; }
    SetWindowTextW(g_status, L"Opening Firewall Migration Tool…");
    const std::wstring app = launcherExe.wstring();
    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
    g_ready_event = L"Local\\FirewallMigrationToolRender_" + g_attempt_id;
    HANDLE renderReady = CreateEventW(nullptr, TRUE, FALSE, g_ready_event.c_str());
    if (!renderReady) { ShowFailure(L"Setup succeeded, but app readiness could not be monitored."); return; }
    std::wstring cmd = L"\"" + app + L"\" --render-ready-event \"" + g_ready_event + L"\"";
    std::vector<wchar_t> buf(cmd.begin(), cmd.end()); buf.push_back(0);
    if (!CreateProcessW(launcherExe.c_str(), buf.data(), nullptr, nullptr, FALSE, 0, nullptr, installDir.c_str(), &si, &pi)) { ShowFailure(L"Setup succeeded, but the app could not reopen."); return; }
    CloseHandle(pi.hThread);
    HANDLE waits[] = {renderReady, pi.hProcess};
    DWORD ready = WaitForMultipleObjects(2, waits, FALSE, 60000);
    CloseHandle(renderReady); CloseHandle(pi.hProcess);
    if (ready != WAIT_OBJECT_0) { ShowFailure(L"The app opened but did not finish rendering. View the setup log."); return; }
    g_can_close = true;
    PostMessageW(g_window, WM_CLOSE, 0, 0);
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
    if (argv) LocalFree(argv);
    if (!ValidAttempt(g_attempt_id)) return 2;
    g_update_mutex = CreateMutexW(nullptr, TRUE, L"Local\\FirewallMigrationTool_UpdateInProgress");
    if (!g_update_mutex || GetLastError() == ERROR_ALREADY_EXISTS) { if (g_update_mutex) CloseHandle(g_update_mutex); return 3; }
    wchar_t local[MAX_PATH] = {}; DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
    if (!n || n >= MAX_PATH) return 2;
    g_attempt_dir = (fs::path(local) / L"FirewallMigrationTool" / L"updates" / g_attempt_id).wstring();
    const std::string record = ReadText(fs::path(g_attempt_dir) / L"handoff.json");
    const std::wstring recordedId = JsonString(record, "attempt_id");
    g_setup_path = JsonString(record, "installer_basename");
    if (recordedId != g_attempt_id || record.find("\"schema_version\":1") == std::string::npos || g_setup_path.empty() || fs::path(g_setup_path).filename() != g_setup_path) return 2;
    INITCOMMONCONTROLSEX controls{sizeof(INITCOMMONCONTROLSEX), ICC_PROGRESS_CLASS}; InitCommonControlsEx(&controls);
    WNDCLASSW wc{}; wc.lpfnWndProc = WndProc; wc.hInstance = instance; wc.lpszClassName = L"FirewallMigrationToolUpdater"; RegisterClassW(&wc);
    g_window = CreateWindowExW(WS_EX_TOPMOST, wc.lpszClassName, L"Firewall Migration Tool Update", WS_CAPTION | WS_SYSMENU, CW_USEDEFAULT, CW_USEDEFAULT, 510, 190, nullptr, nullptr, instance, nullptr);
    if (!g_window) return 2;
    ShowWindow(g_window, SW_SHOWNORMAL); UpdateWindow(g_window);
    HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, g_ready_event.c_str());
    if (!ready) ShowFailure(L"Native updater could not acknowledge startup.");
    else { SetEvent(ready); CloseHandle(ready); std::thread(RunUpdate).detach(); }
    MSG msg{}; while (GetMessageW(&msg, nullptr, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    if (g_update_mutex) { ReleaseMutex(g_update_mutex); CloseHandle(g_update_mutex); }
    return 0;
}
