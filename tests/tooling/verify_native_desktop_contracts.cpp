// Run only against the isolated native acceptance source copy.
// Redirect Downloads only in this test translation unit.
#include "utilities/paths.h"
namespace fwmigrate::launcher { fs::path GetTestDownloadsDir(); }
#define GetDownloadsDir GetTestDownloadsDir
#include "file_transfer/file_transfer.cpp"
#undef GetDownloadsDir
#include "utilities/preferences.h"
#include "window/window_state.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cwchar>
#include <fstream>
#include <iostream>
#include <thread>

using namespace fwmigrate::launcher;

// This harness calls the file dialog handlers directly. Bridge replies require
// a WebView and must never be reached here.
namespace fwmigrate::launcher {
static fs::path test_downloads;
fs::path GetTestDownloadsDir() { return test_downloads; }
void ResolveJsBridgeCall(AppState&, int64_t, bool, const JsonValue&) { std::abort(); }
}

namespace {

struct DialogSearch {
    HWND owner;
    bool closed = false;
};

BOOL CALLBACK CloseOwnDialog(HWND hwnd, LPARAM param) {
    auto& search = *reinterpret_cast<DialogSearch*>(param);
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    wchar_t name[32] = {};
    GetClassNameW(hwnd, name, 32);
    if (pid == GetCurrentProcessId() && GetWindow(hwnd, GW_OWNER) == search.owner
        && std::wstring(name) == L"#32770" && IsWindowVisible(hwnd)) {
        search.closed = PostMessageW(hwnd, WM_COMMAND, IDCANCEL, 0) != FALSE;
        return FALSE;
    }
    return TRUE;
}

template <typename Operation>
JsonValue CancelDialog(HWND owner, Operation operation) {
    std::atomic<bool> finished{false};
    std::thread closer([&] {
        for (int i = 0; i < 300 && !finished.load(); ++i) {
            DialogSearch search{owner};
            EnumWindows(CloseOwnDialog, reinterpret_cast<LPARAM>(&search));
            if (search.closed) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    });
    JsonValue result = operation();
    finished = true;
    closer.join();
    return result;
}

bool VerifyAtomicTransfer(const fs::path& root, unsigned short port) {
    const auto target = root / L"output.xlsx";
    auto write_original = [&] { std::ofstream(target, std::ios::binary | std::ios::trunc) << "original"; };
    auto contents = [&] { std::string data; ReadTextFileUtf8(target, data); return data; };
    auto no_partials = [&] {
        for (const auto& item : fs::directory_iterator(root)) {
            if (item.path().filename().wstring().find(L".fwmigrate-") != std::wstring::npos) return false;
        }
        return true;
    };
    AppState app;
    app.backend_port = port;
    app.desktop_token = "synthetic-desktop-token";
    bool committed = false;
    NativeTaskContext task;
    task.mark_irreversible = [&] { committed = true; };
    std::string error;
    write_original();
    if (!DownloadDesktopTransfer(app, std::string(43, 'A'), target, task, error)
        || !committed || contents() != "synthetic-export" || !no_partials()) return false;
    write_original();
    committed = false;
    if (DownloadDesktopTransfer(app, std::string(43, 'B'), target, task, error)
        || committed || contents() != "original" || !no_partials()) return false;
    app.desktop_token = "invalid";
    if (DownloadDesktopTransfer(app, std::string(43, 'A'), target, task, error)
        || committed || contents() != "original" || !no_partials()) return false;
    app.desktop_token = "synthetic-desktop-token";
    task.cancelled = std::make_shared<std::atomic<bool>>(true);
    if (DownloadDesktopTransfer(app, std::string(43, 'A'), target, task, error)
        || committed || contents() != "original" || !no_partials()) return false;
    return true;
}

bool VerifyWindowGeometry() {
    const auto normal = ComputeInitialWindowGeometry({}, 0, 0, 1920, 1080, 96);
    if (normal.logical_width != 1440 || normal.logical_height != 900 || normal.x != 240
        || normal.y != 90 || normal.width != 1440 || normal.height != 900) return false;
    const auto scaled = ComputeInitialWindowGeometry({}, -2880, 0, 0, 1620, 144);
    if (scaled.logical_width != 1440 || scaled.logical_height != 900 || scaled.x != -2520
        || scaled.y != 135 || scaled.width != 2160 || scaled.height != 1350) return false;
    const auto clamped = ComputeInitialWindowGeometry({true, 2400, 1500, true}, 0, 0, 1920, 1080, 130);
    if (clamped.logical_width != 1418 || clamped.logical_height != 798 || clamped.x != 0
        || clamped.y != 0 || clamped.width != 1920 || clamped.height != 1080) return false;
    const auto fallback = ComputeInitialWindowGeometry({}, 0, 0, 1920, 1080, 0);
    return fallback.width == normal.width && fallback.height == normal.height;
}

bool VerifyDirectDownloads(const fs::path& root) {
    test_downloads = root / L"downloads";
    JsonValue params = JsonValue::MakeObject();
    params.obj_val["filename"] = JsonValue::MakeString("report.xlsx");
    params.obj_val["content_base64"] = JsonValue::MakeString("dGVzdA==");
    const auto first = HandleDownloadFile(params);
    const auto second = HandleDownloadFile(params);
    std::string content;
    if (!first.GetBool("saved", false) || !second.GetBool("saved", false)
        || first.GetString("filename") != "report.xlsx" || second.GetString("filename") != "report (1).xlsx"
        || !ReadTextFileUtf8(test_downloads / L"report.xlsx", content) || content != "test") return false;
    std::vector<uint8_t> decoded;
    std::string error;
    return !DecodeBase64Bounded("dGVzdA==", 3, decoded, error) && error.find("size limit") != std::string::npos;
}

bool VerifyFileFiltersAndLimits() {
    const auto filters = AcceptToFileFilters(".conf,.cfg");
    if (filters.size() != 2 || filters[0].spec != L"*.conf;*.cfg" || filters[1].spec != L"*.*") return false;
    const auto save = SaveFileTypesForName(L"report.xlsx");
    if (save.first != L".xlsx" || save.second.size() != 2 || save.second[0].name != L"Excel Workbook (*.xlsx)") return false;
    SetEnvironmentVariableW(L"FWMIGRATE_TSF_MAX_ZIP_MB", L"750");
    if (GetMaxDesktopOpenBytes() != 750ULL * 1024 * 1024) return false;
    SetEnvironmentVariableW(L"FWMIGRATE_TSF_MAX_ZIP_MB", L"1");
    return GetMaxDesktopOpenBytes() == 500ULL * 1024 * 1024;
}

bool RunContracts(const fs::path& root, unsigned short port) {
    if (!VerifyAtomicTransfer(root, port) || !VerifyWindowGeometry() || !VerifyDirectDownloads(root)
        || !VerifyFileFiltersAndLimits()) return false;
    const auto upload = root / L"upload";
    const auto save = root / L"save";
    fs::create_directories(upload);
    fs::create_directories(save);
    if (!LoadPrefDir("last_upload_dir").empty() || !LoadPrefDir("last_save_dir").empty()) return false;
    SavePrefDir("last_upload_dir", upload.wstring());
    SavePrefDir("last_save_dir", save.wstring());
    if (LoadPrefDir("last_upload_dir") != upload.wstring() || LoadPrefDir("last_save_dir") != save.wstring()) return false;
    SavePrefDir("last_upload_dir", (root / L"missing").wstring());
    if (!LoadPrefDir("last_upload_dir").empty()) return false;
    SavePrefDir("last_upload_dir", upload.wstring());

    SaveWindowState({true, 1024, 700, true});
    auto state = LoadWindowState();
    if (!state.maximized || !state.has_saved_size || state.width != 1024 || state.height != 700) return false;
    if (!WriteTextFileUtf8(root / L"window_state.json", "{\"width\": 99999, \"height\": 700}")) return false;
    if (LoadWindowState().has_saved_size) return false;

    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE))) return false;
    HWND owner = CreateWindowExW(0, L"STATIC", L"Native acceptance", WS_OVERLAPPEDWINDOW,
                                 0, 0, 400, 300, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (!owner) {
        CoUninitialize();
        return false;
    }
    AppState app;
    app.hwnd = owner;
    JsonValue open = JsonValue::MakeObject();
    open.obj_val["accept"] = JsonValue::MakeString(".conf,.cfg");
    const auto opened = CancelDialog(owner, [&] { return HandleOpenFile(app, open); });
    JsonValue saveParams = JsonValue::MakeObject();
    saveParams.obj_val["filename"] = JsonValue::MakeString("test.xlsx");
    saveParams.obj_val["content_base64"] = JsonValue::MakeString("dGVzdA==");
    const auto saved = CancelDialog(owner, [&] { return HandleSaveFile(app, saveParams); });
    DestroyWindow(owner);
    CoUninitialize();
    return !opened.GetBool("selected") && opened.GetBool("cancelled")
        && !saved.GetBool("saved") && saved.GetBool("cancelled")
        && LoadPrefDir("last_upload_dir") == upload.wstring()
        && LoadPrefDir("last_save_dir") == save.wstring();
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc != 3) return 2;
    const auto port = std::wcstoul(argv[2], nullptr, 10);
    if (!port || port > 65535) return 2;
    const fs::path root = GetAppDataDir();
    const std::wstring expected = argv[1];
    if (expected.rfind(L"NativeTest", 0) != 0 || root.filename() != expected || fs::exists(root)) return 2;
    bool created = false;
    bool passed = false;
    try {
        created = fs::create_directory(root);
        if (!created) return 2;
        passed = RunContracts(root, static_cast<unsigned short>(port));
    } catch (...) {
        passed = false;
    }
    std::error_code ec;
    if (created) fs::remove_all(root, ec);
    if (!passed || ec) return 1;
    std::cout << "Native desktop transfer, state and dialog cancellation passed.\n";
    return 0;
}
