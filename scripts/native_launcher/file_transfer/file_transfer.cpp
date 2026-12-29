#include "file_transfer.h"

#include "../bridge/js_bridge.h"
#include "../http/winhttp_client.h"
#include "../utilities/encoding.h"
#include "../utilities/paths.h"

#include <bcrypt.h>
#include <commdlg.h>
#include <objbase.h>
#include <shlobj.h>

#include <algorithm>
#include <cctype>
#include <cwctype>
#include <fstream>
#include <sstream>

namespace fwmigrate::launcher {

namespace {

class ScopedFileHandle {
public:
    explicit ScopedFileHandle(HANDLE value = INVALID_HANDLE_VALUE) : value_(value) {}
    ~ScopedFileHandle() { if (value_ != INVALID_HANDLE_VALUE) CloseHandle(value_); }
    ScopedFileHandle(const ScopedFileHandle&) = delete;
    ScopedFileHandle& operator=(const ScopedFileHandle&) = delete;
    HANDLE get() const { return value_; }
    bool valid() const { return value_ != INVALID_HANDLE_VALUE; }
    void Reset() {
        if (value_ != INVALID_HANDLE_VALUE) CloseHandle(value_);
        value_ = INVALID_HANDLE_VALUE;
    }

private:
    HANDLE value_ = INVALID_HANDLE_VALUE;
};

struct DeletePartialFile {
    fs::path path;
    bool keep = false;
    ~DeletePartialFile() { if (!keep && !path.empty()) DeleteFileW(path.c_str()); }
};

fs::path MakeTransferPartialPath(const fs::path& target) {
    BYTE bytes[16] = {};
    if (BCryptGenRandom(nullptr, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return {};
    static constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring id;
    id.reserve(32);
    for (BYTE byte : bytes) {
        id.push_back(hex[byte >> 4]);
        id.push_back(hex[byte & 15]);
    }
    return target.parent_path() / (target.filename().wstring() + L".fwmigrate-" + id + L".tmp");
}

bool SelectNativeSaveTarget(AppState& app, const std::string& filename, fs::path& target,
                            bool& cancelled, std::string& error) {
    std::wstring safeName = fs::path(Utf8ToWide(filename.empty() ? "export.xlsx" : filename)).filename().wstring();
    if (safeName.empty()) safeName = L"export.xlsx";
    auto [expectedExt, filters] = SaveFileTypesForName(safeName);
    Microsoft::WRL::ComPtr<IFileSaveDialog> dialog;
    HRESULT hr = CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog));
    if (FAILED(hr) || !dialog) {
        error = "Could not open native save dialog";
        return false;
    }
    DWORD options = 0;
    dialog->GetOptions(&options);
    dialog->SetOptions(options | FOS_FORCEFILESYSTEM | FOS_OVERWRITEPROMPT | FOS_PATHMUSTEXIST);
    dialog->SetFileName(safeName.c_str());
    ApplyShellFileTypes(dialog.Get(), filters);
    std::wstring initial = LoadPrefDir("last_save_dir");
    if (initial.empty()) initial = GetDownloadsDir().wstring();
    ApplyShellInitialFolder(dialog.Get(), initial);

    hr = dialog->Show(app.hwnd);
    if (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
        cancelled = true;
        return true;
    }
    if (FAILED(hr)) {
        error = "Save dialog failed";
        return false;
    }
    Microsoft::WRL::ComPtr<IShellItem> item;
    hr = dialog->GetResult(&item);
    if (FAILED(hr) || !item) {
        cancelled = true;
        return true;
    }
    PWSTR rawPath = nullptr;
    hr = item->GetDisplayName(SIGDN_FILESYSPATH, &rawPath);
    if (FAILED(hr) || !rawPath) {
        error = "Target path could not be resolved";
        return false;
    }
    target = fs::path(rawPath);
    CoTaskMemFree(rawPath);
    if (!expectedExt.empty() && !EndsWithCaseInsensitive(target.filename().wstring(), expectedExt)) {
        target = target.parent_path() / (target.filename().wstring() + expectedExt);
    }
    const DWORD attributes = GetFileAttributesW(target.parent_path().c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY)) {
        error = "Selected export folder is unavailable";
        return false;
    }
    SavePrefDir("last_save_dir", target.parent_path().wstring());
    return true;
}

bool DownloadDesktopTransfer(AppState& app, const std::string& token, const fs::path& target,
                             const NativeTaskContext& task, std::string& error) {
    if (token.size() != 43 || !std::all_of(token.begin(), token.end(), [](unsigned char ch) {
        return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
               (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
    })) {
        error = "Invalid desktop transfer token";
        return false;
    }
    ScopedWinHttpHandle session(WinHttpOpen(L"FirewallMigrationTool/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session) {
        error = "Could not initialize local transfer";
        return false;
    }
    WinHttpSetTimeouts(session.get(), 5000, 5000, 5000, 30000);
    ScopedWinHttpHandle connection(WinHttpConnect(session.get(), L"127.0.0.1", app.backend_port, 0));
    if (!connection) {
        error = "Could not connect to local backend";
        return false;
    }
    const std::wstring route = L"/_desktop_transfer/" + Utf8ToWide(token);
    ScopedWinHttpHandle request(WinHttpOpenRequest(connection.get(), L"GET", route.c_str(), nullptr,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0));
    if (!request) {
        error = "Could not open local export stream";
        return false;
    }
    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(request.get(), WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy));
    const std::wstring headers = L"Accept: application/octet-stream\r\nConnection: close\r\nX-Desktop-Token: " +
        Utf8ToWide(app.desktop_token) + L"\r\n";
    if (!WinHttpSendRequest(request.get(), headers.c_str(), static_cast<DWORD>(headers.size()),
            WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(request.get(), nullptr)) {
        error = "Could not receive local export stream";
        return false;
    }
    DWORD status = 0, statusSize = sizeof(status);
    if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX) ||
        status != HTTP_STATUS_OK) {
        error = "Local export stream was rejected";
        return false;
    }
    wchar_t contentType[128] = {};
    DWORD typeSize = sizeof(contentType);
    if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_CONTENT_TYPE, WINHTTP_HEADER_NAME_BY_INDEX,
            contentType, &typeSize, WINHTTP_NO_HEADER_INDEX) ||
        _wcsnicmp(contentType, L"application/octet-stream", 24) != 0) {
        error = "Local export stream has an invalid content type";
        return false;
    }
    DWORD declaredSize = 0, declaredSizeBytes = sizeof(declaredSize);
    if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &declaredSize, &declaredSizeBytes, WINHTTP_NO_HEADER_INDEX) ||
        declaredSize > kMaxDesktopSaveBytes) {
        error = "Local export stream has an invalid size";
        return false;
    }

    DeletePartialFile partial{MakeTransferPartialPath(target)};
    if (partial.path.empty()) {
        error = "Could not create a secure export file name";
        return false;
    }
    ScopedFileHandle file(CreateFileW(partial.path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_WRITE_THROUGH, nullptr));
    if (!file.valid()) {
        error = "Could not create a temporary export file";
        return false;
    }
    uint64_t received = 0;
    bool ok = true;
    while (ok) {
        if (task.IsCancelled()) {
            error = "Export cancelled";
            ok = false;
            break;
        }
        DWORD available = 0;
        if (!WinHttpQueryDataAvailable(request.get(), &available)) {
            error = "Local export stream was interrupted";
            ok = false;
            break;
        }
        if (!available) break;
        std::vector<BYTE> chunk((std::min)(available, static_cast<DWORD>(1024 * 1024)));
        DWORD read = 0;
        if (!WinHttpReadData(request.get(), chunk.data(), static_cast<DWORD>(chunk.size()), &read) || !read) {
            error = "Local export stream was interrupted";
            ok = false;
            break;
        }
        DWORD written = 0;
        if (!WriteFile(file.get(), chunk.data(), read, &written, nullptr) || written != read) {
            error = "Could not write export data";
            ok = false;
            break;
        }
        received += read;
        if (received > declaredSize || received > kMaxDesktopSaveBytes) {
            error = "Local export stream exceeded its declared size";
            ok = false;
            break;
        }
        task.Report(received, declaredSize, "Saving export");
    }
    if (ok && received != declaredSize) {
        error = "Local export stream ended before its declared size";
        ok = false;
    }
    if (ok && !FlushFileBuffers(file.get())) {
        error = "Could not flush export data";
        ok = false;
    }
    if (!ok) return false;
    file.Reset();
    // After this point the operation is committed by one atomic same-volume rename.
    task.MarkIrreversible();
    if (!MoveFileExW(partial.path.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        error = "Could not finalize export file";
        return false;
    }
    partial.keep = true;
    task.Report(received, declaredSize, "Export saved");
    return true;
}

}  // namespace

std::vector<FilterSpecW> AcceptToFileFilters(const std::string& accept) {
    std::vector<std::wstring> exts;
    std::vector<std::wstring> seen;
    std::stringstream ss(accept);
    std::string token;
    while (std::getline(ss, token, ',')) {
        std::string cleaned = TrimAscii(token);
        if (cleaned.size() < 2 || cleaned[0] != '.') continue;
        bool valid = true;
        for (size_t i = 1; i < cleaned.size(); ++i) {
            unsigned char ch = static_cast<unsigned char>(cleaned[i]);
            if (!std::isalnum(ch) && ch != '-' && ch != '_') {
                valid = false;
                break;
            }
        }
        if (!valid) continue;
        std::wstring lowered = ToLowerWide(Utf8ToWide(cleaned));
        if (std::find(seen.begin(), seen.end(), lowered) == seen.end()) {
            seen.push_back(lowered);
            exts.push_back(Utf8ToWide(cleaned));
        }
    }
    std::vector<FilterSpecW> filters;
    if (!exts.empty()) {
        std::wstring pattern;
        for (size_t i = 0; i < exts.size(); ++i) {
            if (i > 0) pattern += L";";
            pattern += L"*" + exts[i];
        }
        filters.push_back({L"Configuration Files (" + pattern + L")", pattern});
    }
    filters.push_back({L"All files (*.*)", L"*.*"});
    return filters;
}

std::pair<std::wstring, std::vector<FilterSpecW>> SaveFileTypesForName(const std::wstring& filename) {
    std::wstring lowered = ToLowerWide(filename);
    std::wstring expectedExt;
    std::wstring label;
    if (EndsWithCaseInsensitive(lowered, L".tar.gz")) {
        expectedExt = L".tar.gz";
        label = L"TAR GZ Archive";
    } else {
        expectedExt = fs::path(filename).extension().wstring();
        std::wstring extKey = ToLowerWide(expectedExt);
        static const std::pair<const wchar_t*, const wchar_t*> kLabels[] = {
            {L".xlsx", L"Excel Workbook"},
            {L".csv", L"CSV File"},
            {L".txt", L"Text File"},
            {L".conf", L"Configuration File"},
            {L".cfg", L"Configuration File"},
            {L".set", L"Configuration File"},
            {L".xml", L"XML File"},
            {L".html", L"HTML Report"},
            {L".htm", L"HTML Report"},
            {L".json", L"JSON File"},
            {L".zip", L"ZIP Archive"},
            {L".tgz", L"GZIP Archive"},
            {L".gz", L"GZIP Archive"},
            {L".docx", L"Word Document"},
            {L".pdf", L"PDF Document"},
        };
        for (const auto& entry : kLabels) {
            if (extKey == entry.first) {
                label = entry.second;
                break;
            }
        }
        if (label.empty() && !expectedExt.empty()) {
            std::wstring clean;
            for (wchar_t ch : expectedExt) {
                if (iswalnum(ch)) clean.push_back(static_cast<wchar_t>(towupper(ch)));
            }
            if (!clean.empty()) label = clean + L" File";
        }
    }

    std::vector<FilterSpecW> filters;
    if (!expectedExt.empty() && !label.empty()) {
        bool ok = true;
        for (size_t i = 1; i < expectedExt.size(); ++i) {
            wchar_t ch = expectedExt[i];
            if (!iswalnum(ch) && ch != L'.') {
                ok = false;
                break;
            }
        }
        if (ok) {
            std::wstring pat = L"*" + expectedExt;
            filters.push_back({label + L" (" + pat + L")", pat});
        }
    }
    filters.push_back({L"All files (*.*)", L"*.*"});
    return {expectedExt, filters};
}

fs::path UniqueExportPath(const fs::path& dir, const std::wstring& stem, const std::wstring& ext) {
    fs::path candidate = dir / (stem + ext);
    std::error_code ec;
    if (!fs::exists(candidate, ec)) return candidate;
    for (int i = 1; i <= 9999; ++i) {
        fs::path next = dir / (stem + L" (" + std::to_wstring(i) + L")" + ext);
        if (!fs::exists(next, ec)) return next;
    }
    return dir / (stem + L"-" + std::to_wstring(GetTickCount64()) + ext);
}

void ApplyShellInitialFolder(IFileDialog* dialog, const std::wstring& folderPath) {
    if (!dialog || folderPath.empty()) return;
    IShellItem* folderItem = nullptr;
    if (SUCCEEDED(SHCreateItemFromParsingName(folderPath.c_str(), nullptr, IID_PPV_ARGS(&folderItem))) && folderItem) {
        dialog->SetFolder(folderItem);
        folderItem->Release();
    }
}

void ApplyShellFileTypes(IFileDialog* dialog, const std::vector<FilterSpecW>& filters) {
    if (!dialog || filters.empty()) return;
    std::vector<COMDLG_FILTERSPEC> specs;
    specs.reserve(filters.size());
    for (const auto& f : filters) {
        specs.push_back({f.name.c_str(), f.spec.c_str()});
    }
    dialog->SetFileTypes(static_cast<UINT>(specs.size()), specs.data());
    dialog->SetFileTypeIndex(1);
}

JsonValue HandleOpenFile(AppState& app, const JsonValue& params) {
    JsonValue res = JsonValue::MakeObject();
    const bool fmcArchive = params.GetString("purpose") == "fmc";
    std::string accept = fmcArchive ? ".tar" : params.GetString("accept");

    IFileOpenDialog* dlg = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg));
    if (FAILED(hr) || !dlg) {
        res.obj_val["selected"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString("Could not open native file dialog");
        return res;
    }

    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST);

    auto filters = AcceptToFileFilters(accept);
    ApplyShellFileTypes(dlg, filters);
    ApplyShellInitialFolder(dlg, LoadPrefDir("last_upload_dir"));

    hr = dlg->Show(app.hwnd);
    if (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
        dlg->Release();
        res.obj_val["selected"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(true);
        return res;
    }
    if (FAILED(hr)) {
        dlg->Release();
        res.obj_val["selected"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString("File selection failed");
        return res;
    }

    IShellItem* item = nullptr;
    hr = dlg->GetResult(&item);
    dlg->Release();
    if (FAILED(hr) || !item) {
        res.obj_val["selected"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(true);
        return res;
    }

    PWSTR rawPath = nullptr;
    hr = item->GetDisplayName(SIGDN_FILESYSPATH, &rawPath);
    item->Release();
    if (FAILED(hr) || !rawPath) {
        res.obj_val["selected"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString("Selected file path could not be resolved");
        return res;
    }

    fs::path target(rawPath);
    CoTaskMemFree(rawPath);

    SavePrefDir("last_upload_dir", target.parent_path().wstring());

    std::error_code ec;
    uint64_t fileSize = fs::file_size(target, ec);
    if (ec) {
        res.obj_val["selected"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString(ec.message());
        return res;
    }

    uint64_t maxOpenBytes = fmcArchive ? 4ULL * 1024 * 1024 * 1024 : GetMaxDesktopOpenBytes();
    if (fmcArchive && (fileSize == 0 || !EndsWithCaseInsensitive(target.filename().wstring(), L".tar"))) {
        res.obj_val["selected"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString("Select a non-empty FMC TAR archive.");
        return res;
    }
    if (fileSize > maxOpenBytes) {
        res.obj_val["selected"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString(
            "Selected file exceeds the " + std::to_string(maxOpenBytes / (1024ULL * 1024ULL)) +
            " MB desktop upload size limit.");
        return res;
    }

    std::string filename = WideToUtf8(target.filename().wstring());
    if (fmcArchive || fileSize > kMaxDesktopInlineOpenBytes) {
        std::string token;
        std::string err;
        if (!RegisterLargeDesktopOpenFile(app.backend_port, app.desktop_token, target, token, err,
                fmcArchive ? DesktopFilePurpose::Fmc : DesktopFilePurpose::Download)) {
            res.obj_val["selected"] = JsonValue::MakeBool(false);
            res.obj_val["cancelled"] = JsonValue::MakeBool(false);
            res.obj_val["error"] = JsonValue::MakeString(err);
            return res;
        }
        res.obj_val["selected"] = JsonValue::MakeBool(true);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["filename"] = JsonValue::MakeString(filename);
        if (fmcArchive) {
            res.obj_val["fmc_file_token"] = JsonValue::MakeString(token);
        } else {
            res.obj_val["download_url"] = JsonValue::MakeString("/_desktop_open/" + token);
        }
        return res;
    }

    std::ifstream ifs(target, std::ios::binary);
    if (!ifs) {
        res.obj_val["selected"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString("Could not open selected file");
        return res;
    }
    std::vector<uint8_t> bytes(static_cast<size_t>(fileSize));
    if (fileSize > 0) {
        ifs.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(fileSize));
        if (!ifs) {
            res.obj_val["selected"] = JsonValue::MakeBool(false);
            res.obj_val["cancelled"] = JsonValue::MakeBool(false);
            res.obj_val["error"] = JsonValue::MakeString("Could not read selected file");
            return res;
        }
    }
    std::string b64;
    if (!EncodeBase64(bytes, b64)) {
        res.obj_val["selected"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString("Could not encode selected file");
        return res;
    }

    res.obj_val["selected"] = JsonValue::MakeBool(true);
    res.obj_val["cancelled"] = JsonValue::MakeBool(false);
    res.obj_val["filename"] = JsonValue::MakeString(filename);
    res.obj_val["content_base64"] = JsonValue::MakeString(std::move(b64));
    return res;
}

JsonValue HandleSaveFile(AppState& app, const JsonValue& params) {
    JsonValue res = JsonValue::MakeObject();
    std::vector<uint8_t> raw;
    std::string err;
    if (!DecodeBase64Bounded(params.GetString("content_base64"), kMaxDesktopSaveBytes, raw, err)) {
        res.obj_val["saved"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString(err);
        return res;
    }

    std::wstring safeName = fs::path(Utf8ToWide(params.GetString("filename", "export.xlsx"))).filename().wstring();
    if (safeName.empty()) safeName = L"export.xlsx";
    auto [expectedExt, filters] = SaveFileTypesForName(safeName);

    IFileSaveDialog* dlg = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg));
    if (FAILED(hr) || !dlg) {
        res.obj_val["saved"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString("Could not open native save dialog");
        return res;
    }

    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_OVERWRITEPROMPT | FOS_PATHMUSTEXIST);
    dlg->SetFileName(safeName.c_str());
    ApplyShellFileTypes(dlg, filters);
    std::wstring initDir = LoadPrefDir("last_save_dir");
    if (initDir.empty()) initDir = GetDownloadsDir().wstring();
    ApplyShellInitialFolder(dlg, initDir);

    hr = dlg->Show(app.hwnd);
    if (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
        dlg->Release();
        res.obj_val["saved"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(true);
        return res;
    }
    if (FAILED(hr)) {
        dlg->Release();
        res.obj_val["saved"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString("Save dialog failed");
        return res;
    }

    IShellItem* item = nullptr;
    hr = dlg->GetResult(&item);
    dlg->Release();
    if (FAILED(hr) || !item) {
        res.obj_val["saved"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(true);
        return res;
    }

    PWSTR rawPath = nullptr;
    hr = item->GetDisplayName(SIGDN_FILESYSPATH, &rawPath);
    item->Release();
    if (FAILED(hr) || !rawPath) {
        res.obj_val["saved"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString("Target path could not be resolved");
        return res;
    }

    fs::path target(rawPath);
    CoTaskMemFree(rawPath);

    if (!expectedExt.empty() && !EndsWithCaseInsensitive(target.filename().wstring(), expectedExt)) {
        target = target.parent_path() / (target.filename().wstring() + expectedExt);
    }
    SavePrefDir("last_save_dir", target.parent_path().wstring());

    std::ofstream ofs(target, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        res.obj_val["saved"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString("Failed to write target file");
        return res;
    }
    if (!raw.empty()) {
        ofs.write(reinterpret_cast<const char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
    }
    if (!ofs.good()) {
        res.obj_val["saved"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString("Failed while writing target file");
        return res;
    }

    res.obj_val["saved"] = JsonValue::MakeBool(true);
    res.obj_val["cancelled"] = JsonValue::MakeBool(false);
    res.obj_val["path"] = JsonValue::MakeString(WideToUtf8(target.wstring()));
    res.obj_val["filename"] = JsonValue::MakeString(WideToUtf8(target.filename().wstring()));
    return res;
}

JsonValue HandleDownloadFile(const JsonValue& params) {
    JsonValue res = JsonValue::MakeObject();
    std::vector<uint8_t> raw;
    std::string err;
    if (!DecodeBase64Bounded(params.GetString("content_base64"), kMaxDesktopSaveBytes, raw, err)) {
        res.obj_val["saved"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString(err);
        return res;
    }

    std::wstring safeName = fs::path(Utf8ToWide(params.GetString("filename", "export.xlsx"))).filename().wstring();
    if (safeName.empty()) safeName = L"export.xlsx";
    std::wstring stem = fs::path(safeName).stem().wstring();
    if (stem.empty()) stem = L"export";
    std::wstring ext = fs::path(safeName).extension().wstring();
    if (ext.empty()) ext = L".xlsx";

    fs::path downloads = GetDownloadsDir();
    std::error_code ec;
    fs::create_directories(downloads, ec);
    fs::path target = UniqueExportPath(downloads, stem, ext);

    std::ofstream ofs(target, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        res.obj_val["saved"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString("Failed to write file into Downloads");
        return res;
    }
    if (!raw.empty()) {
        ofs.write(reinterpret_cast<const char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
    }
    if (!ofs.good()) {
        res.obj_val["saved"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString("Failed while writing file into Downloads");
        return res;
    }

    res.obj_val["saved"] = JsonValue::MakeBool(true);
    res.obj_val["cancelled"] = JsonValue::MakeBool(false);
    res.obj_val["path"] = JsonValue::MakeString(WideToUtf8(target.wstring()));
    res.obj_val["filename"] = JsonValue::MakeString(WideToUtf8(target.filename().wstring()));
    return res;
}

void StartNativeTransferSave(AppState& app, int64_t callId, const JsonValue& params) {
    fs::path target;
    bool cancelled = false;
    std::string error;
    if (!SelectNativeSaveTarget(app, params.GetString("filename", "export.xlsx"), target, cancelled, error)) {
        ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString(error));
        return;
    }
    if (cancelled) {
        JsonValue result = JsonValue::MakeObject();
        result.obj_val["saved"] = JsonValue::MakeBool(false);
        result.obj_val["cancelled"] = JsonValue::MakeBool(true);
        ResolveJsBridgeCall(app, callId, true, result);
        return;
    }
    std::error_code pathError;
    fs::path canonicalParent = fs::weakly_canonical(target.parent_path(), pathError);
    if (pathError) canonicalParent = target.parent_path().lexically_normal();
    const std::wstring normalizedTarget = ToLowerWide((canonicalParent / target.filename()).wstring());
    const std::string conflictKey = WideToUtf8(normalizedTarget);
    const std::string token = params.GetString("token");
    std::string taskId;
    const bool queued = app.task_manager && app.task_manager->Submit(
        "export", conflictKey, callId, true,
        [&app, token, target](const NativeTaskContext& task) {
            NativeTaskManager::WorkResult result;
            std::string taskError;
            if (!DownloadDesktopTransfer(app, token, target, task, taskError)) {
                result.payload = JsonValue::MakeString(taskError.empty() ? "Could not save export" : taskError);
                return result;
            }
            result.ok = true;
            result.payload = JsonValue::MakeObject();
            result.payload.obj_val["saved"] = JsonValue::MakeBool(true);
            result.payload.obj_val["cancelled"] = JsonValue::MakeBool(false);
            result.payload.obj_val["path"] = JsonValue::MakeString(WideToUtf8(target.wstring()));
            result.payload.obj_val["filename"] = JsonValue::MakeString(WideToUtf8(target.filename().wstring()));
            return result;
        }, taskId);
    if (!queued) {
        ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Native task queue is full or this file is already being saved"));
    }
}

}  // namespace fwmigrate::launcher
