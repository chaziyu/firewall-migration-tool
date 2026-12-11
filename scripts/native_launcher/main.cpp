#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <bcrypt.h>
#include <commdlg.h>
#include <knownfolders.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <shobjidl.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <wrl/client.h>

#include "WebView2.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <deque>
#include <map>
#include <mutex>
#include <condition_variable>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr wchar_t kWindowClassName[] = L"FirewallMigrationToolMainWindow";
constexpr wchar_t kWindowTitle[] = L"Firewall Migration Tool";
constexpr wchar_t kAppUserModelId[] = L"FirewallMigrationTool.Desktop";

constexpr UINT WM_APP_BACKEND_READY = WM_APP + 1;
constexpr UINT WM_APP_BACKEND_FAILED = WM_APP + 2;
constexpr UINT WM_APP_BRIDGE_CALL = WM_APP + 3;
constexpr UINT WM_APP_SHOW_WINDOW = WM_APP + 4;
constexpr UINT WM_APP_TRAY_ICON = WM_APP + 5;
constexpr UINT WM_APP_UPDATE_ACK = WM_APP + 6;
constexpr UINT WM_APP_IPC_RESPONSE = WM_APP + 7;

constexpr UINT kTrayIconId = 1;
constexpr UINT IDM_TRAY_OPEN = 40001;
constexpr UINT IDM_TRAY_QUIT = 40002;

constexpr uint64_t kMaxDesktopSaveBytes = 100ULL * 1024ULL * 1024ULL;
constexpr uint64_t kMaxDesktopInlineOpenBytes = 8ULL * 1024ULL * 1024ULL;

// ---------------------------------------------------------------------------
// UTF-8 / UTF-16 helpers
// ---------------------------------------------------------------------------

std::wstring Utf8ToWide(const std::string& utf8) {
    if (utf8.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring wide(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), wide.data(), needed);
    return wide;
}

std::string WideToUtf8(const std::wstring& wide) {
    if (wide.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string utf8(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), utf8.data(), needed, nullptr, nullptr);
    return utf8;
}

std::wstring ToLowerWide(std::wstring s) {
    for (wchar_t& ch : s) {
        ch = static_cast<wchar_t>(towlower(ch));
    }
    return s;
}

std::string ToLowerAscii(std::string s) {
    for (char& ch : s) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return s;
}

std::string TrimAscii(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

bool EndsWithCaseInsensitive(const std::wstring& value, const std::wstring& suffix) {
    if (suffix.size() > value.size()) return false;
    return _wcsnicmp(value.c_str() + (value.size() - suffix.size()), suffix.c_str(), suffix.size()) == 0;
}

// ---------------------------------------------------------------------------
// Minimal JSON parser & writer
// ---------------------------------------------------------------------------

struct JsonValue {
    enum class Type { Null, Bool, Int, Double, String, Array, Object };

    Type type = Type::Null;
    bool bool_val = false;
    int64_t int_val = 0;
    double double_val = 0.0;
    std::string str_val;
    std::vector<JsonValue> arr_val;
    std::map<std::string, JsonValue> obj_val;

    static JsonValue MakeNull() { return JsonValue{}; }
    static JsonValue MakeBool(bool v) {
        JsonValue j;
        j.type = Type::Bool;
        j.bool_val = v;
        return j;
    }
    static JsonValue MakeInt(int64_t v) {
        JsonValue j;
        j.type = Type::Int;
        j.int_val = v;
        j.double_val = static_cast<double>(v);
        return j;
    }
    static JsonValue MakeString(std::string v) {
        JsonValue j;
        j.type = Type::String;
        j.str_val = std::move(v);
        return j;
    }
    static JsonValue MakeObject() {
        JsonValue j;
        j.type = Type::Object;
        return j;
    }

    const JsonValue* Get(const std::string& key) const {
        if (type != Type::Object) return nullptr;
        auto it = obj_val.find(key);
        return it == obj_val.end() ? nullptr : &it->second;
    }

    std::string GetString(const std::string& key, const std::string& fallback = "") const {
        const JsonValue* v = Get(key);
        if (v && v->type == Type::String) return v->str_val;
        return fallback;
    }

    bool GetBool(const std::string& key, bool fallback = false) const {
        const JsonValue* v = Get(key);
        if (v && v->type == Type::Bool) return v->bool_val;
        return fallback;
    }

    int64_t GetInt(const std::string& key, int64_t fallback = 0) const {
        const JsonValue* v = Get(key);
        if (!v) return fallback;
        if (v->type == Type::Int) return v->int_val;
        if (v->type == Type::Double) return static_cast<int64_t>(v->double_val);
        return fallback;
    }
};

class JsonParser {
public:
    explicit JsonParser(const std::string& src) : src_(src) {}

    bool Parse(JsonValue& out) {
        SkipWs();
        if (!ParseValue(out)) return false;
        SkipWs();
        return pos_ == src_.size();
    }

private:
    const std::string& src_;
    size_t pos_ = 0;

    void SkipWs() {
        while (pos_ < src_.size()) {
            char c = src_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool ParseValue(JsonValue& out) {
        SkipWs();
        if (pos_ >= src_.size()) return false;
        char c = src_[pos_];
        if (c == '{') return ParseObject(out);
        if (c == '[') return ParseArray(out);
        if (c == '"') {
            std::string s;
            if (!ParseString(s)) return false;
            out = JsonValue::MakeString(std::move(s));
            return true;
        }
        if (c == 't' && src_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out = JsonValue::MakeBool(true);
            return true;
        }
        if (c == 'f' && src_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out = JsonValue::MakeBool(false);
            return true;
        }
        if (c == 'n' && src_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            out = JsonValue::MakeNull();
            return true;
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            return ParseNumber(out);
        }
        return false;
    }

    static void AppendUtf8(std::string& out, uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    bool ParseHex4(uint32_t& code) {
        if (pos_ + 4 > src_.size()) return false;
        code = 0;
        for (int i = 0; i < 4; ++i) {
            char c = src_[pos_++];
            code <<= 4;
            if (c >= '0' && c <= '9') code |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') code |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') code |= static_cast<uint32_t>(c - 'A' + 10);
            else return false;
        }
        return true;
    }

    bool ParseString(std::string& out) {
        if (pos_ >= src_.size() || src_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < src_.size()) {
            char c = src_[pos_++];
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= src_.size()) return false;
                char esc = src_[pos_++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = 0;
                        if (!ParseHex4(cp)) return false;
                        if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 2 <= src_.size() &&
                            src_[pos_] == '\\' && src_[pos_ + 1] == 'u') {
                            size_t saved = pos_;
                            pos_ += 2;
                            uint32_t low = 0;
                            if (ParseHex4(low) && low >= 0xDC00 && low <= 0xDFFF) {
                                cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                            } else {
                                pos_ = saved;
                            }
                        }
                        AppendUtf8(out, cp);
                        break;
                    }
                    default: return false;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }

    bool ParseNumber(JsonValue& out) {
        size_t start = pos_;
        if (src_[pos_] == '-') ++pos_;
        if (pos_ >= src_.size()) return false;
        if (src_[pos_] == '0') {
            ++pos_;
        } else if (std::isdigit(static_cast<unsigned char>(src_[pos_]))) {
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
        } else {
            return false;
        }
        bool is_float = false;
        if (pos_ < src_.size() && src_[pos_] == '.') {
            is_float = true;
            ++pos_;
            if (pos_ >= src_.size() || !std::isdigit(static_cast<unsigned char>(src_[pos_]))) return false;
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
        }
        if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) ++pos_;
            if (pos_ >= src_.size() || !std::isdigit(static_cast<unsigned char>(src_[pos_]))) return false;
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
        }
        std::string token = src_.substr(start, pos_ - start);
        if (!is_float) {
            try {
                out = JsonValue::MakeInt(std::stoll(token));
                return true;
            } catch (...) {
                is_float = true;
            }
        }
        try {
            out.type = JsonValue::Type::Double;
            out.double_val = std::stod(token);
            return true;
        } catch (...) {
            return false;
        }
    }

    bool ParseArray(JsonValue& out) {
        ++pos_;  // '['
        out = JsonValue{};
        out.type = JsonValue::Type::Array;
        SkipWs();
        if (pos_ < src_.size() && src_[pos_] == ']') {
            ++pos_;
            return true;
        }
        while (pos_ < src_.size()) {
            JsonValue elem;
            if (!ParseValue(elem)) return false;
            out.arr_val.push_back(std::move(elem));
            SkipWs();
            if (pos_ >= src_.size()) return false;
            if (src_[pos_] == ']') {
                ++pos_;
                return true;
            }
            if (src_[pos_] != ',') return false;
            ++pos_;
        }
        return false;
    }

    bool ParseObject(JsonValue& out) {
        ++pos_;  // '{'
        out = JsonValue::MakeObject();
        SkipWs();
        if (pos_ < src_.size() && src_[pos_] == '}') {
            ++pos_;
            return true;
        }
        while (pos_ < src_.size()) {
            SkipWs();
            std::string key;
            if (!ParseString(key)) return false;
            SkipWs();
            if (pos_ >= src_.size() || src_[pos_] != ':') return false;
            ++pos_;
            JsonValue val;
            if (!ParseValue(val)) return false;
            out.obj_val[std::move(key)] = std::move(val);
            SkipWs();
            if (pos_ >= src_.size()) return false;
            if (src_[pos_] == '}') {
                ++pos_;
                return true;
            }
            if (src_[pos_] != ',') return false;
            ++pos_;
        }
        return false;
    }
};

std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

std::string JsonSerialize(const JsonValue& v, int indent = -1, int depth = 0) {
    switch (v.type) {
        case JsonValue::Type::Null: return "null";
        case JsonValue::Type::Bool: return v.bool_val ? "true" : "false";
        case JsonValue::Type::Int: return std::to_string(v.int_val);
        case JsonValue::Type::Double: {
            std::ostringstream oss;
            oss << v.double_val;
            return oss.str();
        }
        case JsonValue::Type::String: return JsonEscape(v.str_val);
        case JsonValue::Type::Array: {
            if (v.arr_val.empty()) return "[]";
            std::string out = "[";
            for (size_t i = 0; i < v.arr_val.size(); ++i) {
                if (i > 0) out += ",";
                out += JsonSerialize(v.arr_val[i], indent, depth + 1);
            }
            out += "]";
            return out;
        }
        case JsonValue::Type::Object: {
            if (v.obj_val.empty()) return "{}";
            std::string out = "{";
            bool first = true;
            for (const auto& [k, val] : v.obj_val) {
                if (!first) out += ",";
                first = false;
                if (indent >= 0) {
                    out += "\n" + std::string(static_cast<size_t>((depth + 1) * indent), ' ');
                }
                out += JsonEscape(k);
                out += (indent >= 0) ? ": " : ":";
                out += JsonSerialize(val, indent, depth + 1);
            }
            if (indent >= 0) {
                out += "\n" + std::string(static_cast<size_t>(depth * indent), ' ');
            }
            out += "}";
            return out;
        }
    }
    return "null";
}

// ---------------------------------------------------------------------------
// COM callback wrapper
// ---------------------------------------------------------------------------

template <typename Interface, typename... Args>
class ComCallback final : public Interface {
public:
    using Fn = void (*)(void*, Args...);

    template <typename Callable>
    static Interface* Create(Callable&& fn) {
        auto* holder = new Callable(std::forward<Callable>(fn));
        auto invoker = [](void* ctx, Args... args) {
            (*static_cast<Callable*>(ctx))(args...);
        };
        auto deleter = [](void* ctx) {
            delete static_cast<Callable*>(ctx);
        };
        return new ComCallback(holder, invoker, deleter);
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == __uuidof(Interface)) {
            *ppv = static_cast<Interface*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return static_cast<ULONG>(InterlockedIncrement(&ref_count_));
    }

    ULONG STDMETHODCALLTYPE Release() override {
        LONG count = InterlockedDecrement(&ref_count_);
        if (count == 0) {
            delete this;
            return 0;
        }
        return static_cast<ULONG>(count);
    }

    HRESULT STDMETHODCALLTYPE Invoke(Args... args) override {
        invoker_(ctx_, args...);
        return S_OK;
    }

private:
    ComCallback(void* ctx, Fn invoker, void (*deleter)(void*))
        : ctx_(ctx), invoker_(invoker), deleter_(deleter) {}

    ~ComCallback() {
        if (deleter_ && ctx_) deleter_(ctx_);
    }

    LONG ref_count_ = 1;
    void* ctx_;
    Fn invoker_;
    void (*deleter_)(void*);
};

// ---------------------------------------------------------------------------
// Paths, Preferences, Window State, Downloads
// ---------------------------------------------------------------------------

fs::path GetExeDir() {
    std::wstring buf(MAX_PATH, L'\0');
    DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    while (len == buf.size()) {
        buf.resize(buf.size() * 2);
        len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    }
    buf.resize(len);
    return fs::path(buf).parent_path();
}

fs::path GetAppDataDir() {
    wchar_t* localAppData = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localAppData)) && localAppData) {
        fs::path p(localAppData);
        CoTaskMemFree(localAppData);
        return p / L"FirewallMigrationTool";
    }
    wchar_t buf[MAX_PATH];
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH) > 0) {
        return fs::path(buf) / L"FirewallMigrationTool";
    }
    return GetExeDir();
}

fs::path GetLauncherLogPath() {
    fs::path logDir = GetAppDataDir() / L"logs";
    std::error_code ec;
    fs::create_directories(logDir, ec);
    return logDir / L"launcher.log";
}

fs::path GetDownloadsDir() {
    wchar_t* downloads = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Downloads, 0, nullptr, &downloads)) && downloads) {
        fs::path p(downloads);
        CoTaskMemFree(downloads);
        return p;
    }
    wchar_t* profile = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Profile, 0, nullptr, &profile)) && profile) {
        fs::path p = fs::path(profile) / L"Downloads";
        CoTaskMemFree(profile);
        return p;
    }
    return GetAppDataDir();
}

bool ReadTextFileUtf8(const fs::path& path, std::string& out) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    out = oss.str();
    return true;
}

bool WriteTextFileUtf8(const fs::path& path, const std::string& data) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
    return ofs.good();
}

struct WindowState {
    bool maximized = false;
    int width = 1200;
    int height = 760;
    bool has_saved_size = false;
};

WindowState LoadWindowState() {
    WindowState ws;
    std::string text;
    if (!ReadTextFileUtf8(GetAppDataDir() / L"window_state.json", text)) return ws;
    JsonValue root;
    if (!JsonParser(text).Parse(root) || root.type != JsonValue::Type::Object) return ws;
    ws.maximized = root.GetBool("maximized", false);
    int64_t w = root.GetInt("width", 0);
    int64_t h = root.GetInt("height", 0);
    if (w > 0 && h > 0 && w <= 16384 && h <= 16384) {
        ws.width = static_cast<int>(w);
        ws.height = static_cast<int>(h);
        ws.has_saved_size = true;
    }
    return ws;
}

void SaveWindowState(const WindowState& ws) {
    JsonValue root = JsonValue::MakeObject();
    root.obj_val["maximized"] = JsonValue::MakeBool(ws.maximized);
    root.obj_val["width"] = JsonValue::MakeInt(ws.width);
    root.obj_val["height"] = JsonValue::MakeInt(ws.height);
    WriteTextFileUtf8(GetAppDataDir() / L"window_state.json", JsonSerialize(root, 2) + "\n");
}

std::wstring LoadPrefDir(const std::string& key) {
    std::string text;
    if (!ReadTextFileUtf8(GetAppDataDir() / L"desktop_prefs.json", text)) return {};
    JsonValue root;
    if (!JsonParser(text).Parse(root) || root.type != JsonValue::Type::Object) return {};
    std::string dir = TrimAscii(root.GetString(key));
    if (dir.empty()) return {};
    std::wstring wdir = Utf8ToWide(dir);
    std::error_code ec;
    if (fs::is_directory(fs::path(wdir), ec)) return wdir;
    return {};
}

void SavePrefDir(const std::string& key, const std::wstring& dir) {
    if (dir.empty()) return;
    fs::path prefsPath = GetAppDataDir() / L"desktop_prefs.json";
    JsonValue root = JsonValue::MakeObject();
    std::string text;
    if (ReadTextFileUtf8(prefsPath, text)) {
        JsonValue parsed;
        if (JsonParser(text).Parse(parsed) && parsed.type == JsonValue::Type::Object) {
            root = std::move(parsed);
        }
    }
    root.obj_val[key] = JsonValue::MakeString(WideToUtf8(dir));
    WriteTextFileUtf8(prefsPath, JsonSerialize(root, 2) + "\n");
}

uint64_t GetMaxDesktopOpenBytes() {
    wchar_t buf[32] = {};
    DWORD len = GetEnvironmentVariableW(L"FWMIGRATE_TSF_MAX_ZIP_MB", buf, 32);
    uint64_t mb = 500;
    if (len > 0 && len < 32) {
        wchar_t* endPtr = nullptr;
        unsigned long parsed = wcstoul(buf, &endPtr, 10);
        if (endPtr && *endPtr == L'\0' && parsed > 500) {
            mb = parsed;
        }
    }
    return mb * 1024ULL * 1024ULL;
}

std::string GenerateDesktopToken() {
    uint8_t bytes[32] = {};
    if (BCryptGenRandom(nullptr, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(sizeof(bytes) * 2);
    for (uint8_t b : bytes) {
        hex.push_back(kHex[(b >> 4) & 0x0F]);
        hex.push_back(kHex[b & 0x0F]);
    }
    return hex;
}

bool DecodeBase64Bounded(const std::string& b64, uint64_t maxBytes, std::vector<uint8_t>& out, std::string& err) {
    if (b64.size() > (maxBytes * 4ULL / 3ULL) + 8ULL) {
        err = "Export exceeds desktop save size limit";
        return false;
    }
    if (b64.empty()) {
        out.clear();
        return true;
    }
    DWORD decodedLen = 0;
    if (!CryptStringToBinaryA(
            b64.data(),
            static_cast<DWORD>(b64.size()),
            CRYPT_STRING_BASE64,
            nullptr,
            &decodedLen,
            nullptr,
            nullptr)) {
        err = "Invalid export payload";
        return false;
    }
    if (decodedLen > maxBytes) {
        err = "Export exceeds desktop save size limit";
        return false;
    }
    out.resize(decodedLen);
    if (decodedLen > 0 && !CryptStringToBinaryA(
            b64.data(),
            static_cast<DWORD>(b64.size()),
            CRYPT_STRING_BASE64,
            out.data(),
            &decodedLen,
            nullptr,
            nullptr)) {
        err = "Invalid export payload";
        out.clear();
        return false;
    }
    out.resize(decodedLen);
    return true;
}

bool EncodeBase64(const std::vector<uint8_t>& data, std::string& out) {
    if (data.empty()) {
        out.clear();
        return true;
    }
    DWORD needed = 0;
    if (!CryptBinaryToStringA(
            data.data(),
            static_cast<DWORD>(data.size()),
            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
            nullptr,
            &needed)) {
        return false;
    }
    out.resize(needed);
    if (!CryptBinaryToStringA(
            data.data(),
            static_cast<DWORD>(data.size()),
            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
            out.data(),
            &needed)) {
        out.clear();
        return false;
    }
    while (!out.empty() && out.back() == '\0') out.pop_back();
    return true;
}

// ---------------------------------------------------------------------------
// File filters & unique downloads
// ---------------------------------------------------------------------------

struct FilterSpecW {
    std::wstring name;
    std::wstring spec;
};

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

// ---------------------------------------------------------------------------
// Localhost HTTP helper for /_desktop_open/register
// ---------------------------------------------------------------------------

bool RegisterLargeDesktopOpenFile(
    uint16_t port,
    const std::string& desktopToken,
    const fs::path& filePath,
    std::string& outToken,
    std::string& outError) {
    if (port == 0 || desktopToken.empty()) {
        outError = "Desktop backend is not ready";
        return false;
    }

    JsonValue req = JsonValue::MakeObject();
    req.obj_val["path"] = JsonValue::MakeString(WideToUtf8(filePath.wstring()));
    std::string body = JsonSerialize(req);

    HINTERNET hSession = WinHttpOpen(
        L"FirewallMigrationToolLauncher/1.0",
        WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0);
    if (!hSession) {
        outError = "Failed to initialize HTTP client";
        return false;
    }

    HINTERNET hConnect = WinHttpConnect(hSession, L"127.0.0.1", port, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        outError = "Failed to connect to local backend";
        return false;
    }

    HINTERNET hRequest = WinHttpOpenRequest(
        hConnect,
        L"POST",
        L"/_desktop_open/register",
        nullptr,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        0);
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        outError = "Failed to open registration request";
        return false;
    }

    std::wstring headers = L"Content-Type: application/json\r\nX-Desktop-Token: " + Utf8ToWide(desktopToken) + L"\r\n";
    BOOL sent = WinHttpSendRequest(
        hRequest,
        headers.c_str(),
        static_cast<DWORD>(headers.size()),
        body.data(),
        static_cast<DWORD>(body.size()),
        static_cast<DWORD>(body.size()),
        0);

    bool ok = false;
    if (sent && WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        WinHttpQueryHeaders(
            hRequest,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &statusCode,
            &statusSize,
            WINHTTP_NO_HEADER_INDEX);

        std::string respBody;
        DWORD avail = 0;
        while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
            std::string chunk(avail, '\0');
            DWORD read = 0;
            if (WinHttpReadData(hRequest, chunk.data(), avail, &read) && read > 0) {
                chunk.resize(read);
                respBody += chunk;
            } else {
                break;
            }
        }

        if (statusCode == 200) {
            JsonValue parsed;
            if (JsonParser(respBody).Parse(parsed)) {
                outToken = parsed.GetString("token");
                if (!outToken.empty()) {
                    ok = true;
                }
            }
            if (!ok) outError = "Invalid token response from backend";
        } else {
            outError = "Backend rejected large file registration";
        }
    } else {
        outError = "Could not contact local backend";
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return ok;
}

// ---------------------------------------------------------------------------
// Application State
// ---------------------------------------------------------------------------

struct IpcResponsePayload {
    int64_t call_id;
    bool response_ok = false;
    std::string file_token;
    std::string rpc_error_message;
    bool save_result_is_object = false;
    bool has_save_result = false;
    bool save_saved = false;
    bool has_save_cancelled = false;
    bool save_cancelled = false;
    std::string save_path;
    std::string save_filename;
    std::string save_error;
    std::string raw_json;
};

struct AppState {
    HWND hwnd = nullptr;
    HICON icon = nullptr;
    HBRUSH bg_brush = nullptr;

    WindowState window_state{};
    bool is_minimized = false;
    bool tray_icon_added = false;
    bool force_quit = false;

    HANDLE job_object = nullptr;
    HANDLE backend_process = nullptr;
    HANDLE render_ready_event = nullptr;
    HANDLE backend_stdin_write = nullptr;
    HANDLE backend_stdout_read = nullptr;
    std::thread stdout_thread;
    std::mutex backend_stdin_mutex;
    std::condition_variable backend_stdin_cv;
    std::deque<std::string> backend_stdin_queue;
    size_t backend_stdin_queued_bytes = 0;
    bool backend_stdin_stopping = false;
    std::thread backend_stdin_thread;
    std::map<int64_t, std::pair<std::string, uint64_t>> pending_file_registrations;
    std::map<int64_t, std::string> pending_artifact_saves;
    std::vector<int64_t> backend_ready_waiters;

    std::string desktop_token;
    std::string backend_url;
    uint16_t backend_port = 0;
    bool ipc_mode = false;
    bool backend_ready = false;
    bool backend_handshake_complete = false;
    JsonValue backend_handshake_result = JsonValue::MakeNull();
    std::string backend_startup_error;
    bool webview_ready = false;
    bool navigated = false;
    bool update_handoff_pending = false;

    fs::path webview_user_data_dir;
    ICoreWebView2Environment* webview_env = nullptr;
    ICoreWebView2Controller* webview_ctrl = nullptr;
    ICoreWebView2* webview = nullptr;
};

AppState* g_app = nullptr;

std::string MakeTempUserDataDirPath() {
    wchar_t tempPath[MAX_PATH] = {};
    DWORD len = GetTempPathW(MAX_PATH, tempPath);
    fs::path base = (len > 0) ? fs::path(tempPath) : GetAppDataDir();
    std::wstring name = L"fwmigrate-wv2-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    return WideToUtf8((base / name).wstring());
}

bool ParseReadyUrl(const std::string& line, std::string& outUrl, uint16_t& outPort) {
    static constexpr char kPrefix[] = "READY ";
    if (line.compare(0, sizeof(kPrefix) - 1, kPrefix) != 0) return false;
    std::string url = TrimAscii(line.substr(sizeof(kPrefix) - 1));
    const std::string httpPrefix = "http://127.0.0.1:";
    if (url.compare(0, httpPrefix.size(), httpPrefix) != 0) return false;
    size_t slashPos = url.find('/', httpPrefix.size());
    std::string portStr = (slashPos == std::string::npos)
        ? url.substr(httpPrefix.size())
        : url.substr(httpPrefix.size(), slashPos - httpPrefix.size());
    if (portStr.empty()) return false;
    for (char c : portStr) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    }
    unsigned long portNum = std::strtoul(portStr.c_str(), nullptr, 10);
    if (portNum == 0 || portNum > 65535) return false;
    outUrl = url;
    outPort = static_cast<uint16_t>(portNum);
    return true;
}

bool WriteBackendIpcRequest(AppState& app, const JsonValue& request) {
    std::string payload = JsonSerialize(request) + "\n";
    if (payload.size() > 16U * 1024U * 1024U) return false;
    std::lock_guard<std::mutex> lock(app.backend_stdin_mutex);
    if (!app.backend_stdin_write || app.backend_stdin_stopping ||
        app.backend_stdin_queue.size() >= 64 ||
        payload.size() > 32U * 1024U * 1024U - app.backend_stdin_queued_bytes) return false;
    app.backend_stdin_queued_bytes += payload.size();
    app.backend_stdin_queue.push_back(std::move(payload));
    app.backend_stdin_cv.notify_one();
    return true;
}

void PostBackendFailure(AppState& app, const std::string& message) {
    if (!app.hwnd) return;
    auto* payload = new std::string(message);
    if (!PostMessageW(app.hwnd, WM_APP_BACKEND_FAILED, 0, reinterpret_cast<LPARAM>(payload))) {
        delete payload;
    }
}

void RunBackendIpcWriter(AppState& app) {
    for (;;) {
        std::string payload;
        {
            std::unique_lock<std::mutex> lock(app.backend_stdin_mutex);
            app.backend_stdin_cv.wait(lock, [&app]() {
                return app.backend_stdin_stopping || !app.backend_stdin_queue.empty();
            });
            if (app.backend_stdin_queue.empty()) {
                if (app.backend_stdin_stopping) return;
                continue;
            }
            payload = std::move(app.backend_stdin_queue.front());
            app.backend_stdin_queue.pop_front();
            app.backend_stdin_queued_bytes -= payload.size();
        }
    size_t offset = 0;
    while (offset < payload.size()) {
        DWORD written = 0;
        const DWORD remaining = static_cast<DWORD>(std::min<size_t>(payload.size() - offset, MAXDWORD));
        if (!WriteFile(app.backend_stdin_write, payload.data() + offset, remaining, &written, nullptr) || written == 0) {
            PostBackendFailure(app, "Desktop IPC backend stopped accepting requests.");
            return;
        }
        offset += written;
    }
    }
}

JsonValue MakeIpcRequest(const JsonValue& requestId, const std::string& method, const JsonValue& params) {
    JsonValue request = JsonValue::MakeObject();
    request.obj_val["version"] = JsonValue::MakeInt(1);
    request.obj_val["id"] = requestId;
    request.obj_val["method"] = JsonValue::MakeString(method);
    request.obj_val["params"] = params;
    return request;
}

bool SpawnBackendProcess(AppState& app, bool browserMode, bool ipcMode) {
    app.ipc_mode = ipcMode && !browserMode;
    if (app.ipc_mode) app.backend_url = "https://fwmigrate.local/index.html";
    app.desktop_token.clear();
    if (!app.ipc_mode) {
        app.desktop_token = GenerateDesktopToken();
        if (app.desktop_token.empty()) return false;
    }

    app.job_object = CreateJobObjectW(nullptr, nullptr);
    if (!app.job_object) return false;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};
    // The updater leaves this job so Setup can close the launcher without terminating itself.
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
    if (!SetInformationJobObject(app.job_object, JobObjectExtendedLimitInformation, &info, sizeof(info))) {
        CloseHandle(app.job_object);
        app.job_object = nullptr;
        return false;
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE stdoutRead = nullptr;
    HANDLE stdoutWrite = nullptr;
    HANDLE stdinRead = nullptr;
    HANDLE stdinWrite = nullptr;
    if (!CreatePipe(&stdoutRead, &stdoutWrite, &sa, 0) || !CreatePipe(&stdinRead, &stdinWrite, &sa, 0)) {
        if (stdoutRead) CloseHandle(stdoutRead);
        if (stdoutWrite) CloseHandle(stdoutWrite);
        if (stdinRead) CloseHandle(stdinRead);
        if (stdinWrite) CloseHandle(stdinWrite);
        CloseHandle(app.job_object);
        app.job_object = nullptr;
        return false;
    }
    SetHandleInformation(stdoutRead, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(stdinWrite, HANDLE_FLAG_INHERIT, 0);

    fs::path exeDir = GetExeDir();
    fs::path serverExe = exeDir / L"backend" / L"fwmigrate-server.exe";
    fs::path frontendDist = exeDir / L"frontend_dist";
    const bool nativeUpdaterAvailable = !browserMode && fs::is_regular_file(exeDir / L"FirewallMigrationToolUpdater.exe");

    SetEnvironmentVariableW(L"FWMIGRATE_WEB_MODE", L"local");
    SetEnvironmentVariableW(L"FWMIGRATE_DESKTOP_TOKEN", app.ipc_mode ? nullptr : Utf8ToWide(app.desktop_token).c_str());
    SetEnvironmentVariableW(L"FWMIGRATE_NATIVE_UPDATE_STAGING", nativeUpdaterAvailable ? L"1" : nullptr);
    if (fs::is_directory(frontendDist)) {
        SetEnvironmentVariableW(L"FWMIGRATE_FRONTEND_DIST_DIR", frontendDist.c_str());
    }

    std::wstring cmdLine = L"\"" + serverExe.wstring() + L"\"" +
        (app.ipc_mode ? L" --ipc-mode" : L" --ready-stdout");
    if (!fs::is_regular_file(serverExe)) {
        // Developer fallback if launched directly from source tree.
        fs::path repoRoot = exeDir;
        if (!fs::is_regular_file(repoRoot / L"scripts" / L"desktop_server.py")) {
            repoRoot = exeDir.parent_path().parent_path();
        }
        fs::path venvPy = repoRoot / L".venv" / L"Scripts" / L"python.exe";
        fs::path serverPy = repoRoot / L"scripts" / L"desktop_server.py";
        if (fs::is_regular_file(venvPy) && fs::is_regular_file(serverPy)) {
            cmdLine = L"\"" + venvPy.wstring() + L"\" \"" + serverPy.wstring() + L"\"" +
                (app.ipc_mode ? L" --ipc-mode" : L" --ready-stdout");
        }
    }
    if (browserMode) cmdLine += L" --browser-mode";

    fs::path logPath = GetLauncherLogPath();
    HANDLE stderrLogHandle = CreateFileW(
        logPath.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        &sa,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = stdinRead;
    si.hStdOutput = stdoutWrite;
    si.hStdError = (stderrLogHandle != INVALID_HANDLE_VALUE) ? stderrLogHandle : GetStdHandle(STD_ERROR_HANDLE);

    PROCESS_INFORMATION pi{};
    DWORD flags = CREATE_NO_WINDOW | CREATE_SUSPENDED;
    if (app.job_object) flags |= CREATE_BREAKAWAY_FROM_JOB;

    std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
    cmdBuf.push_back(L'\0');

    BOOL created = CreateProcessW(
        nullptr,
        cmdBuf.data(),
        nullptr,
        nullptr,
        TRUE,
        flags,
        nullptr,
        exeDir.c_str(),
        &si,
        &pi);
    if (!created && (flags & CREATE_BREAKAWAY_FROM_JOB)) {
        flags &= ~CREATE_BREAKAWAY_FROM_JOB;
        created = CreateProcessW(
            nullptr,
            cmdBuf.data(),
            nullptr,
            nullptr,
            TRUE,
            flags,
            nullptr,
            exeDir.c_str(),
            &si,
            &pi);
    }

    SetEnvironmentVariableW(L"FWMIGRATE_DESKTOP_TOKEN", nullptr);
    SetEnvironmentVariableW(L"FWMIGRATE_NATIVE_UPDATE_STAGING", nullptr);
    CloseHandle(stdoutWrite);
    CloseHandle(stdinRead);
    if (stderrLogHandle != INVALID_HANDLE_VALUE) {
        CloseHandle(stderrLogHandle);
    }

    if (!created) {
        CloseHandle(stdoutRead);
        CloseHandle(stdinWrite);
        CloseHandle(app.job_object);
        app.job_object = nullptr;
        return false;
    }

    if (!AssignProcessToJobObject(app.job_object, pi.hProcess) || ResumeThread(pi.hThread) == static_cast<DWORD>(-1)) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 2000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(stdoutRead);
        CloseHandle(stdinWrite);
        CloseHandle(app.job_object);
        app.job_object = nullptr;
        return false;
    }
    CloseHandle(pi.hThread);

    app.backend_process = pi.hProcess;
    app.backend_stdin_write = stdinWrite;
    app.backend_stdout_read = stdoutRead;

    if (app.ipc_mode) {
        app.backend_stdin_thread = std::thread([&app]() { RunBackendIpcWriter(app); });
        app.stdout_thread = std::thread([&app]() {
            static constexpr size_t kMaxIpcLineBytes = 16U * 1024U * 1024U;
            std::string buffer;
            char chunk[8192];
            DWORD readBytes = 0;
            bool signaled = false;
            while (ReadFile(app.backend_stdout_read, chunk, sizeof(chunk), &readBytes, nullptr) && readBytes > 0) {
                buffer.append(chunk, readBytes);
                if (buffer.size() > kMaxIpcLineBytes && buffer.find('\n') == std::string::npos) break;
                size_t nl = 0;
                while ((nl = buffer.find('\n')) != std::string::npos) {
                    std::string line = TrimAscii(buffer.substr(0, nl));
                    buffer.erase(0, nl + 1);
                    if (line.empty()) continue;
                    if (line.size() > kMaxIpcLineBytes) {
                        PostBackendFailure(app, "Desktop IPC backend returned an oversized response.");
                        return;
                    }
                    JsonValue response;
                    if (!JsonParser(line).Parse(response) || response.type != JsonValue::Type::Object) {
                        PostBackendFailure(app, "Desktop IPC backend returned invalid JSON.");
                        return;
                    }
                    const JsonValue* responseOk = response.Get("ok");
                    if (response.GetInt("version", 0) != 1 || !responseOk || responseOk->type != JsonValue::Type::Bool) {
                        PostBackendFailure(app, "Desktop IPC backend returned an invalid response envelope.");
                        return;
                    }
                    if (!signaled) {
                        const JsonValue* result = response.Get("result");
                        const JsonValue* features = result ? result->Get("features") : nullptr;
                        if (response.GetString("id") != "launcher-handshake" || !response.GetBool("ok") ||
                            !result || result->GetInt("protocol_version") != 1 ||
                            !features || features->type != JsonValue::Type::Array) {
                            const JsonValue* error = response.Get("error");
                            const std::string message = error ? error->GetString("message") : "";
                            PostBackendFailure(app, message.empty()
                                ? "Desktop IPC backend returned an invalid startup handshake."
                                : message);
                            return;
                        }
                        signaled = true;
                        auto* payload = new std::pair<std::string, uint16_t>(
                            result ? JsonSerialize(*result) : "{}", 0);
                        if (!PostMessageW(app.hwnd, WM_APP_BACKEND_READY, 0, reinterpret_cast<LPARAM>(payload))) {
                            delete payload;
                            return;
                        }
                        continue;
                    }
                    const JsonValue* responseId = response.Get("id");
                    const int64_t callId = responseId && responseId->type == JsonValue::Type::Int
                        ? responseId->int_val : 0;
                    if (callId <= 0) {
                        PostBackendFailure(app, "Desktop IPC backend returned a response with an invalid request id.");
                        return;
                    }
                    IpcResponsePayload compact{};
                    compact.call_id = callId;
                    compact.response_ok = response.GetBool("ok");
                    compact.raw_json = std::move(line);
                    const JsonValue* result = response.Get("result");
                    if (result && result->type == JsonValue::Type::Object) {
                        compact.save_result_is_object = true;
                        compact.file_token = result->GetString("file_token");
                        const JsonValue* saved = result->Get("saved");
                        if (saved && saved->type == JsonValue::Type::Bool) {
                            compact.has_save_result = true;
                            compact.save_saved = saved->bool_val;
                        }
                        const JsonValue* cancelled = result->Get("cancelled");
                        if (cancelled && cancelled->type == JsonValue::Type::Bool) {
                            compact.has_save_cancelled = true;
                            compact.save_cancelled = cancelled->bool_val;
                        }
                        compact.save_path = result->GetString("path");
                        compact.save_filename = result->GetString("filename");
                        compact.save_error = result->GetString("error");
                    }
                    const JsonValue* error = response.Get("error");
                    compact.rpc_error_message = error
                        ? error->GetString("message", "Could not save desktop artifact")
                        : "Could not save desktop artifact";
                    auto* payload = new IpcResponsePayload(std::move(compact));
                    if (!PostMessageW(app.hwnd, WM_APP_IPC_RESPONSE, 0, reinterpret_cast<LPARAM>(payload))) {
                        delete payload;
                        return;
                    }
                }
            }
            PostBackendFailure(app, "Desktop IPC backend stopped before startup completed.");
        });
        JsonValue empty = JsonValue::MakeObject();
        const bool sent = WriteBackendIpcRequest(app, MakeIpcRequest(
            JsonValue::MakeString("launcher-handshake"), "system.handshake", empty));
        if (!sent && app.hwnd) PostMessageW(app.hwnd, WM_APP_BACKEND_FAILED, 0, 0);
        return true;
    }

    if (browserMode) {
        std::string buffer;
        char chunk[512];
        DWORD readBytes = 0;
        while (ReadFile(stdoutRead, chunk, sizeof(chunk), &readBytes, nullptr) && readBytes > 0) {
            buffer.append(chunk, readBytes);
            size_t nl = buffer.find('\n');
            if (nl != std::string::npos) {
                std::string line = TrimAscii(buffer.substr(0, nl));
                if (ParseReadyUrl(line, app.backend_url, app.backend_port)) {
                    app.backend_ready = true;
                    break;
                }
                buffer.erase(0, nl + 1);
            }
        }
        return app.backend_ready;
    }

    app.stdout_thread = std::thread([&app]() {
        std::string buffer;
        char chunk[512];
        DWORD readBytes = 0;
        bool signaled = false;
        while (ReadFile(app.backend_stdout_read, chunk, sizeof(chunk), &readBytes, nullptr) && readBytes > 0) {
            if (!signaled) {
                buffer.append(chunk, readBytes);
                size_t nl = 0;
                while ((nl = buffer.find('\n')) != std::string::npos) {
                    std::string line = TrimAscii(buffer.substr(0, nl));
                    buffer.erase(0, nl + 1);
                    std::string url;
                    uint16_t port = 0;
                    if (ParseReadyUrl(line, url, port)) {
                        signaled = true;
                        auto* payload = new std::pair<std::string, uint16_t>(std::move(url), port);
                        if (!PostMessageW(app.hwnd, WM_APP_BACKEND_READY, 0, reinterpret_cast<LPARAM>(payload))) {
                            delete payload;
                        }
                        break;
                    }
                }
            }
        }
        if (!signaled && app.hwnd) {
            PostMessageW(app.hwnd, WM_APP_BACKEND_FAILED, 0, 0);
        }
    });
    return true;
}

void ShutdownBackend(AppState& app) {
    app.hwnd = nullptr;
    {
        std::lock_guard<std::mutex> lock(app.backend_stdin_mutex);
        app.backend_stdin_stopping = true;
        app.backend_stdin_queue.clear();
        app.backend_stdin_queued_bytes = 0;
    }
    app.backend_stdin_cv.notify_all();
    if (app.backend_stdin_thread.joinable()) {
        CancelSynchronousIo(app.backend_stdin_thread.native_handle());
        app.backend_stdin_thread.join();
    }
    if (app.backend_stdin_write) {
        CloseHandle(app.backend_stdin_write);
        app.backend_stdin_write = nullptr;
    }
    if (app.backend_process) {
        WaitForSingleObject(app.backend_process, 2000);
        CloseHandle(app.backend_process);
        app.backend_process = nullptr;
    }
    if (app.job_object) {
        CloseHandle(app.job_object);
        app.job_object = nullptr;
    }
    if (app.backend_stdout_read) {
        CloseHandle(app.backend_stdout_read);
        app.backend_stdout_read = nullptr;
    }
    if (app.stdout_thread.joinable()) {
        app.stdout_thread.join();
    }
}

bool IsBackendUrl(const AppState& app, const wchar_t* uri) {
    if (!uri) return false;
    if (app.ipc_mode) {
        static constexpr std::wstring_view kIpcOrigin = L"https://fwmigrate.local/";
        return std::wstring_view(uri).compare(0, kIpcOrigin.size(), kIpcOrigin) == 0;
    }
    if (!app.backend_ready) return false;
    const std::wstring prefix = L"http://127.0.0.1:" + std::to_wstring(app.backend_port) + L"/";
    return std::wstring_view(uri).compare(0, prefix.size(), prefix) == 0;
}

HRESULT ConfigureDesktopRequests(AppState& app) {
    if (app.ipc_mode) return S_OK;
    const std::wstring filter = L"http://127.0.0.1:" + std::to_wstring(app.backend_port) + L"/*";
    Microsoft::WRL::ComPtr<ICoreWebView2_22> webview22;
    HRESULT hr = app.webview->QueryInterface(IID_PPV_ARGS(&webview22));
    if (SUCCEEDED(hr)) {
        hr = webview22->AddWebResourceRequestedFilterWithRequestSourceKinds(
            filter.c_str(), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL, COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL);
    } else {
        hr = app.webview->AddWebResourceRequestedFilter(filter.c_str(), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL);
    }
    if (FAILED(hr)) return hr;

    auto* handler = ComCallback<ICoreWebView2WebResourceRequestedEventHandler, ICoreWebView2*, ICoreWebView2WebResourceRequestedEventArgs*>::Create(
        [&app, token = Utf8ToWide(app.desktop_token)](ICoreWebView2*, ICoreWebView2WebResourceRequestedEventArgs* args) {
            Microsoft::WRL::ComPtr<ICoreWebView2WebResourceRequest> request;
            PWSTR uri = nullptr;
            if (FAILED(args->get_Request(&request)) || !request || FAILED(request->get_Uri(&uri))) return;
            const bool isBackend = IsBackendUrl(app, uri);
            CoTaskMemFree(uri);
            if (!isBackend) return;
            Microsoft::WRL::ComPtr<ICoreWebView2HttpRequestHeaders> headers;
            if (SUCCEEDED(request->get_Headers(&headers)) && headers) {
                headers->SetHeader(L"X-Desktop-Token", token.c_str());
            }
        });
    EventRegistrationToken token{};
    hr = app.webview->add_WebResourceRequested(handler, &token);
    handler->Release();
    return hr;
}

void TryNavigateWhenReady(AppState& app) {
    if (app.navigated || !app.webview_ready || !app.webview || (!app.ipc_mode && !app.backend_ready)) return;
    if (app.ipc_mode) {
        fs::path frontendDir = GetExeDir() / L"frontend_dist";
        if (!fs::is_directory(frontendDir)) {
            fs::path repoRoot = GetExeDir();
            if (!fs::is_regular_file(repoRoot / L"scripts" / L"desktop_server.py")) {
                repoRoot = GetExeDir().parent_path().parent_path();
            }
            frontendDir = repoRoot / L"src" / L"frontend" / L"dist";
        }
        Microsoft::WRL::ComPtr<ICoreWebView2_3> webview3;
        if (!fs::is_directory(frontendDir) ||
            FAILED(app.webview->QueryInterface(IID_PPV_ARGS(&webview3))) || !webview3 ||
            FAILED(webview3->SetVirtualHostNameToFolderMapping(
                L"fwmigrate.local", frontendDir.c_str(), COREWEBVIEW2_HOST_RESOURCE_ACCESS_KIND_DENY_CORS))) {
            MessageBoxW(app.hwnd, L"Could not map the desktop frontend into WebView2.", kWindowTitle, MB_OK | MB_ICONERROR);
            PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
            return;
        }
    }
    if (FAILED(ConfigureDesktopRequests(app))) {
        MessageBoxW(app.hwnd, L"Could not secure the WebView2 connection to the local backend.", kWindowTitle, MB_OK | MB_ICONERROR);
        PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
        return;
    }
    app.navigated = true;
    std::wstring wurl = Utf8ToWide(app.backend_url);
    app.webview->Navigate(wurl.c_str());
}

void ResizeWebViewToClient(AppState& app) {
    if (!app.webview_ctrl || !app.hwnd) return;
    RECT bounds{};
    GetClientRect(app.hwnd, &bounds);
    app.webview_ctrl->put_Bounds(bounds);
}

void ApplyWebViewSettings(ICoreWebView2* webview) {
    if (!webview) return;
    ICoreWebView2Settings* settings = nullptr;
    if (FAILED(webview->get_Settings(&settings)) || !settings) return;
    settings->put_AreDefaultContextMenusEnabled(FALSE);
    settings->put_AreDevToolsEnabled(FALSE);
    settings->put_IsZoomControlEnabled(FALSE);
    settings->put_IsStatusBarEnabled(FALSE);

    ICoreWebView2Settings3* settings3 = nullptr;
    if (SUCCEEDED(settings->QueryInterface(IID_PPV_ARGS(&settings3))) && settings3) {
        settings3->put_AreBrowserAcceleratorKeysEnabled(FALSE);
        settings3->Release();
    }
    ICoreWebView2Settings4* settings4 = nullptr;
    if (SUCCEEDED(settings->QueryInterface(IID_PPV_ARGS(&settings4))) && settings4) {
        settings4->put_IsPasswordAutosaveEnabled(FALSE);
        settings4->put_IsGeneralAutofillEnabled(FALSE);
        settings4->Release();
    }
    ICoreWebView2Settings5* settings5 = nullptr;
    if (SUCCEEDED(settings->QueryInterface(IID_PPV_ARGS(&settings5))) && settings5) {
        settings5->put_IsPinchZoomEnabled(FALSE);
        settings5->Release();
    }
    ICoreWebView2Settings6* settings6 = nullptr;
    if (SUCCEEDED(settings->QueryInterface(IID_PPV_ARGS(&settings6))) && settings6) {
        settings6->put_IsSwipeNavigationEnabled(FALSE);
        settings6->Release();
    }
    settings->Release();
}

void ResolveJsBridgeCall(AppState& app, int64_t callId, bool ok, const JsonValue& resultPayload) {
    if (!app.webview) return;
    std::string message = "{\"__fwNativeResolve\":{\"id\":" + std::to_string(callId) +
        ",\"ok\":" + (ok ? "true" : "false") + ",\"payload\":" + JsonSerialize(resultPayload) + "}}";
    std::wstring wide = Utf8ToWide(message);
    app.webview->PostWebMessageAsJson(wide.c_str());
}

void ResolveJsBridgeCallRaw(AppState& app, int64_t callId, bool ok, std::string_view resultJson) {
    if (!app.webview) return;
    std::string message = "{\"__fwNativeResolve\":{\"id\":" + std::to_string(callId) +
        ",\"ok\":" + (ok ? "true" : "false") + ",\"payload\":" + std::string(resultJson) + "}}";
    std::wstring wide = Utf8ToWide(message);
    app.webview->PostWebMessageAsJson(wide.c_str());
}

JsonValue HandleOpenFile(AppState& app, const JsonValue& params, int64_t callId) {
    JsonValue res = JsonValue::MakeObject();
    std::string accept = params.GetString("accept");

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

    uint64_t maxOpenBytes = GetMaxDesktopOpenBytes();
    if (fileSize > maxOpenBytes) {
        res.obj_val["selected"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString(
            "Selected file exceeds the " + std::to_string(maxOpenBytes / (1024ULL * 1024ULL)) +
            " MB desktop upload size limit.");
        return res;
    }

    std::string filename = WideToUtf8(target.filename().wstring());
    if (app.ipc_mode) {
        JsonValue registration = JsonValue::MakeObject();
        registration.obj_val["path"] = JsonValue::MakeString(WideToUtf8(target.wstring()));
        app.pending_file_registrations[callId] = {filename, fileSize};
        if (!WriteBackendIpcRequest(app, MakeIpcRequest(JsonValue::MakeInt(callId), "file.register", registration))) {
            app.pending_file_registrations.erase(callId);
            res.obj_val["selected"] = JsonValue::MakeBool(false);
            res.obj_val["cancelled"] = JsonValue::MakeBool(false);
            res.obj_val["error"] = JsonValue::MakeString("Could not register selected file with the desktop backend");
            return res;
        }
        res.obj_val["_ipc_pending"] = JsonValue::MakeBool(true);
        return res;
    }
    if (fileSize > kMaxDesktopInlineOpenBytes) {
        std::string token;
        std::string err;
        if (!RegisterLargeDesktopOpenFile(app.backend_port, app.desktop_token, target, token, err)) {
            res.obj_val["selected"] = JsonValue::MakeBool(false);
            res.obj_val["cancelled"] = JsonValue::MakeBool(false);
            res.obj_val["error"] = JsonValue::MakeString(err);
            return res;
        }
        res.obj_val["selected"] = JsonValue::MakeBool(true);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["filename"] = JsonValue::MakeString(filename);
        res.obj_val["download_url"] = JsonValue::MakeString("/_desktop_open/" + token);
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

bool ChooseNativeSavePath(HWND owner, const std::string& requestedName, fs::path& target, bool& cancelled, std::string& error) {
    std::wstring safeName = fs::path(Utf8ToWide(requestedName.empty() ? "export.xlsx" : requestedName)).filename().wstring();
    if (safeName.empty()) safeName = L"export.xlsx";
    auto [expectedExt, filters] = SaveFileTypesForName(safeName);

    IFileSaveDialog* dlg = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg));
    if (FAILED(hr) || !dlg) {
        error = "Could not open native save dialog";
        return false;
    }
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_OVERWRITEPROMPT | FOS_PATHMUSTEXIST);
    dlg->SetFileName(safeName.c_str());
    ApplyShellFileTypes(dlg, filters);
    std::wstring initDir = LoadPrefDir("last_save_dir");
    if (initDir.empty()) initDir = GetDownloadsDir().wstring();
    ApplyShellInitialFolder(dlg, initDir);

    hr = dlg->Show(owner);
    if (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
        cancelled = true;
        dlg->Release();
        return false;
    }
    if (FAILED(hr)) {
        error = "Save dialog failed";
        dlg->Release();
        return false;
    }

    IShellItem* item = nullptr;
    hr = dlg->GetResult(&item);
    dlg->Release();
    if (FAILED(hr) || !item) {
        cancelled = true;
        return false;
    }
    PWSTR rawPath = nullptr;
    hr = item->GetDisplayName(SIGDN_FILESYSPATH, &rawPath);
    item->Release();
    if (FAILED(hr) || !rawPath) {
        error = "Target path could not be resolved";
        return false;
    }

    target = fs::path(rawPath);
    CoTaskMemFree(rawPath);
    if (!expectedExt.empty() && !EndsWithCaseInsensitive(target.filename().wstring(), expectedExt)) {
        target = target.parent_path() / (target.filename().wstring() + expectedExt);
    }
    SavePrefDir("last_save_dir", target.parent_path().wstring());
    return true;
}

JsonValue HandleSaveArtifact(AppState& app, const JsonValue& params, int64_t callId) {
    JsonValue res = JsonValue::MakeObject();
    const std::string artifactToken = params.GetString("artifact_token");
    const std::string filename = params.GetString("filename", "export.xlsx");
    if (!app.ipc_mode || artifactToken.empty()) {
        res.obj_val["saved"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString("Desktop artifact token is invalid");
        return res;
    }
    fs::path target;
    bool cancelled = false;
    std::string error;
    if (!ChooseNativeSavePath(app.hwnd, filename, target, cancelled, error)) {
        res.obj_val["saved"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(cancelled);
        if (!error.empty()) res.obj_val["error"] = JsonValue::MakeString(error);
        return res;
    }
    JsonValue saveParams = JsonValue::MakeObject();
    saveParams.obj_val["artifact_token"] = JsonValue::MakeString(artifactToken);
    saveParams.obj_val["destination"] = JsonValue::MakeString(WideToUtf8(target.wstring()));
    app.pending_artifact_saves[callId] = filename;
    if (!WriteBackendIpcRequest(app, MakeIpcRequest(JsonValue::MakeInt(callId), "artifact.save", saveParams))) {
        app.pending_artifact_saves.erase(callId);
        res.obj_val["saved"] = JsonValue::MakeBool(false);
        res.obj_val["cancelled"] = JsonValue::MakeBool(false);
        res.obj_val["error"] = JsonValue::MakeString("Desktop IPC backend is unavailable");
        return res;
    }
    res.obj_val["_ipc_pending"] = JsonValue::MakeBool(true);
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

void ProcessBridgeMessage(AppState& app, const std::string& utf8Msg) {
    JsonValue msg;
    if (!JsonParser(utf8Msg).Parse(msg) || msg.type != JsonValue::Type::Object) return;
    int64_t callId = msg.GetInt("id", 0);
    if (callId <= 0) return;
    std::string method = msg.GetString("method");
    const JsonValue* paramsPtr = msg.Get("params");
    JsonValue emptyObj = JsonValue::MakeObject();
    const JsonValue& params = (paramsPtr && paramsPtr->type == JsonValue::Type::Object) ? *paramsPtr : emptyObj;

    if (method == "backend_ready") {
        if (app.backend_handshake_complete) {
            ResolveJsBridgeCall(app, callId, app.backend_ready,
                app.backend_ready ? app.backend_handshake_result : JsonValue::MakeString(
                    app.backend_startup_error.empty() ? "Desktop IPC backend failed to start" : app.backend_startup_error));
        } else {
            app.backend_ready_waiters.push_back(callId);
        }
    } else if (method == "ipc_call") {
        const JsonValue* rpcMethod = params.Get("method");
        const JsonValue* rpcParams = params.Get("params");
        if (!app.ipc_mode || !app.backend_ready || !rpcMethod || rpcMethod->type != JsonValue::Type::String ||
            !rpcParams || rpcParams->type != JsonValue::Type::Object) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Desktop IPC is unavailable or the request is invalid"));
            return;
        }
        if (!WriteBackendIpcRequest(app, MakeIpcRequest(JsonValue::MakeInt(callId), rpcMethod->str_val, *rpcParams))) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Desktop IPC backend is unavailable"));
        }
    } else if (method == "open_file") {
        JsonValue result = HandleOpenFile(app, params, callId);
        if (!result.GetBool("_ipc_pending")) ResolveJsBridgeCall(app, callId, true, result);
    } else if (method == "save_artifact") {
        JsonValue result = HandleSaveArtifact(app, params, callId);
        if (!result.GetBool("_ipc_pending")) ResolveJsBridgeCall(app, callId, true, result);
    } else if (method == "save_file") {
        ResolveJsBridgeCall(app, callId, true, HandleSaveFile(app, params));
    } else if (method == "download_file") {
        ResolveJsBridgeCall(app, callId, true, HandleDownloadFile(params));
    } else if (method == "install_update") {
        const std::string attemptId = params.GetString("attempt_id");
        if (app.update_handoff_pending || attemptId.size() != 32 || !std::all_of(attemptId.begin(), attemptId.end(), [](unsigned char c) { return std::isxdigit(c) != 0; })) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Invalid or overlapping update handoff"));
            return;
        }
        wchar_t localAppData[MAX_PATH] = {};
        DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", localAppData, MAX_PATH);
        fs::path updates = n > 0 && n < MAX_PATH
            ? fs::path(localAppData) / L"FirewallMigrationTool" / L"updates"
            : fs::path();
        fs::path attemptDir = updates / Utf8ToWide(attemptId);
        std::string recordText;
        JsonValue record;
        if (updates.empty() || !ReadTextFileUtf8(attemptDir / L"handoff.json", recordText) ||
            !JsonParser(recordText).Parse(record) || record.GetInt("schema_version", 0) != 1 ||
            record.GetString("attempt_id") != attemptId) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Staged update record is invalid"));
            return;
        }
        fs::path stagedHelper = attemptDir / L"FirewallMigrationToolUpdater.exe";
        if (!CopyFileW((GetExeDir() / L"FirewallMigrationToolUpdater.exe").c_str(), stagedHelper.c_str(), FALSE)) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Could not stage the native update helper"));
            return;
        }
        std::wstring eventName = L"Local\\FirewallMigrationToolUpdaterReady_" + Utf8ToWide(attemptId);
        HANDLE readyEvent = CreateEventW(nullptr, TRUE, FALSE, eventName.c_str());
        if (!readyEvent) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Could not prepare native update handoff"));
            return;
        }
        std::wstring cmd = L"\"" + stagedHelper.wstring() + L"\" --attempt-id " + Utf8ToWide(attemptId) + L" --ready-event \"" + eventName + L"\" --launcher-pid " + std::to_wstring(GetCurrentProcessId()) + L" --backend-pid " + std::to_wstring(app.backend_process ? GetProcessId(app.backend_process) : 0);
        std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
        cmdBuf.push_back(L'\0');
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(stagedHelper.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE, CREATE_NEW_PROCESS_GROUP, nullptr, attemptDir.c_str(), &si, &pi)) {
            CloseHandle(readyEvent);
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Could not start the native updater"));
            return;
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        app.update_handoff_pending = true;
        std::thread([&app, readyEvent, callId]() {
            DWORD wait = WaitForSingleObject(readyEvent, 15000);
            CloseHandle(readyEvent);
            auto* result = new std::pair<int64_t, bool>(callId, wait == WAIT_OBJECT_0);
            if (!app.hwnd || !PostMessageW(app.hwnd, WM_APP_UPDATE_ACK, 0, reinterpret_cast<LPARAM>(result))) delete result;
        }).detach();
    } else if (method == "notify_complete") {
        if (app.hwnd && (GetForegroundWindow() != app.hwnd || app.is_minimized)) {
            FLASHWINFO fwi{};
            fwi.cbSize = sizeof(fwi);
            fwi.hwnd = app.hwnd;
            fwi.dwFlags = FLASHW_TRAY | FLASHW_TIMERNOFG;
            fwi.uCount = 3;
            fwi.dwTimeout = 0;
            FlashWindowEx(&fwi);
        }
        ResolveJsBridgeCall(app, callId, true, JsonValue::MakeBool(true));
    } else if (method == "app_rendered") {
        if (app.render_ready_event) SetEvent(app.render_ready_event);
        ResolveJsBridgeCall(app, callId, true, JsonValue::MakeBool(true));
    } else {
        ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Unknown desktop API method"));
    }
}

void InitializeWebView2(AppState& app) {
    app.webview_user_data_dir = fs::path(Utf8ToWide(MakeTempUserDataDirPath()));

    auto* envHandler = ComCallback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler, HRESULT, ICoreWebView2Environment*>::Create(
        [&app](HRESULT hr, ICoreWebView2Environment* env) {
            if (FAILED(hr) || !env || !app.hwnd) {
                MessageBoxW(
                    app.hwnd,
                    L"Microsoft Edge WebView2 Runtime could not be initialized.\nPlease install the WebView2 Runtime or run with --browser.",
                    kWindowTitle,
                    MB_OK | MB_ICONERROR);
                if (app.hwnd) PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
                return;
            }
            app.webview_env = env;
            app.webview_env->AddRef();

            auto* ctrlHandler = ComCallback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler, HRESULT, ICoreWebView2Controller*>::Create(
                [&app](HRESULT ctrlHr, ICoreWebView2Controller* ctrl) {
                    if (FAILED(ctrlHr) || !ctrl || !app.hwnd) return;
                    app.webview_ctrl = ctrl;
                    app.webview_ctrl->AddRef();
                    ctrl->get_CoreWebView2(&app.webview);
                    ResizeWebViewToClient(app);

                    if (app.webview) {
                        ApplyWebViewSettings(app.webview);

                        auto* navigationHandler = ComCallback<ICoreWebView2NavigationStartingEventHandler, ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs*>::Create(
                            [&app](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* args) {
                                PWSTR uri = nullptr;
                                args->get_Uri(&uri);
                                if (!IsBackendUrl(app, uri)) args->put_Cancel(TRUE);
                                CoTaskMemFree(uri);
                            });
                        EventRegistrationToken navigationToken{};
                        const HRESULT navigationHr = app.webview->add_NavigationStarting(navigationHandler, &navigationToken);
                        navigationHandler->Release();

                        auto* newWindowHandler = ComCallback<ICoreWebView2NewWindowRequestedEventHandler, ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs*>::Create(
                            [&app](ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs* args) {
                                args->put_Handled(TRUE);
                                PWSTR uri = nullptr;
                                BOOL userInitiated = FALSE;
                                args->get_IsUserInitiated(&userInitiated);
                                if (userInitiated && SUCCEEDED(args->get_Uri(&uri)) && uri &&
                                    std::wstring_view(uri).compare(0, 8, L"https://") == 0) {
                                    ShellExecuteW(app.hwnd, L"open", uri, nullptr, nullptr, SW_SHOWNORMAL);
                                }
                                CoTaskMemFree(uri);
                            });
                        EventRegistrationToken newWindowToken{};
                        const HRESULT newWindowHr = app.webview->add_NewWindowRequested(newWindowHandler, &newWindowToken);
                        newWindowHandler->Release();
                        if (FAILED(navigationHr) || FAILED(newWindowHr)) {
                            PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
                            return;
                        }

                        static constexpr wchar_t kBridgeScript[] =
                            LR"JS((function() {
  if (window.pywebview && window.pywebview.api) return;
  const pending = new Map();
  let nextId = 1;
  window.__fwNativeResolve = function(id, ok, payload) {
    const entry = pending.get(id);
    if (!entry) return;
    pending.delete(id);
    if (ok) entry.resolve(payload);
    else entry.reject(new Error(typeof payload === 'string' ? payload : 'Desktop bridge error'));
  };
  window.chrome.webview.addEventListener('message', function(event) {
    const message = event.data;
    if (!message || typeof message !== 'object') return;
    const reply = message.__fwNativeResolve;
    if (reply && typeof reply.id === 'number') {
      window.__fwNativeResolve(reply.id, reply.ok === true, reply.payload);
    }
  });
  function invoke(method, params) {
    return new Promise(function(resolve, reject) {
      const id = nextId++;
      pending.set(id, { resolve: resolve, reject: reject });
      window.chrome.webview.postMessage(JSON.stringify({ id: id, method: method, params: params }));
    });
  }
  window.pywebview = {
    api: {
      backend_ready: function() {
        return invoke('backend_ready', {});
      },
      open_file: function(accept) {
        return invoke('open_file', { accept: typeof accept === 'string' ? accept : '' });
      },
      save_artifact: function(artifact_token, filename) {
        return invoke('save_artifact', {
          artifact_token: typeof artifact_token === 'string' ? artifact_token : '',
          filename: typeof filename === 'string' ? filename : 'export.xlsx'
        });
      },
      ipc_call: function(method, params) {
        return invoke('ipc_call', {
          method: typeof method === 'string' ? method : '',
          params: params && typeof params === 'object' && !Array.isArray(params) ? params : {}
        });
      },
      save_file: function(filename, content_base64) {
        return invoke('save_file', {
          filename: typeof filename === 'string' ? filename : 'export.xlsx',
          content_base64: typeof content_base64 === 'string' ? content_base64 : ''
        });
      },
      download_file: function(filename, content_base64) {
        return invoke('download_file', {
          filename: typeof filename === 'string' ? filename : 'export.xlsx',
          content_base64: typeof content_base64 === 'string' ? content_base64 : ''
        });
      },
      install_update: function(attempt_id) {
        return invoke('install_update', { attempt_id: typeof attempt_id === 'string' ? attempt_id : '' });
      },
      notify_complete: function() {
        return invoke('notify_complete', {});
      },
      app_rendered: function() {
        return invoke('app_rendered', {});
      }
    }
  };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function() {
      window.dispatchEvent(new Event('pywebviewready'));
    }, { once: true });
  } else {
    window.dispatchEvent(new Event('pywebviewready'));
  }
})();)JS";

                        auto* msgHandler = ComCallback<ICoreWebView2WebMessageReceivedEventHandler, ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs*>::Create(
                            [&app](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* args) {
                                if (!args || !app.hwnd) return;
                                PWSTR source = nullptr;
                                args->get_Source(&source);
                                const bool trusted = IsBackendUrl(app, source);
                                CoTaskMemFree(source);
                                if (!trusted) return;
                                PWSTR rawMsg = nullptr;
                                if (SUCCEEDED(args->TryGetWebMessageAsString(&rawMsg)) && rawMsg) {
                                    auto* payload = new std::string(WideToUtf8(rawMsg));
                                    CoTaskMemFree(rawMsg);
                                    if (!PostMessageW(app.hwnd, WM_APP_BRIDGE_CALL, 0, reinterpret_cast<LPARAM>(payload))) {
                                        delete payload;
                                    }
                                }
                            });
                        EventRegistrationToken msgToken{};
                        app.webview->add_WebMessageReceived(msgHandler, &msgToken);
                        msgHandler->Release();

                        auto* processFailedHandler = ComCallback<ICoreWebView2ProcessFailedEventHandler, ICoreWebView2*, ICoreWebView2ProcessFailedEventArgs*>::Create(
                            [&app](ICoreWebView2*, ICoreWebView2ProcessFailedEventArgs*) {
                                if (!app.hwnd || !app.webview) return;
                                int choice = MessageBoxW(
                                    app.hwnd,
                                    L"The embedded web view encountered an unexpected error. Reload the page?",
                                    kWindowTitle,
                                    MB_YESNO | MB_ICONWARNING);
                                if (choice == IDYES) {
                                    app.webview->Reload();
                                }
                            });
                        EventRegistrationToken pfToken{};
                        app.webview->add_ProcessFailed(processFailedHandler, &pfToken);
                        processFailedHandler->Release();

                        auto* scriptDoneHandler = ComCallback<ICoreWebView2AddScriptToExecuteOnDocumentCreatedCompletedHandler, HRESULT, LPCWSTR>::Create(
                            [&app](HRESULT, LPCWSTR) {
                                app.webview_ready = true;
                                TryNavigateWhenReady(app);
                            });
                        app.webview->AddScriptToExecuteOnDocumentCreated(kBridgeScript, scriptDoneHandler);
                        scriptDoneHandler->Release();
                    }
                });

            app.webview_env->CreateCoreWebView2Controller(app.hwnd, ctrlHandler);
            ctrlHandler->Release();
        });

    HRESULT hr = CreateCoreWebView2EnvironmentWithOptions(
        nullptr,
        app.webview_user_data_dir.c_str(),
        nullptr,
        envHandler);
    envHandler->Release();
    if (FAILED(hr)) {
        MessageBoxW(
            app.hwnd,
            L"Microsoft Edge WebView2 Runtime is required to run the desktop app.\nRun with --browser to open in your web browser.",
            kWindowTitle,
            MB_OK | MB_ICONERROR);
        PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
    }
}

void ApplyDwmDarkMode(HWND hwnd);

void AddTrayIcon(AppState& app) {
    if (!app.hwnd || app.tray_icon_added) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = app.hwnd;
    nid.uID = kTrayIconId;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_APP_TRAY_ICON;
    nid.hIcon = app.icon ? app.icon : LoadIconW(nullptr, IDI_APPLICATION);
    wcsncpy_s(nid.szTip, kWindowTitle, _TRUNCATE);
    app.tray_icon_added = Shell_NotifyIconW(NIM_ADD, &nid) != FALSE;
}

void RemoveTrayIcon(AppState& app) {
    if (!app.hwnd || !app.tray_icon_added) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = app.hwnd;
    nid.uID = kTrayIconId;
    Shell_NotifyIconW(NIM_DELETE, &nid);
    app.tray_icon_added = false;
}

void ShowAndFocusMainWindow(AppState& app) {
    if (!app.hwnd) return;
    if (app.webview_ctrl) {
        app.webview_ctrl->put_IsVisible(TRUE);
    }
    ShowWindow(app.hwnd, app.window_state.maximized ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL);
    if (IsIconic(app.hwnd)) {
        ShowWindow(app.hwnd, SW_RESTORE);
    }
    ResizeWebViewToClient(app);
    SetForegroundWindow(app.hwnd);
}

void HideToTrayAndReset(AppState& app) {
    if (!app.hwnd) return;
    SaveWindowState(app.window_state);
    if (app.webview) {
        app.webview->PostWebMessageAsString(L"reset-workspace");
    }
    if (app.webview_ctrl) {
        app.webview_ctrl->put_IsVisible(FALSE);
    }
    ShowWindow(app.hwnd, SW_HIDE);
}

void ShowTrayContextMenu(AppState& app) {
    if (!app.hwnd) return;
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, IDM_TRAY_OPEN, L"Open Firewall Migration Tool");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, IDM_TRAY_QUIT, L"Quit");
    SetMenuDefaultItem(menu, IDM_TRAY_OPEN, FALSE);
    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(app.hwnd);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, app.hwnd, nullptr);
    PostMessageW(app.hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
}

LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    AppState* app = g_app;
    switch (msg) {
        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lparam);
            UINT dpi = GetDpiForWindow(hwnd);
            if (dpi == 0) dpi = 96;
            mmi->ptMinTrackSize.x = MulDiv(800, static_cast<int>(dpi), 96);
            mmi->ptMinTrackSize.y = MulDiv(600, static_cast<int>(dpi), 96);
            return 0;
        }
        case WM_SIZE: {
            if (!app) break;
            if (wparam == SIZE_MINIMIZED) {
                app->is_minimized = true;
            } else if (wparam == SIZE_MAXIMIZED) {
                app->is_minimized = false;
                app->window_state.maximized = true;
            } else if (wparam == SIZE_RESTORED) {
                app->is_minimized = false;
                app->window_state.maximized = false;
                RECT rc{};
                if (GetWindowRect(hwnd, &rc)) {
                    UINT dpi = GetDpiForWindow(hwnd);
                    if (dpi == 0) dpi = 96;
                    int logicalW = MulDiv(rc.right - rc.left, 96, static_cast<int>(dpi));
                    int logicalH = MulDiv(rc.bottom - rc.top, 96, static_cast<int>(dpi));
                    if (logicalW >= 400 && logicalH >= 300) {
                        app->window_state.width = logicalW;
                        app->window_state.height = logicalH;
                    }
                }
            }
            ResizeWebViewToClient(*app);
            return 0;
        }
        case WM_MOVE:
            if (app && app->webview_ctrl) {
                app->webview_ctrl->NotifyParentWindowPositionChanged();
            }
            return 0;
        case WM_APP_BACKEND_READY: {
            auto* payload = reinterpret_cast<std::pair<std::string, uint16_t>*>(lparam);
            if (payload) {
                if (app) {
                    if (app->ipc_mode) {
                        JsonValue handshake;
                        app->backend_handshake_complete = true;
                        app->backend_ready = JsonParser(payload->first).Parse(handshake) && handshake.type == JsonValue::Type::Object &&
                            handshake.GetInt("protocol_version") == 1;
                        app->backend_handshake_result = app->backend_ready ? std::move(handshake) : JsonValue::MakeNull();
                        if (!app->backend_ready) app->backend_startup_error = "The desktop backend returned an invalid startup handshake.";
                        for (int64_t callId : app->backend_ready_waiters) {
                            ResolveJsBridgeCall(*app, callId, app->backend_ready,
                                app->backend_ready ? app->backend_handshake_result : JsonValue::MakeString(app->backend_startup_error));
                        }
                        app->backend_ready_waiters.clear();
                    } else {
                        app->backend_url = std::move(payload->first);
                        app->backend_port = payload->second;
                        app->backend_ready = true;
                    }
                    TryNavigateWhenReady(*app);
                }
                delete payload;
            }
            return 0;
        }
        case WM_APP_BACKEND_FAILED:
            if (app && (!app->backend_ready || app->ipc_mode)) {
                auto* failure = reinterpret_cast<std::string*>(lparam);
                app->backend_handshake_complete = app->ipc_mode;
                app->backend_ready = false;
                app->backend_startup_error = failure && !failure->empty()
                    ? *failure
                    : "The desktop backend failed to start or returned an invalid IPC response. See launcher.log for details.";
                delete failure;
                for (int64_t callId : app->backend_ready_waiters) {
                    ResolveJsBridgeCall(*app, callId, false, JsonValue::MakeString(app->backend_startup_error));
                }
                app->backend_ready_waiters.clear();
                std::wstring errMsg =
                    L"The local Firewall Migration Tool backend failed to start.\n\nSee log:\n" +
                    GetLauncherLogPath().wstring();
                MessageBoxW(
                    hwnd,
                    errMsg.c_str(),
                    kWindowTitle,
                    MB_OK | MB_ICONERROR);
                DestroyWindow(hwnd);
            } else {
                delete reinterpret_cast<std::string*>(lparam);
            }
            return 0;
        case WM_SETTINGCHANGE:
            if (lparam != 0 && _wcsicmp(reinterpret_cast<LPCWSTR>(lparam), L"ImmersiveColorSet") == 0) {
                ApplyDwmDarkMode(hwnd);
            }
            return 0;
        case WM_DPICHANGED: {
            const auto* suggested = reinterpret_cast<const RECT*>(lparam);
            if (suggested) {
                SetWindowPos(
                    hwnd,
                    nullptr,
                    suggested->left,
                    suggested->top,
                    suggested->right - suggested->left,
                    suggested->bottom - suggested->top,
                    SWP_NOZORDER | SWP_NOACTIVATE);
            }
            if (app) {
                ResizeWebViewToClient(*app);
            }
            return 0;
        }
        case WM_APP_BRIDGE_CALL: {
            auto* payload = reinterpret_cast<std::string*>(lparam);
            if (payload) {
                if (app) {
                    ProcessBridgeMessage(*app, *payload);
                }
                delete payload;
            }
            return 0;
        }
        case WM_APP_IPC_RESPONSE: {
            auto* payload = reinterpret_cast<IpcResponsePayload*>(lparam);
            if (payload && app) {
                    const int64_t callId = payload->call_id;
                    if (callId > 0) {
                        auto pendingOpen = app->pending_file_registrations.find(callId);
                        if (pendingOpen != app->pending_file_registrations.end()) {
                            JsonValue result = JsonValue::MakeObject();
                            if (payload->response_ok && !payload->file_token.empty()) {
                                result.obj_val["selected"] = JsonValue::MakeBool(true);
                                result.obj_val["cancelled"] = JsonValue::MakeBool(false);
                                result.obj_val["filename"] = JsonValue::MakeString(pendingOpen->second.first);
                                result.obj_val["byte_count"] = JsonValue::MakeInt(static_cast<int64_t>(pendingOpen->second.second));
                                result.obj_val["file_token"] = JsonValue::MakeString(payload->file_token);
                                ResolveJsBridgeCall(*app, callId, true, result);
                            } else {
                                ResolveJsBridgeCall(*app, callId, false,
                                    JsonValue::MakeString("Could not register selected file with the desktop backend"));
                            }
                            app->pending_file_registrations.erase(pendingOpen);
                        } else if (auto pendingSave = app->pending_artifact_saves.find(callId);
                                   pendingSave != app->pending_artifact_saves.end()) {
                            if (payload->response_ok && payload->save_result_is_object) {
                                JsonValue result = JsonValue::MakeObject();
                                if (payload->has_save_result) {
                                    result.obj_val["saved"] = JsonValue::MakeBool(payload->save_saved);
                                }
                                if (payload->has_save_cancelled) {
                                    result.obj_val["cancelled"] = JsonValue::MakeBool(payload->save_cancelled);
                                }
                                if (!payload->save_path.empty()) {
                                    result.obj_val["path"] = JsonValue::MakeString(payload->save_path);
                                }
                                if (!payload->save_filename.empty()) {
                                    result.obj_val["filename"] = JsonValue::MakeString(payload->save_filename);
                                }
                                if (!payload->save_error.empty()) {
                                    result.obj_val["error"] = JsonValue::MakeString(payload->save_error);
                                }
                                ResolveJsBridgeCall(*app, callId, true, result);
                            } else {
                                JsonValue result = JsonValue::MakeObject();
                                result.obj_val["saved"] = JsonValue::MakeBool(false);
                                result.obj_val["cancelled"] = JsonValue::MakeBool(false);
                                result.obj_val["error"] = JsonValue::MakeString(payload->rpc_error_message);
                                ResolveJsBridgeCall(*app, callId, true, result);
                            }
                            app->pending_artifact_saves.erase(pendingSave);
                        } else {
                            ResolveJsBridgeCallRaw(*app, callId, true, payload->raw_json);
                        }
                    }
            }
            delete payload;
            return 0;
        }
        case WM_APP_UPDATE_ACK: {
            auto* result = reinterpret_cast<std::pair<int64_t, bool>*>(lparam);
            if (result && app) {
                app->update_handoff_pending = false;
                if (result->second) {
                    JsonValue payload = JsonValue::MakeObject();
                    payload.obj_val["ok"] = JsonValue::MakeBool(true);
                    payload.obj_val["message"] = JsonValue::MakeString("Closing Firewall Migration Tool…");
                    ResolveJsBridgeCall(*app, result->first, true, payload);
                    app->force_quit = true;
                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                } else {
                    ResolveJsBridgeCall(*app, result->first, false, JsonValue::MakeString("Native updater did not acknowledge startup. The app is still running."));
                }
            }
            delete result;
            return 0;
        }
        case WM_APP_SHOW_WINDOW:
            if (app) {
                ShowAndFocusMainWindow(*app);
            }
            return 0;
        case WM_APP_TRAY_ICON: {
            if (!app) return 0;
            UINT trayMsg = LOWORD(lparam);
            if (trayMsg == WM_LBUTTONUP || trayMsg == WM_LBUTTONDBLCLK) {
                ShowAndFocusMainWindow(*app);
            } else if (trayMsg == WM_RBUTTONUP || trayMsg == WM_CONTEXTMENU) {
                ShowTrayContextMenu(*app);
            }
            return 0;
        }
        case WM_COMMAND:
            if (app) {
                UINT cmd = LOWORD(wparam);
                if (cmd == IDM_TRAY_OPEN) {
                    ShowAndFocusMainWindow(*app);
                    return 0;
                }
                if (cmd == IDM_TRAY_QUIT) {
                    app->force_quit = true;
                    DestroyWindow(hwnd);
                    return 0;
                }
            }
            break;
        case WM_CLOSE:
            if (app && app->webview_ready && app->tray_icon_added && !app->force_quit) {
                HideToTrayAndReset(*app);
                return 0;
            }
            if (app) {
                SaveWindowState(app->window_state);
            }
            DestroyWindow(hwnd);
            return 0;
        case WM_ENDSESSION:
            if (wparam) {
                if (app) {
                    app->force_quit = true;
                    SaveWindowState(app->window_state);
                    RemoveTrayIcon(*app);
                }
                DestroyWindow(hwnd);
            }
            return 0;
        case WM_DESTROY:
            if (app) {
                SaveWindowState(app->window_state);
                RemoveTrayIcon(*app);
                if (app->webview) {
                    app->webview->Release();
                    app->webview = nullptr;
                }
                if (app->webview_ctrl) {
                    app->webview_ctrl->Close();
                    app->webview_ctrl->Release();
                    app->webview_ctrl = nullptr;
                }
                if (app->webview_env) {
                    app->webview_env->Release();
                    app->webview_env = nullptr;
                }
            }
            PostQuitMessage(0);
            return 0;
        default:
            break;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

bool HasBrowserFlag(int argc, wchar_t** argv) {
    for (int i = 1; i < argc; ++i) {
        if (wcscmp(argv[i], L"--browser") == 0) return true;
    }
    return false;
}

bool HasIpcFlag(int argc, wchar_t** argv) {
    for (int i = 1; i < argc; ++i) {
        if (wcscmp(argv[i], L"--ipc-mode") == 0) return true;
    }
    return false;
}

bool IsSystemDarkMode() {
    DWORD light_theme = 1;
    DWORD size = sizeof(light_theme);
    LSTATUS status = RegGetValueW(
        HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        L"AppsUseLightTheme",
        RRF_RT_REG_DWORD,
        nullptr,
        &light_theme,
        &size);
    return status == ERROR_SUCCESS && light_theme == 0;
}

void ApplyDwmDarkMode(HWND hwnd) {
    HMODULE dwmapi = LoadLibraryW(L"dwmapi.dll");
    if (!dwmapi) return;

    using DwmSetWindowAttributeFn = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
    auto set_attr = reinterpret_cast<DwmSetWindowAttributeFn>(
        GetProcAddress(dwmapi, "DwmSetWindowAttribute"));
    if (set_attr) {
        BOOL use_dark = IsSystemDarkMode() ? TRUE : FALSE;
        constexpr DWORD kDwmwaUseImmersiveDarkMode = 20;
        constexpr DWORD kDwmwaUseImmersiveDarkModeBefore20H1 = 19;
        if (FAILED(set_attr(hwnd, kDwmwaUseImmersiveDarkMode, &use_dark, sizeof(use_dark)))) {
            set_attr(hwnd, kDwmwaUseImmersiveDarkModeBefore20H1, &use_dark, sizeof(use_dark));
        }
    }
    FreeLibrary(dwmapi);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    SetCurrentProcessExplicitAppUserModelID(kAppUserModelId);

    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool browserMode = argv ? HasBrowserFlag(argc, argv) : false;
    bool ipcMode = argv ? (HasIpcFlag(argc, argv) || !browserMode) : true;
    std::wstring renderEventName;
    if (argv) {
        for (int i = 1; i + 1 < argc; ++i) {
            if (_wcsicmp(argv[i], L"--render-ready-event") == 0) renderEventName = argv[i + 1];
        }
    }
    if (argv) LocalFree(argv);

    HANDLE updateMutex = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, L"Local\\FirewallMigrationTool_UpdateInProgress");
    if (updateMutex && renderEventName.empty()) {
        const DWORD updateWait = WaitForSingleObject(updateMutex, 5 * 60 * 1000);
        if (updateWait == WAIT_OBJECT_0 || updateWait == WAIT_ABANDONED) ReleaseMutex(updateMutex);
        CloseHandle(updateMutex);
        if (updateWait != WAIT_OBJECT_0 && updateWait != WAIT_ABANDONED) {
            MessageBoxW(nullptr, L"An update is still running. Try opening Firewall Migration Tool again after it finishes.", kWindowTitle, MB_OK | MB_ICONINFORMATION);
            CoUninitialize();
            return 1;
        }
    } else if (updateMutex) {
        CloseHandle(updateMutex);
    }

    AppState app;
    g_app = &app;
    if (!renderEventName.empty()) app.render_ready_event = OpenEventW(EVENT_MODIFY_STATE, FALSE, renderEventName.c_str());

    if (browserMode) {
        if (!SpawnBackendProcess(app, true, false)) {
            std::wstring errMsg =
                L"Failed to start local backend server.\n\nSee log:\n" +
                GetLauncherLogPath().wstring();
            MessageBoxW(nullptr, errMsg.c_str(), kWindowTitle, MB_OK | MB_ICONERROR);
            CoUninitialize();
            return 1;
        }
        std::wstring wurl = Utf8ToWide(app.backend_url);
        ShellExecuteW(nullptr, L"open", wurl.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        if (app.backend_process) {
            WaitForSingleObject(app.backend_process, INFINITE);
        }
        ShutdownBackend(app);
        CoUninitialize();
        return 0;
    }

    HANDLE singleInstanceMutex = CreateMutexW(nullptr, FALSE, L"Local\\FirewallMigrationTool_SingleInstance");
    if (singleInstanceMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND existing = FindWindowW(kWindowClassName, nullptr);
        if (existing) {
            PostMessageW(existing, WM_APP_SHOW_WINDOW, 0, 0);
        }
        CloseHandle(singleInstanceMutex);
        CoUninitialize();
        return 0;
    }

    app.window_state = LoadWindowState();

    RECT workArea{0, 0, 1440, 900};
    HMONITOR primaryMon = MonitorFromPoint(POINT{0, 0}, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (GetMonitorInfoW(primaryMon, &mi)) {
        workArea = mi.rcWork;
    } else {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);
    }

    UINT sysDpi = GetDpiForSystem();
    if (sysDpi == 0) sysDpi = 96;
    int workW = std::max(1, static_cast<int>(workArea.right - workArea.left));
    int workH = std::max(1, static_cast<int>(workArea.bottom - workArea.top));
    int maxLogicalW = std::max(1, MulDiv(workW, 96, static_cast<int>(sysDpi)));
    int maxLogicalH = std::max(1, MulDiv(workH, 96, static_cast<int>(sysDpi)));

    int logicalW = app.window_state.has_saved_size
        ? std::clamp(app.window_state.width, std::min(800, maxLogicalW), maxLogicalW)
        : std::max(1, std::min(1440, static_cast<int>(maxLogicalW * 0.88)));
    int logicalH = app.window_state.has_saved_size
        ? std::clamp(app.window_state.height, std::min(600, maxLogicalH), maxLogicalH)
        : std::max(1, std::min(900, static_cast<int>(maxLogicalH * 0.85)));

    app.window_state.width = logicalW;
    app.window_state.height = logicalH;

    int physW = std::min(workW, MulDiv(logicalW, static_cast<int>(sysDpi), 96));
    int physH = std::min(workH, MulDiv(logicalH, static_cast<int>(sysDpi), 96));
    int posX = workArea.left + std::max(0, (workW - physW) / 2);
    int posY = workArea.top + std::max(0, (workH - physH) / 2);

    app.icon = LoadIconW(hInstance, MAKEINTRESOURCEW(1));
    app.bg_brush = CreateSolidBrush(IsSystemDarkMode() ? RGB(15, 23, 42) : RGB(248, 250, 252));

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.hIcon = app.icon;
    wc.hIconSm = app.icon;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = app.bg_brush;
    wc.lpszClassName = kWindowClassName;
    if (!RegisterClassExW(&wc)) {
        if (app.bg_brush) DeleteObject(app.bg_brush);
        if (singleInstanceMutex) CloseHandle(singleInstanceMutex);
        CoUninitialize();
        return 1;
    }

    app.hwnd = CreateWindowExW(
        0,
        kWindowClassName,
        kWindowTitle,
        WS_OVERLAPPEDWINDOW,
        posX,
        posY,
        physW,
        physH,
        nullptr,
        nullptr,
        hInstance,
        nullptr);
    if (!app.hwnd) {
        if (app.bg_brush) DeleteObject(app.bg_brush);
        if (singleInstanceMutex) CloseHandle(singleInstanceMutex);
        CoUninitialize();
        return 1;
    }

    ApplyDwmDarkMode(app.hwnd);
    AddTrayIcon(app);
    ShowWindow(app.hwnd, app.window_state.maximized ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL);
    UpdateWindow(app.hwnd);

    if (!SpawnBackendProcess(app, false, ipcMode)) {
        std::wstring errMsg =
            L"Failed to start local Firewall Migration Tool backend server.\n\nSee log:\n" +
            GetLauncherLogPath().wstring();
        MessageBoxW(
            app.hwnd,
            errMsg.c_str(),
            kWindowTitle,
            MB_OK | MB_ICONERROR);
        DestroyWindow(app.hwnd);
        if (app.bg_brush) DeleteObject(app.bg_brush);
        if (singleInstanceMutex) CloseHandle(singleInstanceMutex);
        CoUninitialize();
        return 1;
    }

    InitializeWebView2(app);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    ShutdownBackend(app);
    if (!app.webview_user_data_dir.empty()) {
        std::error_code ec;
        fs::remove_all(app.webview_user_data_dir, ec);
    }
    if (app.bg_brush) DeleteObject(app.bg_brush);
    if (app.render_ready_event) CloseHandle(app.render_ready_event);
    if (singleInstanceMutex) CloseHandle(singleInstanceMutex);
    CoUninitialize();
    return 0;
}
