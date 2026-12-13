#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <bcrypt.h>
#include <wintrust.h>
#include <softpub.h>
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

#ifndef FWMIGRATE_SINGLE_INSTANCE_MUTEX
#ifdef FWMIGRATE_ACCEPTANCE_BUILD
#define FWMIGRATE_SINGLE_INSTANCE_MUTEX L"Local\\FirewallMigrationTool_Acceptance_SingleInstance"
#else
#define FWMIGRATE_SINGLE_INSTANCE_MUTEX L"Local\\FirewallMigrationTool_SingleInstance"
#endif
#endif

#ifndef FWMIGRATE_APP_VERSION
#define FWMIGRATE_APP_VERSION 0.0.18
#endif
#ifndef FWMIGRATE_TRUSTED_PUBLISHER_SHA1
#define FWMIGRATE_TRUSTED_PUBLISHER_SHA1 0
#endif
#define FWMIGRATE_STRINGIFY_VALUE(value) #value
#define FWMIGRATE_STRINGIFY(value) FWMIGRATE_STRINGIFY_VALUE(value)

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "update_manifest_signature.h"

#if defined(FWMIGRATE_TEST_UPDATE_FIXTURE) && !defined(FWMIGRATE_ACCEPTANCE_BUILD)
#error FWMIGRATE_TEST_UPDATE_FIXTURE is restricted to isolated acceptance builds.
#endif

namespace fs = std::filesystem;

namespace {

#ifdef FWMIGRATE_ACCEPTANCE_BUILD
constexpr wchar_t kWindowClassName[] = L"FirewallMigrationToolAcceptanceMainWindow";
constexpr wchar_t kWindowTitle[] = L"Firewall Migration Tool Acceptance";
constexpr wchar_t kAppUserModelId[] = L"FirewallMigrationTool.Acceptance";
constexpr wchar_t kAppDataFolder[] = L"FirewallMigrationToolAcceptance";
constexpr wchar_t kUpdateMutexName[] = L"Local\\FirewallMigrationTool_Acceptance_UpdateInProgress";
constexpr wchar_t kUpdaterRecoveryEventPrefix[] = L"Local\\FirewallMigrationToolAcceptanceUpdaterRecovery_";
constexpr wchar_t kUpdaterReadyEventPrefix[] = L"Local\\FirewallMigrationToolAcceptanceUpdaterReady_";
#else
constexpr wchar_t kWindowClassName[] = L"FirewallMigrationToolMainWindow";
constexpr wchar_t kWindowTitle[] = L"Firewall Migration Tool";
constexpr wchar_t kAppUserModelId[] = L"FirewallMigrationTool.Desktop";
constexpr wchar_t kAppDataFolder[] = L"FirewallMigrationTool";
constexpr wchar_t kUpdateMutexName[] = L"Local\\FirewallMigrationTool_UpdateInProgress";
constexpr wchar_t kUpdaterRecoveryEventPrefix[] = L"Local\\FirewallMigrationToolUpdaterRecovery_";
constexpr wchar_t kUpdaterReadyEventPrefix[] = L"Local\\FirewallMigrationToolUpdaterReady_";
#endif

constexpr UINT WM_APP_BACKEND_READY = WM_APP + 1;
constexpr UINT WM_APP_BACKEND_FAILED = WM_APP + 2;
constexpr UINT WM_APP_BRIDGE_CALL = WM_APP + 3;
constexpr UINT WM_APP_SHOW_WINDOW = WM_APP + 4;
constexpr UINT WM_APP_TRAY_ICON = WM_APP + 5;
constexpr UINT WM_APP_UPDATE_ACK = WM_APP + 6;
constexpr UINT WM_APP_UPDATE_WORK_DONE = WM_APP + 7;
constexpr UINT WM_APP_UPDATE_PROGRESS = WM_APP + 8;
constexpr UINT WM_APP_BACKEND_EXITED = WM_APP + 9;
constexpr UINT WM_APP_BACKEND_HEALTH_RESULT = WM_APP + 10;
constexpr UINT WM_APP_WEBVIEW_PROFILE_EXIT = WM_APP + 12;
constexpr DWORD kWebViewShutdownWaitMs = 10'000;
constexpr UINT_PTR kBackendRecoveryTimerId = 41001;
constexpr UINT_PTR kBackendReadinessTimerId = 41002;
constexpr UINT_PTR kBackendHealthPollTimerId = 41003;

constexpr UINT WM_APP_NATIVE_TASK = WM_APP + 11;
constexpr UINT_PTR kTaskbarResetTimer = 1;

constexpr UINT kTrayIconId = 1;
constexpr UINT IDM_TRAY_OPEN = 40001;
constexpr UINT IDM_TRAY_QUIT = 40002;

constexpr uint64_t kMaxDesktopSaveBytes = 100ULL * 1024ULL * 1024ULL;
constexpr size_t kMaxNativeBridgeMessageChars =
    static_cast<size_t>(kMaxDesktopSaveBytes * 4ULL / 3ULL + 16ULL * 1024ULL);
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

std::mutex g_startup_trace_mutex;
LARGE_INTEGER g_startup_trace_frequency{};
LARGE_INTEGER g_startup_trace_started{};
fs::path g_startup_trace_file;
void RecordDiagnosticEvent(std::string_view event, DWORD code = 0);

void RecordStartupEvent(std::string_view event) {
    if (event.empty() || event.size() > 64) return;
    for (char ch : event) {
        if (!((ch >= 'a' && ch <= 'z') || ch == '_')) return;
    }
    RecordDiagnosticEvent(event);
    if (g_startup_trace_file.empty()) return;
    LARGE_INTEGER now{};
    if (!QueryPerformanceCounter(&now) || g_startup_trace_frequency.QuadPart <= 0) return;
    const long long elapsedMs = ((now.QuadPart - g_startup_trace_started.QuadPart) * 1000LL) /
        g_startup_trace_frequency.QuadPart;
    std::lock_guard<std::mutex> guard(g_startup_trace_mutex);
    std::ofstream trace(g_startup_trace_file, std::ios::binary | std::ios::app);
    if (!trace) return;
    trace << "{\"process\":\"launcher\",\"pid\":" << GetCurrentProcessId()
          << ",\"event\":\"" << event << "\",\"elapsed_ms\":" << elapsedMs
          << ",\"qpc_ticks\":" << now.QuadPart
          << ",\"qpc_frequency\":" << g_startup_trace_frequency.QuadPart << "}\n";
}

void InitializeStartupTrace() {
    QueryPerformanceFrequency(&g_startup_trace_frequency);
    QueryPerformanceCounter(&g_startup_trace_started);
    DWORD length = GetEnvironmentVariableW(L"FWMIGRATE_STARTUP_TRACE_DIR", nullptr, 0);
    if (length == 0 || length > 32767) {
        RecordStartupEvent("process_start");
        return;
    }
    std::vector<wchar_t> value(length);
    if (GetEnvironmentVariableW(L"FWMIGRATE_STARTUP_TRACE_DIR", value.data(), length) == 0) {
        RecordStartupEvent("process_start");
        return;
    }
    std::error_code ec;
    const fs::path dir(value.data());
    fs::create_directories(dir, ec);
    if (ec) return;
    g_startup_trace_file = dir / (L"launcher-" + std::to_wstring(GetCurrentProcessId()) + L".jsonl");
    RecordStartupEvent("process_start");
}

struct NativeTaskSnapshot {
    std::string id;
    std::string kind;
    std::string state;
    std::string phase;
    std::string message;
    uint64_t completed = 0;
    uint64_t total = 0;
    bool cancellable = false;
};

struct NativeTaskEvent {
    NativeTaskSnapshot task;
    int64_t call_id = 0;
    bool has_result = false;
    bool ok = false;
    JsonValue result;
};

struct NativeTaskContext {
    std::string id;
    std::shared_ptr<std::atomic<bool>> cancelled;
    std::function<void(uint64_t, uint64_t, const std::string&)> report_progress;
    std::function<void()> mark_irreversible;

    bool IsCancelled() const { return cancelled && cancelled->load(); }
    void Report(uint64_t completed, uint64_t total, const std::string& message = {}) const {
        if (report_progress) report_progress(completed, total, message);
    }
    void MarkIrreversible() const { if (mark_irreversible) mark_irreversible(); }
};

class NativeTaskManager {
public:
    struct WorkResult {
        bool ok = false;
        JsonValue payload;
    };
    using Work = std::function<WorkResult(const NativeTaskContext&)>;
    using EventSink = std::function<void(NativeTaskEvent)>;

    explicit NativeTaskManager(EventSink sink, size_t worker_count = 2, size_t max_queued = 8)
        : sink_(std::move(sink)), max_queued_(max_queued) {
        worker_count = (std::max)(static_cast<size_t>(1), worker_count);
        workers_.reserve(worker_count);
        for (size_t i = 0; i < worker_count; ++i) {
            workers_.emplace_back([this]() { WorkerLoop(); });
        }
    }

    ~NativeTaskManager() { Shutdown(true); }
    NativeTaskManager(const NativeTaskManager&) = delete;
    NativeTaskManager& operator=(const NativeTaskManager&) = delete;

    bool Submit(const std::string& kind, const std::string& conflict_key, int64_t call_id,
        bool cancellable, Work work, std::string& task_id) {
        NativeTaskEvent queued;
        {
            std::lock_guard<std::mutex> guard(mutex_);
            if (stopping_ || queue_.size() >= max_queued_ ||
                (!conflict_key.empty() && conflicts_.find(conflict_key) != conflicts_.end())) return false;
            auto task = std::make_shared<Task>();
            task->number = ++next_id_;
            task->snapshot.id = std::to_string(GetCurrentProcessId()) + "-" + std::to_string(task->number);
            task->snapshot.kind = kind;
            task->snapshot.state = "queued";
            task->snapshot.cancellable = cancellable;
            task->conflict_key = conflict_key;
            task->call_id = call_id;
            task->work = std::move(work);
            task_id = task->snapshot.id;
            tasks_[task->number] = task;
            if (!conflict_key.empty()) conflicts_[conflict_key] = task;
            queue_.push_back(task);
            queued.task = task->snapshot;
            queued.call_id = call_id;
        }
        Emit(std::move(queued));
        ready_.notify_one();
        return true;
    }

    bool Cancel(const std::string& id) {
        std::lock_guard<std::mutex> guard(mutex_);
        for (const auto& [_, task] : tasks_) {
            if (task->snapshot.id == id && task->snapshot.cancellable && !task->irreversible.load() && !IsTerminal(task->snapshot.state)) {
                task->cancelled->store(true);
                return true;
            }
        }
        return false;
    }

    void ReportConflict(const std::string& conflict_key, uint64_t completed, uint64_t total,
        const std::string& message, const std::string& phase = {}) {
        NativeTaskEvent event;
        {
            std::lock_guard<std::mutex> guard(mutex_);
            auto it = conflicts_.find(conflict_key);
            if (it == conflicts_.end()) return;
            auto task = it->second.lock();
            if (!task || task->snapshot.state != "running") return;
            task->snapshot.completed = completed;
            task->snapshot.total = total;
            task->snapshot.message = message;
            task->snapshot.phase = phase;
            event.task = task->snapshot;
        }
        Emit(std::move(event));
    }

    std::vector<NativeTaskSnapshot> ActiveTasks() const {
        std::vector<NativeTaskSnapshot> active;
        std::lock_guard<std::mutex> guard(mutex_);
        for (const auto& [_, task] : tasks_) {
            if (!IsTerminal(task->snapshot.state)) active.push_back(task->snapshot);
        }
        return active;
    }

    void Shutdown(bool cancel_cancellable) {
        {
            std::lock_guard<std::mutex> guard(mutex_);
            if (stopping_) return;
            stopping_ = true;
            if (cancel_cancellable) {
                for (auto& [_, task] : tasks_) {
                    if (task->snapshot.cancellable && !IsTerminal(task->snapshot.state)) task->cancelled->store(true);
                }
            }
        }
        ready_.notify_all();
        for (auto& worker : workers_) if (worker.joinable()) worker.join();
        workers_.clear();
    }

private:
    struct Task {
        uint64_t number = 0;
        NativeTaskSnapshot snapshot;
        std::string conflict_key;
        int64_t call_id = 0;
        std::shared_ptr<std::atomic<bool>> cancelled = std::make_shared<std::atomic<bool>>(false);
        std::atomic<bool> irreversible{false};
        Work work;
    };

    static bool IsTerminal(const std::string& state) {
        return state == "completed" || state == "failed" || state == "cancelled";
    }

    void Emit(NativeTaskEvent event) {
        if (sink_) sink_(std::move(event));
    }

    void UpdateProgress(const std::shared_ptr<Task>& task, uint64_t completed, uint64_t total, const std::string& message) {
        NativeTaskEvent event;
        {
            std::lock_guard<std::mutex> guard(mutex_);
            if (task->snapshot.state != "running") return;
            task->snapshot.completed = completed;
            task->snapshot.total = total;
            task->snapshot.message = message;
            event.task = task->snapshot;
        }
        Emit(std::move(event));
    }

    void WorkerLoop() {
        for (;;) {
            std::shared_ptr<Task> task;
            NativeTaskEvent started;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                ready_.wait(lock, [this]() { return stopping_ || !queue_.empty(); });
                if (queue_.empty() && stopping_) return;
                task = queue_.front();
                queue_.pop_front();
                task->snapshot.state = task->cancelled->load() ? "cancelled" : "running";
                task->snapshot.message = task->snapshot.state == "cancelled" ? "Cancelled before start" : "";
                started.task = task->snapshot;
                started.call_id = task->call_id;
            }
            Emit(std::move(started));

            WorkResult result;
            if (!task->cancelled->load()) {
                NativeTaskContext context;
                context.id = task->snapshot.id;
                context.cancelled = task->cancelled;
                context.report_progress = [this, task](uint64_t completed, uint64_t total, const std::string& message) {
                    UpdateProgress(task, completed, total, message);
                };
                context.mark_irreversible = [this, task]() {
                    NativeTaskEvent event;
                    {
                        std::lock_guard<std::mutex> guard(mutex_);
                        if (task->snapshot.state != "running") return;
                        task->irreversible.store(true);
                        task->snapshot.cancellable = false;
                        task->snapshot.message = "Finishing file save";
                        event.task = task->snapshot;
                    }
                    Emit(std::move(event));
                };
                try {
                    result = task->work(context);
                } catch (...) {
                    result.ok = false;
                    result.payload = JsonValue::MakeString("Desktop task failed unexpectedly");
                }
            } else {
                result.payload = JsonValue::MakeString("Task cancelled");
            }

            NativeTaskEvent finished;
            {
                std::lock_guard<std::mutex> guard(mutex_);
                const bool cancelled = task->cancelled->load();
                task->snapshot.state = cancelled ? "cancelled" : (result.ok ? "completed" : "failed");
                if (cancelled && result.payload.type == JsonValue::Type::Null) result.payload = JsonValue::MakeString("Task cancelled");
                task->snapshot.message = task->snapshot.state == "cancelled" ? "Cancelled" : "";
                finished.task = task->snapshot;
                finished.call_id = task->call_id;
                finished.has_result = task->call_id > 0;
                finished.ok = result.ok && !cancelled;
                finished.result = std::move(result.payload);
                if (!task->conflict_key.empty()) conflicts_.erase(task->conflict_key);
                while (tasks_.size() > 64) {
                    auto first = tasks_.begin();
                    if (!IsTerminal(first->second->snapshot.state)) break;
                    tasks_.erase(first);
                }
            }
            Emit(std::move(finished));
        }
    }

    EventSink sink_;
    const size_t max_queued_;
    mutable std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<std::shared_ptr<Task>> queue_;
    std::map<uint64_t, std::shared_ptr<Task>> tasks_;
    std::map<std::string, std::weak_ptr<Task>> conflicts_;
    std::vector<std::thread> workers_;
    uint64_t next_id_ = 0;
    bool stopping_ = false;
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
        return p / kAppDataFolder;
    }
    wchar_t buf[MAX_PATH];
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH) > 0) {
        return fs::path(buf) / kAppDataFolder;
    }
    return GetExeDir();
}

struct DiagnosticRecord {
    std::string event;
    DWORD code = 0;
    long long elapsed_ms = 0;
};

void WriteDiagnosticRecord(const DiagnosticRecord& record) {
    const fs::path logDir = GetAppDataDir() / L"logs";
    const fs::path logPath = logDir / L"desktop-events.jsonl";
    std::error_code ec;
    fs::create_directories(logDir, ec);
    if (ec) return;
    constexpr uintmax_t kMaxDiagnosticBytes = 256 * 1024;
    const uintmax_t currentSize = fs::file_size(logPath, ec);
    if (!ec && currentSize >= kMaxDiagnosticBytes) {
        fs::remove(logDir / L"desktop-events.2.jsonl", ec);
        ec.clear();
        fs::rename(logDir / L"desktop-events.1.jsonl", logDir / L"desktop-events.2.jsonl", ec);
        ec.clear();
        fs::rename(logPath, logDir / L"desktop-events.1.jsonl", ec);
        if (ec) return;
    }
    std::ofstream log(logPath, std::ios::binary | std::ios::app);
    if (log) {
        log << "{\"elapsed_ms\":" << record.elapsed_ms << ",\"event\":\"" << record.event << "\"";
        if (record.code) log << ",\"code\":" << record.code;
        log << "}\n";
    }
}

class DiagnosticEventWriter {
public:
    DiagnosticEventWriter() : worker_([this]() { Run(); }) {}
    ~DiagnosticEventWriter() {
        {
            std::lock_guard<std::mutex> guard(mutex_);
            stopping_ = true;
        }
        ready_.notify_one();
        if (worker_.joinable()) worker_.join();
    }

    void Enqueue(DiagnosticRecord record) {
        {
            std::lock_guard<std::mutex> guard(mutex_);
            if (stopping_ || queue_.size() >= 128) return;
            queue_.push_back(std::move(record));
        }
        ready_.notify_one();
    }

private:
    void Run() {
        for (;;) {
            DiagnosticRecord record;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                ready_.wait(lock, [this]() { return stopping_ || !queue_.empty(); });
                if (queue_.empty() && stopping_) return;
                record = std::move(queue_.front());
                queue_.pop_front();
            }
            WriteDiagnosticRecord(record);
        }
    }

    std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<DiagnosticRecord> queue_;
    bool stopping_ = false;
    std::thread worker_;
};

void RecordDiagnosticEvent(std::string_view event, DWORD code) {
    if (event.empty() || event.size() > 64) return;
    for (char ch : event) {
        if (!((ch >= 'a' && ch <= 'z') || ch == '_')) return;
    }
    LARGE_INTEGER now{};
    const bool hasElapsed = g_startup_trace_frequency.QuadPart > 0 && QueryPerformanceCounter(&now);
    const long long elapsedMs = hasElapsed
        ? ((now.QuadPart - g_startup_trace_started.QuadPart) * 1000LL) / g_startup_trace_frequency.QuadPart
        : 0;
    static DiagnosticEventWriter writer;
    writer.Enqueue(DiagnosticRecord{std::string(event), code, elapsedMs});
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

struct BrowserExitEventHandle {
    explicit BrowserExitEventHandle(HANDLE value) : handle(value) {}
    ~BrowserExitEventHandle() { if (handle) CloseHandle(handle); }
    HANDLE handle = nullptr;
};

struct AppState {
    HWND hwnd = nullptr;
    HICON icon = nullptr;
    HBRUSH bg_brush = nullptr;

    WindowState window_state{};
    bool is_minimized = false;
    bool tray_icon_added = false;
    bool force_quit = false;
    bool shutdown_started = false;
    bool backend_recovery_pending = false;
    bool backend_recovery_notice = false;

    HANDLE job_object = nullptr;
    HANDLE backend_process = nullptr;
    HANDLE render_ready_event = nullptr;
    HANDLE backend_stdin_write = nullptr;
    HANDLE backend_stdout_read = nullptr;
    HANDLE browser_process_exited_event = nullptr;
    Microsoft::WRL::ComPtr<ICoreWebView2Environment5> webview_env5;
    EventRegistrationToken browser_process_exit_token{};
    std::atomic<DWORD> browser_profile_exit_wait_result{WAIT_FAILED};
    std::thread stdout_thread;
    std::thread backend_health_probe_thread;
    std::atomic<bool> backend_health_probe_running{false};
    std::atomic<bool> backend_health_result_pending{false};
    std::thread browser_profile_cleanup_thread;
    bool browser_process_exit_registered = false;
    bool webview_cleanup_completed = false;
    std::wstring backend_generation_script_id;

    std::string desktop_token;
    std::string backend_url;
    uint16_t backend_port = 0;
    uint64_t backend_generation = 0;
    std::vector<ULONGLONG> backend_restart_times_ms;
    unsigned int backend_health_failures = 0;
    bool backend_ready = false;
    bool webview_ready = false;
    bool navigated = false;
    bool shell_interactive = false;
    bool capabilities_ready = false;
    bool update_handoff_pending = false;

    std::mutex update_mutex;
    std::unique_ptr<NativeTaskManager> task_manager;
    std::atomic<bool> update_cancelled{false};
    std::atomic<bool> update_busy{false};
    std::string update_task_id;
    std::string update_attempt_id;
    std::string update_asset_path;
    std::string update_sums_path;
    std::string update_installer_name;
    std::string update_latest_version;
    uint64_t update_installer_size = 0;
    bool update_is_available = false;

    fs::path webview_user_data_dir;
    ICoreWebView2Environment* webview_env = nullptr;
    ICoreWebView2Controller* webview_ctrl = nullptr;
    ICoreWebView2* webview = nullptr;
    Microsoft::WRL::ComPtr<ITaskbarList3> taskbar_list;
};

struct BackendReadyPayload {
    uint64_t generation = 0;
    std::string url;
    uint16_t port = 0;
};

struct BackendHealthPayload {
    uint64_t generation = 0;
    bool healthy = false;
};

AppState* g_app = nullptr;
bool g_native_first_paint_recorded = false;

bool ShowAndFocusMainWindow(AppState& app);
void ScheduleBackendRecovery(AppState& app, uint64_t generation);

constexpr wchar_t kUpdateHost[] = L"firewall-migration-tool-cloudflare.23120943.workers.dev";
constexpr size_t kMaxReleaseMetadataBytes = 2 * 1024 * 1024;
constexpr size_t kMaxChecksumManifestBytes = 1024 * 1024;
constexpr uint64_t kMaxInstallerBytes = 2ULL * 1024ULL * 1024ULL * 1024ULL;

std::string GetExecutableVersion() {
    return FWMIGRATE_STRINGIFY(FWMIGRATE_APP_VERSION);
}

std::vector<unsigned long long> ParseVersionParts(const std::string& value) {
    std::vector<unsigned long long> parts;
    size_t begin = !value.empty() && (value[0] == 'v' || value[0] == 'V') ? 1 : 0;
    const size_t versionEnd = value.find('-', begin) == std::string::npos ? value.size() : value.find('-', begin);
    while (begin < versionEnd) {
        size_t end = value.find('.', begin);
        if (end == std::string::npos || end > versionEnd) end = versionEnd;
        unsigned long long number = 0;
        if (end == begin) return {};
        for (size_t i = begin; i < end; ++i) {
            if (!std::isdigit(static_cast<unsigned char>(value[i]))) return {};
            number = number * 10 + static_cast<unsigned long long>(value[i] - '0');
        }
        parts.push_back(number);
        begin = end + 1;
    }
    return parts;
}

bool IsNewerVersionNative(const std::string& latest, const std::string& current) {
    auto left = ParseVersionParts(latest);
    auto right = ParseVersionParts(current);
    if (left.empty() || right.empty()) return false;
    const size_t count = (std::max)(left.size(), right.size());
    left.resize(count, 0);
    right.resize(count, 0);
    return left > right;
}

bool IsSafeReleaseSegment(const std::string& value) {
    if (value.empty() || value.size() > 160) return false;
    return std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return std::isalnum(ch) || ch == '.' || ch == '_' || ch == '+' || ch == '-';
    });
}

bool HttpReadBounded(HINTERNET request, size_t maximum, std::string& body) {
    body.clear();
    for (;;) {
        DWORD available = 0;
        if (!WinHttpQueryDataAvailable(request, &available)) return false;
        if (!available) return true;
        if (available > maximum - body.size()) return false;
        const size_t oldSize = body.size();
        body.resize(oldSize + available);
        DWORD read = 0;
        if (!WinHttpReadData(request, body.data() + oldSize, available, &read) || !read) return false;
        body.resize(oldSize + read);
    }
}

#ifdef FWMIGRATE_TEST_UPDATE_FIXTURE
bool ReadUpdateFixtureFile(const std::string& path, size_t maximum, std::string& body) {
    const wchar_t* valueName = L"FWMIGRATE_TEST_UPDATE_FIXTURE_DIR";
    DWORD length = GetEnvironmentVariableW(valueName, nullptr, 0);
    if (!length || length > 32768) return false;
    std::wstring root(length, L'\0');
    length = GetEnvironmentVariableW(valueName, root.data(), length);
    if (!length || length >= root.size()) return false;
    root.resize(length);
    if (path.empty() || path[0] != '/' || path.find("..") != std::string::npos ||
        !std::all_of(path.begin() + 1, path.end(), [](unsigned char ch) {
            return std::isalnum(ch) || ch == '/' || ch == '.' || ch == '_' || ch == '+' || ch == '-';
        })) return false;
    const std::string relative = path == "/latest" ? "latest.json" : path.substr(1);
    const fs::path file = fs::path(root) / Utf8ToWide(relative);
    std::error_code ec;
    const auto size = fs::file_size(file, ec);
    if (ec || size > maximum || !fs::is_regular_file(file, ec) || ec) return false;
    std::ifstream input(file, std::ios::binary);
    if (!input) return false;
    body.assign(std::istreambuf_iterator<char>(input), {});
    return !input.bad() && body.size() == size;
}
#endif

bool NativeUpdateGet(const std::string& path, size_t maximum, std::string& body,
    DWORD* statusOut = nullptr, DWORD* errorOut = nullptr) {
    if (statusOut) *statusOut = 0;
    if (errorOut) *errorOut = 0;
#ifdef FWMIGRATE_TEST_UPDATE_FIXTURE
    if (ReadUpdateFixtureFile(path, maximum, body)) {
        if (statusOut) *statusOut = HTTP_STATUS_OK;
        return true;
    }
    if (errorOut) *errorOut = ERROR_FILE_NOT_FOUND;
    return false;
#else
    if (path.empty() || path[0] != '/' || path.find("..") != std::string::npos) {
        if (errorOut) *errorOut = ERROR_INVALID_PARAMETER;
        return false;
    }
    HINTERNET session = WinHttpOpen(L"FirewallMigrationToolUpdater/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) { if (errorOut) *errorOut = GetLastError(); return false; }
    WinHttpSetTimeouts(session, 5000, 5000, 10000, 30000);
    HINTERNET connection = WinHttpConnect(session, kUpdateHost, INTERNET_DEFAULT_HTTPS_PORT, 0);
    HINTERNET request = connection ? WinHttpOpenRequest(connection, L"GET", Utf8ToWide(path).c_str(), nullptr,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) : nullptr;
    if (request) {
        DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(request, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy));
    }
    bool ok = false;
    if (!connection || !request) {
        if (errorOut) *errorOut = GetLastError();
    } else if (!WinHttpSendRequest(request, L"Accept: application/json\r\n", -1,
        WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
        if (errorOut) *errorOut = GetLastError();
    } else if (!WinHttpReceiveResponse(request, nullptr)) {
        if (errorOut) *errorOut = GetLastError();
    } else {
        DWORD status = 0, bytes = sizeof(status);
        if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &status, &bytes, WINHTTP_NO_HEADER_INDEX)) {
            if (errorOut) *errorOut = GetLastError();
        } else {
            if (statusOut) *statusOut = status;
            ok = status == HTTP_STATUS_OK && HttpReadBounded(request, maximum, body);
            if (!ok && status == HTTP_STATUS_OK && errorOut) {
                const DWORD readError = GetLastError();
                *errorOut = readError ? readError : ERROR_WINHTTP_INVALID_SERVER_RESPONSE;
            }
        }
    }
    if (request) WinHttpCloseHandle(request);
    if (connection) WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);
    return ok;
#endif
}

std::string NativeRequestFailure(const char* stage, DWORD status, DWORD error) {
    std::string message(stage);
    if (status) return message + " failed with HTTP status " + std::to_string(status) + ".";
    if (error == ERROR_WINHTTP_TIMEOUT) return message + " timed out.";
    if (error) return message + " failed (Windows error " + std::to_string(error) + ").";
    return message + " could not connect to the release service.";
}

bool VerifyFileSha256(const fs::path& path, const std::string& expected) {
    if (expected.size() != 64 || !std::all_of(expected.begin(), expected.end(), [](unsigned char c) { return std::isxdigit(c) != 0; })) return false;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD objectLength = 0, hashLength = 0, copied = 0;
    bool ok = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectLength), sizeof(objectLength), &copied, 0) == 0 &&
        BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLength), sizeof(hashLength), &copied, 0) == 0;
    std::vector<BYTE> object(objectLength), digest(hashLength), buffer(1024 * 1024);
    if (ok) ok = BCryptCreateHash(algorithm, &hash, object.data(), objectLength, nullptr, 0, 0) == 0;
    DWORD count = 0;
    while (ok) {
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &count, nullptr)) { ok = false; break; }
        if (!count) break;
        ok = BCryptHashData(hash, buffer.data(), count, 0) == 0;
    }
    if (ok) ok = BCryptFinishHash(hash, digest.data(), hashLength, 0) == 0;
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    CloseHandle(file);
    static constexpr char hex[] = "0123456789abcdef";
    std::string actual;
    for (BYTE byte : digest) { actual.push_back(hex[byte >> 4]); actual.push_back(hex[byte & 15]); }
    return ok && _stricmp(actual.c_str(), expected.c_str()) == 0;
}

void PostUpdateProgress(AppState& app, const std::string& state, uint64_t received, uint64_t total, const std::string& message = {}) {
    if (app.task_manager) app.task_manager->ReportConflict("native-update", received, total, message, state);
}

bool CheckNativeRelease(AppState& app, JsonValue& result, std::string& error) {
    RecordDiagnosticEvent("update_metadata_start");
    std::string body;
    bool fetched = false;
    DWORD status = 0, requestError = 0;
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (NativeUpdateGet("/latest", kMaxReleaseMetadataBytes, body, &status, &requestError)) { fetched = true; break; }
        if (attempt < 2) Sleep(250 * (attempt + 1));
    }
    if (!fetched) {
        error = NativeRequestFailure("Release metadata request", status, requestError);
        RecordDiagnosticEvent("update_metadata_failed", status ? status : requestError);
        return false;
    }
    JsonValue release;
    if (!JsonParser(body).Parse(release) || release.type != JsonValue::Type::Object) {
        error = "Release metadata is invalid.";
        RecordDiagnosticEvent("update_metadata_invalid");
        return false;
    }
    const std::string tag = release.GetString("tag_name");
    const std::string latest = !tag.empty() && (tag[0] == 'v' || tag[0] == 'V') ? tag.substr(1) : tag;
    if (!IsSafeReleaseSegment(tag) || !IsSafeReleaseSegment(latest)) {
        error = "Release metadata contains an invalid version tag.";
        RecordDiagnosticEvent("update_metadata_invalid");
        return false;
    }
    const JsonValue* assets = release.Get("assets");
    if (!assets || assets->type != JsonValue::Type::Array) {
        error = "Release metadata is missing its asset list.";
        RecordDiagnosticEvent("update_metadata_invalid");
        return false;
    }
    std::string installerName;
    int64_t installerSize = 0;
    bool sumsFound = false;
    bool signatureFound = false;
    for (const auto& asset : assets->arr_val) {
        if (asset.type != JsonValue::Type::Object) continue;
        const std::string name = asset.GetString("name");
        if (name == "SHA256SUMS.txt") sumsFound = true;
        if (name == "SHA256SUMS.txt.sig") signatureFound = true;
        const bool acceptedInstaller = name.rfind("FirewallMigrationTool-Setup-", 0) == 0
#ifdef FWMIGRATE_TEST_UPDATE_FIXTURE
            || name.rfind("FirewallMigrationTool-Acceptance-Setup-", 0) == 0
#endif
            ;
        if (acceptedInstaller && name.size() > 4 &&
            name.substr(name.size() - 4) == ".exe" && IsSafeReleaseSegment(name)) {
            installerName = name;
            installerSize = asset.GetInt("size", 0);
        }
    }
    const std::string current = GetExecutableVersion();
    const bool newer = IsNewerVersionNative(latest, current);
    const bool installable = newer && !installerName.empty() && sumsFound && signatureFound && installerSize > 0 &&
        static_cast<uint64_t>(installerSize) <= kMaxInstallerBytes;
    if (newer && !installable) error = "The latest release is missing a valid installer, checksum manifest, or signature asset.";
    RecordDiagnosticEvent(installable ? "update_metadata_installable" : "update_metadata_checked");
    {
        std::lock_guard<std::mutex> guard(app.update_mutex);
        if (app.update_latest_version != latest || app.update_installer_name != installerName) app.update_attempt_id.clear();
        app.update_latest_version = latest;
        app.update_installer_name = installerName;
        app.update_asset_path = "/" + tag + "/" + installerName;
        app.update_sums_path = "/" + tag + "/SHA256SUMS.txt";
        app.update_is_available = installable;
        app.update_installer_size = static_cast<uint64_t>((std::max)(installerSize, int64_t{0}));
    }
    result = JsonValue::MakeObject();
    result.obj_val["mode"] = JsonValue::MakeString("desktop");
    result.obj_val["checked"] = JsonValue::MakeBool(true);
    result.obj_val["current_version"] = JsonValue::MakeString(current);
    result.obj_val["latest_version"] = JsonValue::MakeString(latest);
    result.obj_val["update_available"] = JsonValue::MakeBool(newer);
    result.obj_val["can_auto_install"] = JsonValue::MakeBool(installable);
    result.obj_val["native_update_staging"] = JsonValue::MakeBool(installable);
    result.obj_val["install_method"] = installable ? JsonValue::MakeString("installer") : JsonValue::MakeNull();
    const std::string releaseUrl = release.GetString("html_url");
    if (releaseUrl.rfind("https://github.com/chaziyu/firewall-migration-tool/releases/", 0) == 0) {
        result.obj_val["release_url"] = JsonValue::MakeString(releaseUrl);
    }
    const std::string notes = release.GetString("body");
    result.obj_val["release_notes"] = JsonValue::MakeString(notes.substr(0, 1000));
    if (newer && !installable) result.obj_val["error"] = JsonValue::MakeString("This release does not include a signed installer and SHA-256 manifest.");
    return true;
}

std::string FindManifestDigest(const std::string& manifest, const std::string& filename) {
    std::istringstream input(manifest);
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty() && static_cast<unsigned char>(line[0]) == 0xEF && line.size() >= 3 &&
            static_cast<unsigned char>(line[1]) == 0xBB && static_cast<unsigned char>(line[2]) == 0xBF) line.erase(0, 3);
        std::istringstream fields(line);
        std::string digest, name;
        if (!(fields >> digest >> name)) continue;
        if (!name.empty() && name[0] == '*') name.erase(0, 1);
        if (name != filename || digest.size() != 64 || !std::all_of(digest.begin(), digest.end(), [](unsigned char c) { return std::isxdigit(c) != 0; })) continue;
        return digest;
    }
    return {};
}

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

bool VerifyAuthenticode(const fs::path& file) {
    std::wstring expectedThumbprint = Utf8ToWide(FWMIGRATE_STRINGIFY(FWMIGRATE_TRUSTED_PUBLISHER_SHA1));
    wchar_t configuredThumbprint[128] = {};
    constexpr DWORD configuredThumbprintCapacity = static_cast<DWORD>(sizeof(configuredThumbprint) / sizeof(configuredThumbprint[0]));
    DWORD length = GetEnvironmentVariableW(L"FWMIGRATE_TRUSTED_PUBLISHER_SHA1", configuredThumbprint, configuredThumbprintCapacity);
    if (length >= configuredThumbprintCapacity) return false;
    if (length) expectedThumbprint.assign(configuredThumbprint, length);
    if (expectedThumbprint == L"0" || expectedThumbprint.empty()) return true;
    if (expectedThumbprint.size() != 40 || !std::all_of(expectedThumbprint.begin(), expectedThumbprint.end(), [](wchar_t c) {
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
    trust.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &trust);
    if (status != ERROR_SUCCESS) return false;

    WINTRUST_DATA verify{};
    verify.cbStruct = sizeof(verify);
    verify.dwUIChoice = WTD_UI_NONE;
    verify.fdwRevocationChecks = WTD_REVOKE_NONE;
    verify.dwUnionChoice = WTD_CHOICE_FILE;
    verify.pFile = &fileInfo;
    verify.dwStateAction = WTD_STATEACTION_VERIFY;
    const LONG pinnedStatus = WinVerifyTrust(nullptr, &policy, &verify);
    if (pinnedStatus != ERROR_SUCCESS) {
        verify.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nullptr, &policy, &verify);
        return false;
    }
    CRYPT_PROVIDER_DATA* provider = WTHelperProvDataFromStateData(verify.hWVTStateData);
    CRYPT_PROVIDER_SGNR* signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : nullptr;
    CRYPT_PROVIDER_CERT* certificate = signer ? WTHelperGetProvCertFromChain(signer, 0) : nullptr;
    BYTE thumbprint[20] = {};
    DWORD thumbprintSize = sizeof(thumbprint);
    bool matches = certificate && CertGetCertificateContextProperty(certificate->pCert, CERT_SHA1_HASH_PROP_ID,
        thumbprint, &thumbprintSize) && thumbprintSize == sizeof(thumbprint);
    std::wstring actual;
    static constexpr wchar_t hex[] = L"0123456789ABCDEF";
    if (matches) for (BYTE byte : thumbprint) { actual += hex[byte >> 4]; actual += hex[byte & 15]; }
    matches = matches && _wcsicmp(actual.c_str(), expectedThumbprint.c_str()) == 0;
    verify.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &verify);
    return matches;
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

bool StartNativeUpdateWork(AppState& app, int64_t callId, bool download) {
    if (app.update_busy.exchange(true)) return false;
    app.update_cancelled.store(false);
    std::string taskId;
    const bool queued = app.task_manager && app.task_manager->Submit(
        "update",
        "native-update",
        callId,
        true,
        [&app, download](const NativeTaskContext&) {
        NativeTaskManager::WorkResult result;
        if (download) {
            std::string error;
            result.ok = DownloadNativeUpdate(app, result.payload, error);
            if (!result.ok) {
                result.payload = JsonValue::MakeString(error);
                {
                    std::lock_guard<std::mutex> guard(app.update_mutex);
                    app.update_attempt_id.clear();
                }
                PostUpdateProgress(app, "failed", 0, 0, error);
            }
        } else {
            result.payload = JsonValue::MakeObject();
            std::string error;
            if (!CheckNativeRelease(app, result.payload, error)) {
                result.payload.obj_val["mode"] = JsonValue::MakeString("desktop");
                result.payload.obj_val["checked"] = JsonValue::MakeBool(false);
                result.payload.obj_val["update_available"] = JsonValue::MakeBool(false);
                result.payload.obj_val["can_auto_install"] = JsonValue::MakeBool(false);
                result.payload.obj_val["error"] = JsonValue::MakeString(error);
            }
            result.ok = true;
        }
        return result;
    }, taskId);
    if (!queued) {
        app.update_busy.store(false);
        return false;
    }
    app.update_task_id = taskId;
    return true;
}

bool LaunchPendingUpdateRecovery() {
    const fs::path updates = GetAppDataDir() / L"updates";
    std::error_code ec;
    if (!fs::is_directory(updates, ec)) return false;
    for (const auto& entry : fs::directory_iterator(updates, ec)) {
        if (ec || entry.is_symlink(ec) || !entry.is_directory(ec)) continue;
        const std::wstring attemptId = entry.path().filename().wstring();
        if (attemptId.size() != 32 || !std::all_of(attemptId.begin(), attemptId.end(), [](wchar_t c) {
            return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f');
        })) continue;
        const fs::path statePath = entry.path() / L"transaction.json";
        const fs::path handoffPath = entry.path() / L"handoff.json";
        if (fs::is_symlink(statePath, ec) || fs::is_symlink(handoffPath, ec)) { ec.clear(); continue; }
        uintmax_t stateSize = fs::file_size(statePath, ec);
        if (ec || stateSize > 64 * 1024) { ec.clear(); continue; }
        uintmax_t handoffSize = fs::file_size(handoffPath, ec);
        if (ec || handoffSize > 64 * 1024) { ec.clear(); continue; }
        std::string stateText, handoffText;
        if (!ReadTextFileUtf8(statePath, stateText) || !ReadTextFileUtf8(handoffPath, handoffText)) continue;
        JsonValue state, handoff;
        if (!JsonParser(stateText).Parse(state) || !JsonParser(handoffText).Parse(handoff) ||
            state.GetInt("schema_version", 0) != 1 || handoff.GetInt("schema_version", 0) != 1 ||
            state.GetString("attempt_id") != WideToUtf8(attemptId) || handoff.GetString("attempt_id") != WideToUtf8(attemptId)) continue;
        const std::string status = state.GetString("state");
        if (status != "started" && status != "waiting_for_shutdown" && status != "installing" &&
            status != "backed_up" && status != "installed" && status != "health_check" &&
            status != "recovery_started" && status != "rollback_started") continue;
        const std::string installerName = handoff.GetString("installer_basename");
        if (installerName.empty() || fs::path(Utf8ToWide(installerName)).filename() != Utf8ToWide(installerName)) continue;

        const fs::path helper = entry.path() / L"FirewallMigrationToolUpdater.exe";
        if (!CopyFileW((GetExeDir() / L"FirewallMigrationToolUpdater.exe").c_str(), helper.c_str(), FALSE) &&
            GetLastError() != ERROR_FILE_EXISTS) continue;
        const std::wstring eventName = std::wstring(kUpdaterRecoveryEventPrefix) + attemptId;
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, eventName.c_str());
        if (!event) continue;
        std::wstring cmd = L"\"" + helper.wstring() + L"\" --attempt-id " + attemptId +
            L" --ready-event \"" + eventName + L"\" --launcher-pid 0 --backend-pid 0 --install-dir \"" +
            GetExeDir().wstring() + L"\" --recovery";
        std::vector<wchar_t> cmdBuffer(cmd.begin(), cmd.end());
        cmdBuffer.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};
        const BOOL created = CreateProcessW(helper.c_str(), cmdBuffer.data(), nullptr, nullptr, FALSE,
            CREATE_NEW_PROCESS_GROUP, nullptr, entry.path().c_str(), &startup, &process);
        if (!created) { CloseHandle(event); continue; }
        CloseHandle(process.hThread);
        const DWORD ready = WaitForSingleObject(event, 10000);
        CloseHandle(event);
        if (ready == WAIT_OBJECT_0) {
            CloseHandle(process.hProcess);
            return true;
        }
        if (WaitForSingleObject(process.hProcess, 0) != WAIT_OBJECT_0) {
            TerminateProcess(process.hProcess, ERROR_PROCESS_ABORTED);
            WaitForSingleObject(process.hProcess, 5000);
        }
        CloseHandle(process.hProcess);
        return false;
    }
    return false;
}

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

bool SpawnBackendProcess(AppState& app, bool browserMode) {
    const uint64_t generation = ++app.backend_generation;
    app.backend_ready = false;
    app.backend_health_failures = 0;
    app.backend_url.clear();
    app.backend_port = 0;
    app.desktop_token = GenerateDesktopToken();
    if (app.desktop_token.empty()) return false;

    app.job_object = CreateJobObjectW(nullptr, nullptr);
    if (!app.job_object) return false;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jobInfo{};
    // The updater closes this job when it shuts down the launcher; the backend tree is reaped with it.
    jobInfo.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
    if (!SetInformationJobObject(app.job_object, JobObjectExtendedLimitInformation, &jobInfo, sizeof(jobInfo))) {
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
        return false;
    }
    SetHandleInformation(stdoutRead, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(stdinWrite, HANDLE_FLAG_INHERIT, 0);

    fs::path exeDir = GetExeDir();
    fs::path serverExe = exeDir / L"backend" / L"fwmigrate-server.exe";
    fs::path frontendDist = exeDir / L"frontend_dist";
    const bool nativeUpdaterAvailable = !browserMode && fs::is_regular_file(exeDir / L"FirewallMigrationToolUpdater.exe");

    SetEnvironmentVariableW(L"FWMIGRATE_WEB_MODE", L"local");
    SetEnvironmentVariableW(L"FWMIGRATE_DESKTOP_TOKEN", Utf8ToWide(app.desktop_token).c_str());
    SetEnvironmentVariableW(L"FWMIGRATE_NATIVE_UPDATE_STAGING", nativeUpdaterAvailable ? L"1" : nullptr);
    if (fs::is_directory(frontendDist)) {
        SetEnvironmentVariableW(L"FWMIGRATE_FRONTEND_DIST_DIR", frontendDist.c_str());
    }

    std::wstring cmdLine = L"\"" + serverExe.wstring() + L"\" --ready-stdout";
    if (!fs::is_regular_file(serverExe)) {
        // Developer fallback if launched directly from source tree.
        fs::path repoRoot = exeDir;
        if (!fs::is_regular_file(repoRoot / L"scripts" / L"desktop_server.py")) {
            repoRoot = exeDir.parent_path().parent_path();
        }
        fs::path venvPy = repoRoot / L".venv" / L"Scripts" / L"python.exe";
        fs::path serverPy = repoRoot / L"scripts" / L"desktop_server.py";
        if (fs::is_regular_file(venvPy) && fs::is_regular_file(serverPy)) {
            cmdLine = L"\"" + venvPy.wstring() + L"\" \"" + serverPy.wstring() + L"\" --ready-stdout";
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
    DWORD flags = CREATE_NO_WINDOW;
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
        return false;
    }

    if (!app.job_object || !AssignProcessToJobObject(app.job_object, pi.hProcess)) {
        TerminateProcess(pi.hProcess, ERROR_PROCESS_ABORTED);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess);
        CloseHandle(stdoutRead);
        CloseHandle(stdinWrite);
        return false;
    }
    CloseHandle(pi.hThread);

    app.backend_process = pi.hProcess;
    app.backend_stdin_write = stdinWrite;
    app.backend_stdout_read = stdoutRead;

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

    app.stdout_thread = std::thread([&app, generation]() {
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
                        auto* payload = new BackendReadyPayload{generation, std::move(url), port};
                        if (!PostMessageW(app.hwnd, WM_APP_BACKEND_READY, 0, reinterpret_cast<LPARAM>(payload))) {
                            delete payload;
                        }
                        break;
                    }
                }
            }
        }
        if (!signaled && app.hwnd) {
            PostMessageW(app.hwnd, WM_APP_BACKEND_FAILED, static_cast<WPARAM>(generation), 0);
        } else if (signaled && app.hwnd) {
            PostMessageW(app.hwnd, WM_APP_BACKEND_EXITED, static_cast<WPARAM>(generation), 0);
        }
    });
    if (app.hwnd && SetTimer(app.hwnd, kBackendReadinessTimerId, 30'000, nullptr) == 0) {
        return false;
    }
    return true;
}

void ShutdownBackend(AppState& app) {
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
    if (app.backend_health_probe_thread.joinable()) app.backend_health_probe_thread.join();
}

bool ProbeAuthenticatedBackend(uint16_t port, const std::string& desktopToken) {
    HINTERNET session = WinHttpOpen(
        L"FirewallMigrationToolBackendWatchdog/1.0",
        WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0);
    if (!session) return false;
    if (!WinHttpSetTimeouts(session, 750, 750, 750, 750)) {
        WinHttpCloseHandle(session);
        return false;
    }
    HINTERNET connection = WinHttpConnect(session, L"127.0.0.1", port, 0);
    HINTERNET request = connection
        ? WinHttpOpenRequest(
            connection,
            L"GET",
            L"/api/capabilities",
            nullptr,
            WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES,
            0)
        : nullptr;
    bool healthy = false;
    if (request) {
        DWORD features = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
        if (!WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &features, sizeof(features))) {
            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connection);
            WinHttpCloseHandle(session);
            return false;
        }
        const std::wstring headers = L"X-Desktop-Token: " + Utf8ToWide(desktopToken) + L"\r\n";
        if (WinHttpSendRequest(
                request,
                headers.c_str(),
                static_cast<DWORD>(headers.size()),
                WINHTTP_NO_REQUEST_DATA,
                0,
                0,
                0) &&
            WinHttpReceiveResponse(request, nullptr)) {
            DWORD status = 0;
            DWORD statusSize = sizeof(status);
            healthy = WinHttpQueryHeaders(
                request,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX,
                &status,
                &statusSize,
                WINHTTP_NO_HEADER_INDEX) && status == 200;
        }
    }
    if (request) WinHttpCloseHandle(request);
    if (connection) WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);
    return healthy;
}

void StartBackendHealthProbe(AppState& app) {
    if (app.backend_health_result_pending.load()) return;
    bool expected = false;
    if (!app.backend_health_probe_running.compare_exchange_strong(expected, true)) return;
    if (app.backend_health_probe_thread.joinable()) app.backend_health_probe_thread.join();
    const HWND hwnd = app.hwnd;
    const uint64_t generation = app.backend_generation;
    const uint16_t port = app.backend_port;
    const std::string desktopToken = app.desktop_token;
    try {
        app.backend_health_probe_thread = std::thread([&app, hwnd, generation, port, desktopToken]() {
            const bool healthy = ProbeAuthenticatedBackend(port, desktopToken);
            app.backend_health_probe_running.store(false);
            app.backend_health_result_pending.store(true);
            auto* payload = new BackendHealthPayload{generation, healthy};
            if (!PostMessageW(hwnd, WM_APP_BACKEND_HEALTH_RESULT, static_cast<WPARAM>(generation), reinterpret_cast<LPARAM>(payload))) {
                app.backend_health_result_pending.store(false);
                delete payload;
            }
        });
    } catch (...) {
        app.backend_health_probe_running.store(false);
        RecordStartupEvent("backend_health_probe_start_failed");
        if (++app.backend_health_failures >= 3) {
            ScheduleBackendRecovery(app, app.backend_generation);
        }
    }
}

bool IsBackendUrl(const AppState& app, const wchar_t* uri) {
    if (!uri || !app.backend_ready) return false;
    const std::wstring prefix = L"http://127.0.0.1:" + std::to_wstring(app.backend_port) + L"/";
    return std::wstring_view(uri).compare(0, prefix.size(), prefix) == 0;
}

HRESULT ConfigureDesktopRequests(AppState& app) {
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

    const uint64_t requestGeneration = app.backend_generation;
    const std::wstring allowedPrefix = L"http://127.0.0.1:" + std::to_wstring(app.backend_port) + L"/";
    auto* handler = ComCallback<ICoreWebView2WebResourceRequestedEventHandler, ICoreWebView2*, ICoreWebView2WebResourceRequestedEventArgs*>::Create(
        [&app, token = Utf8ToWide(app.desktop_token), requestGeneration, allowedPrefix](ICoreWebView2*, ICoreWebView2WebResourceRequestedEventArgs* args) {
            Microsoft::WRL::ComPtr<ICoreWebView2WebResourceRequest> request;
            PWSTR uri = nullptr;
            if (FAILED(args->get_Request(&request)) || !request || FAILED(request->get_Uri(&uri))) return;
            const bool isBackend = app.backend_ready && requestGeneration == app.backend_generation && uri &&
                std::wstring_view(uri).compare(0, allowedPrefix.size(), allowedPrefix) == 0;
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
    if (app.navigated || !app.backend_ready || !app.webview_ready || !app.webview) return;
    if (FAILED(ConfigureDesktopRequests(app))) {
        MessageBoxW(app.hwnd, L"Could not secure the WebView2 connection to the local backend.", kWindowTitle, MB_OK | MB_ICONERROR);
        PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
        return;
    }
    app.navigated = true;
    RecordStartupEvent("navigation_started");
    SetTimer(app.hwnd, kBackendReadinessTimerId, 30'000, nullptr);
    std::wstring wurl = Utf8ToWide(app.backend_url);
    app.webview->Navigate(wurl.c_str());
}

void RefreshBridgeBackendGeneration(AppState& app) {
    if (!app.webview || app.shutdown_started) return;
    const uint64_t generation = app.backend_generation;
    const std::wstring script = L"window.pywebview.api.backend_generation = " + std::to_wstring(generation) + L";";
    app.webview_ready = false;
    auto* handler = ComCallback<ICoreWebView2AddScriptToExecuteOnDocumentCreatedCompletedHandler, HRESULT, LPCWSTR>::Create(
        [&app, generation](HRESULT hr, LPCWSTR scriptId) {
            if (generation != app.backend_generation || app.shutdown_started) return;
            if (FAILED(hr)) {
                app.force_quit = true;
                PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
                return;
            }
            if (!app.backend_generation_script_id.empty()) {
                app.webview->RemoveScriptToExecuteOnDocumentCreated(app.backend_generation_script_id.c_str());
            }
            app.backend_generation_script_id = scriptId ? scriptId : L"";
            app.webview_ready = true;
            TryNavigateWhenReady(app);
        });
    const HRESULT hr = app.webview->AddScriptToExecuteOnDocumentCreated(script.c_str(), handler);
    handler->Release();
    if (FAILED(hr)) {
        app.force_quit = true;
        PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
    }
}

void FailBackendRecovery(AppState& app) {
    if (app.shutdown_started || app.force_quit) return;
    app.backend_recovery_pending = false;
    KillTimer(app.hwnd, kBackendRecoveryTimerId);
    app.force_quit = true;
    ShowAndFocusMainWindow(app);
    MessageBoxW(
        app.hwnd,
        L"The local backend could not be recovered after two automatic restart attempts. Restart the application to continue. Any unfinished operation was interrupted.",
        kWindowTitle,
        MB_OK | MB_ICONERROR);
    PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
}

void ScheduleBackendRecovery(AppState& app, uint64_t generation) {
    if (app.shutdown_started || app.force_quit || app.update_handoff_pending ||
        generation != app.backend_generation || app.hwnd == nullptr) {
        return;
    }
    if (!app.backend_recovery_pending) {
        app.backend_recovery_pending = true;
        KillTimer(app.hwnd, kBackendReadinessTimerId);
        KillTimer(app.hwnd, kBackendHealthPollTimerId);
        app.backend_ready = false;
        app.shell_interactive = false;
        app.capabilities_ready = false;
        app.navigated = false;
        if (app.webview) app.webview->Stop();
        ShowAndFocusMainWindow(app);
        SetWindowTextW(app.hwnd, L"Restarting local backend — Firewall Migration Tool");
        app.backend_recovery_notice = true;
    }

    const ULONGLONG now = GetTickCount64();
    app.backend_restart_times_ms.erase(
        std::remove_if(
            app.backend_restart_times_ms.begin(),
            app.backend_restart_times_ms.end(),
            [now](ULONGLONG started) { return now - started >= 60'000; }),
        app.backend_restart_times_ms.end());
    if (app.backend_restart_times_ms.size() >= 2) {
        FailBackendRecovery(app);
        return;
    }

    const UINT delayMs = app.backend_restart_times_ms.empty() ? 1000 : 3000;
    KillTimer(app.hwnd, kBackendRecoveryTimerId);
    if (SetTimer(app.hwnd, kBackendRecoveryTimerId, delayMs, nullptr) == 0) {
        FailBackendRecovery(app);
    }
}

void AttemptBackendRecovery(AppState& app) {
    KillTimer(app.hwnd, kBackendRecoveryTimerId);
    if (!app.backend_recovery_pending || app.shutdown_started || app.force_quit || app.update_handoff_pending) {
        return;
    }
    if (app.backend_health_probe_running.load()) {
        SetTimer(app.hwnd, kBackendRecoveryTimerId, 250, nullptr);
        return;
    }
    if (app.backend_health_probe_thread.joinable()) app.backend_health_probe_thread.join();
    const ULONGLONG now = GetTickCount64();
    app.backend_restart_times_ms.erase(
        std::remove_if(
            app.backend_restart_times_ms.begin(),
            app.backend_restart_times_ms.end(),
            [now](ULONGLONG started) { return now - started >= 60'000; }),
        app.backend_restart_times_ms.end());
    if (app.backend_restart_times_ms.size() >= 2) {
        FailBackendRecovery(app);
        return;
    }
    app.backend_restart_times_ms.push_back(now);
    RecordStartupEvent("backend_recovery_attempt");
    ShutdownBackend(app);
    if (!SpawnBackendProcess(app, false)) {
        ScheduleBackendRecovery(app, app.backend_generation);
        return;
    }
    RecordStartupEvent("backend_recovery_spawned");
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
    std::string script = "window.__fwNativeResolve && window.__fwNativeResolve(" +
        std::to_string(callId) + "," + (ok ? "true" : "false") + "," +
        JsonSerialize(resultPayload) + ");";
    std::wstring wscript = Utf8ToWide(script);
    app.webview->ExecuteScript(wscript.c_str(), nullptr);
}

JsonValue HandleOpenFile(AppState& app, const JsonValue& params) {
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

class ScopedWinHttpHandle {
public:
    explicit ScopedWinHttpHandle(HINTERNET value = nullptr) : value_(value) {}
    ~ScopedWinHttpHandle() { if (value_) WinHttpCloseHandle(value_); }
    ScopedWinHttpHandle(const ScopedWinHttpHandle&) = delete;
    ScopedWinHttpHandle& operator=(const ScopedWinHttpHandle&) = delete;
    HINTERNET get() const { return value_; }
    explicit operator bool() const { return value_ != nullptr; }
private:
    HINTERNET value_ = nullptr;
};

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
    for (BYTE byte : bytes) { id.push_back(hex[byte >> 4]); id.push_back(hex[byte & 15]); }
    return target.parent_path() / (target.filename().wstring() + L".fwmigrate-" + id + L".tmp");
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
    if (!session) { error = "Could not initialize local transfer"; return false; }
    WinHttpSetTimeouts(session.get(), 5000, 5000, 5000, 30000);
    ScopedWinHttpHandle connection(WinHttpConnect(session.get(), L"127.0.0.1", app.backend_port, 0));
    if (!connection) { error = "Could not connect to local backend"; return false; }
    const std::wstring route = L"/_desktop_transfer/" + Utf8ToWide(token);
    ScopedWinHttpHandle request(WinHttpOpenRequest(connection.get(), L"GET", route.c_str(), nullptr,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0));
    if (!request) { error = "Could not open local export stream"; return false; }
    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(request.get(), WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy));
    const std::wstring headers = L"Accept: application/octet-stream\r\nConnection: close\r\nX-Desktop-Token: " +
        Utf8ToWide(app.desktop_token) + L"\r\n";
    if (!WinHttpSendRequest(request.get(), headers.c_str(), static_cast<DWORD>(headers.size()),
        WINHTTP_NO_REQUEST_DATA, 0, 0, 0) || !WinHttpReceiveResponse(request.get(), nullptr)) {
        error = "Could not receive local export stream";
        return false;
    }
    DWORD status = 0, statusSize = sizeof(status);
    if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX) || status != HTTP_STATUS_OK) {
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
    if (partial.path.empty()) { error = "Could not create a secure export file name"; return false; }
    ScopedFileHandle file(CreateFileW(partial.path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_WRITE_THROUGH, nullptr));
    if (!file.valid()) { error = "Could not create a temporary export file"; return false; }
    uint64_t received = 0;
    bool ok = true;
    while (ok) {
        if (task.IsCancelled()) { error = "Export cancelled"; ok = false; break; }
        DWORD available = 0;
        if (!WinHttpQueryDataAvailable(request.get(), &available)) { error = "Local export stream was interrupted"; ok = false; break; }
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
    if (ok && received != declaredSize) { error = "Local export stream ended before its declared size"; ok = false; }
    if (ok && !FlushFileBuffers(file.get())) { error = "Could not flush export data"; ok = false; }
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

    if (method == "update_check") {
        if (!StartNativeUpdateWork(app, callId, false)) ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("An update operation is already running."));
    } else if (method == "update_download") {
        if (!StartNativeUpdateWork(app, callId, true)) ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("An update operation is already running."));
    } else if (method == "update_cancel") {
        app.update_cancelled.store(true);
        const bool cancelled = app.task_manager && !app.update_task_id.empty() && app.task_manager->Cancel(app.update_task_id);
        ResolveJsBridgeCall(app, callId, true, JsonValue::MakeBool(cancelled));
    } else if (method == "cancel_task") {
        const std::string taskId = params.GetString("task_id");
        const bool cancelled = app.task_manager && app.task_manager->Cancel(taskId);
        ResolveJsBridgeCall(app, callId, true, JsonValue::MakeBool(cancelled));
    } else if (method == "open_file") {
        ResolveJsBridgeCall(app, callId, true, HandleOpenFile(app, params));
    } else if (method == "save_file") {
        ResolveJsBridgeCall(app, callId, true, HandleSaveFile(app, params));
    } else if (method == "save_transfer") {
        StartNativeTransferSave(app, callId, params);
    } else if (method == "download_file") {
        ResolveJsBridgeCall(app, callId, true, HandleDownloadFile(params));
    } else if (method == "install_update") {
        const std::string attemptId = params.GetString("attempt_id");
        const auto activeTasks = app.task_manager ? app.task_manager->ActiveTasks() : std::vector<NativeTaskSnapshot>{};
        const bool conflictingTask = std::any_of(activeTasks.begin(), activeTasks.end(), [](const NativeTaskSnapshot& task) {
            return task.kind != "update";
        });
        if (conflictingTask) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Finish or cancel active desktop tasks before installing the update."));
            return;
        }
        if (app.update_handoff_pending || attemptId.size() != 32 || !std::all_of(attemptId.begin(), attemptId.end(), [](unsigned char c) { return std::isxdigit(c) != 0; })) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Invalid or overlapping update handoff"));
            return;
        }
        fs::path updates = GetAppDataDir() / L"updates";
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
        std::wstring eventName = std::wstring(kUpdaterReadyEventPrefix) + Utf8ToWide(attemptId);
        HANDLE readyEvent = CreateEventW(nullptr, TRUE, FALSE, eventName.c_str());
        if (!readyEvent) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Could not prepare native update handoff"));
            return;
        }
        std::wstring cmd = L"\"" + stagedHelper.wstring() + L"\" --attempt-id " + Utf8ToWide(attemptId) + L" --ready-event \"" + eventName + L"\" --launcher-pid " + std::to_wstring(GetCurrentProcessId()) + L" --backend-pid " + std::to_wstring(app.backend_process ? GetProcessId(app.backend_process) : 0) + L" --install-dir \"" + GetExeDir().wstring() + L"\"";
        std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
        cmdBuf.push_back(L'\0');
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(stagedHelper.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE, CREATE_NEW_PROCESS_GROUP, nullptr, attemptDir.c_str(), &si, &pi)) {
            RecordDiagnosticEvent("update_handoff_start_failed");
            CloseHandle(readyEvent);
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Could not start the native updater"));
            return;
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        RecordDiagnosticEvent("update_handoff_started");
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
    } else if (method == "startup_mark") {
        if (params.GetInt("generation", -1) != static_cast<int64_t>(app.backend_generation)) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Stale backend generation"));
            return;
        }
        const std::string name = params.GetString("name");
        if (name == "frontend_runtime_initialized" || name == "first_paint" ||
            name == "frontend_shell_interactive" || name == "capabilities_success" ||
            name == "first_backend_operation_success") {
            RecordStartupEvent(name);
            if (name == "frontend_shell_interactive") app.shell_interactive = true;
            if (name == "capabilities_success") {
                app.capabilities_ready = true;
                KillTimer(app.hwnd, kBackendReadinessTimerId);
            }
            if (app.render_ready_event && app.shell_interactive && app.capabilities_ready) {
                RecordStartupEvent("updater_health_ready");
                SetEvent(app.render_ready_event);
            }
            ResolveJsBridgeCall(app, callId, true, JsonValue::MakeBool(true));
        } else {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Unknown startup milestone"));
        }
    } else if (method == "app_rendered") {
        if (params.GetInt("generation", -1) != static_cast<int64_t>(app.backend_generation)) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Stale backend generation"));
            return;
        }
        app.shell_interactive = true;
        RecordStartupEvent("frontend_shell_interactive");
        if (app.render_ready_event && app.capabilities_ready) {
            RecordStartupEvent("updater_health_ready");
            SetEvent(app.render_ready_event);
        }
        ResolveJsBridgeCall(app, callId, true, JsonValue::MakeBool(true));
    } else if (method == "backend_api_ready") {
        if (params.GetInt("generation", -1) != static_cast<int64_t>(app.backend_generation)) {
            ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Stale backend generation"));
            return;
        }
        app.capabilities_ready = true;
        KillTimer(app.hwnd, kBackendReadinessTimerId);
        app.backend_health_failures = 0;
        SetTimer(app.hwnd, kBackendHealthPollTimerId, 15'000, nullptr);
        RecordStartupEvent("authenticated_api_ready");
        if (app.render_ready_event && app.shell_interactive) {
            RecordStartupEvent("updater_health_ready");
            SetEvent(app.render_ready_event);
        }
        ResolveJsBridgeCall(app, callId, true, JsonValue::MakeBool(true));
    } else {
        ResolveJsBridgeCall(app, callId, false, JsonValue::MakeString("Unknown desktop API method"));
    }
}

void InitializeWebView2(AppState& app) {
    app.webview_user_data_dir = fs::path(Utf8ToWide(MakeTempUserDataDirPath()));
    app.browser_process_exited_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);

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
            RecordStartupEvent("webview_environment_ready");

            if (app.browser_process_exited_event) {
                if (SUCCEEDED(app.webview_env->QueryInterface(IID_PPV_ARGS(&app.webview_env5)))) {
                    HANDLE callbackEvent = nullptr;
                    if (DuplicateHandle(GetCurrentProcess(), app.browser_process_exited_event,
                        GetCurrentProcess(), &callbackEvent, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                        std::shared_ptr<BrowserExitEventHandle> eventRef;
                        try {
                            eventRef = std::make_shared<BrowserExitEventHandle>(callbackEvent);
                        } catch (...) {
                            CloseHandle(callbackEvent);
                        }
                        if (eventRef) {
                            auto* browserExitHandler = ComCallback<ICoreWebView2BrowserProcessExitedEventHandler,
                                ICoreWebView2Environment*, ICoreWebView2BrowserProcessExitedEventArgs*>::Create(
                                [eventRef](ICoreWebView2Environment*, ICoreWebView2BrowserProcessExitedEventArgs*) {
                                    if (eventRef->handle) SetEvent(eventRef->handle);
                                });
                            if (SUCCEEDED(app.webview_env5->add_BrowserProcessExited(browserExitHandler, &app.browser_process_exit_token))) {
                                app.browser_process_exit_registered = true;
                            }
                            browserExitHandler->Release();
                        }
                    }
                }
            }

            auto* ctrlHandler = ComCallback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler, HRESULT, ICoreWebView2Controller*>::Create(
                [&app](HRESULT ctrlHr, ICoreWebView2Controller* ctrl) {
                    if (FAILED(ctrlHr) || !ctrl || !app.hwnd) return;
                    app.webview_ctrl = ctrl;
                    app.webview_ctrl->AddRef();
                    ctrl->get_CoreWebView2(&app.webview);
                    RecordStartupEvent("webview_controller_ready");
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
  const maxMessageChars = Math.floor((100 * 1024 * 1024 * 4) / 3) + 16 * 1024;
  let nextId = 1;
  window.__fwNativeResolve = function(id, ok, payload) {
    const entry = pending.get(id);
    if (!entry) return;
    pending.delete(id);
    if (ok) entry.resolve(payload);
    else entry.reject(new Error(typeof payload === 'string' ? payload : 'Desktop bridge error'));
  };
  function invoke(method, params) {
    return new Promise(function(resolve, reject) {
      const id = nextId++;
      pending.set(id, { resolve: resolve, reject: reject });
      const message = JSON.stringify({ id: id, method: method, params: params });
      if (message.length > maxMessageChars) {
        pending.delete(id);
        reject(new Error('Desktop bridge message exceeds the size limit'));
        return;
      }
      window.chrome.webview.postMessage(message);
    });
  }
  window.pywebview = {
    api: {
      startup_trace_enabled: __FWMIGRATE_STARTUP_TRACE_ENABLED__,
      backend_generation: __FWMIGRATE_BACKEND_GENERATION__,
      open_file: function(accept) {
        return invoke('open_file', { accept: typeof accept === 'string' ? accept : '' });
      },
      save_file: function(filename, content_base64) {
        return invoke('save_file', {
          filename: typeof filename === 'string' ? filename : 'export.xlsx',
          content_base64: typeof content_base64 === 'string' ? content_base64 : ''
        });
      },
      save_transfer: function(token, filename) {
        return invoke('save_transfer', {
          token: typeof token === 'string' ? token : '',
          filename: typeof filename === 'string' ? filename : 'export.xlsx'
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
      update_check: function() { return invoke('update_check', {}); },
      update_download: function() { return invoke('update_download', {}); },
      update_cancel: function() { return invoke('update_cancel', {}); },
      cancel_task: function(task_id) {
        return invoke('cancel_task', { task_id: typeof task_id === 'string' ? task_id : '' });
      },
      notify_complete: function() {
        return invoke('notify_complete', {});
      },
      app_rendered: function() {
        return invoke('app_rendered', { generation: window.pywebview.api.backend_generation });
      },
      backend_api_ready: function() {
        return invoke('backend_api_ready', { generation: window.pywebview.api.backend_generation });
      },
      startup_mark: function(name) {
        return invoke('startup_mark', { name: typeof name === 'string' ? name : '', generation: window.pywebview.api.backend_generation });
      }
    }
  };
  window.__fwNativeEvent = function(name, payload) {
    window.dispatchEvent(new CustomEvent('fw-native-event', { detail: { name: name, payload: payload } }));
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
                                    size_t messageChars = 0;
                                    while (messageChars <= kMaxNativeBridgeMessageChars && rawMsg[messageChars] != L'\0') {
                                        ++messageChars;
                                    }
                                    if (messageChars > kMaxNativeBridgeMessageChars) {
                                        CoTaskMemFree(rawMsg);
                                        return;
                                    }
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
                            [&app](HRESULT scriptHr, LPCWSTR) {
                                if (FAILED(scriptHr)) {
                                    RecordStartupEvent("webview_bridge_failed");
                                    if (app.hwnd) PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
                                    return;
                                }
                                app.webview_ready = true;
                                RecordStartupEvent("webview_bridge_ready");
                                TryNavigateWhenReady(app);
                            });
                        std::wstring bridgeScript(kBridgeScript);
                        const std::wstring traceFlagToken = L"__FWMIGRATE_STARTUP_TRACE_ENABLED__";
                        const std::wstring traceEnabled = g_startup_trace_file.empty() ? L"false" : L"true";
                        const std::wstring generationToken = L"__FWMIGRATE_BACKEND_GENERATION__";
                        const size_t traceFlagPosition = bridgeScript.find(traceFlagToken);
                        if (traceFlagPosition == std::wstring::npos) {
                            scriptDoneHandler->Release();
                            PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
                            return;
                        }
                        bridgeScript.replace(traceFlagPosition, traceFlagToken.size(), traceEnabled);
                        const size_t generationPosition = bridgeScript.find(generationToken);
                        if (generationPosition == std::wstring::npos) {
                            scriptDoneHandler->Release();
                            PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
                            return;
                        }
                        bridgeScript.replace(generationPosition, generationToken.size(), std::to_wstring(app.backend_generation));
                        app.webview->AddScriptToExecuteOnDocumentCreated(bridgeScript.c_str(), scriptDoneHandler);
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

void UpdateTaskbarProgress(AppState& app) {
    if (!app.taskbar_list || !app.hwnd) return;
    KillTimer(app.hwnd, kTaskbarResetTimer);
    const auto active = app.task_manager ? app.task_manager->ActiveTasks() : std::vector<NativeTaskSnapshot>{};
    if (active.empty()) {
        app.taskbar_list->SetProgressState(app.hwnd, TBPF_NOPROGRESS);
        return;
    }
    bool determinate = true;
    ULONGLONG completed = 0;
    ULONGLONG total = 0;
    for (const auto& task : active) {
        if (!task.total) { determinate = false; break; }
        completed += task.completed;
        total += task.total;
    }
    if (!determinate || !total) {
        app.taskbar_list->SetProgressState(app.hwnd, TBPF_INDETERMINATE);
        return;
    }
    app.taskbar_list->SetProgressState(app.hwnd, TBPF_NORMAL);
    app.taskbar_list->SetProgressValue(app.hwnd, (std::min)(completed, total), total);
}

void NotifyNativeTask(AppState& app, const NativeTaskEvent& event) {
    if (!app.tray_icon_added || !app.hwnd) return;
    const bool finished = event.task.state == "completed" || event.task.state == "failed";
    const bool updateReady = event.task.kind == "update" && event.task.phase == "ready";
    const bool taskNotice = event.task.kind == "export" && finished;
    const bool updateFailure = event.task.kind == "update" && event.task.state == "failed";
    if (!taskNotice && !updateReady && !updateFailure) return;
    const bool failed = event.task.state == "failed";
    NOTIFYICONDATAW notification{};
    notification.cbSize = sizeof(notification);
    notification.hWnd = app.hwnd;
    notification.uID = kTrayIconId;
    notification.uFlags = NIF_INFO;
    notification.dwInfoFlags = failed ? NIIF_WARNING : NIIF_INFO;
    const wchar_t* title = event.task.kind == "update" ? L"Firewall Migration Tool update" : L"Firewall Migration Tool export";
    const wchar_t* body = failed
        ? L"The task could not finish. Check the app for details."
        : (updateReady ? L"A verified update is ready to install." : L"Your file is ready.");
    wcsncpy_s(notification.szInfoTitle, title, _TRUNCATE);
    wcsncpy_s(notification.szInfo, body, _TRUNCATE);
    Shell_NotifyIconW(NIM_MODIFY, &notification);
}

bool ShowAndFocusMainWindow(AppState& app) {
    if (!app.hwnd || app.shutdown_started || !IsWindow(app.hwnd)) return false;
    if (app.webview_ctrl) {
        app.webview_ctrl->put_IsVisible(TRUE);
    }
    ShowWindow(app.hwnd, app.window_state.maximized ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL);
    if (IsIconic(app.hwnd)) {
        ShowWindow(app.hwnd, SW_RESTORE);
    }
    ResizeWebViewToClient(app);
    SetForegroundWindow(app.hwnd);
    return IsWindowVisible(app.hwnd) != FALSE;
}

bool IsCurrentLauncherWindow(HWND hwnd) {
    if (!hwnd || !IsWindow(hwnd)) return false;
    DWORD processId = 0;
    GetWindowThreadProcessId(hwnd, &processId);
    if (!processId || processId == GetCurrentProcessId()) return false;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
    if (!process) return false;
    std::wstring imagePath(32768, L'\0');
    DWORD length = static_cast<DWORD>(imagePath.size());
    const bool queried = QueryFullProcessImageNameW(process, 0, imagePath.data(), &length) != FALSE;
    CloseHandle(process);
    if (!queried || length == 0) return false;
    imagePath.resize(length);
    std::wstring currentPath(32768, L'\0');
    const DWORD currentLength = GetModuleFileNameW(nullptr, currentPath.data(), static_cast<DWORD>(currentPath.size()));
    if (!currentLength || currentLength >= currentPath.size()) return false;
    currentPath.resize(currentLength);
    return _wcsicmp(imagePath.c_str(), currentPath.c_str()) == 0;
}

bool TryActivatePrimaryWindow() {
    HWND existing = FindWindowW(kWindowClassName, nullptr);
    if (!IsCurrentLauncherWindow(existing)) return false;
    DWORD_PTR acknowledgement = 0;
    const LRESULT sent = SendMessageTimeoutW(existing, WM_APP_SHOW_WINDOW, 0, 0,
        SMTO_ABORTIFHUNG | SMTO_BLOCK, 100, &acknowledgement);
    return sent != 0 && acknowledgement == 1;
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

void CompleteWebViewProfileCleanup(AppState& app, DWORD browserExitResult) {
    if (browserExitResult == WAIT_TIMEOUT) RecordStartupEvent("webview_profile_cleanup_timed_out");
    else if (browserExitResult != WAIT_OBJECT_0) RecordStartupEvent("webview_browser_exit_wait_failed");

    if (app.webview_env5 && app.browser_process_exit_registered) {
        const HRESULT hr = app.webview_env5->remove_BrowserProcessExited(app.browser_process_exit_token);
        RecordStartupEvent(SUCCEEDED(hr) ? "webview_exit_handler_removed" : "webview_exit_handler_remove_failed");
        app.browser_process_exit_registered = false;
    }
    app.webview_env5.Reset();
    if (app.webview_env) {
        app.webview_env->Release();
        app.webview_env = nullptr;
    }

    if (!app.webview_user_data_dir.empty()) {
        std::error_code ec;
        fs::remove_all(app.webview_user_data_dir, ec);
        const bool remains = fs::exists(app.webview_user_data_dir, ec);
        if (!ec && !remains) RecordStartupEvent("webview_profile_cleanup_complete");
        else RecordStartupEvent("webview_profile_cleanup_failed");
    }
    app.webview_cleanup_completed = true;
}

LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    AppState* app = g_app;
    switch (msg) {
        case WM_PAINT: {
            const LRESULT result = DefWindowProcW(hwnd, msg, wparam, lparam);
            if (app && !g_native_first_paint_recorded && IsWindowVisible(hwnd)) {
                g_native_first_paint_recorded = true;
                RecordStartupEvent("native_first_paint");
            }
            return result;
        }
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
            auto* payload = reinterpret_cast<BackendReadyPayload*>(lparam);
            if (payload) {
                if (app && payload->generation == app->backend_generation && !app->shutdown_started) {
                    app->backend_url = std::move(payload->url);
                    app->backend_port = payload->port;
                    app->backend_ready = true;
                    RecordStartupEvent("backend_http_bound");
                    if (app->backend_recovery_pending) {
                        app->backend_recovery_pending = false;
                        SetWindowTextW(hwnd, kWindowTitle);
                        if (app->backend_recovery_notice) {
                            app->backend_recovery_notice = false;
                            MessageBoxW(
                                hwnd,
                                L"The local backend restarted. Any unfinished operation was interrupted and was not replayed. Review the workspace before continuing.",
                                kWindowTitle,
                                MB_OK | MB_ICONWARNING);
                        }
                    }
                    if (app->backend_generation == 1) TryNavigateWhenReady(*app);
                    else RefreshBridgeBackendGeneration(*app);
                }
                delete payload;
            }
            return 0;
        }
        case WM_APP_BACKEND_FAILED:
            if (app && static_cast<uint64_t>(wparam) == app->backend_generation && !app->backend_ready) {
                RecordStartupEvent("backend_ready_pipe_closed");
                ScheduleBackendRecovery(*app, app->backend_generation);
            }
            return 0;
        case WM_APP_BACKEND_EXITED:
            if (app && static_cast<uint64_t>(wparam) == app->backend_generation && !app->force_quit && app->backend_process &&
                WaitForSingleObject(app->backend_process, 0) == WAIT_OBJECT_0) {
                RecordStartupEvent("backend_process_exited");
                ScheduleBackendRecovery(*app, app->backend_generation);
            }
            return 0;
        case WM_TIMER:
            if (wparam == kTaskbarResetTimer && app && app->taskbar_list) {
                KillTimer(hwnd, kTaskbarResetTimer);
                app->taskbar_list->SetProgressState(hwnd, TBPF_NOPROGRESS);
                return 0;
            }
            if (app && wparam == kBackendRecoveryTimerId) {
                AttemptBackendRecovery(*app);
                return 0;
            }
            if (app && wparam == kBackendHealthPollTimerId && app->backend_ready && app->capabilities_ready) {
                StartBackendHealthProbe(*app);
                return 0;
            }
            if (app && wparam == kBackendReadinessTimerId && !app->capabilities_ready) {
                KillTimer(hwnd, kBackendReadinessTimerId);
                RecordStartupEvent("authenticated_api_readiness_timed_out");
                ScheduleBackendRecovery(*app, app->backend_generation);
                return 0;
            }
            break;
        case WM_APP_BACKEND_HEALTH_RESULT: {
            auto* payload = reinterpret_cast<BackendHealthPayload*>(lparam);
            if (!payload) return 0;
            if (app) app->backend_health_result_pending.store(false);
            if (app && payload->generation == app->backend_generation && !app->shutdown_started) {
                if (app->backend_health_probe_thread.joinable() && !app->backend_health_probe_running.load()) {
                    app->backend_health_probe_thread.join();
                }
                if (payload->healthy) {
                    app->backend_health_failures = 0;
                    RecordStartupEvent("backend_health_probe_success");
                } else {
                    ++app->backend_health_failures;
                    RecordStartupEvent("backend_health_probe_failed");
                    if (app->backend_health_failures >= 3) {
                        ScheduleBackendRecovery(*app, app->backend_generation);
                    }
                }
            }
            delete payload;
            return 0;
        }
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
        case WM_APP_NATIVE_TASK: {
            auto* event = reinterpret_cast<NativeTaskEvent*>(lparam);
            if (event && app) {
                if (app->taskbar_list && app->hwnd && event->task.state == "failed") {
                    KillTimer(app->hwnd, kTaskbarResetTimer);
                    app->taskbar_list->SetProgressState(app->hwnd, TBPF_ERROR);
                    SetTimer(app->hwnd, kTaskbarResetTimer, 2500, nullptr);
                } else {
                    UpdateTaskbarProgress(*app);
                }
                NotifyNativeTask(*app, *event);
            }
            if (event && app && app->webview) {
                JsonValue task = JsonValue::MakeObject();
                task.obj_val["task_id"] = JsonValue::MakeString(event->task.id);
                task.obj_val["kind"] = JsonValue::MakeString(event->task.kind);
                task.obj_val["state"] = JsonValue::MakeString(event->task.state);
                task.obj_val["phase"] = JsonValue::MakeString(event->task.phase);
                task.obj_val["completed"] = JsonValue::MakeInt(static_cast<int64_t>(event->task.completed));
                task.obj_val["total"] = JsonValue::MakeInt(static_cast<int64_t>(event->task.total));
                task.obj_val["message"] = JsonValue::MakeString(event->task.message);
                task.obj_val["cancellable"] = JsonValue::MakeBool(event->task.cancellable);
                const std::string serialized = JsonSerialize(task);
                const std::string script = "window.__fwNativeEvent && window.__fwNativeEvent('native_task',JSON.parse(" + JsonEscape(serialized) + "));";
                app->webview->ExecuteScript(Utf8ToWide(script).c_str(), nullptr);
                if (event->task.kind == "update" && !event->task.phase.empty()) {
                    JsonValue progress = JsonValue::MakeObject();
                    progress.obj_val["state"] = JsonValue::MakeString(event->task.phase);
                    progress.obj_val["received"] = JsonValue::MakeInt(static_cast<int64_t>(event->task.completed));
                    progress.obj_val["total"] = JsonValue::MakeInt(static_cast<int64_t>(event->task.total));
                    progress.obj_val["message"] = JsonValue::MakeString(event->task.message);
                    const std::string updateScript = "window.__fwNativeEvent && window.__fwNativeEvent('update_progress',JSON.parse(" + JsonEscape(JsonSerialize(progress)) + "));";
                    app->webview->ExecuteScript(Utf8ToWide(updateScript).c_str(), nullptr);
                }
                if (event->has_result && event->call_id > 0) {
                    ResolveJsBridgeCall(*app, event->call_id, event->ok, event->result);
                }
                if (event->task.kind == "update" &&
                    (event->task.state == "completed" || event->task.state == "failed" || event->task.state == "cancelled")) {
                    app->update_busy.store(false);
                    app->update_task_id.clear();
                }
            }
            delete event;
            return 0;
        }
        case WM_APP_UPDATE_ACK: {
            auto* result = reinterpret_cast<std::pair<int64_t, bool>*>(lparam);
            if (result && app) {
                app->update_handoff_pending = false;
                if (result->second) {
                    RecordDiagnosticEvent("update_handoff_acknowledged");
                    JsonValue payload = JsonValue::MakeObject();
                    payload.obj_val["ok"] = JsonValue::MakeBool(true);
                    payload.obj_val["message"] = JsonValue::MakeString("Closing Firewall Migration Tool…");
                    ResolveJsBridgeCall(*app, result->first, true, payload);
                    app->force_quit = true;
                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                } else {
                    RecordDiagnosticEvent("update_handoff_failed");
                    ResolveJsBridgeCall(*app, result->first, false, JsonValue::MakeString("Native updater did not acknowledge startup. The app is still running."));
                }
            }
            delete result;
            return 0;
        }
        case WM_APP_SHOW_WINDOW:
            if (app && ShowAndFocusMainWindow(*app)) {
                RecordDiagnosticEvent("activation_acknowledged");
                return 1;
            }
            RecordDiagnosticEvent("activation_rejected");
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
                app->shutdown_started = true;
                app->backend_recovery_pending = false;
                KillTimer(hwnd, kBackendRecoveryTimerId);
                KillTimer(hwnd, kBackendReadinessTimerId);
                KillTimer(hwnd, kBackendHealthPollTimerId);
                app->update_cancelled.store(true);
                if (app->task_manager) app->task_manager->Shutdown(true);
                MSG taskMessage{};
                while (PeekMessageW(&taskMessage, hwnd, WM_APP_NATIVE_TASK, WM_APP_NATIVE_TASK, PM_REMOVE)) {
                    delete reinterpret_cast<NativeTaskEvent*>(taskMessage.lParam);
                }
                if (app->job_object) {
                    CloseHandle(app->job_object);
                    app->job_object = nullptr;
                }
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
                if (app->browser_process_exit_registered && app->browser_process_exited_event) {
                    const HANDLE browserExited = app->browser_process_exited_event;
                    const DWORD mainThreadId = GetCurrentThreadId();
                    try {
                        app->browser_profile_cleanup_thread = std::thread(
                            [app, browserExited, mainThreadId]() {
                                // Keep the environment and its event registration alive
                                // while the UI thread pumps the STA for BrowserProcessExited.
                                const DWORD result = WaitForSingleObject(browserExited, kWebViewShutdownWaitMs);
                                app->browser_profile_exit_wait_result.store(result);
                                if (!PostThreadMessageW(mainThreadId, WM_APP_WEBVIEW_PROFILE_EXIT, result, 0)) {
                                    PostThreadMessageW(mainThreadId, WM_QUIT, 0, 0);
                                }
                            });
                    } catch (...) {
                        RecordStartupEvent("webview_profile_cleanup_worker_failed");
                        PostQuitMessage(0);
                    }
                } else {
                    app->browser_profile_exit_wait_result.store(WAIT_FAILED);
                    PostQuitMessage(0);
                }
                return 0;
            }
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
    InitializeStartupTrace();
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    SetCurrentProcessExplicitAppUserModelID(kAppUserModelId);

    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool browserMode = argv ? HasBrowserFlag(argc, argv) : false;
    std::wstring renderEventName;
    if (argv) {
        for (int i = 1; i + 1 < argc; ++i) {
            if (_wcsicmp(argv[i], L"--render-ready-event") == 0) renderEventName = argv[i + 1];
        }
    }
    if (argv) LocalFree(argv);

    HANDLE updateMutex = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, kUpdateMutexName);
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

    const bool recoveredUpdate = renderEventName.empty() && LaunchPendingUpdateRecovery();
    RecordStartupEvent("update_recovery_checked");
    if (recoveredUpdate) {
        CoUninitialize();
        return 0;
    }

    AppState app;
    g_app = &app;
    if (!renderEventName.empty()) app.render_ready_event = OpenEventW(EVENT_MODIFY_STATE, FALSE, renderEventName.c_str());

    if (browserMode) {
        if (!SpawnBackendProcess(app, true)) {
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

    HANDLE singleInstanceMutex = nullptr;
    bool primaryInstance = false;
    for (int attempt = 0; attempt < 50; ++attempt) {
        singleInstanceMutex = CreateMutexW(nullptr, TRUE, FWMIGRATE_SINGLE_INSTANCE_MUTEX);
        if (!singleInstanceMutex) {
            RecordDiagnosticEvent("single_instance_mutex_failed");
            MessageBoxW(nullptr, L"Firewall Migration Tool could not establish its single-instance lock.",
                kWindowTitle, MB_OK | MB_ICONERROR);
            CoUninitialize();
            return 1;
        }
        if (GetLastError() != ERROR_ALREADY_EXISTS) {
            primaryInstance = true;
            break;
        }
        CloseHandle(singleInstanceMutex);
        singleInstanceMutex = nullptr;
        if (TryActivatePrimaryWindow()) {
            RecordDiagnosticEvent("activation_acknowledged");
            CoUninitialize();
            return 0;
        }
        Sleep(100);
    }
    if (!primaryInstance) {
        RecordDiagnosticEvent("activation_timeout");
        MessageBoxW(nullptr,
            L"Firewall Migration Tool is still starting or closing. Wait a moment, then try again.",
            kWindowTitle, MB_OK | MB_ICONINFORMATION);
        CoUninitialize();
        return 0;
    }
    RecordDiagnosticEvent("single_instance_primary_acquired");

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

    app.task_manager = std::make_unique<NativeTaskManager>([&app](NativeTaskEvent event) {
        if (!app.hwnd) return;
        auto* payload = new NativeTaskEvent(std::move(event));
        if (!PostMessageW(app.hwnd, WM_APP_NATIVE_TASK, 0, reinterpret_cast<LPARAM>(payload))) delete payload;
    });
    if (SUCCEEDED(CoCreateInstance(CLSID_TaskbarList, nullptr, CLSCTX_INPROC_SERVER,
        IID_PPV_ARGS(app.taskbar_list.GetAddressOf()))) && FAILED(app.taskbar_list->HrInit())) {
        app.taskbar_list.Reset();
    }

    ApplyDwmDarkMode(app.hwnd);
    AddTrayIcon(app);
    ShowWindow(app.hwnd, app.window_state.maximized ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL);
    UpdateWindow(app.hwnd);
    RecordStartupEvent("native_window_shown");

    if (!SpawnBackendProcess(app, false)) {
        RecordStartupEvent("backend_spawn_failed");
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
    RecordStartupEvent("backend_spawned");

    InitializeWebView2(app);

    MSG msg{};
    BOOL messageResult = 0;
    while ((messageResult = GetMessageW(&msg, nullptr, 0, 0)) > 0) {
        if (!msg.hwnd && msg.message == WM_APP_WEBVIEW_PROFILE_EXIT) {
            CompleteWebViewProfileCleanup(app, static_cast<DWORD>(msg.wParam));
            PostQuitMessage(0);
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    ShutdownBackend(app);
    if (app.browser_profile_cleanup_thread.joinable()) {
        app.browser_profile_cleanup_thread.join();
    }
    if (!app.webview_cleanup_completed)
        CompleteWebViewProfileCleanup(app, app.browser_profile_exit_wait_result.load());
    if (app.browser_process_exited_event) {
        CloseHandle(app.browser_process_exited_event);
        app.browser_process_exited_event = nullptr;
    }
    if (app.bg_brush) DeleteObject(app.bg_brush);
    if (app.render_ready_event) CloseHandle(app.render_ready_event);
    if (singleInstanceMutex) CloseHandle(singleInstanceMutex);
    CoUninitialize();
    return 0;
}
