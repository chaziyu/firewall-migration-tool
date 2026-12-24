#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "trace.h"

#include "../utilities/paths.h"

#include <condition_variable>
#include <deque>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <thread>
#include <vector>

namespace fwmigrate::launcher {

namespace fs = std::filesystem;

namespace {

std::mutex g_startup_trace_mutex;
LARGE_INTEGER g_startup_trace_frequency{};
LARGE_INTEGER g_startup_trace_started{};
fs::path g_startup_trace_file;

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

}  // namespace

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

bool IsStartupTraceEnabled() {
    return !g_startup_trace_file.empty();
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

}  // namespace fwmigrate::launcher
