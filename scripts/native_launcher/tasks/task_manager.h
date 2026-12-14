#pragma once

#include "../utilities/json.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fwmigrate::launcher {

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

    explicit NativeTaskManager(EventSink sink, size_t worker_count = 2, size_t max_queued = 8);
    ~NativeTaskManager();
    NativeTaskManager(const NativeTaskManager&) = delete;
    NativeTaskManager& operator=(const NativeTaskManager&) = delete;

    bool Submit(const std::string& kind, const std::string& conflict_key, int64_t call_id,
                bool cancellable, Work work, std::string& task_id);
    bool Cancel(const std::string& id);
    void ReportConflict(const std::string& conflict_key, uint64_t completed, uint64_t total,
                        const std::string& message, const std::string& phase = {});
    std::vector<NativeTaskSnapshot> ActiveTasks() const;
    void Shutdown(bool cancel_cancellable);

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

    static bool IsTerminal(const std::string& state);
    void Emit(NativeTaskEvent event);
    void UpdateProgress(const std::shared_ptr<Task>& task, uint64_t completed, uint64_t total,
                        const std::string& message);
    void WorkerLoop();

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

}  // namespace fwmigrate::launcher
