#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "task_manager.h"

#include <windows.h>

#include <algorithm>
#include <utility>

namespace fwmigrate::launcher {

NativeTaskManager::NativeTaskManager(EventSink sink, size_t worker_count, size_t max_queued)
    : sink_(std::move(sink)), max_queued_(max_queued) {
    worker_count = (std::max)(static_cast<size_t>(1), worker_count);
    workers_.reserve(worker_count);
    for (size_t i = 0; i < worker_count; ++i) {
        workers_.emplace_back([this]() { WorkerLoop(); });
    }
}

NativeTaskManager::~NativeTaskManager() {
    Shutdown(true);
}

bool NativeTaskManager::Submit(const std::string& kind, const std::string& conflict_key, int64_t call_id,
                               bool cancellable, Work work, std::string& task_id) {
    NativeTaskEvent queued;
    {
        std::lock_guard<std::mutex> guard(mutex_);
        if (stopping_ || queue_.size() >= max_queued_ ||
            (!conflict_key.empty() && conflicts_.find(conflict_key) != conflicts_.end())) {
            return false;
        }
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

bool NativeTaskManager::Cancel(const std::string& id) {
    std::lock_guard<std::mutex> guard(mutex_);
    for (const auto& [_, task] : tasks_) {
        if (task->snapshot.id == id && task->snapshot.cancellable && !task->irreversible.load() &&
            !IsTerminal(task->snapshot.state)) {
            task->cancelled->store(true);
            return true;
        }
    }
    return false;
}

void NativeTaskManager::ReportConflict(const std::string& conflict_key, uint64_t completed, uint64_t total,
                                       const std::string& message, const std::string& phase) {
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

std::vector<NativeTaskSnapshot> NativeTaskManager::ActiveTasks() const {
    std::vector<NativeTaskSnapshot> active;
    std::lock_guard<std::mutex> guard(mutex_);
    for (const auto& [_, task] : tasks_) {
        if (!IsTerminal(task->snapshot.state)) active.push_back(task->snapshot);
    }
    return active;
}

void NativeTaskManager::Shutdown(bool cancel_cancellable) {
    {
        std::lock_guard<std::mutex> guard(mutex_);
        if (stopping_) return;
        stopping_ = true;
        if (cancel_cancellable) {
            for (auto& [_, task] : tasks_) {
                if (task->snapshot.cancellable && !IsTerminal(task->snapshot.state)) {
                    task->cancelled->store(true);
                }
            }
        }
    }
    ready_.notify_all();
    for (auto& worker : workers_) {
        if (worker.joinable()) worker.join();
    }
    workers_.clear();
}

bool NativeTaskManager::IsTerminal(const std::string& state) {
    return state == "completed" || state == "failed" || state == "cancelled";
}

void NativeTaskManager::Emit(NativeTaskEvent event) {
    if (sink_) sink_(std::move(event));
}

void NativeTaskManager::UpdateProgress(const std::shared_ptr<Task>& task, uint64_t completed, uint64_t total,
                                       const std::string& message) {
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

void NativeTaskManager::WorkerLoop() {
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
            if (cancelled && result.payload.type == JsonValue::Type::Null) {
                result.payload = JsonValue::MakeString("Task cancelled");
            }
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

}  // namespace fwmigrate::launcher
