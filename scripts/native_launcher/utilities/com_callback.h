#pragma once

#include <windows.h>

#include <utility>

namespace fwmigrate::launcher {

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

}  // namespace fwmigrate::launcher
