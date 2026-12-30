#pragma once

#define PY_SSIZE_T_CLEAN
#include <Python.h>

namespace fwmigrate::fortigate::common {

// RAII wrapper for owned PyObject* references so C++ exceptions never leak Python objects.
class PyRef {
public:
    PyRef() noexcept = default;
    explicit PyRef(PyObject* p) noexcept : ptr_(p) {}
    ~PyRef() { Py_XDECREF(ptr_); }

    PyRef(const PyRef&) = delete;
    PyRef& operator=(const PyRef&) = delete;

    PyRef(PyRef&& other) noexcept : ptr_(other.ptr_) { other.ptr_ = nullptr; }
    PyRef& operator=(PyRef&& other) noexcept {
        if (this != &other) {
            Py_XDECREF(ptr_);
            ptr_ = other.ptr_;
            other.ptr_ = nullptr;
        }
        return *this;
    }

    PyObject* get() const noexcept { return ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

    PyObject* release() noexcept {
        PyObject* p = ptr_;
        ptr_ = nullptr;
        return p;
    }

private:
    PyObject* ptr_{nullptr};
};

}  // namespace fwmigrate::fortigate::common
