#pragma once

#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <cstdint>
#include <stdexcept>
#include <string>

namespace fwmigrate::fortigate::parsing {

enum class TokType : uint8_t {
    CONFIG = 0,
    EDIT,
    SET,
    UNSET,
    APPEND,
    NEXT,
    END,
    STRING,
    COMMENT,
    UNKNOWN,
};

inline const char* TokTypeName(TokType t) noexcept {
    switch (t) {
        case TokType::CONFIG: return "config";
        case TokType::EDIT: return "edit";
        case TokType::SET: return "set";
        case TokType::UNSET: return "unset";
        case TokType::APPEND: return "append";
        case TokType::NEXT: return "next";
        case TokType::END: return "end";
        case TokType::STRING: return "string";
        case TokType::COMMENT: return "comment";
        case TokType::UNKNOWN: return "unknown";
    }
    return "unknown";
}

struct NativeToken {
    TokType type;
    std::string value;
    Py_ssize_t line_number;
};

struct ParseException : public std::runtime_error {
    bool is_tokenizer_error;
    explicit ParseException(const std::string& msg, bool tok_err = false)
        : std::runtime_error(msg), is_tokenizer_error(tok_err) {}
};

}  // namespace fwmigrate::fortigate::parsing
