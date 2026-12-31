#pragma once

#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <cstdint>
#include <cstddef>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace fwmigrate::fortigate::parsing {

enum class TokType : uint8_t {
    CONFIG = 0,
    EDIT,
    SET,
    UNSET,
    APPEND,
    NEXT,
    END,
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
        case TokType::COMMENT: return "comment";
        case TokType::UNKNOWN: return "unknown";
    }
    return "unknown";
}

struct SourceSpan {
    size_t offset = 0;
    size_t length = 0;
};

using Argument = std::variant<SourceSpan, std::string>;

inline std::string_view ArgumentView(const Argument& arg, std::string_view source) {
    if (const auto* span = std::get_if<SourceSpan>(&arg)) {
        if (span->offset > source.size() || span->length > source.size() - span->offset)
            throw std::out_of_range("Invalid source span");
        return source.substr(span->offset, span->length);
    }
    return std::get<std::string>(arg);
}

struct LogicalCommand {
    std::string keyword;
    std::optional<SourceSpan> keyword_source;
    std::vector<Argument> args;
    Py_ssize_t start_line = 0;
    Py_ssize_t end_line = 0;
    bool comment = false;
    bool unknown = false;
};

// Classification belongs to the parsers. The scanner preserves source spelling.
inline TokType CommandType(const LogicalCommand& cmd) noexcept {
    if (cmd.comment) return TokType::COMMENT;
    if (cmd.unknown) return TokType::UNKNOWN;
    auto equals = [&cmd](std::string_view lower) {
        if (cmd.keyword.size() != lower.size()) return false;
        for (size_t i = 0; i < lower.size(); ++i) {
            char c = cmd.keyword[i];
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
            if (c != lower[i]) return false;
        }
        return true;
    };
    if (equals("config")) return TokType::CONFIG;
    if (equals("edit")) return TokType::EDIT;
    if (equals("set")) return TokType::SET;
    if (equals("unset")) return TokType::UNSET;
    if (equals("append")) return TokType::APPEND;
    if (equals("next")) return TokType::NEXT;
    if (equals("end")) return TokType::END;
    return TokType::UNKNOWN;
}

struct ParseException : public std::runtime_error {
    bool is_tokenizer_error;
    explicit ParseException(const std::string& msg, bool tok_err = false)
        : std::runtime_error(msg), is_tokenizer_error(tok_err) {}
};

}  // namespace fwmigrate::fortigate::parsing
