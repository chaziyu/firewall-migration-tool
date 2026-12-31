#pragma once

#include <optional>
#include <string_view>

#include "token.h"

namespace fwmigrate::fortigate::parsing {

// The source must outlive the tokenizer. Only one command of lookahead is kept.
class Tokenizer {
public:
    explicit Tokenizer(std::string_view text);
    const LogicalCommand* Peek();
    LogicalCommand Take();

private:
    std::optional<LogicalCommand> NextCommand();
    std::string_view text_;
    size_t pos_ = 0;
    Py_ssize_t line_ = 1;
    size_t line_start_ = 0;
    std::optional<LogicalCommand> current_;
    bool finished_ = false;
};

}  // namespace fwmigrate::fortigate::parsing
