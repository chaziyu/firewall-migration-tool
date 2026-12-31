#pragma once

#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "token.h"

namespace fwmigrate::fortigate::parsing {

struct CompactSlice {
    uint32_t offset = 0;
    uint32_t length = 0;
    bool is_owned = false;
};

struct CompactCommand {
    CompactSlice op;
    CompactSlice key;
    uint32_t val_start = 0;
    uint32_t val_count = 0;
    Py_ssize_t line_number = 0;
    bool is_unknown = false;
};

struct CompactComment {
    CompactSlice value;
    Py_ssize_t line_number = 0;
};

struct CompactEdit {
    CompactSlice name;
    Py_ssize_t start_line = 0;
    Py_ssize_t end_line = 0;
    std::vector<uint32_t> commands;
    std::vector<uint32_t> children;
    std::vector<uint32_t> comments;
};

struct CompactConfig {
    CompactSlice name;
    Py_ssize_t start_line = 0;
    Py_ssize_t end_line = 0;
    std::vector<uint32_t> commands;
    std::vector<uint32_t> edits;
    std::vector<uint32_t> children;
    std::vector<uint32_t> comments;
};

struct CompactAST {
    std::string source;
    std::vector<std::string> owned_strings;
    std::vector<CompactSlice> value_slices;
    std::vector<CompactCommand> commands;
    std::vector<CompactComment> comments;
    std::vector<CompactEdit> edits;
    std::vector<CompactConfig> configs;
    std::vector<uint32_t> top_configs;
    std::vector<uint32_t> top_comments;
    std::vector<uint32_t> top_unknown_commands;
    bool released = false;
    size_t readers = 0;

    static uint32_t CheckedU32(size_t value);
    CompactSlice StoreSource(SourceSpan span);
    CompactSlice StoreOwned(std::string value);
    CompactSlice Store(Argument arg);
    std::string_view View(const CompactSlice& s) const noexcept;
    void Release() noexcept;
    size_t MemoryUsageBytes() const noexcept;
};

}  // namespace fwmigrate::fortigate::parsing
