#pragma once

#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <unordered_map>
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

struct CompactPathToken {
    uint32_t id = 0;
    bool is_edit = false;
    uint8_t special = 0;  // 0=node, 1=global, 2=vdom
    bool operator<(const CompactPathToken& other) const noexcept {
        if (special != other.special) return special < other.special;
        if (is_edit != other.is_edit) return is_edit < other.is_edit;
        return id < other.id;
    }
};

struct CompactChainNode {
    uint32_t parent_id = 0;
    CompactPathToken token;
};

struct CompactSectionRecord {
    uint32_t config_id = 0;
    uint32_t path_id = 0;
    uint32_t parent_chain_id = 0;
    uint32_t cli_path_id = 0;
    uint32_t vdom_edit_id = UINT32_MAX;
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
    std::vector<CompactSectionRecord> section_index;
    std::vector<std::string> section_paths;
    std::unordered_map<std::string, uint32_t> section_path_ids;
    std::vector<CompactChainNode> section_parent_chains;
    std::map<std::pair<uint32_t, CompactPathToken>, uint32_t> section_parent_chain_ids;
    std::vector<CompactChainNode> section_cli_paths;
    std::map<std::pair<uint32_t, CompactPathToken>, uint32_t> section_cli_path_ids;
    bool released = false;
    size_t readers = 0;

    static uint32_t CheckedU32(size_t value);
    CompactSlice StoreSource(SourceSpan span);
    CompactSlice StoreOwned(std::string value);
    CompactSlice Store(Argument arg);
    std::string_view View(const CompactSlice& s) const noexcept;
    void BuildSectionIndex();
    void Release() noexcept;
    size_t MemoryUsageBytes() const noexcept;
};

}  // namespace fwmigrate::fortigate::parsing
