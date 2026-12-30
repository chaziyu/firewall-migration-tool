#include "compact_ast.h"

#include <string>
#include <string_view>
#include <vector>

namespace fwmigrate::fortigate::parsing {

void CompactParser::Parse() {
    while (const NativeToken* tok = Peek()) {
        if (tok->type == TokType::COMMENT) {
            const NativeToken& c = Consume(TokType::COMMENT);
            ast_.top_comments.push_back(AddComment(c));
            continue;
        }
        if (tok->type == TokType::CONFIG) {
            ast_.top_configs.push_back(ParseConfig());
            continue;
        }
        if (tok->type == TokType::UNKNOWN) {
            ast_.top_unknown_commands.push_back(ParseUnknownCommand());
            continue;
        }
        throw ParseException(
            "Unexpected token '" + std::string(TokTypeName(tok->type)) +
            "' at line " + std::to_string(tok->line_number) + ": '" + tok->value + "'");
    }
}

const NativeToken* CompactParser::Peek() const noexcept {
    return idx_ < tokens_.size() ? &tokens_[idx_] : nullptr;
}

const NativeToken& CompactParser::Consume(TokType expected) {
    if (idx_ >= tokens_.size()) {
        throw ParseException(
            std::string("Expected '") + TokTypeName(expected) + "', but reached end of input");
    }
    const NativeToken& tok = tokens_[idx_++];
    if (tok.type != expected) {
        throw ParseException(
            std::string("Expected '") + TokTypeName(expected) + "' at line " +
            std::to_string(tok.line_number) + ", got '" + TokTypeName(tok.type) +
            "' ('" + tok.value + "')");
    }
    return tok;
}

void CompactParser::ReadLineValues(Py_ssize_t line_number, std::vector<std::string_view>& out) {
    out.clear();
    while (idx_ < tokens_.size()) {
        const NativeToken& tok = tokens_[idx_];
        if (tok.type != TokType::STRING || tok.line_number != line_number) break;
        out.emplace_back(tok.value);
        ++idx_;
    }
}

uint32_t CompactParser::AddComment(const NativeToken& tok) {
    const uint32_t id = static_cast<uint32_t>(ast_.comments.size());
    ast_.comments.push_back(CompactComment{ast_.MakeSlice(tok.value), tok.line_number});
    return id;
}

uint32_t CompactParser::ParseCommand() {
    const NativeToken& op_tok = tokens_[idx_++];
    const NativeToken* key_tok = Peek();
    if (!key_tok || key_tok->type != TokType::STRING || key_tok->line_number != op_tok.line_number) {
        throw ParseException(
            std::string("Missing key after '") + TokTypeName(op_tok.type) +
            "' at line " + std::to_string(op_tok.line_number));
    }
    ++idx_;
    std::vector<std::string_view> vals;
    ReadLineValues(op_tok.line_number, vals);
    const uint32_t vstart = static_cast<uint32_t>(ast_.value_slices.size());
    for (std::string_view v : vals) {
        ast_.value_slices.push_back(ast_.MakeSlice(v));
    }
    const uint32_t cmd_id = static_cast<uint32_t>(ast_.commands.size());
    ast_.commands.push_back(CompactCommand{
        ast_.MakeSlice(TokTypeName(op_tok.type)),
        ast_.MakeSlice(key_tok->value),
        vstart,
        static_cast<uint32_t>(vals.size()),
        op_tok.line_number,
        false,
    });
    return cmd_id;
}

uint32_t CompactParser::ParseUnknownCommand() {
    const NativeToken& kw_tok = Consume(TokType::UNKNOWN);
    std::vector<std::string_view> vals;
    ReadLineValues(kw_tok.line_number, vals);
    const uint32_t vstart = static_cast<uint32_t>(ast_.value_slices.size());
    for (std::string_view v : vals) {
        ast_.value_slices.push_back(ast_.MakeSlice(v));
    }
    const uint32_t cmd_id = static_cast<uint32_t>(ast_.commands.size());
    ast_.commands.push_back(CompactCommand{
        ast_.MakeSlice(kw_tok.value),
        CompactSlice{},
        vstart,
        static_cast<uint32_t>(vals.size()),
        kw_tok.line_number,
        true,
    });
    return cmd_id;
}

uint32_t CompactParser::ParseEdit(bool allow_implicit_end) {
    const NativeToken& edit_tok = Consume(TokType::EDIT);
    std::vector<std::string_view> vals;
    ReadLineValues(edit_tok.line_number, vals);
    if (vals.empty()) {
        throw ParseException(
            "Missing identifier after 'edit' at line " + std::to_string(edit_tok.line_number));
    }
    CompactSlice name_slice;
    std::string joined_name;
    if (vals.size() == 1) {
        name_slice = ast_.MakeSlice(vals[0]);
        joined_name.assign(vals[0]);
    } else {
        for (size_t i = 0; i < vals.size(); ++i) {
            if (i > 0) joined_name.push_back(' ');
            joined_name.append(vals[i]);
        }
        name_slice = ast_.MakeOwnedSlice(joined_name);
    }

    const uint32_t edit_id = static_cast<uint32_t>(ast_.edits.size());
    ast_.edits.emplace_back();
    ast_.edits[edit_id].name = name_slice;
    ast_.edits[edit_id].start_line = edit_tok.line_number;

    while (const NativeToken* tok = Peek()) {
        if (tok->type == TokType::NEXT) {
            const NativeToken& end_tok = Consume(TokType::NEXT);
            ast_.edits[edit_id].end_line = end_tok.line_number;
            return edit_id;
        }
        if (tok->type == TokType::CONFIG) {
            const uint32_t child_id = ParseConfig();
            ast_.edits[edit_id].children.push_back(child_id);
            continue;
        }
        if (tok->type == TokType::SET || tok->type == TokType::UNSET || tok->type == TokType::APPEND) {
            const uint32_t cmd_id = ParseCommand();
            ast_.edits[edit_id].commands.push_back(cmd_id);
            continue;
        }
        if (tok->type == TokType::COMMENT) {
            const NativeToken& c = Consume(TokType::COMMENT);
            const uint32_t cid = AddComment(c);
            ast_.edits[edit_id].comments.push_back(cid);
            continue;
        }
        if (tok->type == TokType::EDIT) {
            throw ParseException(
                "Nested 'edit' without closing previous edit at line " + std::to_string(tok->line_number));
        }
        if (tok->type == TokType::END) {
            if (allow_implicit_end) {
                ast_.edits[edit_id].end_line = tok->line_number;
                return edit_id;
            }
            throw ParseException(
                "Expected 'next' before 'end' for edit '" + joined_name + "' started at line " +
                std::to_string(edit_tok.line_number));
        }
        if (tok->type == TokType::UNKNOWN) {
            const uint32_t cmd_id = ParseUnknownCommand();
            ast_.edits[edit_id].commands.push_back(cmd_id);
            continue;
        }
        throw ParseException(
            "Unexpected token inside edit '" + joined_name + "': '" +
            std::string(TokTypeName(tok->type)) + "' at line " + std::to_string(tok->line_number));
    }

    throw ParseException(
        "Unterminated edit '" + joined_name + "' starting at line " + std::to_string(edit_tok.line_number));
}

uint32_t CompactParser::ParseConfig() {
    const NativeToken& cfg_tok = Consume(TokType::CONFIG);
    std::vector<std::string_view> vals;
    ReadLineValues(cfg_tok.line_number, vals);
    if (vals.empty()) {
        throw ParseException(
            "Missing section name after 'config' at line " + std::to_string(cfg_tok.line_number));
    }
    CompactSlice name_slice;
    std::string joined_name;
    if (vals.size() == 1) {
        name_slice = ast_.MakeSlice(vals[0]);
        joined_name.assign(vals[0]);
    } else {
        for (size_t i = 0; i < vals.size(); ++i) {
            if (i > 0) joined_name.push_back(' ');
            joined_name.append(vals[i]);
        }
        name_slice = ast_.MakeOwnedSlice(joined_name);
    }
    const bool is_vdom = (joined_name == "vdom");

    const uint32_t cfg_id = static_cast<uint32_t>(ast_.configs.size());
    ast_.configs.emplace_back();
    ast_.configs[cfg_id].name = name_slice;
    ast_.configs[cfg_id].start_line = cfg_tok.line_number;

    while (const NativeToken* tok = Peek()) {
        if (tok->type == TokType::END) {
            const NativeToken& end_tok = Consume(TokType::END);
            ast_.configs[cfg_id].end_line = end_tok.line_number;
            return cfg_id;
        }
        if (tok->type == TokType::EDIT) {
            const uint32_t ed_id = ParseEdit(is_vdom);
            ast_.configs[cfg_id].edits.push_back(ed_id);
            continue;
        }
        if (tok->type == TokType::CONFIG) {
            const uint32_t ch_id = ParseConfig();
            ast_.configs[cfg_id].children.push_back(ch_id);
            continue;
        }
        if (tok->type == TokType::SET || tok->type == TokType::UNSET || tok->type == TokType::APPEND) {
            const uint32_t cmd_id = ParseCommand();
            ast_.configs[cfg_id].commands.push_back(cmd_id);
            continue;
        }
        if (tok->type == TokType::COMMENT) {
            const NativeToken& c = Consume(TokType::COMMENT);
            const uint32_t cid = AddComment(c);
            ast_.configs[cfg_id].comments.push_back(cid);
            continue;
        }
        if (tok->type == TokType::UNKNOWN) {
            const uint32_t cmd_id = ParseUnknownCommand();
            ast_.configs[cfg_id].commands.push_back(cmd_id);
            continue;
        }
        throw ParseException(
            "Unexpected token inside config '" + joined_name + "': '" +
            std::string(TokTypeName(tok->type)) + "' at line " + std::to_string(tok->line_number));
    }

    throw ParseException(
        "Unterminated config '" + joined_name + "' starting at line " + std::to_string(cfg_tok.line_number));
}

}  // namespace fwmigrate::fortigate::parsing
