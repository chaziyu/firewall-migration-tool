#include "parser.h"

#include <utility>

namespace fwmigrate::fortigate::parsing {

CompactSlice CompactParser::Name(LogicalCommand& command) {
    if (command.args.size() == 1) return ast_.Store(std::move(command.args[0]));
    std::string name;
    for (size_t i = 0; i < command.args.size(); ++i) {
        if (i) name.push_back(' ');
        name.append(ArgumentView(command.args[i], ast_.source));
    }
    return ast_.StoreOwned(std::move(name));
}

CompactSlice CompactParser::Keyword(LogicalCommand& command) {
    if (command.keyword_source) return ast_.StoreSource(*command.keyword_source);
    return ast_.StoreOwned(std::move(command.keyword));
}

uint32_t CompactParser::AddCommand(LogicalCommand& command, bool unknown) {
    CompactCommand node{};
    node.is_unknown = unknown;
    node.line_number = command.start_line;
    size_t first_value = 0;
    if (unknown) {
        node.op = Keyword(command);
    } else {
        if (command.args.empty())
            throw ParseException(std::string("Missing key after '") + command.keyword +
                                 "' at line " + std::to_string(command.start_line));
        const char* op = TokTypeName(CommandType(command));
        node.op = command.keyword == op ? Keyword(command) : ast_.StoreOwned(op);
        node.key = ast_.Store(std::move(command.args[0]));
        first_value = 1;
    }
    node.val_start = CompactAST::CheckedU32(ast_.value_slices.size());
    node.val_count = CompactAST::CheckedU32(command.args.size() - first_value);
    for (size_t i = first_value; i < command.args.size(); ++i) {
        CompactAST::CheckedU32(ast_.value_slices.size());
        ast_.value_slices.push_back(ast_.Store(std::move(command.args[i])));
    }
    const auto id = CompactAST::CheckedU32(ast_.commands.size());
    ast_.commands.push_back(node);
    return id;
}

uint32_t CompactParser::AddComment(LogicalCommand& command) {
    const auto id = CompactAST::CheckedU32(ast_.comments.size());
    ast_.comments.push_back({Keyword(command), command.start_line});
    return id;
}

std::string CompactParser::FrameName(Frame frame) const {
    return std::string(ast_.View(frame.edit ? ast_.edits[frame.id].name : ast_.configs[frame.id].name));
}

void CompactParser::Parse() {
    while (const auto* token = tokenizer_.Peek()) {
        const TokType type = CommandType(*token);
        const auto line = token->start_line;
        if (!stack_.empty() && stack_.back().edit && type == TokType::END &&
            stack_.size() >= 2 && !stack_[stack_.size() - 2].edit &&
            ast_.View(ast_.configs[stack_[stack_.size() - 2].id].name) == "vdom") {
            ast_.edits[stack_.back().id].end_line = line;
            stack_.pop_back();
            continue;  // The enclosing config consumes the end command.
        }
        if ((type == TokType::END || type == TokType::NEXT) &&
            !token->args.empty() &&
            ((!stack_.empty() && !stack_.back().edit && type == TokType::END) ||
             (!stack_.empty() && stack_.back().edit && type == TokType::NEXT))) {
            throw ParseException("Unexpected token 'string' at line " + std::to_string(line) +
                                 ": '" + std::string(ArgumentView(token->args[0], ast_.source)) + "'");
        }
        if (stack_.empty() && type != TokType::CONFIG && type != TokType::COMMENT && type != TokType::UNKNOWN)
            throw ParseException("Unexpected token '" + std::string(TokTypeName(type)) +
                                 "' at line " + std::to_string(line) + ": '" + token->keyword + "'");

        if (type == TokType::CONFIG || (type == TokType::EDIT && !stack_.empty() && !stack_.back().edit)) {
            auto command = tokenizer_.Take();
            const bool edit = type == TokType::EDIT;
            if (command.args.empty())
                throw ParseException(std::string(edit ? "Missing identifier after 'edit' at line " :
                                                  "Missing section name after 'config' at line ") + std::to_string(line));
            const auto name = Name(command);
            if (edit) {
                const auto id = CompactAST::CheckedU32(ast_.edits.size());
                ast_.edits.emplace_back();
                ast_.edits[id].name = name;
                ast_.edits[id].start_line = line;
                ast_.configs[stack_.back().id].edits.push_back(id);
                stack_.push_back({true, id});
            } else {
                const auto id = CompactAST::CheckedU32(ast_.configs.size());
                ast_.configs.emplace_back();
                ast_.configs[id].name = name;
                ast_.configs[id].start_line = line;
                if (stack_.empty()) ast_.top_configs.push_back(id);
                else if (stack_.back().edit) ast_.edits[stack_.back().id].children.push_back(id);
                else ast_.configs[stack_.back().id].children.push_back(id);
                stack_.push_back({false, id});
            }
            continue;
        }
        if (type == TokType::COMMENT) {
            auto command = tokenizer_.Take();
            const auto id = AddComment(command);
            if (stack_.empty()) ast_.top_comments.push_back(id);
            else if (stack_.back().edit) ast_.edits[stack_.back().id].comments.push_back(id);
            else ast_.configs[stack_.back().id].comments.push_back(id);
            continue;
        }
        if (type == TokType::UNKNOWN || type == TokType::SET || type == TokType::UNSET || type == TokType::APPEND) {
            auto command = tokenizer_.Take();
            const auto id = AddCommand(command, type == TokType::UNKNOWN);
            if (stack_.empty()) ast_.top_unknown_commands.push_back(id);
            else if (stack_.back().edit) ast_.edits[stack_.back().id].commands.push_back(id);
            else ast_.configs[stack_.back().id].commands.push_back(id);
            continue;
        }
        const Frame frame = stack_.back();
        if ((!frame.edit && type == TokType::END) || (frame.edit && type == TokType::NEXT)) {
            tokenizer_.Take();
            if (frame.edit) ast_.edits[frame.id].end_line = line;
            else ast_.configs[frame.id].end_line = line;
            stack_.pop_back();
            continue;
        }
        if (frame.edit && type == TokType::EDIT)
            throw ParseException("Nested 'edit' without closing previous edit at line " + std::to_string(line));
        if (frame.edit && type == TokType::END)
            throw ParseException("Expected 'next' before 'end' for edit '" + FrameName(frame) +
                                 "' started at line " + std::to_string(ast_.edits[frame.id].start_line));
        throw ParseException("Unexpected token inside " + std::string(frame.edit ? "edit" : "config") +
                             " '" + FrameName(frame) + "': '" + TokTypeName(type) + "' at line " + std::to_string(line));
    }
    if (!stack_.empty()) {
        const Frame frame = stack_.back();
        const auto line = frame.edit ? ast_.edits[frame.id].start_line : ast_.configs[frame.id].start_line;
        throw ParseException("Unterminated " + std::string(frame.edit ? "edit" : "config") +
                             " '" + FrameName(frame) + "' starting at line " + std::to_string(line));
    }
}

}  // namespace fwmigrate::fortigate::parsing
