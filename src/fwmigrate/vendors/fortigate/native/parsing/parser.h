#pragma once

#include "compact_ast.h"
#include "tokenizer.h"

namespace fwmigrate::fortigate::parsing {

class CompactParser {
public:
    CompactParser(Tokenizer& tokenizer, CompactAST& ast) : tokenizer_(tokenizer), ast_(ast) {}
    void Parse();

private:
    struct Frame {
        bool edit;
        uint32_t id;
    };

    Tokenizer& tokenizer_;
    CompactAST& ast_;
    std::vector<Frame> stack_;

    CompactSlice Name(LogicalCommand& command);
    CompactSlice Keyword(LogicalCommand& command);
    uint32_t AddCommand(LogicalCommand& command, bool unknown);
    uint32_t AddComment(LogicalCommand& command);
    std::string FrameName(Frame frame) const;
};

}  // namespace fwmigrate::fortigate::parsing
