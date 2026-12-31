#include "compact_ast.h"

#include <limits>
#include <stdexcept>
#include <utility>

namespace fwmigrate::fortigate::parsing {

uint32_t CompactAST::CheckedU32(size_t value) {
    if (value > std::numeric_limits<uint32_t>::max())
        throw std::overflow_error("Compact AST exceeds 32-bit storage limits");
    return static_cast<uint32_t>(value);
}

CompactSlice CompactAST::StoreSource(SourceSpan span) {
    if (span.offset > source.size() || span.length > source.size() - span.offset)
        throw std::out_of_range("Invalid source span");
    return {CheckedU32(span.offset), CheckedU32(span.length), false};
}

CompactSlice CompactAST::StoreOwned(std::string value) {
    if (value.empty()) return {};
    const uint32_t idx = CheckedU32(owned_strings.size());
    const uint32_t len = CheckedU32(value.size());
    owned_strings.push_back(std::move(value));
    return CompactSlice{idx, len, true};
}

CompactSlice CompactAST::Store(Argument arg) {
    if (auto* span = std::get_if<SourceSpan>(&arg)) return StoreSource(*span);
    return StoreOwned(std::move(std::get<std::string>(arg)));
}

std::string_view CompactAST::View(const CompactSlice& s) const noexcept {
    if (s.length == 0) {
        return std::string_view();
    }
    if (s.is_owned) {
        return std::string_view(owned_strings[s.offset]);
    }
    return std::string_view(source.data() + s.offset, s.length);
}

void CompactAST::Release() noexcept {
    if (released) return;
    released = true;
    std::string().swap(source);
    std::vector<std::string>().swap(owned_strings);
    std::vector<CompactSlice>().swap(value_slices);
    std::vector<CompactCommand>().swap(commands);
    std::vector<CompactComment>().swap(comments);
    std::vector<CompactEdit>().swap(edits);
    std::vector<CompactConfig>().swap(configs);
    std::vector<uint32_t>().swap(top_configs);
    std::vector<uint32_t>().swap(top_comments);
    std::vector<uint32_t>().swap(top_unknown_commands);
}

size_t CompactAST::MemoryUsageBytes() const noexcept {
    const size_t inline_capacity = std::string().capacity();
    size_t total = sizeof(CompactAST);
    if (source.capacity() > inline_capacity) total += source.capacity() + 1;
    total += owned_strings.capacity() * sizeof(std::string);
    for (const auto& s : owned_strings) {
        if (s.capacity() > inline_capacity) total += s.capacity() + 1;
    }
    total += value_slices.capacity() * sizeof(CompactSlice);
    total += commands.capacity() * sizeof(CompactCommand);
    total += comments.capacity() * sizeof(CompactComment);
    total += edits.capacity() * sizeof(CompactEdit);
    for (const auto& e : edits) {
        total += (e.commands.capacity() + e.children.capacity() + e.comments.capacity()) * sizeof(uint32_t);
    }
    total += configs.capacity() * sizeof(CompactConfig);
    for (const auto& c : configs) {
        total += (c.commands.capacity() + c.edits.capacity() + c.children.capacity() + c.comments.capacity()) * sizeof(uint32_t);
    }
    total += (top_configs.capacity() + top_comments.capacity() + top_unknown_commands.capacity()) * sizeof(uint32_t);
    return total;
}

}  // namespace fwmigrate::fortigate::parsing
