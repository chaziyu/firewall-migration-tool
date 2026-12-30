#include "compact_ast.h"

#include <utility>

namespace fwmigrate::fortigate::parsing {

CompactSlice CompactAST::MakeSlice(std::string_view sv) {
    const char* base = source.data();
    const char* end = base + source.size();
    if (!sv.empty() && sv.data() >= base && sv.data() + sv.size() <= end) {
        return CompactSlice{
            static_cast<uint32_t>(sv.data() - base),
            static_cast<uint32_t>(sv.size()),
            false,
        };
    }
    if (sv.empty()) {
        return CompactSlice{0, 0, false};
    }
    const uint32_t idx = static_cast<uint32_t>(owned_strings.size());
    owned_strings.emplace_back(sv.data(), sv.size());
    return CompactSlice{idx, static_cast<uint32_t>(sv.size()), true};
}

CompactSlice CompactAST::MakeOwnedSlice(std::string s) {
    if (s.empty()) {
        return CompactSlice{0, 0, false};
    }
    const uint32_t idx = static_cast<uint32_t>(owned_strings.size());
    const uint32_t len = static_cast<uint32_t>(s.size());
    owned_strings.push_back(std::move(s));
    return CompactSlice{idx, len, true};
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
    size_t total = sizeof(CompactAST) + source.capacity();
    total += owned_strings.capacity() * sizeof(std::string);
    for (const auto& s : owned_strings) {
        if (s.capacity() > sizeof(std::string)) total += s.capacity() + 1;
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
