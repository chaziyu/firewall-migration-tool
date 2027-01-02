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

uint32_t CompactAST::InternIndexString(std::string_view value) {
    auto found = index_string_ids.find(std::string(value));
    if (found != index_string_ids.end()) return found->second;
    const auto id = CheckedU32(index_strings.size());
    index_strings.emplace_back(value);
    index_string_ids.emplace(index_strings.back(), id);
    return id;
}

void CompactAST::BuildSectionIndex() {
    if (section_index_built) return;
    struct Frame {
        uint32_t config_id;
        bool global_scope;
        uint32_t vdom_id;
        uint32_t parent_path_id;
        std::vector<uint32_t> parents;
        std::vector<uint32_t> cli_path;
    };
    constexpr uint32_t kNone = UINT32_MAX;
    std::vector<Frame> pending;
    pending.reserve(top_configs.size());
    for (auto it = top_configs.rbegin(); it != top_configs.rend(); ++it) {
        pending.push_back({*it, false, InternIndexString("root"), kNone, {}, {}});
    }

    while (!pending.empty()) {
        Frame frame = std::move(pending.back());
        pending.pop_back();
        const CompactConfig& config = configs[frame.config_id];
        const std::string_view name = View(config.name);
        if (name == "global") {
            const uint32_t global_id = InternIndexString("global");
            for (auto it = config.children.rbegin(); it != config.children.rend(); ++it) {
                auto child_path = frame.cli_path;
                child_path.push_back(global_id);
                pending.push_back({*it, true, kNone, kNone, {}, std::move(child_path)});
            }
            continue;
        }
        if (name == "vdom") {
            const uint32_t vdom_keyword = InternIndexString("vdom");
            for (auto edit_it = config.edits.rbegin(); edit_it != config.edits.rend(); ++edit_it) {
                const CompactEdit& edit = edits[*edit_it];
                const uint32_t vdom_id = InternIndexString(View(edit.name));
                for (auto child_it = edit.children.rbegin(); child_it != edit.children.rend(); ++child_it) {
                    auto child_path = frame.cli_path;
                    child_path.push_back(vdom_keyword);
                    child_path.push_back(vdom_id);
                    pending.push_back({*child_it, false, vdom_id, kNone, {}, std::move(child_path)});
                }
            }
            continue;
        }

        std::string path;
        if (frame.parent_path_id != kNone) {
            path = index_strings[frame.parent_path_id];
            path.push_back(' ');
        }
        path.append(name.data(), name.size());
        const uint32_t path_id = InternIndexString(path);
        const uint32_t name_id = InternIndexString(name);
        auto cli_path = frame.cli_path;
        cli_path.push_back(name_id);
        const uint32_t section_id = CheckedU32(indexed_sections.size());
        indexed_sections.push_back({frame.config_id, path_id, frame.vdom_id,
                                    frame.global_scope, frame.parents, cli_path});
        auto [path_it, inserted] = sections_by_path.try_emplace(path_id);
        if (inserted) indexed_paths.push_back(path_id);
        path_it->second.push_back(section_id);

        for (auto child_it = config.children.rbegin(); child_it != config.children.rend(); ++child_it) {
            pending.push_back({*child_it, frame.global_scope, frame.vdom_id,
                               path_id, frame.parents, cli_path});
        }
        for (auto edit_it = config.edits.rbegin(); edit_it != config.edits.rend(); ++edit_it) {
            const CompactEdit& edit = edits[*edit_it];
            const uint32_t edit_name_id = InternIndexString(View(edit.name));
            auto parents = frame.parents;
            parents.push_back(edit_name_id);
            auto edit_path = cli_path;
            edit_path.push_back(edit_name_id);
            for (auto child_it = edit.children.rbegin(); child_it != edit.children.rend(); ++child_it) {
                pending.push_back({*child_it, frame.global_scope, frame.vdom_id,
                                   path_id, parents, edit_path});
            }
        }
    }
    section_index_built = true;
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
    std::vector<std::string>().swap(index_strings);
    std::unordered_map<std::string, uint32_t>().swap(index_string_ids);
    std::vector<uint32_t>().swap(indexed_paths);
    std::vector<IndexedSection>().swap(indexed_sections);
    std::unordered_map<uint32_t, std::vector<uint32_t>>().swap(sections_by_path);
    section_index_built = false;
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
    total += index_strings.capacity() * sizeof(std::string);
    for (const auto& value : index_strings) total += value.capacity() + 1;
    total += index_string_ids.bucket_count() * sizeof(void*)
        + index_string_ids.size() * (sizeof(std::string) + sizeof(uint32_t) + sizeof(void*));
    total += indexed_paths.capacity() * sizeof(uint32_t);
    total += indexed_sections.capacity() * sizeof(IndexedSection);
    for (const auto& section : indexed_sections) {
        total += (section.parent_object_ids.capacity() + section.cli_path_ids.capacity()) * sizeof(uint32_t);
    }
    total += sections_by_path.bucket_count() * sizeof(void*)
        + sections_by_path.size() * (sizeof(uint32_t) + sizeof(std::vector<uint32_t>) + sizeof(void*));
    for (const auto& [path, ids] : sections_by_path) {
        (void)path;
        total += ids.capacity() * sizeof(uint32_t);
    }
    return total;
}

}  // namespace fwmigrate::fortigate::parsing
