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

void CompactAST::BuildSectionIndex() {
    section_index.clear();
    section_paths.clear();
    section_path_ids.clear();
    section_parent_chains.clear();
    section_parent_chain_ids.clear();
    section_cli_paths.clear();
    section_cli_path_ids.clear();

    section_paths.emplace_back();
    section_path_ids.emplace(std::string(), 0);
    section_parent_chains.emplace_back();
    section_parent_chain_ids.emplace(std::make_pair(0U, CompactPathToken{}), 0);
    section_cli_paths.emplace_back();
    // Reserve a token that can never collide with the first real config node
    // (config id 0), which must remain visible in the CLI path.
    section_cli_path_ids.emplace(std::make_pair(0U, CompactPathToken{0, false, 3}), 0);

    const auto intern_path = [this](std::string value) {
        const auto found = section_path_ids.find(value);
        if (found != section_path_ids.end()) return found->second;
        const uint32_t id = CheckedU32(section_paths.size());
        section_paths.push_back(std::move(value));
        section_path_ids.emplace(section_paths.back(), id);
        return id;
    };
    const auto intern_parents = [this](uint32_t parent_id, uint32_t edit_id) {
        const auto key = std::make_pair(parent_id, CompactPathToken{edit_id, true, 0});
        const auto found = section_parent_chain_ids.find(key);
        if (found != section_parent_chain_ids.end()) return found->second;
        const uint32_t id = CheckedU32(section_parent_chains.size());
        section_parent_chains.push_back({parent_id, key.second});
        section_parent_chain_ids.emplace(key, id);
        return id;
    };
    const auto intern_cli = [this](uint32_t parent_id, CompactPathToken token) {
        const auto key = std::make_pair(parent_id, token);
        const auto found = section_cli_path_ids.find(key);
        if (found != section_cli_path_ids.end()) return found->second;
        const uint32_t id = CheckedU32(section_cli_paths.size());
        section_cli_paths.push_back({parent_id, token});
        section_cli_path_ids.emplace(key, id);
        return id;
    };

    struct Frame {
        uint32_t config_id;
        uint32_t path_id;
        uint32_t parent_chain_id;
        uint32_t cli_path_id;
        uint32_t vdom_edit_id;
        bool global_scope;
    };
    std::vector<Frame> pending;
    pending.reserve(top_configs.size());
    for (auto it = top_configs.rbegin(); it != top_configs.rend(); ++it)
        pending.push_back({*it, 0, 0, 0, UINT32_MAX - 1, false});

    while (!pending.empty()) {
        const Frame frame = pending.back();
        pending.pop_back();
        const CompactConfig& config = configs[frame.config_id];
        const std::string name(View(config.name));

        if (name == "global") {
            const uint32_t cli_id = intern_cli(frame.cli_path_id, {0, false, 1});
            for (auto it = config.children.rbegin(); it != config.children.rend(); ++it)
                pending.push_back({*it, 0, 0, cli_id, UINT32_MAX, true});
            continue;
        }
        if (name == "vdom") {
            for (auto edit_it = config.edits.rbegin(); edit_it != config.edits.rend(); ++edit_it) {
                const uint32_t vdom_cli_id = intern_cli(frame.cli_path_id, {0, false, 2});
                const uint32_t cli_id = intern_cli(vdom_cli_id, {*edit_it, true, 0});
                const CompactEdit& edit = edits[*edit_it];
                for (auto child_it = edit.children.rbegin(); child_it != edit.children.rend(); ++child_it)
                    pending.push_back({*child_it, 0, 0, cli_id, *edit_it, false});
            }
            continue;
        }

        std::string path = section_paths[frame.path_id];
        if (!path.empty()) path.push_back(' ');
        path.append(name);
        const uint32_t path_id = intern_path(std::move(path));
        const uint32_t cli_id = intern_cli(frame.cli_path_id, {frame.config_id, false, 0});
        section_index.push_back({frame.config_id, path_id, frame.parent_chain_id, cli_id,
                                 frame.global_scope ? UINT32_MAX : frame.vdom_edit_id});

        for (auto child_it = config.children.rbegin(); child_it != config.children.rend(); ++child_it)
            pending.push_back({*child_it, path_id, frame.parent_chain_id, cli_id,
                               frame.vdom_edit_id, frame.global_scope});
        for (auto edit_it = config.edits.rbegin(); edit_it != config.edits.rend(); ++edit_it) {
            const uint32_t parent_id = intern_parents(frame.parent_chain_id, *edit_it);
            const uint32_t edit_cli_id = intern_cli(cli_id, {*edit_it, true, 0});
            const CompactEdit& edit = edits[*edit_it];
            for (auto child_it = edit.children.rbegin(); child_it != edit.children.rend(); ++child_it)
                pending.push_back({*child_it, path_id, parent_id, edit_cli_id,
                                   frame.vdom_edit_id, frame.global_scope});
        }
    }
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
    std::vector<CompactSectionRecord>().swap(section_index);
    std::vector<std::string>().swap(section_paths);
    std::unordered_map<std::string, uint32_t>().swap(section_path_ids);
    std::vector<CompactChainNode>().swap(section_parent_chains);
    std::map<std::pair<uint32_t, CompactPathToken>, uint32_t>().swap(section_parent_chain_ids);
    std::vector<CompactChainNode>().swap(section_cli_paths);
    std::map<std::pair<uint32_t, CompactPathToken>, uint32_t>().swap(section_cli_path_ids);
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
    total += section_index.capacity() * sizeof(CompactSectionRecord);
    total += section_paths.capacity() * sizeof(std::string);
    for (const auto& path : section_paths) total += path.capacity() + 1;
    total += section_path_ids.bucket_count() * sizeof(void*);
    for (const auto& entry : section_path_ids) total += sizeof(entry) + entry.first.capacity() + 1;
    total += section_parent_chains.capacity() * sizeof(CompactChainNode);
    total += section_parent_chain_ids.size() * sizeof(std::pair<const std::pair<uint32_t, CompactPathToken>, uint32_t>);
    total += section_cli_paths.capacity() * sizeof(CompactChainNode);
    total += section_cli_path_ids.size() * sizeof(std::pair<const std::pair<uint32_t, CompactPathToken>, uint32_t>);
    return total;
}

}  // namespace fwmigrate::fortigate::parsing
