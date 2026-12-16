#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <new>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

inline bool IsAsciiWhitespace(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

std::string_view TrimAscii(std::string_view s) noexcept {
    while (!s.empty() && IsAsciiWhitespace(s.front())) {
        s.remove_prefix(1);
    }
    while (!s.empty() && IsAsciiWhitespace(s.back())) {
        s.remove_suffix(1);
    }
    return s;
}

// Combined bracket normalization + POSIX shlex(whitespace_split=True, commenters="#") for a single Junos line.
// Returns false on unterminated quote / trailing escape (caller falls back to Python shlex for exact error text).
bool TokenizeJunosLine(std::string_view line, std::vector<std::string>& out_tokens) {
    out_tokens.clear();
    std::string current;
    bool has_token = false;
    char quote = '\0';
    bool escaped = false;

    for (size_t i = 0; i < line.size(); ++i) {
        const char ch = line[i];
        if (escaped) {
            if (quote == '"' && ch != '"' && ch != '\\') {
                current.push_back('\\');
            }
            if (ch != '\n' || quote != '\0') {
                current.push_back(ch);
            }
            escaped = false;
            has_token = true;
            continue;
        }
        if (quote == '\'') {
            if (ch == '\'') {
                quote = '\0';
            } else {
                current.push_back(ch);
            }
            has_token = true;
            continue;
        }
        if (quote == '"') {
            if (ch == '"') {
                quote = '\0';
            } else if (ch == '\\') {
                escaped = true;
            } else {
                current.push_back(ch);
            }
            has_token = true;
            continue;
        }
        // Unquoted context: '#' starts a comment (and ends the line).
        if (ch == '#') {
            break;
        }
        if (IsAsciiWhitespace(ch)) {
            if (has_token) {
                out_tokens.push_back(std::move(current));
                current.clear();
                has_token = false;
            }
            continue;
        }
        if (ch == '[' || ch == ']') {
            if (has_token) {
                out_tokens.push_back(std::move(current));
                current.clear();
                has_token = false;
            }
            out_tokens.emplace_back(1, ch);
            continue;
        }
        if (ch == '\\') {
            escaped = true;
            has_token = true;
        } else if (ch == '"' || ch == '\'') {
            quote = ch;
            has_token = true;
        } else {
            current.push_back(ch);
            has_token = true;
        }
    }

    if (quote != '\0' || escaped) {
        return false;
    }
    if (has_token) {
        out_tokens.push_back(std::move(current));
    }
    return true;
}

struct ParsedLine {
    Py_ssize_t line_no;
    bool lexical_ok;
    std::vector<std::string> tokens;
};

PyObject* PyTokenizeDisplaySet(PyObject* /*self*/, PyObject* args) {
    const char* text_ptr = nullptr;
    Py_ssize_t text_len = 0;
    if (!PyArg_ParseTuple(args, "s#", &text_ptr, &text_len)) {
        return nullptr;
    }

    std::vector<ParsedLine> parsed;
    Py_BEGIN_ALLOW_THREADS
    std::string_view text(text_ptr, static_cast<size_t>(text_len));
    parsed.reserve(text.size() / 48 + 16);
    std::vector<std::string> tokens;

    size_t pos = 0;
    const size_t n = text.size();
    Py_ssize_t line_no = 1;
    while (pos < n) {
        size_t line_end = pos;
        while (line_end < n && text[line_end] != '\n' && text[line_end] != '\r') {
            ++line_end;
        }
        std::string_view raw_line(text.data() + pos, line_end - pos);
        if (line_end < n) {
            if (text[line_end] == '\r' && line_end + 1 < n && text[line_end + 1] == '\n') {
                pos = line_end + 2;
            } else {
                pos = line_end + 1;
            }
        } else {
            pos = n;
        }

        std::string_view stripped = TrimAscii(raw_line);
        if (!stripped.empty()) {
            const bool ok = TokenizeJunosLine(stripped, tokens);
            if (!ok || !tokens.empty()) {
                ParsedLine entry;
                entry.line_no = line_no;
                entry.lexical_ok = ok;
                if (ok) {
                    entry.tokens = std::move(tokens);
                    tokens.clear();
                }
                parsed.push_back(std::move(entry));
            }
        }
        ++line_no;
    }
    Py_END_ALLOW_THREADS

    PyObject* out = PyList_New(static_cast<Py_ssize_t>(parsed.size()));
    if (!out) {
        return nullptr;
    }
    for (size_t i = 0; i < parsed.size(); ++i) {
        const ParsedLine& item = parsed[i];
        PyObject* ln = PyLong_FromSsize_t(item.line_no);
        if (!ln) {
            Py_DECREF(out);
            return nullptr;
        }
        PyObject* py_toks = nullptr;
        if (!item.lexical_ok) {
            Py_INCREF(Py_None);
            py_toks = Py_None;
        } else {
            py_toks = PyList_New(static_cast<Py_ssize_t>(item.tokens.size()));
            if (!py_toks) {
                Py_DECREF(ln);
                Py_DECREF(out);
                return nullptr;
            }
            for (size_t j = 0; j < item.tokens.size(); ++j) {
                const std::string& t = item.tokens[j];
                PyObject* s = PyUnicode_FromStringAndSize(t.data(), static_cast<Py_ssize_t>(t.size()));
                if (!s) {
                    Py_DECREF(py_toks);
                    Py_DECREF(ln);
                    Py_DECREF(out);
                    return nullptr;
                }
                PyList_SET_ITEM(py_toks, static_cast<Py_ssize_t>(j), s);
            }
        }
        PyObject* tup = PyTuple_New(2);
        if (!tup) {
            Py_DECREF(py_toks);
            Py_DECREF(ln);
            Py_DECREF(out);
            return nullptr;
        }
        PyTuple_SET_ITEM(tup, 0, ln);
        PyTuple_SET_ITEM(tup, 1, py_toks);
        PyList_SET_ITEM(out, static_cast<Py_ssize_t>(i), tup);
    }
    return out;
}

constexpr const char* kCommandStoreCapsuleName = "fwmigrate.juniper_command_store";
constexpr uint32_t kInvalidTokId = std::numeric_limits<uint32_t>::max();

struct StoredCommand {
    Py_ssize_t line_no = 0;
    bool lexical_ok = true;
    uint32_t tok_start = 0;
    uint32_t tok_count = 0;
};

struct TrieNode {
    std::vector<std::pair<uint32_t, uint32_t>> children;
    std::vector<uint32_t> command_indices;
};

struct JuniperCommandStore {
    std::vector<std::string> strings;
    std::unordered_map<std::string, uint32_t> string_to_id;
    std::vector<uint32_t> flat_token_ids;
    std::vector<StoredCommand> commands;
    std::vector<TrieNode> trie;

    JuniperCommandStore() {
        trie.emplace_back();
    }

    uint32_t Intern(const std::string& s) {
        auto it = string_to_id.find(s);
        if (it != string_to_id.end()) {
            return it->second;
        }
        if (strings.size() >= kInvalidTokId - 1) {
            throw std::overflow_error("Too many interned strings in JuniperCommandStore");
        }
        const uint32_t id = static_cast<uint32_t>(strings.size());
        strings.push_back(s);
        string_to_id.emplace(strings.back(), id);
        return id;
    }

    uint32_t Lookup(std::string_view sv) const {
        auto it = string_to_id.find(std::string(sv));
        return it == string_to_id.end() ? kInvalidTokId : it->second;
    }

    void InsertTrie(uint32_t cmd_idx, uint32_t start, uint32_t count) {
        uint32_t node_id = 0;
        // Index up to depth 8 for compact prefix queries without excessive tree branching
        const uint32_t limit = std::min<uint32_t>(count, 8u);
        for (uint32_t i = 0; i < limit; ++i) {
            const uint32_t tid = flat_token_ids[start + i];
            uint32_t next_id = kInvalidTokId;
            for (const auto& kv : trie[node_id].children) {
                if (kv.first == tid) {
                    next_id = kv.second;
                    break;
                }
            }
            if (next_id == kInvalidTokId) {
                next_id = static_cast<uint32_t>(trie.size());
                trie[node_id].children.emplace_back(tid, next_id);
                trie.emplace_back();
            }
            node_id = next_id;
            trie[node_id].command_indices.push_back(cmd_idx);
        }
    }

    size_t MemoryUsageBytes() const noexcept {
        size_t total = sizeof(JuniperCommandStore);
        total += strings.capacity() * sizeof(std::string);
        for (const auto& s : strings) {
            if (s.capacity() > sizeof(std::string)) total += s.capacity() + 1;
        }
        total += string_to_id.bucket_count() * sizeof(void*);
        total += string_to_id.size() * (sizeof(std::pair<const std::string, uint32_t>) + sizeof(void*) * 2);
        total += flat_token_ids.capacity() * sizeof(uint32_t);
        total += commands.capacity() * sizeof(StoredCommand);
        total += trie.capacity() * sizeof(TrieNode);
        for (const auto& node : trie) {
            total += node.children.capacity() * sizeof(std::pair<uint32_t, uint32_t>);
            total += node.command_indices.capacity() * sizeof(uint32_t);
        }
        return total;
    }
};

void DeleteCommandStore(PyObject* capsule) {
    delete static_cast<JuniperCommandStore*>(PyCapsule_GetPointer(capsule, kCommandStoreCapsuleName));
}

const JuniperCommandStore* UnwrapCommandStore(PyObject* capsule) {
    if (!PyCapsule_IsValid(capsule, kCommandStoreCapsuleName)) {
        PyErr_SetString(PyExc_TypeError, "Expected a valid JuniperCommandStore capsule");
        return nullptr;
    }
    return static_cast<const JuniperCommandStore*>(PyCapsule_GetPointer(capsule, kCommandStoreCapsuleName));
}

PyObject* PyBuildCommandStore(PyObject* /*self*/, PyObject* args) {
    const char* text_ptr = nullptr;
    Py_ssize_t text_len = 0;
    if (!PyArg_ParseTuple(args, "s#", &text_ptr, &text_len)) {
        return nullptr;
    }

    JuniperCommandStore* store = nullptr;
    try {
        store = new JuniperCommandStore();
        std::string_view content(text_ptr, static_cast<size_t>(text_len));

        Py_BEGIN_ALLOW_THREADS
        std::vector<std::string> toks;
        size_t pos = 0;
        Py_ssize_t line_no = 1;
        while (pos <= content.size()) {
            size_t eol = pos;
            while (eol < content.size() && content[eol] != '\n' && content[eol] != '\r') {
                ++eol;
            }
            const std::string_view line = TrimAscii(content.substr(pos, eol - pos));
            if (!line.empty()) {
                toks.clear();
                const bool ok = TokenizeJunosLine(line, toks);
                if (!ok || !toks.empty()) {
                    const uint32_t cmd_idx = static_cast<uint32_t>(store->commands.size());
                    const uint32_t start = static_cast<uint32_t>(store->flat_token_ids.size());
                    if (ok) {
                        for (const auto& t : toks) {
                            store->flat_token_ids.push_back(store->Intern(t));
                        }
                    }
                    const uint32_t count = static_cast<uint32_t>(store->flat_token_ids.size()) - start;
                    store->commands.push_back(StoredCommand{line_no, ok, start, count});
                    if (ok && count > 0) {
                        store->InsertTrie(cmd_idx, start, count);
                    }
                }
            }
            if (eol >= content.size()) break;
            if (content[eol] == '\r' && eol + 1 < content.size() && content[eol + 1] == '\n') {
                pos = eol + 2;
            } else {
                pos = eol + 1;
            }
            ++line_no;
        }
        Py_END_ALLOW_THREADS

        PyObject* capsule = PyCapsule_New(store, kCommandStoreCapsuleName, DeleteCommandStore);
        if (!capsule) {
            delete store;
            return nullptr;
        }
        return capsule;
    } catch (const std::bad_alloc&) {
        delete store;
        return PyErr_NoMemory();
    } catch (const std::exception& exc) {
        delete store;
        PyErr_SetString(PyExc_RuntimeError, exc.what());
        return nullptr;
    }
}

PyObject* PyQueryPrefix(PyObject* /*self*/, PyObject* args) {
    PyObject* capsule = nullptr;
    PyObject* prefix_obj = nullptr;
    if (!PyArg_ParseTuple(args, "OO", &capsule, &prefix_obj)) {
        return nullptr;
    }
    const JuniperCommandStore* store = UnwrapCommandStore(capsule);
    if (!store) return nullptr;

    PyObject* fast = PySequence_Fast(prefix_obj, "prefix must be a sequence of strings");
    if (!fast) return nullptr;
    const Py_ssize_t plen = PySequence_Fast_GET_SIZE(fast);
    PyObject** pitems = PySequence_Fast_ITEMS(fast);
    std::vector<std::string> prefix;
    prefix.reserve(static_cast<size_t>(plen));
    for (Py_ssize_t i = 0; i < plen; ++i) {
        if (!PyUnicode_Check(pitems[i])) {
            Py_DECREF(fast);
            PyErr_SetString(PyExc_TypeError, "prefix tokens must be str");
            return nullptr;
        }
        Py_ssize_t slen = 0;
        const char* s = PyUnicode_AsUTF8AndSize(pitems[i], &slen);
        if (!s) {
            Py_DECREF(fast);
            return nullptr;
        }
        prefix.emplace_back(s, static_cast<size_t>(slen));
    }
    Py_DECREF(fast);

    std::vector<uint32_t> matched_indices;
    Py_BEGIN_ALLOW_THREADS
    if (prefix.empty()) {
        matched_indices.reserve(store->commands.size());
        for (uint32_t i = 0; i < static_cast<uint32_t>(store->commands.size()); ++i) {
            matched_indices.push_back(i);
        }
    } else {
        uint32_t node_id = 0;
        bool found = true;
        const size_t trie_depth = std::min<size_t>(prefix.size(), 8);
        for (size_t i = 0; i < trie_depth; ++i) {
            const uint32_t tid = store->Lookup(prefix[i]);
            if (tid == kInvalidTokId) {
                found = false;
                break;
            }
            uint32_t next_id = kInvalidTokId;
            for (const auto& kv : store->trie[node_id].children) {
                if (kv.first == tid) {
                    next_id = kv.second;
                    break;
                }
            }
            if (next_id == kInvalidTokId) {
                found = false;
                break;
            }
            node_id = next_id;
        }
        if (found) {
            if (prefix.size() <= 8) {
                matched_indices = store->trie[node_id].command_indices;
            } else {
                std::vector<uint32_t> prefix_ids(prefix.size());
                for (size_t i = 0; i < prefix.size(); ++i) {
                    prefix_ids[i] = store->Lookup(prefix[i]);
                    if (prefix_ids[i] == kInvalidTokId) {
                        found = false;
                        break;
                    }
                }
                if (found) {
                    for (uint32_t cidx : store->trie[node_id].command_indices) {
                        const StoredCommand& cmd = store->commands[cidx];
                        if (cmd.tok_count < prefix_ids.size()) continue;
                        bool match = true;
                        for (size_t i = 8; i < prefix_ids.size(); ++i) {
                            if (store->flat_token_ids[cmd.tok_start + i] != prefix_ids[i]) {
                                match = false;
                                break;
                            }
                        }
                        if (match) matched_indices.push_back(cidx);
                    }
                }
            }
        }
    }
    Py_END_ALLOW_THREADS

    PyObject* out = PyList_New(static_cast<Py_ssize_t>(matched_indices.size()));
    if (!out) return nullptr;
    for (size_t i = 0; i < matched_indices.size(); ++i) {
        PyObject* num = PyLong_FromUnsignedLong(matched_indices[i]);
        if (!num) {
            Py_DECREF(out);
            return nullptr;
        }
        PyList_SET_ITEM(out, static_cast<Py_ssize_t>(i), num);
    }
    return out;
}

PyObject* PyGetCommandsBatch(PyObject* /*self*/, PyObject* args) {
    PyObject* capsule = nullptr;
    PyObject* indices_obj = nullptr;
    if (!PyArg_ParseTuple(args, "OO", &capsule, &indices_obj)) {
        return nullptr;
    }
    const JuniperCommandStore* store = UnwrapCommandStore(capsule);
    if (!store) return nullptr;

    PyObject* fast = PySequence_Fast(indices_obj, "indices must be a sequence of ints");
    if (!fast) return nullptr;
    const Py_ssize_t n = PySequence_Fast_GET_SIZE(fast);
    PyObject** items = PySequence_Fast_ITEMS(fast);

    // Intern Python str objects for the unique strings referenced in this batch
    PyObject* out = PyList_New(n);
    if (!out) {
        Py_DECREF(fast);
        return nullptr;
    }
    for (Py_ssize_t i = 0; i < n; ++i) {
        const unsigned long idx = PyLong_AsUnsignedLong(items[i]);
        if (idx == static_cast<unsigned long>(-1) && PyErr_Occurred()) {
            Py_DECREF(out);
            Py_DECREF(fast);
            return nullptr;
        }
        if (idx >= store->commands.size()) {
            Py_DECREF(out);
            Py_DECREF(fast);
            PyErr_SetString(PyExc_IndexError, "command index out of range");
            return nullptr;
        }
        const StoredCommand& cmd = store->commands[idx];
        PyObject* ln = PyLong_FromSsize_t(cmd.line_no);
        if (!ln) {
            Py_DECREF(out);
            Py_DECREF(fast);
            return nullptr;
        }
        PyObject* py_toks = nullptr;
        if (!cmd.lexical_ok) {
            Py_INCREF(Py_None);
            py_toks = Py_None;
        } else {
            py_toks = PyList_New(static_cast<Py_ssize_t>(cmd.tok_count));
            if (!py_toks) {
                Py_DECREF(ln);
                Py_DECREF(out);
                Py_DECREF(fast);
                return nullptr;
            }
            for (uint32_t j = 0; j < cmd.tok_count; ++j) {
                const std::string& s = store->strings[store->flat_token_ids[cmd.tok_start + j]];
                PyObject* pystr = PyUnicode_FromStringAndSize(s.data(), static_cast<Py_ssize_t>(s.size()));
                if (!pystr) {
                    Py_DECREF(py_toks);
                    Py_DECREF(ln);
                    Py_DECREF(out);
                    Py_DECREF(fast);
                    return nullptr;
                }
                PyList_SET_ITEM(py_toks, static_cast<Py_ssize_t>(j), pystr);
            }
        }
        PyObject* tup = PyTuple_New(2);
        if (!tup) {
            Py_DECREF(py_toks);
            Py_DECREF(ln);
            Py_DECREF(out);
            Py_DECREF(fast);
            return nullptr;
        }
        PyTuple_SET_ITEM(tup, 0, ln);
        PyTuple_SET_ITEM(tup, 1, py_toks);
        PyList_SET_ITEM(out, i, tup);
    }
    Py_DECREF(fast);
    return out;
}

PyObject* PyStoreMemoryUsageBytes(PyObject* /*self*/, PyObject* capsule) {
    const JuniperCommandStore* store = UnwrapCommandStore(capsule);
    if (!store) return nullptr;
    return PyLong_FromSize_t(store->MemoryUsageBytes());
}

PyMethodDef kMethods[] = {
    {"tokenize_display_set", PyTokenizeDisplaySet, METH_VARARGS, "Tokenize JunOS display-set lines in C++17."},
    {"build_command_store", PyBuildCommandStore, METH_VARARGS, "Build an interned prefix-indexed Junos command store capsule."},
    {"query_prefix", PyQueryPrefix, METH_VARARGS, "Query command indices matching a token prefix."},
    {"get_commands_batch", PyGetCommandsBatch, METH_VARARGS, "Batch retrieve (line_no, tokens) for command indices."},
    {"store_memory_usage_bytes", PyStoreMemoryUsageBytes, METH_O, "Return native JuniperCommandStore memory usage in bytes."},
    {nullptr, nullptr, 0, nullptr},
};

struct PyModuleDef kModuleDef = {
    PyModuleDef_HEAD_INIT,
    "_juniper_native",
    "Native C++17 display-set tokenizer for Juniper SRX.",
    -1,
    kMethods,
};

}  // namespace

PyMODINIT_FUNC PyInit__juniper_native(void) {
    return PyModule_Create(&kModuleDef);
}
