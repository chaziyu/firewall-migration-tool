// Bounded, optional Check Point lexical kernels. Python retains policy semantics.
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <array>
#include <cstring>
#include <string_view>
#include <string>
#include <new>
#include <vector>
#include <memory>
#include <algorithm>
#include <utility>

namespace {
bool ws(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
bool horizontal(char c) { return c == ' ' || c == '\t'; }
char lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; }
int hex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    c = lower(c);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}
bool oct(char c) { return c >= '0' && c <= '7'; }
bool equal_ci(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) if (lower(a[i]) != b[i]) return false;
    return true;
}

PyObject* decode_copy(const char* data, Py_ssize_t n) {
    if (n == 2 && data[0] == '\\' && data[1] == 'N') Py_RETURN_NONE;
    if (!std::memchr(data, '\\', static_cast<size_t>(n))) return PyUnicode_DecodeUTF8(data, n, "strict");
    // The Python scanner enforces per-field and archive limits before this call.
    PyObject* output = PyBytes_FromStringAndSize(nullptr, n);
    if (!output) return nullptr;
    char* out = PyBytes_AS_STRING(output);
    Py_ssize_t pos = 0;
    for (Py_ssize_t i = 0; i < n;) {
        char c = data[i++];
        if (c != '\\') { out[pos++] = c; continue; }
        if (i == n) {
            Py_DECREF(output);
            PyErr_SetString(PyExc_ValueError, "Malformed Check Point COPY escape.");
            return nullptr;
        }
        c = data[i++];
        if (oct(c)) {
            int v = c - '0';
            for (int k = 1; k < 3 && i < n && oct(data[i]); ++k) v = v * 8 + (data[i++] - '0');
            c = static_cast<char>(v & 255);
        } else if (c == 'x' && i < n && hex(data[i]) >= 0) {
            int v = hex(data[i++]);
            if (i < n && hex(data[i]) >= 0) v = v * 16 + hex(data[i++]);
            c = static_cast<char>(v);
        } else {
            switch (c) {
                case 'b': c = '\b'; break; case 'f': c = '\f'; break;
                case 'n': c = '\n'; break; case 'r': c = '\r'; break;
                case 't': c = '\t'; break; case 'v': c = '\v'; break;
            }
        }
        out[pos++] = c;
    }
    PyObject* result = PyUnicode_DecodeUTF8(out, pos, "strict");
    Py_DECREF(output);
    return result;
}

PyObject* copy_text(PyObject*, PyObject* arg) {
    char* data = nullptr;
    Py_ssize_t n = 0;
    if (PyBytes_AsStringAndSize(arg, &data, &n) < 0) return nullptr;
    return decode_copy(data, n);
}

struct PyDecref {
    void operator()(PyObject* value) const { Py_XDECREF(value); }
};
using Owned = std::unique_ptr<PyObject, PyDecref>;

bool uuid_text(const char* value, Py_ssize_t n) {
    if (n != 36) return false;
    for (Py_ssize_t i = 0; i < n; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (value[i] != '-') return false;
        } else if (hex(value[i]) < 0) return false;
    }
    return true;
}

PyObject* compact_scalar(std::string_view raw, int kind, bool retain_fwset) {
    if (kind == 2) {
        if (!retain_fwset || raw.size() > 1024 * 1024) return Py_NewRef(Py_None);
        return decode_copy(raw.data(), static_cast<Py_ssize_t>(raw.size()));
    }
    if (raw.size() > 4096) return Py_NewRef(Py_None);
    Owned value(decode_copy(raw.data(), static_cast<Py_ssize_t>(raw.size())));
    if (!value) return nullptr;
    if (value.get() == Py_None) return value.release();
    const Py_ssize_t length = PyUnicode_GET_LENGTH(value.get());
    if (kind == 3) {
        if (length < 1 || length > 80 || !PyUnicode_IS_ASCII(value.get())) return Py_NewRef(Py_None);
        const char* data = PyUnicode_AsUTF8(value.get());
        if (!data) return nullptr;
        for (Py_ssize_t i = 0; i < length; ++i) {
            char c = data[i];
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'))
                return Py_NewRef(Py_None);
        }
        return value.release();
    }
    if (length > 512) return Py_NewRef(Py_None);
    if (PyUnicode_IS_ASCII(value.get())) {
        const char* data = PyUnicode_AsUTF8(value.get());
        if (!data) return nullptr;
        if (uuid_text(data, length)) {
            char uid[36];
            for (Py_ssize_t i = 0; i < 36; ++i) uid[i] = lower(data[i]);
            return PyUnicode_DecodeASCII(uid, 36, "strict");
        }
        for (Py_ssize_t i = 0; i < length; ++i)
            if (static_cast<unsigned char>(data[i]) < 32) return Py_NewRef(Py_None);
    } else {
        for (Py_ssize_t i = 0; i < length; ++i)
            if (PyUnicode_READ_CHAR(value.get(), i) < 32) return Py_NewRef(Py_None);
    }
    return value.release();
}

// A bounded batch of already-accounted COPY lines. Only allowlisted spans
// become Python values. JSON references and comment sanitization remain in
// the existing Python callback; SQL/revision semantics are not duplicated.
PyObject* compact_copy_rows(PyObject*, PyObject* args) {
    PyObject *lines, *plan, *meta, *callback;
    Py_ssize_t width, budget;
    if (!PyArg_ParseTuple(args, "OOnOnO", &lines, &plan, &width, &meta, &budget, &callback)) return nullptr;
    if (!PyList_Check(lines) || !PyList_Check(plan) || PyList_GET_SIZE(lines) > 128 ||
        width < 1 || width > 512 || budget < 0 || !PyCallable_Check(callback)) {
        PyErr_SetString(PyExc_ValueError, "Invalid Check Point COPY batch.");
        return nullptr;
    }
    struct Column { Py_ssize_t index; PyObject* name; int kind; };
    try {
        std::vector<Column> columns;
        for (Py_ssize_t i = 0; i < PyList_GET_SIZE(plan); ++i) {
            Py_ssize_t index;
            PyObject* name;
            int kind;
            if (!PyArg_ParseTuple(PyList_GET_ITEM(plan, i), "nUi", &index, &name, &kind)) return nullptr;
            if (index < 0 || index >= width || kind < 0 || kind > 4) {
                PyErr_SetString(PyExc_ValueError, "Invalid Check Point COPY column plan.");
                return nullptr;
            }
            columns.push_back({index, name, kind});
        }
        Py_ssize_t deleted = -1, session = -1, table = -1;
        if (meta != Py_None) {
            if (!PyArg_ParseTuple(meta, "nnn", &deleted, &session, &table)) return nullptr;
            if (deleted < 0 || deleted >= width || session < 0 || session >= width || table < 0 || table >= width) {
                PyErr_SetString(PyExc_ValueError, "Invalid Check Point FWSET column plan.");
                return nullptr;
            }
        }
        Owned rows(PyList_New(0));
        if (!rows) return nullptr;
        std::vector<std::string_view> cells;
        cells.reserve(static_cast<size_t>(std::min<Py_ssize_t>(width, 512)));
        Py_ssize_t charged = 0, batch_bytes = 0;
        for (Py_ssize_t i = 0; i < PyList_GET_SIZE(lines); ++i) {
            char* data;
            Py_ssize_t n;
            if (PyBytes_AsStringAndSize(PyList_GET_ITEM(lines, i), &data, &n) < 0) return nullptr;
            if (n > 16 * 1024 * 1024) {
                PyErr_SetString(PyExc_ValueError, "Check Point management dump exceeds parsing limits.");
                return nullptr;
            }
            batch_bytes += n;
            if (PyList_GET_SIZE(lines) > 1 && batch_bytes > 512 * 1024) {
                PyErr_SetString(PyExc_ValueError, "Check Point COPY batch exceeds size limit.");
                return nullptr;
            }
            cells.clear();
            const char* start = data;
            const char* end = data + n;
            while (true) {
                const char* tab = static_cast<const char*>(std::memchr(start, '\t', static_cast<size_t>(end - start)));
                cells.emplace_back(start, static_cast<size_t>((tab ? tab : end) - start));
                if (cells.size() > static_cast<size_t>(width) || !tab) break;
                start = tab + 1;
            }
            if (cells.size() != static_cast<size_t>(width)) {
                PyErr_SetString(PyExc_ValueError, "Malformed Check Point COPY row.");
                return nullptr;
            }
            bool keep_fwset = false;
            if (table >= 0 && cells[deleted] == "f" && (cells[session] == "0" || cells[session] == "-1")) {
                auto section = cells[table];
                keep_fwset = section == "network_objects" || section == "services" || section == "times" ||
                             section == "communities" || section == "globals" || section == "cluster_members" ||
                             section == "identity_roles" || section == "ad_users" || section == "ad_groups" ||
                             section == "users" || section == "cp_administrators" || section == "ldap" ||
                             section == "authentication_objects" || section == "user_check_interactions" ||
                             section == "rulebase_tracks" || section == "tracks" || section == "ssl_inspection" ||
                             section == "ips_signatures";
            }
            for (const auto& col : columns) {
                auto nbytes = cells[col.index].size();
                auto charge = col.kind == 1 || (col.kind == 2 && keep_fwset) ? nbytes :
                              col.kind == 2 ? 0 : std::min<size_t>(nbytes, 4096);
                if (charge > static_cast<size_t>(budget - charged)) {
                    PyErr_SetString(PyExc_ValueError, "Check Point management evidence exceeds memory limits.");
                    return nullptr;
                }
                charged += static_cast<Py_ssize_t>(charge);
            }
            Owned row(PyDict_New());
            if (!row) return nullptr;
            for (const auto& col : columns) {
                auto raw = cells[col.index];
                Owned value;
                if (col.kind == 1 || col.kind == 4) {
                    Owned bytes(PyBytes_FromStringAndSize(raw.data(), static_cast<Py_ssize_t>(raw.size())));
                    if (!bytes) return nullptr;
                    value.reset(PyObject_CallFunctionObjArgs(callback, col.name, bytes.get(), nullptr));
                } else value.reset(compact_scalar(raw, col.kind, keep_fwset));
                if (!value || PyDict_SetItem(row.get(), col.name, value.get()) < 0) return nullptr;
            }
            if (PyList_Append(rows.get(), row.get()) < 0) return nullptr;
        }
        return Py_BuildValue("(On)", rows.get(), charged);
    } catch (const std::bad_alloc&) {
        return PyErr_NoMemory();
    }
}

// Events: close=0, named open=1, bare flag=2, unnamed open=3,
// quoted value=4, unquoted token=5. The Python frame parser owns redaction,
// depth/node checks and object construction. Non-ASCII uses the Python path.
PyObject* fwset_tokens(PyObject*, PyObject* args) {
    PyObject* text;
    Py_ssize_t limit;
    if (!PyArg_ParseTuple(args, "Un", &text, &limit)) return nullptr;
    if (!PyUnicode_IS_ASCII(text) || PyUnicode_GET_LENGTH(text) > 1024 * 1024 || limit < 0) {
        PyErr_SetString(PyExc_ValueError, "Unsupported FWSET token input.");
        return nullptr;
    }
    Py_ssize_t n;
    const char* data = PyUnicode_AsUTF8AndSize(text, &n);
    if (!data) return nullptr;
    PyObject* result = PyList_New(0);
    if (!result) return nullptr;
    auto emit = [&](int kind, PyObject* value) -> bool {
        if (!value) return false;
        PyObject* event = Py_BuildValue("(iO)", kind, value);
        Py_DECREF(value);
        if (!event) return false;
        int status = PyList_Append(result, event);
        Py_DECREF(event);
        return status == 0;
    };
    auto scalar = [&](Py_ssize_t start, Py_ssize_t end) {
        return PyUnicode_DecodeASCII(data + start, end - start, "strict");
    };
    auto delim = [](char c) { return ws(c) || c == '(' || c == ')' || c == '"'; };
    Py_ssize_t i = 0, count = 0;
    try {
        while (i < n) {
            while (i < n && ws(data[i])) ++i;
            if (i == n) break;
            if (++count > limit) { PyErr_SetString(PyExc_ValueError, "FWSET exceeds the token limit."); goto fail; }
            char c = data[i];
            if (c == ')' || c == '(') {
                ++i;
                if (!emit(c == ')' ? 0 : 3, Py_NewRef(Py_None))) goto fail;
            } else if (c == ':') {
                Py_ssize_t start = ++i;
                while (i < n && !delim(data[i])) ++i;
                Py_ssize_t end = i;
                while (i < n && ws(data[i])) ++i;
                bool open = i < n && data[i] == '(';
                if (open) ++i;
                if (!emit(open ? 1 : 2, scalar(start, end))) goto fail;
            } else if (c == '"') {
                ++i;
                std::string value;
                bool closed = false;
                while (i < n) {
                    c = data[i++];
                    if (c == '"') { closed = true; break; }
                    if (c == '\\') {
                        if (i == n) { PyErr_SetString(PyExc_ValueError, "Unterminated escape in FWSET quoted string."); goto fail; }
                        c = data[i++];
                        if (c == 'n') c = '\n'; else if (c == 't') c = '\t'; else if (c == 'r') c = '\r';
                    }
                    value.push_back(c);
                }
                if (!closed) { PyErr_SetString(PyExc_ValueError, "Unterminated FWSET quoted string."); goto fail; }
                if (!emit(4, PyUnicode_DecodeASCII(value.data(), static_cast<Py_ssize_t>(value.size()), "strict"))) goto fail;
            } else {
                Py_ssize_t start = i;
                while (i < n && !delim(data[i])) ++i;
                if (!emit(5, scalar(start, i))) goto fail;
            }
        }
    } catch (const std::bad_alloc&) {
        PyErr_NoMemory();
        goto fail;
    }
    return result;
fail:
    Py_DECREF(result);
    return nullptr;
}

constexpr std::array<std::string_view, 14> fields = {
    "uid", "type", "network_objects", "services", "rule", "rules", "rulebases",
    "source", "destination", "action", "disabled", "track", "members", "nat"
};

// Match the existing ASCII, case-insensitive line grammar. Optional quote and
// brace characters are deliberately independent, as in the Python regex.
PyObject* uid_value(std::string_view s, size_t p) {
    while (p < s.size() && horizontal(s[p])) ++p;
    if (p < s.size() && s[p] == '"') ++p;
    if (p < s.size() && s[p] == '{') ++p;
    if (s.size() - p < 36) return Py_NewRef(Py_None);
    char uid[36];
    for (size_t j = 0; j < 36; ++j) {
        char c = s[p + j];
        if (j == 8 || j == 13 || j == 18 || j == 23) {
            if (c != '-') return Py_NewRef(Py_None);
        } else if (hex(c) < 0) return Py_NewRef(Py_None);
        uid[j] = lower(c);
    }
    p += 36;
    if (p < s.size() && s[p] == '}') ++p;
    if (p < s.size() && s[p] == '"') ++p;
    while (p < s.size() && horizontal(s[p])) ++p;
    if (p == s.size() || s[p++] != ')') return Py_NewRef(Py_None);
    while (p < s.size() && horizontal(s[p])) ++p;
    if (p < s.size() && s[p] == '\r') ++p;
    if (p != s.size()) return Py_NewRef(Py_None);
    return PyBytes_FromStringAndSize(uid, 36);
}

bool header(std::string_view content, std::string_view name, size_t& value_start) {
    if (content.size() < name.size() + 2 || content[0] != ':' ||
        !equal_ci(content.substr(1, name.size()), name)) return false;
    size_t p = 1 + name.size();
    while (p < content.size() && horizontal(content[p])) ++p;
    if (p == content.size() || content[p] != '(') return false;
    value_start = p + 1;
    return true;
}

// The existing Python scanner owns the state and finalization. A batch
// transfers only indentation state, a candidate UID and completed UIDs.
PyObject* scan_rule_lines(PyObject*, PyObject* args) {
    PyObject *lines, *state;
    Py_ssize_t budget;
    if (!PyArg_ParseTuple(args, "OOn", &lines, &state, &budget)) return nullptr;
    if (!PyList_Check(lines) || budget < 0) {
        PyErr_SetString(PyExc_ValueError, "Invalid Check Point rule scan batch.");
        return nullptr;
    }
    Py_ssize_t rule_depth, child_depth, admin_depth;
    int admin_seen, ambiguous;
    PyObject* initial_uid;
    if (!PyArg_ParseTuple(state, "nnnpOp", &rule_depth, &child_depth, &admin_depth,
                          &admin_seen, &initial_uid, &ambiguous)) return nullptr;
    Owned uid(Py_NewRef(initial_uid));
    Owned completed(PyList_New(0));
    if (!completed) return nullptr;
    bool overflow = false;
    auto finish = [&]() -> bool {
        if (uid.get() != Py_None && !ambiguous) {
            if (PyList_Append(completed.get(), uid.get()) < 0) return false;
            if (PyList_GET_SIZE(completed.get()) > budget) overflow = true;
        }
        rule_depth = child_depth = admin_depth = -1;
        admin_seen = ambiguous = 0;
        uid.reset(Py_NewRef(Py_None));
        return true;
    };
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(lines) && !overflow; ++i) {
        char* data;
        Py_ssize_t n;
        if (PyBytes_AsStringAndSize(PyList_GET_ITEM(lines, i), &data, &n) < 0) return nullptr;
        if (n > 64 * 1024) continue;
        std::string_view line(data, static_cast<size_t>(n));
        size_t p = 0;
        Py_ssize_t depth = 0;
        while (p < line.size() && horizontal(line[p])) {
            depth += line[p++] == '\t' ? 8 - depth % 8 : 1;
        }
        auto content = line.substr(p);
        if (content.empty() || content[0] == '#') continue;
        bool blank = true;
        for (char c : content) {
            if (!(ws(c) || c == '\v' || c == '\f')) { blank = false; break; }
        }
        if (blank) continue;
        size_t value_start = 0;
        bool rule = header(content, "rule", value_start) || header(content, "rule_adtr", value_start);
        if (rule_depth < 0 && !rule) continue;
        if (rule_depth >= 0 && depth <= rule_depth && !finish()) return nullptr;
        if (overflow) break;
        if (rule) {
            if (!finish()) return nullptr;
            rule_depth = depth;
            continue;
        }
        if (rule_depth < 0) continue;
        if (admin_depth >= 0 && depth <= admin_depth) admin_depth = -1;
        if (content[0] != ':') continue;
        if (child_depth < 0 || depth < child_depth) child_depth = depth;
        if (depth == child_depth && header(content, "admininfo", value_start)) {
            if (admin_seen) ambiguous = 1;
            admin_seen = 1;
            admin_depth = depth;
        } else if (admin_depth >= 0 && header(content, "chkpf_uid", value_start)) {
            Owned candidate(uid_value(content, value_start));
            if (!candidate) return nullptr;
            if (candidate.get() != Py_None) {
                if (uid.get() != Py_None) ambiguous = 1;
                uid = std::move(candidate);
            }
        }
    }
    return Py_BuildValue("((nnniOi)O)", rule_depth, child_depth, admin_depth,
                         admin_seen, uid.get(), ambiguous,
                         overflow ? Py_None : completed.get());
}

// Consume complete lines from the existing bounded streaming reader. No
// archive paths, raw values or native text survive this function.
PyObject* scan_fields(PyObject*, PyObject* args) {
    PyObject* lines;
    int collect_uids;
    if (!PyArg_ParseTuple(args, "Op", &lines, &collect_uids)) return nullptr;
    if (!PyList_Check(lines)) { PyErr_SetString(PyExc_TypeError, "Expected native line list."); return nullptr; }
    std::array<Py_ssize_t, fields.size()> counts{};
    std::array<size_t, fields.size()> order{};
    size_t order_size = 0;
    PyObject* identities = PySet_New(nullptr);
    if (!identities) return nullptr;
    PyObject* result = nullptr;
    PyObject* counter = nullptr;
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(lines); ++i) {
        char* data;
        Py_ssize_t n;
        if (PyBytes_AsStringAndSize(PyList_GET_ITEM(lines, i), &data, &n) < 0) goto fail;
        if (n > 64 * 1024) continue;
        std::string_view line(data, static_cast<size_t>(n));
        size_t p = 0;
        while (p < line.size() && horizontal(line[p])) ++p;
        if (p == line.size() || line[p++] != ':') continue;
        size_t start = p;
        while (p < line.size() && !horizontal(line[p]) && line[p] != '(') ++p;
        auto field = line.substr(start, p - start);
        while (p < line.size() && horizontal(line[p])) ++p;
        if (p == line.size() || line[p++] != '(') continue;
        for (size_t k = 0; k < fields.size(); ++k) {
            if (!equal_ci(field, fields[k])) continue;
            if (!counts[k]) order[order_size++] = k;
            ++counts[k];
            if (k == 0 && collect_uids) {
                PyObject* uid = uid_value(line, p);
                if (!uid) goto fail;
                int status = uid == Py_None ? 0 : PySet_Add(identities, uid);
                Py_DECREF(uid);
                if (status < 0) goto fail;
            }
            break;
        }
    }
    counter = PyDict_New();
    if (!counter) goto fail;
    for (size_t index = 0; index < order_size; ++index) {
        size_t k = order[index];
        PyObject* value = PyLong_FromSsize_t(counts[k]);
        if (!value) goto fail;
        int status = PyDict_SetItemString(counter, fields[k].data(), value);
        Py_DECREF(value);
        if (status < 0) goto fail;
    }
    result = PyTuple_Pack(2, counter, identities);
fail:
    Py_XDECREF(counter);
    Py_DECREF(identities);
    return result;
}

// Exactly the necessary lexical interface-branch predicate used by Python.
// This deliberately also sees quoted text: FWSET parsing, not this filter,
// establishes direct ownership. Never skip a record on an inferred class.
bool interface_branch(std::string_view raw) {
    constexpr std::string_view marker = ":interfaces";
    auto blank = [](char c) { return ws(c) || c == '\v' || c == '\f'; };
    size_t pos = 0;
    while (pos < raw.size()) {
        const char* hit = static_cast<const char*>(std::memchr(
            raw.data() + pos, ':', raw.size() - pos));
        if (!hit) return false;
        pos = static_cast<size_t>(hit - raw.data());
        size_t next = pos + marker.size();
        if (next <= raw.size() &&
            (pos == 0 || blank(raw[pos - 1]) || raw[pos - 1] == '(' || raw[pos - 1] == ')') &&
            equal_ci(raw.substr(pos, marker.size()), marker)) {
            while (next < raw.size() && blank(raw[next])) ++next;
            if (next < raw.size() && raw[next++] == '(') {
                while (next < raw.size() && blank(raw[next])) ++next;
                if (next == raw.size() || raw[next] != ')') return true;
            }
        }
        ++pos;
    }
    return false;
}

// Scan a bounded raw byte chunk. Transfer only direct record boundary events,
// not individual tokens or raw object text. Python owns buffering, budgets,
// candidate parsing, diagnostics and reconciliation.
PyObject* scan_interface_impl(PyObject* args, bool prefilter) {
    PyObject *chunk, *state, *previous;
    if (!PyArg_ParseTuple(args, "OOO", &chunk, &state, &previous)) return nullptr;
    char *data, *prev;
    Py_ssize_t n, prev_n;
    if (PyBytes_AsStringAndSize(chunk, &data, &n) < 0 ||
        PyBytes_AsStringAndSize(previous, &prev, &prev_n) < 0) return nullptr;
    int depth, section, pending, record, quoted, escaped;
    if (!PyArg_ParseTuple(state, "iipipp", &depth, &section, &pending,
                          &record, &quoted, &escaped)) return nullptr;
    if (n > 1024 * 1024 || prev_n > 1 || depth < 0 || depth > 4096 ||
        section < -1 || section > depth || record < -1 || record > depth) {
        PyErr_SetString(PyExc_ValueError, "Invalid Check Point interface scan state.");
        return nullptr;
    }
    constexpr std::string_view marker = ":network_objects";
    auto blank = [](char c) { return ws(c) || c == '\v' || c == '\f'; };
    auto left_delimiter = [&](char c) { return blank(c) || c == '(' || c == ')'; };
    Owned events(PyList_New(0));
    if (!events) return nullptr;
    // Event kinds: 0 record start (inclusive), 1 record end (exclusive),
    // 2 section start, 3 complete noncandidate record (no buffer needed).
    // The original boundary API never emits kind 3.
    Py_ssize_t record_start = -1;
    auto emit = [&](int kind, Py_ssize_t offset) {
        Owned event(Py_BuildValue("(in)", kind, offset));
        return event && PyList_Append(events.get(), event.get()) == 0;
    };
    bool invalid = false;
    for (Py_ssize_t i = 0; i < n;) {
        const char c = data[i];
        if (quoted) {
            if (escaped) escaped = 0;
            else if (c == '\\') escaped = 1;
            else if (c == '"') quoted = 0;
            ++i;
            continue;
        }
        if (c == ':') {
            const auto len = static_cast<Py_ssize_t>(marker.size());
            const bool left = i > 0 ? left_delimiter(data[i - 1]) :
                prev_n == 0 || ws(prev[0]) || prev[0] == '(' || prev[0] == ')';
            if (left && n - i > len &&
                (ws(data[i + len]) || data[i + len] == '(') &&
                equal_ci(std::string_view(data + i, marker.size()), marker)) {
                pending = depth == 1 && section < 0;
                i += len;
                continue;
            }
        }
        if (c == '"') {
            pending = 0;
            quoted = 1;
        } else if (c == '(') {
            if (++depth > 4096) { invalid = true; break; }
            if (pending) {
                section = depth;
                if (!emit(2, i)) return nullptr;
            } else if (section >= 0 && depth == section + 1) {
                record = depth;
                if (prefilter) record_start = i;
                else if (!emit(0, i)) return nullptr;
            }
            pending = 0;
        } else if (c == ')') {
            pending = 0;
            if (depth <= 0) { invalid = true; break; }
            if (record == depth) {
                if (record_start >= 0) {
                    const auto length = i + 1 - record_start;
                    if (length <= 256 * 1024 && !interface_branch(std::string_view(
                            data + record_start, static_cast<size_t>(length)))) {
                        if (!emit(3, i + 1)) return nullptr;
                    } else {
                        if (!emit(0, record_start) || !emit(1, i + 1)) return nullptr;
                    }
                    record_start = -1;
                } else if (!emit(1, i + 1)) return nullptr;
                record = -1;
            }
            if (section == depth) section = -1;
            --depth;
        } else if (pending && !blank(c)) pending = 0;
        ++i;
    }
    // A partial record must still be buffered by Python for the next chunk.
    if (!invalid && record_start >= 0 && !emit(0, record_start)) return nullptr;
    return Py_BuildValue("((iiiiii)Oi)", depth, section, pending, record,
                         quoted, escaped, events.get(), static_cast<int>(invalid));
}

PyObject* scan_interface_boundaries(PyObject*, PyObject* args) {
    return scan_interface_impl(args, false);
}

PyObject* scan_interface_candidates(PyObject*, PyObject* args) {
    return scan_interface_impl(args, true);
}

// Match trailing :([A-Za-z_][A-Za-z_0-9]{0,79})\s*$ in the 160 bytes before '('.
std::string_view trailing_key(const char* tail, Py_ssize_t tail_n,
                              const char* data, Py_ssize_t pos,
                              char* buf) {
    const Py_ssize_t avail = std::min<Py_ssize_t>(160, tail_n + pos);
    const Py_ssize_t from_data = std::min<Py_ssize_t>(avail, pos);
    const Py_ssize_t from_tail = avail - from_data;
    if (from_tail > 0) std::memcpy(buf, tail + (tail_n - from_tail), static_cast<size_t>(from_tail));
    if (from_data > 0) std::memcpy(buf + from_tail, data + (pos - from_data), static_cast<size_t>(from_data));
    Py_ssize_t end = avail;
    while (end > 0 && (ws(buf[end - 1]) || buf[end - 1] == '\v' || buf[end - 1] == '\f')) --end;
    Py_ssize_t start = end;
    while (start > 0) {
        char c = buf[start - 1];
        bool ident = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                     (c >= '0' && c <= '9') || c == '_';
        if (!ident) break;
        --start;
    }
    const Py_ssize_t len = end - start;
    if (start == 0 || buf[start - 1] != ':' || len < 1 || len > 80) return {};
    char first = buf[start];
    if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || first == '_')) return {};
    for (Py_ssize_t i = start; i < end; ++i) buf[i] = lower(buf[i]);
    return std::string_view(buf + start, static_cast<size_t>(len));
}

bool is_object_section(std::string_view name) {
    return name == "network_objects" || name == "services" || name == "times" ||
           name == "communities" || name == "identity_roles" || name == "users" ||
           name == "ad_users" || name == "ad_groups" || name == "cp_administrators";
}

// Stream quote-aware direct native object/rule record boundaries without
// retaining raw text. Python owns buffering, FWSET parsing, budgets and counts.
PyObject* scan_object_boundaries(PyObject*, PyObject* args) {
    PyObject *chunk, *state, *tail_obj, *frames_obj;
    int rules;
    if (!PyArg_ParseTuple(args, "OOOOi", &chunk, &state, &tail_obj, &frames_obj, &rules)) return nullptr;
    char *data, *tail;
    Py_ssize_t n, tail_n;
    if (PyBytes_AsStringAndSize(chunk, &data, &n) < 0 ||
        PyBytes_AsStringAndSize(tail_obj, &tail, &tail_n) < 0) return nullptr;
    int depth, record_depth, quoted, escaped, in_record;
    PyObject* section_obj;
    if (!PyArg_ParseTuple(state, "iipppO", &depth, &record_depth, &quoted,
                          &escaped, &in_record, &section_obj)) return nullptr;
    if (n > 1024 * 1024 || tail_n > 160 || depth < 0 || depth > 4096 ||
        record_depth < -1 || record_depth > depth) {
        PyErr_SetString(PyExc_ValueError, "Invalid Check Point object scan state.");
        return nullptr;
    }
    if (!PyByteArray_Check(frames_obj)) {
        PyErr_SetString(PyExc_TypeError, "Expected bytearray for object scan frames.");
        return nullptr;
    }
    std::string_view section;
    std::string section_buf;
    if (section_obj != Py_None) {
        Py_ssize_t sec_n = 0;
        const char* sec_ptr = PyUnicode_AsUTF8AndSize(section_obj, &sec_n);
        if (!sec_ptr) return nullptr;
        section_buf.assign(sec_ptr, static_cast<size_t>(sec_n));
        section = section_buf;
    }

    // Event kinds: 0 record start (inclusive, label), 1 record end (exclusive, None).
    Owned events(PyList_New(0));
    if (!events) return nullptr;
    bool invalid = false;
    char key_buf[160];
    Py_ssize_t pos = 0;

    while (pos < n) {
        if (quoted) {
            if (escaped) {
                escaped = 0;
                ++pos;
                continue;
            }
            const char* p = data + pos;
            const Py_ssize_t rem = n - pos;
            const char* q = static_cast<const char*>(std::memchr(p, '"', static_cast<size_t>(rem)));
            const char* b = static_cast<const char*>(std::memchr(p, '\\', static_cast<size_t>(rem)));
            if (!q && !b) break;
            const char* hit = (!q) ? b : (!b) ? q : (q < b ? q : b);
            pos = static_cast<Py_ssize_t>(hit - data) + 1;
            if (*hit == '\\') escaped = 1;
            else quoted = 0;
            continue;
        }
        const char c = data[pos];
        if (c == '"') {
            quoted = 1;
            ++pos;
            continue;
        }
        if (c == '(') {
            if (rules) {
                std::string_view key = trailing_key(tail, tail_n, data, pos, key_buf);
                const Py_ssize_t flen = PyByteArray_GET_SIZE(frames_obj);
                const char* fdata = PyByteArray_AS_STRING(frames_obj);
                if (!in_record && key == "rule" && flen > 0 && fdata[flen - 1] == 1) {
                    in_record = 1;
                    record_depth = depth + 1;
                    Owned ev(Py_BuildValue("(ins)", 0, pos, "rule"));
                    if (!ev || PyList_Append(events.get(), ev.get()) < 0) return nullptr;
                }
                char tag = (key == "rnode") ? 1 : 0;
                if (PyByteArray_Resize(frames_obj, flen + 1) < 0) return nullptr;
                PyByteArray_AS_STRING(frames_obj)[flen] = tag;
            } else if (depth == 1) {
                std::string_view key = trailing_key(tail, tail_n, data, pos, key_buf);
                section_buf.assign(key);
                section = section_buf;
            } else if (depth == 2 && !section.empty() && is_object_section(section)) {
                in_record = 1;
                record_depth = 3;
                Owned label(PyUnicode_DecodeASCII(section.data(), static_cast<Py_ssize_t>(section.size()), "strict"));
                if (!label) return nullptr;
                Owned ev(Py_BuildValue("(inO)", 0, pos, label.get()));
                if (!ev || PyList_Append(events.get(), ev.get()) < 0) return nullptr;
            }
            ++pos;
            if (++depth > 4096) {
                invalid = true;
                break;
            }
            continue;
        }
        if (c == ')') {
            ++pos;
            if (depth <= 0) {
                invalid = true;
                break;
            }
            if (in_record && depth == record_depth) {
                Owned ev(Py_BuildValue("(inO)", 1, pos, Py_None));
                if (!ev || PyList_Append(events.get(), ev.get()) < 0) return nullptr;
                in_record = 0;
                record_depth = -1;
            }
            if (rules) {
                const Py_ssize_t flen = PyByteArray_GET_SIZE(frames_obj);
                if (flen <= 0) {
                    invalid = true;
                    break;
                }
                if (PyByteArray_Resize(frames_obj, flen - 1) < 0) return nullptr;
            } else if (depth == 2) {
                section_buf.clear();
                section = {};
            }
            --depth;
            continue;
        }
        ++pos;
    }

    Owned out_section(section.empty()
                          ? Py_NewRef(Py_None)
                          : PyUnicode_DecodeASCII(section.data(), static_cast<Py_ssize_t>(section.size()), "strict"));
    if (!out_section) return nullptr;
    return Py_BuildValue("((iiiiiO)Oi)", depth, record_depth, quoted, escaped,
                         in_record, out_section.get(), events.get(), static_cast<int>(invalid));
}

PyMethodDef methods[] = {
    {"copy_text", copy_text, METH_O, "Decode PostgreSQL COPY text."},
    {"compact_copy_rows", compact_copy_rows, METH_VARARGS, "Compact bounded allowlisted COPY rows."},
    {"fwset_tokens", fwset_tokens, METH_VARARGS, "Tokenize bounded ASCII FWSET."},
    {"scan_fields", scan_fields, METH_VARARGS, "Count structural fields and UID evidence."},
    {"scan_rule_lines", scan_rule_lines, METH_VARARGS, "Scan bounded candidate rule-order batches."},
    {"scan_interface_boundaries", scan_interface_boundaries, METH_VARARGS, "Scan bounded quote-aware native object boundaries."},
    {"scan_interface_candidates", scan_interface_candidates, METH_VARARGS, "Skip complete records without a lexical interface branch."},
    {"scan_object_boundaries", scan_object_boundaries, METH_VARARGS, "Scan bounded quote-aware native object/rule boundaries."},
    {nullptr, nullptr, 0, nullptr},
};
PyModuleDef module = {PyModuleDef_HEAD_INIT, "_checkpoint_native", nullptr, -1, methods};
} // namespace

PyMODINIT_FUNC PyInit__checkpoint_native() {
    PyObject* result = PyModule_Create(&module);
    if (result && PyModule_AddIntConstant(result, "API_VERSION", 3) < 0) {
        Py_DECREF(result);
        return nullptr;
    }
    return result;
}
