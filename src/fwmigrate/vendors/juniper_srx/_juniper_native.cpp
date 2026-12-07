#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <cstdint>
#include <string>
#include <string_view>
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

PyMethodDef kMethods[] = {
    {"tokenize_display_set", PyTokenizeDisplaySet, METH_VARARGS, "Tokenize JunOS display-set lines in C++17."},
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
