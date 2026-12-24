#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <cctype>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

// RAII wrapper for owned PyObject* references so C++ exceptions never leak Python objects.
class PyRef {
public:
    PyRef() noexcept = default;
    explicit PyRef(PyObject* p) noexcept : ptr_(p) {}
    ~PyRef() { Py_XDECREF(ptr_); }

    PyRef(const PyRef&) = delete;
    PyRef& operator=(const PyRef&) = delete;

    PyRef(PyRef&& other) noexcept : ptr_(other.ptr_) { other.ptr_ = nullptr; }
    PyRef& operator=(PyRef&& other) noexcept {
        if (this != &other) {
            Py_XDECREF(ptr_);
            ptr_ = other.ptr_;
            other.ptr_ = nullptr;
        }
        return *this;
    }

    PyObject* get() const noexcept { return ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

    PyObject* release() noexcept {
        PyObject* p = ptr_;
        ptr_ = nullptr;
        return p;
    }

private:
    PyObject* ptr_{nullptr};
};

enum class TokType : uint8_t {
    CONFIG = 0,
    EDIT,
    SET,
    UNSET,
    APPEND,
    NEXT,
    END,
    STRING,
    COMMENT,
    UNKNOWN,
};

const char* TokTypeName(TokType t) noexcept {
    switch (t) {
        case TokType::CONFIG: return "config";
        case TokType::EDIT: return "edit";
        case TokType::SET: return "set";
        case TokType::UNSET: return "unset";
        case TokType::APPEND: return "append";
        case TokType::NEXT: return "next";
        case TokType::END: return "end";
        case TokType::STRING: return "string";
        case TokType::COMMENT: return "comment";
        case TokType::UNKNOWN: return "unknown";
    }
    return "unknown";
}

inline bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view lower_b) noexcept {
    if (a.size() != lower_b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(a[i]);
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<unsigned char>(c + ('a' - 'A'));
        }
        if (static_cast<char>(c) != lower_b[i]) {
            return false;
        }
    }
    return true;
}

TokType ClassifyKeyword(std::string_view s) noexcept {
    switch (s.size()) {
        case 3:
            if (EqualsIgnoreCaseAscii(s, "set")) return TokType::SET;
            if (EqualsIgnoreCaseAscii(s, "end")) return TokType::END;
            break;
        case 4:
            if (EqualsIgnoreCaseAscii(s, "edit")) return TokType::EDIT;
            if (EqualsIgnoreCaseAscii(s, "next")) return TokType::NEXT;
            break;
        case 5:
            if (EqualsIgnoreCaseAscii(s, "unset")) return TokType::UNSET;
            break;
        case 6:
            if (EqualsIgnoreCaseAscii(s, "config")) return TokType::CONFIG;
            if (EqualsIgnoreCaseAscii(s, "append")) return TokType::APPEND;
            break;
        default:
            break;
    }
    return TokType::UNKNOWN;
}

inline bool IsSpaceTab(char c) noexcept {
    return c == ' ' || c == '\t';
}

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

struct NativeToken {
    TokType type;
    std::string value;
    Py_ssize_t line_number;
};

void SplitWhitespaceParts(std::string_view line, std::vector<std::string>& out) {
    out.clear();
    size_t i = 0;
    const size_t n = line.size();
    while (i < n) {
        while (i < n && IsAsciiWhitespace(line[i])) {
            ++i;
        }
        if (i >= n) {
            break;
        }
        size_t j = i;
        while (j < n && !IsAsciiWhitespace(line[j])) {
            ++j;
        }
        out.emplace_back(line.substr(i, j - i));
        i = j;
    }
}

bool TrySplitSimpleQuoted(std::string_view line, std::vector<std::string>& out) {
    out.clear();
    size_t i = 0;
    const size_t n = line.size();
    while (i < n) {
        while (i < n && IsSpaceTab(line[i])) {
            ++i;
        }
        if (i >= n) {
            break;
        }
        if (line[i] == '"') {
            const size_t close = line.find('"', i + 1);
            if (close == std::string_view::npos) {
                return false;
            }
            if (close + 1 < n && !IsSpaceTab(line[close + 1])) {
                return false;
            }
            out.emplace_back(line.substr(i + 1, close - (i + 1)));
            i = close + 1;
        } else {
            size_t j = i;
            while (j < n && !IsSpaceTab(line[j])) {
                if (line[j] == '"' || line[j] == '\'' || line[j] == '\\' ||
                    line[j] == '\r' || line[j] == '\n' || line[j] == '\v' || line[j] == '\f') {
                    return false;
                }
                ++j;
            }
            out.emplace_back(line.substr(i, j - i));
            i = j;
        }
    }
    return true;
}

void ScanLexicalState(std::string_view text, char& quote, bool& escaped) noexcept {
    for (char ch : text) {
        if (escaped) {
            escaped = false;
            continue;
        }
        if (quote == '\'') {
            if (ch == '\'') {
                quote = '\0';
            }
            continue;
        }
        if (ch == '\\') {
            escaped = true;
        } else if (quote == '\0' && (ch == '"' || ch == '\'')) {
            quote = ch;
        } else if (quote == '"' && ch == '"') {
            quote = '\0';
        }
    }
}

// POSIX shlex(posix=True, whitespace_split=True, commenters="")
bool SplitShlexPosix(std::string_view cmd, std::vector<std::string>& out, std::string& err_msg) {
    out.clear();
    std::string current;
    bool has_token = false;
    char quote = '\0';
    bool escaped = false;

    for (size_t i = 0; i < cmd.size(); ++i) {
        const char ch = cmd[i];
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
        if (IsAsciiWhitespace(ch)) {
            if (has_token) {
                out.push_back(std::move(current));
                current.clear();
                has_token = false;
            }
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
    if (quote != '\0') {
        err_msg = "No closing quotation";
        return false;
    }
    if (escaped) {
        err_msg = "No escaped character";
        return false;
    }
    if (has_token) {
        out.push_back(std::move(current));
    }
    return true;
}

void EmitParts(const std::vector<std::string>& parts, Py_ssize_t line_no, std::vector<NativeToken>& tokens) {
    if (parts.empty()) {
        return;
    }
    tokens.push_back(NativeToken{ClassifyKeyword(parts[0]), parts[0], line_no});
    for (size_t i = 1; i < parts.size(); ++i) {
        tokens.push_back(NativeToken{TokType::STRING, parts[i], line_no});
    }
}

struct ParseException : public std::runtime_error {
    bool is_tokenizer_error;
    explicit ParseException(const std::string& msg, bool tok_err = false)
        : std::runtime_error(msg), is_tokenizer_error(tok_err) {}
};

// Pure C++ tokenizer; never touches Python API and reports errors via out_err instead of throwing
// across Py_BEGIN_ALLOW_THREADS / Py_END_ALLOW_THREADS.
bool TokenizeFortiGate(
    std::string_view text,
    std::vector<NativeToken>& tokens,
    std::string& out_err) {
    tokens.reserve(text.size() / 12 + 16);
    std::vector<std::string_view> logical_lines;
    Py_ssize_t start_line = 0;
    char quote = '\0';
    bool escaped = false;
    std::vector<std::string> parts;
    std::string logical_buf;

    size_t pos = 0;
    const size_t n = text.size();
    Py_ssize_t line_no = 1;

    while (pos < n) {
        size_t line_end = pos;
        while (line_end < n && text[line_end] != '\n' && text[line_end] != '\r') {
            ++line_end;
        }
        std::string_view physical_line(text.data() + pos, line_end - pos);
        bool has_newline = false;
        if (line_end < n) {
            has_newline = true;
            if (text[line_end] == '\r' && line_end + 1 < n && text[line_end + 1] == '\n') {
                pos = line_end + 2;
            } else {
                pos = line_end + 1;
            }
        } else {
            pos = n;
        }

        if (logical_lines.empty()) {
            std::string_view stripped = TrimAscii(physical_line);
            if (stripped.empty()) {
                ++line_no;
                continue;
            }
            if (stripped.front() == '#') {
                tokens.push_back(NativeToken{TokType::COMMENT, std::string(stripped), line_no});
                ++line_no;
                continue;
            }
            const bool has_special =
                physical_line.find('"') != std::string_view::npos ||
                physical_line.find('\'') != std::string_view::npos ||
                physical_line.find('\\') != std::string_view::npos;
            if (!has_special) {
                SplitWhitespaceParts(physical_line, parts);
                EmitParts(parts, line_no, tokens);
                ++line_no;
                continue;
            }
            if (physical_line.find('\'') == std::string_view::npos &&
                physical_line.find('\\') == std::string_view::npos &&
                TrySplitSimpleQuoted(physical_line, parts)) {
                EmitParts(parts, line_no, tokens);
                ++line_no;
                continue;
            }
            start_line = line_no;
        }

        logical_lines.push_back(physical_line);
        ScanLexicalState(physical_line, quote, escaped);
        if (has_newline && escaped) {
            escaped = false;
        }
        if (quote != '\0' || escaped) {
            ++line_no;
            continue;
        }

        logical_buf.clear();
        for (size_t i = 0; i < logical_lines.size(); ++i) {
            if (i > 0) {
                logical_buf.push_back('\n');
            }
            logical_buf.append(logical_lines[i]);
        }
        std::string err_msg;
        if (!SplitShlexPosix(logical_buf, parts, err_msg)) {
            out_err = "Malformed syntax at line " + std::to_string(start_line) + ": " + err_msg;
            return false;
        }
        EmitParts(parts, start_line, tokens);
        logical_lines.clear();
        start_line = 0;
        quote = '\0';
        escaped = false;
        ++line_no;
    }

    if (!logical_lines.empty()) {
        logical_buf.clear();
        for (size_t i = 0; i < logical_lines.size(); ++i) {
            if (i > 0) {
                logical_buf.push_back('\n');
            }
            logical_buf.append(logical_lines[i]);
        }
        tokens.push_back(NativeToken{TokType::UNKNOWN, std::move(logical_buf), start_line});
    }
    return true;
}

struct NodeClasses {
    PyObject* tree_cls;
    PyObject* config_cls;
    PyObject* edit_cls;
    PyObject* command_cls;
    PyObject* unknown_cls;
    PyObject* comment_cls;
};

class NativeParser {
public:
    NativeParser(const std::vector<NativeToken>& tokens, const NodeClasses& classes)
        : tokens_(tokens), cls_(classes) {}

    PyObject* Parse() {
        PyRef configs(PyList_New(0));
        PyRef comments(PyList_New(0));
        PyRef unknowns(PyList_New(0));
        if (!configs || !comments || !unknowns) {
            return nullptr;
        }

        while (const NativeToken* tok = Peek()) {
            if (tok->type == TokType::COMMENT) {
                const NativeToken& c = Consume(TokType::COMMENT);
                PyRef node(MakeCommentNode(c));
                if (!node || PyList_Append(comments.get(), node.get()) < 0) {
                    return nullptr;
                }
                continue;
            }
            if (tok->type == TokType::CONFIG) {
                PyRef node(ParseConfig());
                if (!node || PyList_Append(configs.get(), node.get()) < 0) {
                    return nullptr;
                }
                continue;
            }
            if (tok->type == TokType::UNKNOWN) {
                PyRef node(ParseUnknownCommand());
                if (!node || PyList_Append(unknowns.get(), node.get()) < 0) {
                    return nullptr;
                }
                continue;
            }
            throw ParseException(
                "Unexpected token '" + std::string(TokTypeName(tok->type)) +
                "' at line " + std::to_string(tok->line_number) + ": '" + tok->value + "'");
        }

        return PyObject_CallFunctionObjArgs(
            cls_.tree_cls, configs.get(), comments.get(), unknowns.get(), nullptr);
    }

private:
    const std::vector<NativeToken>& tokens_;
    const NodeClasses& cls_;
    size_t idx_{0};

    const NativeToken* Peek() const noexcept {
        return idx_ < tokens_.size() ? &tokens_[idx_] : nullptr;
    }

    const NativeToken* NextToken() noexcept {
        return idx_ < tokens_.size() ? &tokens_[idx_++] : nullptr;
    }

    const NativeToken& Consume(TokType expected) {
        const NativeToken* tok = NextToken();
        if (!tok) {
            throw ParseException("Expected '" + std::string(TokTypeName(expected)) + "', but reached end of input");
        }
        if (tok->type != expected) {
            throw ParseException(
                "Expected '" + std::string(TokTypeName(expected)) + "' at line " +
                std::to_string(tok->line_number) + ", got '" +
                std::string(TokTypeName(tok->type)) + "' ('" + tok->value + "')");
        }
        return *tok;
    }

    void ReadLineValues(Py_ssize_t line_no, std::vector<std::string_view>& out) {
        out.clear();
        while (idx_ < tokens_.size()) {
            const NativeToken& t = tokens_[idx_];
            if (t.type != TokType::STRING || t.line_number != line_no) {
                break;
            }
            out.push_back(t.value);
            ++idx_;
        }
    }

    static PyObject* PyStr(std::string_view sv) {
        return PyUnicode_FromStringAndSize(sv.data(), static_cast<Py_ssize_t>(sv.size()));
    }

    PyObject* MakeCommentNode(const NativeToken& tok) {
        PyRef val(PyStr(tok.value));
        PyRef ln(PyLong_FromSsize_t(tok.line_number));
        if (!val || !ln) {
            return nullptr;
        }
        return PyObject_CallFunctionObjArgs(cls_.comment_cls, val.get(), ln.get(), nullptr);
    }

    PyObject* ParseCommand() {
        const NativeToken* tok = NextToken();
        if (!tok) {
            throw ParseException("Unexpected end of token stream");
        }
        if (tok->type != TokType::SET && tok->type != TokType::UNSET && tok->type != TokType::APPEND) {
            throw ParseException("Expected command token, got '" + std::string(TokTypeName(tok->type)) + "'");
        }
        std::vector<std::string_view> vals;
        ReadLineValues(tok->line_number, vals);
        if (vals.empty()) {
            throw ParseException(
                "Missing key after '" + tok->value + "' at line " + std::to_string(tok->line_number));
        }
        PyRef op(PyStr(TokTypeName(tok->type)));
        PyRef key(PyStr(vals[0]));
        PyRef py_vals(PyList_New(static_cast<Py_ssize_t>(vals.size() - 1)));
        PyRef ln(PyLong_FromSsize_t(tok->line_number));
        if (!op || !key || !py_vals || !ln) {
            return nullptr;
        }
        for (size_t i = 1; i < vals.size(); ++i) {
            PyObject* s = PyStr(vals[i]);
            if (!s) {
                return nullptr;
            }
            PyList_SET_ITEM(py_vals.get(), static_cast<Py_ssize_t>(i - 1), s);
        }
        return PyObject_CallFunctionObjArgs(
            cls_.command_cls, op.get(), key.get(), py_vals.get(), ln.get(), nullptr);
    }

    PyObject* ParseUnknownCommand() {
        const NativeToken& tok = Consume(TokType::UNKNOWN);
        std::vector<std::string_view> vals;
        ReadLineValues(tok.line_number, vals);
        PyRef kw(PyStr(tok.value));
        PyRef py_vals(PyList_New(static_cast<Py_ssize_t>(vals.size())));
        PyRef ln(PyLong_FromSsize_t(tok.line_number));
        if (!kw || !py_vals || !ln) {
            return nullptr;
        }
        for (size_t i = 0; i < vals.size(); ++i) {
            PyObject* s = PyStr(vals[i]);
            if (!s) {
                return nullptr;
            }
            PyList_SET_ITEM(py_vals.get(), static_cast<Py_ssize_t>(i), s);
        }
        return PyObject_CallFunctionObjArgs(
            cls_.unknown_cls, kw.get(), py_vals.get(), ln.get(), nullptr);
    }

    PyObject* ParseEdit() {
        const NativeToken& edit_tok = Consume(TokType::EDIT);
        std::vector<std::string_view> vals;
        ReadLineValues(edit_tok.line_number, vals);
        if (vals.empty()) {
            throw ParseException(
                "Missing identifier after 'edit' at line " + std::to_string(edit_tok.line_number));
        }
        std::string name;
        for (size_t i = 0; i < vals.size(); ++i) {
            if (i > 0) name.push_back(' ');
            name.append(vals[i]);
        }

        PyRef commands(PyList_New(0));
        PyRef children(PyList_New(0));
        PyRef comments(PyList_New(0));
        if (!commands || !children || !comments) {
            return nullptr;
        }

        while (const NativeToken* tok = Peek()) {
            if (tok->type == TokType::NEXT) {
                const NativeToken& end_tok = Consume(TokType::NEXT);
                PyRef py_name(PyStr(name));
                PyRef s_ln(PyLong_FromSsize_t(edit_tok.line_number));
                PyRef e_ln(PyLong_FromSsize_t(end_tok.line_number));
                if (!py_name || !s_ln || !e_ln) {
                    return nullptr;
                }
                return PyObject_CallFunctionObjArgs(
                    cls_.edit_cls,
                    py_name.get(),
                    commands.get(),
                    children.get(),
                    comments.get(),
                    s_ln.get(),
                    e_ln.get(),
                    nullptr);
            }
            if (tok->type == TokType::CONFIG) {
                PyRef child(ParseConfig());
                if (!child || PyList_Append(children.get(), child.get()) < 0) {
                    return nullptr;
                }
                continue;
            }
            if (tok->type == TokType::SET || tok->type == TokType::UNSET || tok->type == TokType::APPEND) {
                PyRef cmd(ParseCommand());
                if (!cmd || PyList_Append(commands.get(), cmd.get()) < 0) {
                    return nullptr;
                }
                continue;
            }
            if (tok->type == TokType::COMMENT) {
                const NativeToken& c = Consume(TokType::COMMENT);
                PyRef cnode(MakeCommentNode(c));
                if (!cnode || PyList_Append(comments.get(), cnode.get()) < 0) {
                    return nullptr;
                }
                continue;
            }
            if (tok->type == TokType::EDIT) {
                throw ParseException(
                    "Nested 'edit' without closing previous edit at line " + std::to_string(tok->line_number));
            }
            if (tok->type == TokType::END) {
                throw ParseException(
                    "Expected 'next' before 'end' for edit '" + name + "' started at line " +
                    std::to_string(edit_tok.line_number));
            }
            if (tok->type == TokType::UNKNOWN) {
                PyRef cmd(ParseUnknownCommand());
                if (!cmd || PyList_Append(commands.get(), cmd.get()) < 0) {
                    return nullptr;
                }
                continue;
            }
            throw ParseException(
                "Unexpected token inside edit '" + name + "': '" +
                std::string(TokTypeName(tok->type)) + "' at line " + std::to_string(tok->line_number));
        }

        throw ParseException(
            "Unterminated edit '" + name + "' starting at line " + std::to_string(edit_tok.line_number));
    }

    PyObject* ParseConfig() {
        const NativeToken& cfg_tok = Consume(TokType::CONFIG);
        std::vector<std::string_view> vals;
        ReadLineValues(cfg_tok.line_number, vals);
        if (vals.empty()) {
            throw ParseException(
                "Missing section name after 'config' at line " + std::to_string(cfg_tok.line_number));
        }
        std::string name;
        for (size_t i = 0; i < vals.size(); ++i) {
            if (i > 0) name.push_back(' ');
            name.append(vals[i]);
        }

        PyRef commands(PyList_New(0));
        PyRef edits(PyList_New(0));
        PyRef children(PyList_New(0));
        PyRef comments(PyList_New(0));
        if (!commands || !edits || !children || !comments) {
            return nullptr;
        }

        while (const NativeToken* tok = Peek()) {
            if (tok->type == TokType::END) {
                const NativeToken& end_tok = Consume(TokType::END);
                PyRef py_name(PyStr(name));
                PyRef s_ln(PyLong_FromSsize_t(cfg_tok.line_number));
                PyRef e_ln(PyLong_FromSsize_t(end_tok.line_number));
                if (!py_name || !s_ln || !e_ln) {
                    return nullptr;
                }
                return PyObject_CallFunctionObjArgs(
                    cls_.config_cls,
                    py_name.get(),
                    commands.get(),
                    edits.get(),
                    children.get(),
                    comments.get(),
                    s_ln.get(),
                    e_ln.get(),
                    nullptr);
            }
            if (tok->type == TokType::EDIT) {
                PyRef ed(ParseEdit());
                if (!ed || PyList_Append(edits.get(), ed.get()) < 0) {
                    return nullptr;
                }
                continue;
            }
            if (tok->type == TokType::CONFIG) {
                PyRef child(ParseConfig());
                if (!child || PyList_Append(children.get(), child.get()) < 0) {
                    return nullptr;
                }
                continue;
            }
            if (tok->type == TokType::SET || tok->type == TokType::UNSET || tok->type == TokType::APPEND) {
                PyRef cmd(ParseCommand());
                if (!cmd || PyList_Append(commands.get(), cmd.get()) < 0) {
                    return nullptr;
                }
                continue;
            }
            if (tok->type == TokType::COMMENT) {
                const NativeToken& c = Consume(TokType::COMMENT);
                PyRef cnode(MakeCommentNode(c));
                if (!cnode || PyList_Append(comments.get(), cnode.get()) < 0) {
                    return nullptr;
                }
                continue;
            }
            if (tok->type == TokType::UNKNOWN) {
                PyRef cmd(ParseUnknownCommand());
                if (!cmd || PyList_Append(commands.get(), cmd.get()) < 0) {
                    return nullptr;
                }
                continue;
            }
            throw ParseException(
                "Unexpected token inside config '" + name + "': '" +
                std::string(TokTypeName(tok->type)) + "' at line " + std::to_string(tok->line_number));
        }

        throw ParseException(
            "Unterminated config '" + name + "' starting at line " + std::to_string(cfg_tok.line_number));
    }
};

PyObject* PyParseFortiGateConfig(PyObject* /*self*/, PyObject* args) {
    const char* text_ptr = nullptr;
    Py_ssize_t text_len = 0;
    NodeClasses classes{};
    PyObject* tokenizer_err_cls = nullptr;
    PyObject* parser_err_cls = nullptr;

    if (!PyArg_ParseTuple(
            args,
            "s#OOOOOOOO",
            &text_ptr,
            &text_len,
            &classes.tree_cls,
            &classes.config_cls,
            &classes.edit_cls,
            &classes.command_cls,
            &classes.unknown_cls,
            &classes.comment_cls,
            &tokenizer_err_cls,
            &parser_err_cls)) {
        return nullptr;
    }

    std::vector<NativeToken> tokens;
    std::string tok_err;
    bool tok_ok = false;

    Py_BEGIN_ALLOW_THREADS
    tok_ok = TokenizeFortiGate(
        std::string_view(text_ptr, static_cast<size_t>(text_len)), tokens, tok_err);
    Py_END_ALLOW_THREADS

    if (!tok_ok) {
        PyErr_SetString(tokenizer_err_cls, tok_err.c_str());
        return nullptr;
    }

    try {
        NativeParser parser(tokens, classes);
        return parser.Parse();
    } catch (const ParseException& exc) {
        PyErr_SetString(exc.is_tokenizer_error ? tokenizer_err_cls : parser_err_cls, exc.what());
        return nullptr;
    }
}

PyMethodDef kMethods[] = {
    {"parse_fortigate_config", PyParseFortiGateConfig, METH_VARARGS, "Tokenize and parse FortiGate CLI text in C++17."},
    {nullptr, nullptr, 0, nullptr},
};

struct PyModuleDef kModuleDef = {
    PyModuleDef_HEAD_INIT,
    "_fortigate_native",
    "Native C++17 tokenizer and parser for FortiGate configs.",
    -1,
    kMethods,
};

}  // namespace

PyMODINIT_FUNC PyInit__fortigate_native(void) {
    return PyModule_Create(&kModuleDef);
}
