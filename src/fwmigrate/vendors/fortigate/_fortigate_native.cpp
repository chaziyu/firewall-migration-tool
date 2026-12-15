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

    PyObject* ParseEdit(bool allow_implicit_end) {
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
                if (allow_implicit_end) {
                    PyRef py_name(PyStr(name));
                    PyRef s_ln(PyLong_FromSsize_t(edit_tok.line_number));
                    PyRef e_ln(PyLong_FromSsize_t(tok->line_number));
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
                PyRef ed(ParseEdit(name == "vdom"));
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

constexpr const char* kCompactAstCapsuleName = "fwmigrate.fortigate_ast";

struct CompactSlice {
    uint32_t offset = 0;
    uint32_t length = 0;
    bool is_owned = false;
};

struct CompactCommand {
    CompactSlice op;
    CompactSlice key;
    uint32_t val_start = 0;
    uint32_t val_count = 0;
    Py_ssize_t line_number = 0;
    bool is_unknown = false;
};

struct CompactComment {
    CompactSlice value;
    Py_ssize_t line_number = 0;
};

struct CompactEdit {
    CompactSlice name;
    Py_ssize_t start_line = 0;
    Py_ssize_t end_line = 0;
    std::vector<uint32_t> commands;
    std::vector<uint32_t> children;
    std::vector<uint32_t> comments;
};

struct CompactConfig {
    CompactSlice name;
    Py_ssize_t start_line = 0;
    Py_ssize_t end_line = 0;
    std::vector<uint32_t> commands;
    std::vector<uint32_t> edits;
    std::vector<uint32_t> children;
    std::vector<uint32_t> comments;
};

struct CompactAST {
    std::string source;
    std::vector<std::string> owned_strings;
    std::vector<CompactSlice> value_slices;
    std::vector<CompactCommand> commands;
    std::vector<CompactComment> comments;
    std::vector<CompactEdit> edits;
    std::vector<CompactConfig> configs;
    std::vector<uint32_t> top_configs;
    std::vector<uint32_t> top_comments;
    std::vector<uint32_t> top_unknown_commands;
    bool released = false;

    CompactSlice MakeSlice(std::string_view sv) {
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

    CompactSlice MakeOwnedSlice(std::string s) {
        if (s.empty()) {
            return CompactSlice{0, 0, false};
        }
        const uint32_t idx = static_cast<uint32_t>(owned_strings.size());
        const uint32_t len = static_cast<uint32_t>(s.size());
        owned_strings.push_back(std::move(s));
        return CompactSlice{idx, len, true};
    }

    std::string_view View(const CompactSlice& s) const noexcept {
        if (s.length == 0) {
            return std::string_view();
        }
        if (s.is_owned) {
            return std::string_view(owned_strings[s.offset]);
        }
        return std::string_view(source.data() + s.offset, s.length);
    }

    void Release() noexcept {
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

    size_t MemoryUsageBytes() const noexcept {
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
};

class CompactParser {
public:
    CompactParser(const std::vector<NativeToken>& tokens, CompactAST& ast)
        : tokens_(tokens), ast_(ast) {}

    void Parse() {
        while (const NativeToken* tok = Peek()) {
            if (tok->type == TokType::COMMENT) {
                const NativeToken& c = Consume(TokType::COMMENT);
                ast_.top_comments.push_back(AddComment(c));
                continue;
            }
            if (tok->type == TokType::CONFIG) {
                ast_.top_configs.push_back(ParseConfig());
                continue;
            }
            if (tok->type == TokType::UNKNOWN) {
                ast_.top_unknown_commands.push_back(ParseUnknownCommand());
                continue;
            }
            throw ParseException(
                "Unexpected token '" + std::string(TokTypeName(tok->type)) +
                "' at line " + std::to_string(tok->line_number) + ": '" + tok->value + "'");
        }
    }

private:
    const std::vector<NativeToken>& tokens_;
    CompactAST& ast_;
    size_t idx_{0};

    const NativeToken* Peek() const noexcept {
        return idx_ < tokens_.size() ? &tokens_[idx_] : nullptr;
    }

    const NativeToken& Consume(TokType expected) {
        if (idx_ >= tokens_.size()) {
            throw ParseException(
                std::string("Expected '") + TokTypeName(expected) + "', but reached end of input");
        }
        const NativeToken& tok = tokens_[idx_++];
        if (tok.type != expected) {
            throw ParseException(
                std::string("Expected '") + TokTypeName(expected) + "' at line " +
                std::to_string(tok.line_number) + ", got '" + TokTypeName(tok.type) +
                "' ('" + tok.value + "')");
        }
        return tok;
    }

    void ReadLineValues(Py_ssize_t line_number, std::vector<std::string_view>& out) {
        out.clear();
        while (idx_ < tokens_.size()) {
            const NativeToken& tok = tokens_[idx_];
            if (tok.type != TokType::STRING || tok.line_number != line_number) break;
            out.emplace_back(tok.value);
            ++idx_;
        }
    }

    uint32_t AddComment(const NativeToken& tok) {
        const uint32_t id = static_cast<uint32_t>(ast_.comments.size());
        ast_.comments.push_back(CompactComment{ast_.MakeSlice(tok.value), tok.line_number});
        return id;
    }

    uint32_t ParseCommand() {
        const NativeToken& op_tok = tokens_[idx_++];
        const NativeToken* key_tok = Peek();
        if (!key_tok || key_tok->type != TokType::STRING || key_tok->line_number != op_tok.line_number) {
            throw ParseException(
                std::string("Missing key after '") + TokTypeName(op_tok.type) +
                "' at line " + std::to_string(op_tok.line_number));
        }
        ++idx_;
        std::vector<std::string_view> vals;
        ReadLineValues(op_tok.line_number, vals);
        const uint32_t vstart = static_cast<uint32_t>(ast_.value_slices.size());
        for (std::string_view v : vals) {
            ast_.value_slices.push_back(ast_.MakeSlice(v));
        }
        const uint32_t cmd_id = static_cast<uint32_t>(ast_.commands.size());
        ast_.commands.push_back(CompactCommand{
            ast_.MakeSlice(TokTypeName(op_tok.type)),
            ast_.MakeSlice(key_tok->value),
            vstart,
            static_cast<uint32_t>(vals.size()),
            op_tok.line_number,
            false,
        });
        return cmd_id;
    }

    uint32_t ParseUnknownCommand() {
        const NativeToken& kw_tok = Consume(TokType::UNKNOWN);
        std::vector<std::string_view> vals;
        ReadLineValues(kw_tok.line_number, vals);
        const uint32_t vstart = static_cast<uint32_t>(ast_.value_slices.size());
        for (std::string_view v : vals) {
            ast_.value_slices.push_back(ast_.MakeSlice(v));
        }
        const uint32_t cmd_id = static_cast<uint32_t>(ast_.commands.size());
        ast_.commands.push_back(CompactCommand{
            ast_.MakeSlice(kw_tok.value),
            CompactSlice{},
            vstart,
            static_cast<uint32_t>(vals.size()),
            kw_tok.line_number,
            true,
        });
        return cmd_id;
    }

    uint32_t ParseEdit(bool allow_implicit_end) {
        const NativeToken& edit_tok = Consume(TokType::EDIT);
        std::vector<std::string_view> vals;
        ReadLineValues(edit_tok.line_number, vals);
        if (vals.empty()) {
            throw ParseException(
                "Missing identifier after 'edit' at line " + std::to_string(edit_tok.line_number));
        }
        CompactSlice name_slice;
        std::string joined_name;
        if (vals.size() == 1) {
            name_slice = ast_.MakeSlice(vals[0]);
            joined_name.assign(vals[0]);
        } else {
            for (size_t i = 0; i < vals.size(); ++i) {
                if (i > 0) joined_name.push_back(' ');
                joined_name.append(vals[i]);
            }
            name_slice = ast_.MakeOwnedSlice(joined_name);
        }

        const uint32_t edit_id = static_cast<uint32_t>(ast_.edits.size());
        ast_.edits.emplace_back();
        ast_.edits[edit_id].name = name_slice;
        ast_.edits[edit_id].start_line = edit_tok.line_number;

        while (const NativeToken* tok = Peek()) {
            if (tok->type == TokType::NEXT) {
                const NativeToken& end_tok = Consume(TokType::NEXT);
                ast_.edits[edit_id].end_line = end_tok.line_number;
                return edit_id;
            }
            if (tok->type == TokType::CONFIG) {
                const uint32_t child_id = ParseConfig();
                ast_.edits[edit_id].children.push_back(child_id);
                continue;
            }
            if (tok->type == TokType::SET || tok->type == TokType::UNSET || tok->type == TokType::APPEND) {
                const uint32_t cmd_id = ParseCommand();
                ast_.edits[edit_id].commands.push_back(cmd_id);
                continue;
            }
            if (tok->type == TokType::COMMENT) {
                const NativeToken& c = Consume(TokType::COMMENT);
                const uint32_t cid = AddComment(c);
                ast_.edits[edit_id].comments.push_back(cid);
                continue;
            }
            if (tok->type == TokType::EDIT) {
                throw ParseException(
                    "Nested 'edit' without closing previous edit at line " + std::to_string(tok->line_number));
            }
            if (tok->type == TokType::END) {
                if (allow_implicit_end) {
                    ast_.edits[edit_id].end_line = tok->line_number;
                    return edit_id;
                }
                throw ParseException(
                    "Expected 'next' before 'end' for edit '" + joined_name + "' started at line " +
                    std::to_string(edit_tok.line_number));
            }
            if (tok->type == TokType::UNKNOWN) {
                const uint32_t cmd_id = ParseUnknownCommand();
                ast_.edits[edit_id].commands.push_back(cmd_id);
                continue;
            }
            throw ParseException(
                "Unexpected token inside edit '" + joined_name + "': '" +
                std::string(TokTypeName(tok->type)) + "' at line " + std::to_string(tok->line_number));
        }

        throw ParseException(
            "Unterminated edit '" + joined_name + "' starting at line " + std::to_string(edit_tok.line_number));
    }

    uint32_t ParseConfig() {
        const NativeToken& cfg_tok = Consume(TokType::CONFIG);
        std::vector<std::string_view> vals;
        ReadLineValues(cfg_tok.line_number, vals);
        if (vals.empty()) {
            throw ParseException(
                "Missing section name after 'config' at line " + std::to_string(cfg_tok.line_number));
        }
        CompactSlice name_slice;
        std::string joined_name;
        if (vals.size() == 1) {
            name_slice = ast_.MakeSlice(vals[0]);
            joined_name.assign(vals[0]);
        } else {
            for (size_t i = 0; i < vals.size(); ++i) {
                if (i > 0) joined_name.push_back(' ');
                joined_name.append(vals[i]);
            }
            name_slice = ast_.MakeOwnedSlice(joined_name);
        }
        const bool is_vdom = (joined_name == "vdom");

        const uint32_t cfg_id = static_cast<uint32_t>(ast_.configs.size());
        ast_.configs.emplace_back();
        ast_.configs[cfg_id].name = name_slice;
        ast_.configs[cfg_id].start_line = cfg_tok.line_number;

        while (const NativeToken* tok = Peek()) {
            if (tok->type == TokType::END) {
                const NativeToken& end_tok = Consume(TokType::END);
                ast_.configs[cfg_id].end_line = end_tok.line_number;
                return cfg_id;
            }
            if (tok->type == TokType::EDIT) {
                const uint32_t ed_id = ParseEdit(is_vdom);
                ast_.configs[cfg_id].edits.push_back(ed_id);
                continue;
            }
            if (tok->type == TokType::CONFIG) {
                const uint32_t ch_id = ParseConfig();
                ast_.configs[cfg_id].children.push_back(ch_id);
                continue;
            }
            if (tok->type == TokType::SET || tok->type == TokType::UNSET || tok->type == TokType::APPEND) {
                const uint32_t cmd_id = ParseCommand();
                ast_.configs[cfg_id].commands.push_back(cmd_id);
                continue;
            }
            if (tok->type == TokType::COMMENT) {
                const NativeToken& c = Consume(TokType::COMMENT);
                const uint32_t cid = AddComment(c);
                ast_.configs[cfg_id].comments.push_back(cid);
                continue;
            }
            if (tok->type == TokType::UNKNOWN) {
                const uint32_t cmd_id = ParseUnknownCommand();
                ast_.configs[cfg_id].commands.push_back(cmd_id);
                continue;
            }
            throw ParseException(
                "Unexpected token inside config '" + joined_name + "': '" +
                std::string(TokTypeName(tok->type)) + "' at line " + std::to_string(tok->line_number));
        }

        throw ParseException(
            "Unterminated config '" + joined_name + "' starting at line " + std::to_string(cfg_tok.line_number));
    }
};

void DeleteCompactAST(PyObject* capsule) {
    delete static_cast<CompactAST*>(PyCapsule_GetPointer(capsule, kCompactAstCapsuleName));
}

CompactAST* UnwrapCompactAST(PyObject* capsule) {
    if (!PyCapsule_IsValid(capsule, kCompactAstCapsuleName)) {
        PyErr_SetString(PyExc_TypeError, "Expected a valid CompactAST capsule");
        return nullptr;
    }
    return static_cast<CompactAST*>(PyCapsule_GetPointer(capsule, kCompactAstCapsuleName));
}

PyObject* PyParseFortiGateCompact(PyObject* /*self*/, PyObject* args) {
    const char* text_ptr = nullptr;
    Py_ssize_t text_len = 0;
    PyObject* tokenizer_err_cls = nullptr;
    PyObject* parser_err_cls = nullptr;
    if (!PyArg_ParseTuple(args, "s#OO", &text_ptr, &text_len, &tokenizer_err_cls, &parser_err_cls)) {
        return nullptr;
    }

    CompactAST* ast = nullptr;
    try {
        ast = new CompactAST();
        ast->source.assign(text_ptr, static_cast<size_t>(text_len));

        std::string err_msg;
        bool is_tok_err = false;
        bool ok = false;

        Py_BEGIN_ALLOW_THREADS
        std::vector<NativeToken> tokens;
        ok = TokenizeFortiGate(ast->source, tokens, err_msg);
        if (!ok) {
            is_tok_err = true;
        } else {
            try {
                CompactParser parser(tokens, *ast);
                parser.Parse();
                std::vector<NativeToken>().swap(tokens);
            } catch (const ParseException& exc) {
                ok = false;
                is_tok_err = exc.is_tokenizer_error;
                err_msg = exc.what();
            }
        }
        Py_END_ALLOW_THREADS

        if (!ok) {
            delete ast;
            PyErr_SetString(is_tok_err ? tokenizer_err_cls : parser_err_cls, err_msg.c_str());
            return nullptr;
        }

        PyObject* capsule = PyCapsule_New(ast, kCompactAstCapsuleName, DeleteCompactAST);
        if (!capsule) {
            delete ast;
            return nullptr;
        }
        return capsule;
    } catch (const std::bad_alloc&) {
        delete ast;
        return PyErr_NoMemory();
    } catch (const std::exception& exc) {
        delete ast;
        PyErr_SetString(PyExc_RuntimeError, exc.what());
        return nullptr;
    }
}

PyObject* PyStrView(std::string_view sv) {
    return PyUnicode_FromStringAndSize(sv.data(), static_cast<Py_ssize_t>(sv.size()));
}

PyObject* MaterializeCommandList(
    const CompactAST& ast,
    const std::vector<uint32_t>& cmd_ids,
    PyObject* cmd_cls,
    PyObject* unknown_cls
) {
    PyRef list(PyList_New(static_cast<Py_ssize_t>(cmd_ids.size())));
    if (!list) return nullptr;
    for (size_t i = 0; i < cmd_ids.size(); ++i) {
        const CompactCommand& c = ast.commands[cmd_ids[i]];
        PyRef vals(PyList_New(static_cast<Py_ssize_t>(c.val_count)));
        if (!vals) return nullptr;
        for (uint32_t j = 0; j < c.val_count; ++j) {
            PyRef v(PyStrView(ast.View(ast.value_slices[c.val_start + j])));
            if (!v) return nullptr;
            PyList_SET_ITEM(vals.get(), static_cast<Py_ssize_t>(j), v.release());
        }
        PyRef ln(PyLong_FromLong(c.line_number));
        PyRef op(PyStrView(ast.View(c.op)));
        if (!ln || !op) return nullptr;
        PyObject* node = nullptr;
        if (c.is_unknown) {
            node = PyObject_CallFunctionObjArgs(unknown_cls, op.get(), vals.get(), ln.get(), nullptr);
        } else {
            PyRef key(PyStrView(ast.View(c.key)));
            if (!key) return nullptr;
            node = PyObject_CallFunctionObjArgs(cmd_cls, op.get(), key.get(), vals.get(), ln.get(), nullptr);
        }
        if (!node) return nullptr;
        PyList_SET_ITEM(list.get(), static_cast<Py_ssize_t>(i), node);
    }
    return list.release();
}

PyObject* PyCompactGetTopInfo(PyObject* /*self*/, PyObject* capsule) {
    const CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    PyRef top_cfgs(PyTuple_New(static_cast<Py_ssize_t>(ast->top_configs.size())));
    PyRef top_cmts(PyList_New(static_cast<Py_ssize_t>(ast->top_comments.size())));
    PyRef top_unks(PyTuple_New(static_cast<Py_ssize_t>(ast->top_unknown_commands.size())));
    if (!top_cfgs || !top_cmts || !top_unks) return nullptr;

    for (size_t i = 0; i < ast->top_configs.size(); ++i) {
        PyObject* id_obj = PyLong_FromUnsignedLong(ast->top_configs[i]);
        if (!id_obj) return nullptr;
        PyTuple_SET_ITEM(top_cfgs.get(), static_cast<Py_ssize_t>(i), id_obj);
    }
    for (size_t i = 0; i < ast->top_comments.size(); ++i) {
        const CompactComment& cm = ast->comments[ast->top_comments[i]];
        PyRef val(PyStrView(ast->View(cm.value)));
        PyRef ln(PyLong_FromLong(cm.line_number));
        if (!val || !ln) return nullptr;
        PyObject* pair = PyTuple_Pack(2, val.get(), ln.get());
        if (!pair) return nullptr;
        PyList_SET_ITEM(top_cmts.get(), static_cast<Py_ssize_t>(i), pair);
    }
    for (size_t i = 0; i < ast->top_unknown_commands.size(); ++i) {
        PyObject* id_obj = PyLong_FromUnsignedLong(ast->top_unknown_commands[i]);
        if (!id_obj) return nullptr;
        PyTuple_SET_ITEM(top_unks.get(), static_cast<Py_ssize_t>(i), id_obj);
    }
    return PyTuple_Pack(3, top_cfgs.get(), top_cmts.get(), top_unks.get());
}

PyObject* PyCompactGetConfigInfo(PyObject* /*self*/, PyObject* args) {
    PyObject* capsule = nullptr;
    unsigned long cfg_id = 0;
    if (!PyArg_ParseTuple(args, "Ok", &capsule, &cfg_id)) return nullptr;
    const CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    if (cfg_id >= ast->configs.size()) {
        PyErr_SetString(PyExc_IndexError, "config_id out of range");
        return nullptr;
    }
    const CompactConfig& cfg = ast->configs[cfg_id];
    PyRef name(PyStrView(ast->View(cfg.name)));
    PyRef sl(PyLong_FromLong(cfg.start_line));
    PyRef el(PyLong_FromLong(cfg.end_line));
    PyRef ed_ids(PyTuple_New(static_cast<Py_ssize_t>(cfg.edits.size())));
    PyRef ch_ids(PyTuple_New(static_cast<Py_ssize_t>(cfg.children.size())));
    PyRef cm_ids(PyTuple_New(static_cast<Py_ssize_t>(cfg.comments.size())));
    PyRef has_cmds(PyBool_FromLong(cfg.commands.empty() ? 0 : 1));
    if (!name || !sl || !el || !ed_ids || !ch_ids || !cm_ids || !has_cmds) return nullptr;

    for (size_t i = 0; i < cfg.edits.size(); ++i) {
        PyObject* o = PyLong_FromUnsignedLong(cfg.edits[i]);
        if (!o) return nullptr;
        PyTuple_SET_ITEM(ed_ids.get(), static_cast<Py_ssize_t>(i), o);
    }
    for (size_t i = 0; i < cfg.children.size(); ++i) {
        PyObject* o = PyLong_FromUnsignedLong(cfg.children[i]);
        if (!o) return nullptr;
        PyTuple_SET_ITEM(ch_ids.get(), static_cast<Py_ssize_t>(i), o);
    }
    for (size_t i = 0; i < cfg.comments.size(); ++i) {
        PyObject* o = PyLong_FromUnsignedLong(cfg.comments[i]);
        if (!o) return nullptr;
        PyTuple_SET_ITEM(cm_ids.get(), static_cast<Py_ssize_t>(i), o);
    }
    return PyTuple_Pack(7, name.get(), sl.get(), el.get(), ed_ids.get(), ch_ids.get(), cm_ids.get(), has_cmds.get());
}

PyObject* PyCompactGetEditInfo(PyObject* /*self*/, PyObject* args) {
    PyObject* capsule = nullptr;
    unsigned long edit_id = 0;
    if (!PyArg_ParseTuple(args, "Ok", &capsule, &edit_id)) return nullptr;
    const CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    if (edit_id >= ast->edits.size()) {
        PyErr_SetString(PyExc_IndexError, "edit_id out of range");
        return nullptr;
    }
    const CompactEdit& ed = ast->edits[edit_id];
    PyRef name(PyStrView(ast->View(ed.name)));
    PyRef sl(PyLong_FromLong(ed.start_line));
    PyRef el(PyLong_FromLong(ed.end_line));
    PyRef ch_ids(PyTuple_New(static_cast<Py_ssize_t>(ed.children.size())));
    PyRef cm_ids(PyTuple_New(static_cast<Py_ssize_t>(ed.comments.size())));
    if (!name || !sl || !el || !ch_ids || !cm_ids) return nullptr;

    for (size_t i = 0; i < ed.children.size(); ++i) {
        PyObject* o = PyLong_FromUnsignedLong(ed.children[i]);
        if (!o) return nullptr;
        PyTuple_SET_ITEM(ch_ids.get(), static_cast<Py_ssize_t>(i), o);
    }
    for (size_t i = 0; i < ed.comments.size(); ++i) {
        PyObject* o = PyLong_FromUnsignedLong(ed.comments[i]);
        if (!o) return nullptr;
        PyTuple_SET_ITEM(cm_ids.get(), static_cast<Py_ssize_t>(i), o);
    }
    return PyTuple_Pack(5, name.get(), sl.get(), el.get(), ch_ids.get(), cm_ids.get());
}

PyObject* PyCompactGetCommands(PyObject* /*self*/, PyObject* args) {
    PyObject* capsule = nullptr;
    int is_edit = 0;
    unsigned long node_id = 0;
    PyObject* cmd_cls = nullptr;
    PyObject* unknown_cls = nullptr;
    if (!PyArg_ParseTuple(args, "OpkOO", &capsule, &is_edit, &node_id, &cmd_cls, &unknown_cls)) {
        return nullptr;
    }
    const CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    if (is_edit) {
        if (node_id >= ast->edits.size()) {
            PyErr_SetString(PyExc_IndexError, "edit_id out of range");
            return nullptr;
        }
        return MaterializeCommandList(*ast, ast->edits[node_id].commands, cmd_cls, unknown_cls);
    }
    if (node_id >= ast->configs.size()) {
        PyErr_SetString(PyExc_IndexError, "config_id out of range");
        return nullptr;
    }
    return MaterializeCommandList(*ast, ast->configs[node_id].commands, cmd_cls, unknown_cls);
}

PyObject* PyCompactMemoryUsageBytes(PyObject* /*self*/, PyObject* capsule) {
    const CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    return PyLong_FromSize_t(ast->MemoryUsageBytes());
}

PyObject* PyCompactRelease(PyObject* /*self*/, PyObject* capsule) {
    CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    ast->Release();
    Py_RETURN_NONE;
}

PyObject* NotImplementedResult() {
    Py_INCREF(Py_NotImplemented);
    return Py_NotImplemented;
}

bool DictContains(PyObject* dict, PyObject* key, bool& contains) {
    const int result = PyDict_Contains(dict, key);
    if (result < 0) return false;
    contains = result != 0;
    return true;
}

bool SetContains(PyObject* set, PyObject* key, bool& contains) {
    const int result = PySet_Contains(set, key);
    if (result < 0) return false;
    contains = result != 0;
    return true;
}

bool RemoveIfPresent(PyObject* dict, PyObject* key) {
    bool contains = false;
    if (!DictContains(dict, key, contains)) return false;
    return !contains || PyDict_DelItem(dict, key) == 0;
}

PyRef RawCommandValue(PyObject* values, bool scalar) {
    const Py_ssize_t size = PyList_GET_SIZE(values);
    if (size == 0) {
        Py_INCREF(Py_True);
        return PyRef(Py_True);
    }
    if (size == 1) {
        PyObject* value = PyList_GET_ITEM(values, 0);
        Py_INCREF(value);
        return PyRef(value);
    }
    if (scalar) {
        PyRef separator(PyUnicode_FromString(" "));
        if (!separator) return PyRef();
        return PyRef(PyUnicode_Join(separator.get(), values));
    }
    return PyRef(PySequence_List(values));
}

PyRef AppendCommandValues(PyObject* current, PyObject* values) {
    PyRef result(PyList_New(0));
    if (!result) return PyRef();
    if (current && current != Py_None) {
        if (PyList_Check(current)) {
            const Py_ssize_t n = PyList_GET_SIZE(current);
            for (Py_ssize_t i = 0; i < n; ++i) {
                if (PyList_Append(result.get(), PyList_GET_ITEM(current, i)) < 0) return PyRef();
            }
        } else if (PyList_Append(result.get(), current) < 0) {
            return PyRef();
        }
    }
    const Py_ssize_t n = PyList_GET_SIZE(values);
    for (Py_ssize_t i = 0; i < n; ++i) {
        if (PyList_Append(result.get(), PyList_GET_ITEM(values, i)) < 0) return PyRef();
    }
    return result;
}

PyObject* PyEvaluateCommands(PyObject* /*self*/, PyObject* args) {
    PyObject *commands, *command_cls, *list_fields, *integer_fields,
        *integer_list_fields, *scalar_fields, *declared_fields;
    if (!PyArg_ParseTuple(args, "OOOOOOO", &commands, &command_cls, &list_fields,
                          &integer_fields, &integer_list_fields, &scalar_fields,
                          &declared_fields)) {
        return nullptr;
    }
    if ((Py_TYPE(commands) != &PyList_Type && Py_TYPE(commands) != &PyTuple_Type) ||
        (!PySet_Check(list_fields) || !PySet_Check(integer_fields) ||
         !PySet_Check(integer_list_fields) || !PySet_Check(scalar_fields)) ||
        !(PySet_Check(declared_fields) || PyList_Check(declared_fields) || PyTuple_Check(declared_fields))) {
        PyErr_Clear();
        return NotImplementedResult();
    }

    PyRef values(PyDict_New());
    PyRef explicit_fields(PySet_New(nullptr));
    PyRef unset_fields(PySet_New(nullptr));
    PyRef untyped_values(PyDict_New());
    PyRef command_sequence(PySequence_Fast(commands, "commands must be a list or tuple"));
    if (!values || !explicit_fields || !unset_fields || !untyped_values || !command_sequence) return nullptr;

    const Py_ssize_t command_count = PySequence_Fast_GET_SIZE(command_sequence.get());
    for (Py_ssize_t i = 0; i < command_count; ++i) {
        PyObject* command = PySequence_Fast_GET_ITEM(command_sequence.get(), i);
        if (Py_TYPE(command) != reinterpret_cast<PyTypeObject*>(command_cls)) return NotImplementedResult();

        PyRef operation_obj(PyObject_GetAttrString(command, "operation"));
        PyRef key(PyObject_GetAttrString(command, "key"));
        PyRef node_values(PyObject_GetAttrString(command, "values"));
        if (!operation_obj || !key || !node_values) return nullptr;
        if (!PyUnicode_Check(operation_obj.get()) || !PyUnicode_Check(key.get())) return NotImplementedResult();
        PyRef operation(PyObject_CallMethod(operation_obj.get(), "lower", nullptr));
        if (!operation) return nullptr;
        if (!PyUnicode_Check(operation.get())) return NotImplementedResult();
        if (!PyList_CheckExact(node_values.get())) return NotImplementedResult();
        const Py_ssize_t value_count = PyList_GET_SIZE(node_values.get());
        for (Py_ssize_t j = 0; j < value_count; ++j) {
            PyObject* value = PyList_GET_ITEM(node_values.get(), j);
            if (!PyUnicode_Check(value)) return NotImplementedResult();
        }
        PyRef command_values(Py_NewRef(node_values.get()));

        const bool is_unset = PyUnicode_CompareWithASCIIString(operation.get(), "unset") == 0;
        const bool is_set = PyUnicode_CompareWithASCIIString(operation.get(), "set") == 0;
        const bool is_append = PyUnicode_CompareWithASCIIString(operation.get(), "append") == 0;
        if (!is_unset && !is_set && !is_append) return NotImplementedResult();

        if (is_unset) {
            PyRef unparsed(PyUnicode_FromFormat("unparsed_%U", key.get()));
            if (!unparsed || !RemoveIfPresent(values.get(), key.get()) ||
                !RemoveIfPresent(untyped_values.get(), key.get()) ||
                !RemoveIfPresent(untyped_values.get(), unparsed.get())) return nullptr;
            if (PySet_Discard(explicit_fields.get(), key.get()) < 0 ||
                PySet_Add(unset_fields.get(), key.get()) < 0) return nullptr;
            continue;
        }

        bool is_integer_list = false, is_integer = false, is_list = false, is_scalar = false;
        if (!SetContains(integer_list_fields, key.get(), is_integer_list) ||
            !SetContains(integer_fields, key.get(), is_integer) ||
            !SetContains(list_fields, key.get(), is_list) ||
            !SetContains(scalar_fields, key.get(), is_scalar)) return nullptr;
        is_integer = is_integer && !is_integer_list;
        is_list = is_list && !is_integer_list && !is_integer;
        is_scalar = is_scalar && !is_integer_list && !is_integer && !is_list;

        if ((is_integer && is_append) || (is_scalar && is_append)) return NotImplementedResult();
        PyRef computed;
        if (is_integer_list || is_integer) {
            PyRef items(PyList_New(0));
            if (!items) return nullptr;
            if (is_integer_list && is_append) {
                PyRef unparsed_key(PyUnicode_FromFormat("unparsed_%U", key.get()));
                if (!unparsed_key) return nullptr;
                PyObject* previous = PyDict_GetItemWithError(untyped_values.get(), unparsed_key.get());
                if (PyErr_Occurred()) return nullptr;
                if (!previous) previous = PyDict_GetItemWithError(values.get(), key.get());
                if (PyErr_Occurred()) return nullptr;
                if (previous && PyList_Check(previous)) {
                    for (Py_ssize_t j = 0; j < PyList_GET_SIZE(previous); ++j)
                        if (PyList_Append(items.get(), PyList_GET_ITEM(previous, j)) < 0) return nullptr;
                } else if (previous && PyList_Append(items.get(), previous) < 0) return nullptr;
            }
            if (is_integer && value_count != 1) return NotImplementedResult();
            if (is_integer_list || is_set) {
                for (Py_ssize_t j = 0; j < value_count; ++j)
                    if (PyList_Append(items.get(), PyList_GET_ITEM(command_values.get(), j)) < 0) return nullptr;
            }
            PyRef parsed(PyList_New(PyList_GET_SIZE(items.get())));
            if (!parsed) return nullptr;
            for (Py_ssize_t j = 0; j < PyList_GET_SIZE(items.get()); ++j) {
                PyObject* integer = PyNumber_Long(PyList_GET_ITEM(items.get(), j));
                if (!integer) {
                    if (PyErr_ExceptionMatches(PyExc_ValueError) || PyErr_ExceptionMatches(PyExc_TypeError)) {
                        PyErr_Clear();
                        return NotImplementedResult();
                    }
                    return nullptr;
                }
                PyList_SET_ITEM(parsed.get(), j, integer);
            }
            if (is_integer) {
                PyObject* scalar_value = PyList_GET_ITEM(parsed.get(), 0);
                Py_INCREF(scalar_value);
                computed = PyRef(scalar_value);
            } else {
                computed = std::move(parsed);
            }
        } else if (is_list) {
            if (is_set) {
                computed = std::move(command_values);
            } else {
                computed = AppendCommandValues(PyDict_GetItemWithError(values.get(), key.get()), command_values.get());
            }
        } else if (is_scalar) {
            computed = RawCommandValue(command_values.get(), true);
        } else {
            if (is_set) {
                computed = RawCommandValue(command_values.get(), false);
            } else {
                computed = AppendCommandValues(PyDict_GetItemWithError(untyped_values.get(), key.get()), command_values.get());
            }
        }
        if (!computed) return nullptr;

        if (is_integer_list || is_integer || is_list || is_scalar) {
            if (PyDict_SetItem(values.get(), key.get(), computed.get()) < 0 ||
                PySet_Add(explicit_fields.get(), key.get()) < 0 ||
                PySet_Discard(unset_fields.get(), key.get()) < 0) return nullptr;
            if (is_integer || is_integer_list) {
                PyRef unparsed_key(PyUnicode_FromFormat("unparsed_%U", key.get()));
                if (!unparsed_key || !RemoveIfPresent(untyped_values.get(), unparsed_key.get())) return nullptr;
            }
        } else {
            if (PyDict_SetItem(untyped_values.get(), key.get(), computed.get()) < 0 ||
                PySet_Discard(unset_fields.get(), key.get()) < 0) return nullptr;
        }
    }

    PyRef keys(PyDict_Keys(values.get()));
    if (!keys) return nullptr;
    for (Py_ssize_t i = PyList_GET_SIZE(keys.get()) - 1; i >= 0; --i) {
        PyObject* key = PyList_GET_ITEM(keys.get(), i);
        const int declared = PySequence_Contains(declared_fields, key);
        if (declared < 0) return nullptr;
        if (!declared && PyDict_DelItem(values.get(), key) < 0) return nullptr;
    }
    return PyTuple_Pack(4, values.get(), explicit_fields.get(), unset_fields.get(), untyped_values.get());
}

PyMethodDef kMethods[] = {
    {"parse_fortigate_config", PyParseFortiGateConfig, METH_VARARGS, "Tokenize and parse FortiGate CLI text in C++17."},
    {"parse_fortigate_compact", PyParseFortiGateCompact, METH_VARARGS, "Tokenize and parse FortiGate CLI text into a compact native AST capsule."},
    {"compact_get_top_info", PyCompactGetTopInfo, METH_O, "Return (top_config_ids, top_comments, top_unknown_ids) from compact AST."},
    {"compact_get_config_info", PyCompactGetConfigInfo, METH_VARARGS, "Return config metadata and child IDs from compact AST."},
    {"compact_get_edit_info", PyCompactGetEditInfo, METH_VARARGS, "Return edit metadata and child IDs from compact AST."},
    {"compact_get_commands", PyCompactGetCommands, METH_VARARGS, "Materialize command nodes for one config or edit block."},
    {"compact_memory_usage_bytes", PyCompactMemoryUsageBytes, METH_O, "Return native compact AST memory usage in bytes."},
    {"compact_release", PyCompactRelease, METH_O, "Release compact AST native buffers immediately."},
    {"evaluate_commands", PyEvaluateCommands, METH_VARARGS, "Evaluate ordinary FortiGate command nodes in C++."},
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
