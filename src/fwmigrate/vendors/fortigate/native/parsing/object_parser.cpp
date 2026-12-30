#include "../bindings/entrypoints.h"
#include "../common/python_ref.h"
#include "tokenizer.h"

#include <string>
#include <string_view>
#include <vector>

namespace fwmigrate::fortigate::bindings {

namespace {

using common::PyRef;
using parsing::NativeToken;
using parsing::ParseException;
using parsing::TokType;
using parsing::TokTypeName;
using parsing::TokenizeFortiGate;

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

}  // namespace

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

}  // namespace fwmigrate::fortigate::bindings
