#include "entrypoints.h"
#include "../common/python_ref.h"
#include "../parsing/compact_ast.h"
#include "../parsing/tokenizer.h"

#include <new>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace fwmigrate::fortigate::bindings {

namespace {

using common::PyRef;
using parsing::CompactAST;
using parsing::CompactCommand;
using parsing::CompactComment;
using parsing::CompactConfig;
using parsing::CompactEdit;
using parsing::CompactParser;
using parsing::NativeToken;
using parsing::ParseException;
using parsing::TokenizeFortiGate;

constexpr const char* kCompactAstCapsuleName = "fwmigrate.fortigate_ast";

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

}  // namespace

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

}  // namespace fwmigrate::fortigate::bindings
