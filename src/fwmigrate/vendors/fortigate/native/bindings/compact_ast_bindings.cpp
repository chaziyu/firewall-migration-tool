#include "entrypoints.h"
#include "../common/python_ref.h"
#include "../parsing/compact_ast.h"
#include "../parsing/parser.h"
#include "../parsing/tokenizer.h"

#include <new>
#include <algorithm>
#include <memory>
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
using parsing::Tokenizer;
using parsing::ParseException;

constexpr const char* kCompactAstCapsuleName = "fwmigrate.fortigate_ast";

void DeleteCompactAST(PyObject* capsule) {
    delete static_cast<CompactAST*>(PyCapsule_GetPointer(capsule, kCompactAstCapsuleName));
}

CompactAST* UnwrapCompactAST(PyObject* capsule, bool allow_released = false) {
    if (!PyCapsule_IsValid(capsule, kCompactAstCapsuleName)) {
        PyErr_SetString(PyExc_TypeError, "Expected a valid CompactAST capsule");
        return nullptr;
    }
    auto* ast = static_cast<CompactAST*>(PyCapsule_GetPointer(capsule, kCompactAstCapsuleName));
    if (ast && ast->released && !allow_released) {
        PyErr_SetString(PyExc_RuntimeError, "Compact AST has been released");
        return nullptr;
    }
    return ast;
}

class ScopedGILRelease {
public:
    ScopedGILRelease() : state_(PyEval_SaveThread()) {}
    ~ScopedGILRelease() { PyEval_RestoreThread(state_); }
    ScopedGILRelease(const ScopedGILRelease&) = delete;
    ScopedGILRelease& operator=(const ScopedGILRelease&) = delete;
private:
    PyThreadState* state_;
};

class ScopedRead {
public:
    explicit ScopedRead(CompactAST& ast) : ast_(ast) { ++ast_.readers; }
    ~ScopedRead() { --ast_.readers; }
    ScopedRead(const ScopedRead&) = delete;
    ScopedRead& operator=(const ScopedRead&) = delete;
private:
    CompactAST& ast_;
};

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
        PyRef ln(PyLong_FromSsize_t(c.line_number));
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

    try {
        auto ast = std::make_unique<CompactAST>();
        CompactAST::CheckedU32(static_cast<size_t>(text_len));
        ast->source.assign(text_ptr, static_cast<size_t>(text_len));

        try {
            ScopedGILRelease release_gil;
            Tokenizer tokenizer(ast->source);
            CompactParser parser(tokenizer, *ast);
            parser.Parse();
        } catch (const ParseException& exc) {
            PyErr_SetString(exc.is_tokenizer_error ? tokenizer_err_cls : parser_err_cls, exc.what());
            return nullptr;
        }

        PyObject* capsule = PyCapsule_New(ast.get(), kCompactAstCapsuleName, DeleteCompactAST);
        if (capsule) ast.release();
        return capsule;
    } catch (const std::bad_alloc&) {
        return PyErr_NoMemory();
    } catch (const std::exception& exc) {
        PyErr_SetString(PyExc_RuntimeError, exc.what());
        return nullptr;
    }
}

PyObject* PyCompactGetTopInfo(PyObject* /*self*/, PyObject* capsule) {
    CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    ScopedRead read(*ast);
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
        PyRef ln(PyLong_FromSsize_t(cm.line_number));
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

namespace {

PyObject* MaterializeIndexedRecord(const CompactAST& ast, const parsing::IndexedSection& section) {
    PyRef config_id(PyLong_FromUnsignedLong(section.config_id));
    PyRef path(PyStrView(ast.index_strings[section.path_id]));
    PyRef scope(PyUnicode_FromString(section.global_scope ? "global" : "vdom"));
    PyRef vdom(section.vdom_id == UINT32_MAX
        ? Py_NewRef(Py_None)
        : PyStrView(ast.index_strings[section.vdom_id]));
    PyRef parents(PyTuple_New(static_cast<Py_ssize_t>(section.parent_object_ids.size())));
    PyRef cli_path(PyTuple_New(static_cast<Py_ssize_t>(section.cli_path_ids.size())));
    if (!config_id || !path || !scope || !vdom || !parents || !cli_path) return nullptr;
    for (size_t i = 0; i < section.parent_object_ids.size(); ++i) {
        PyObject* value = PyStrView(ast.index_strings[section.parent_object_ids[i]]);
        if (!value) return nullptr;
        PyTuple_SET_ITEM(parents.get(), static_cast<Py_ssize_t>(i), value);
    }
    for (size_t i = 0; i < section.cli_path_ids.size(); ++i) {
        PyObject* value = PyStrView(ast.index_strings[section.cli_path_ids[i]]);
        if (!value) return nullptr;
        PyTuple_SET_ITEM(cli_path.get(), static_cast<Py_ssize_t>(i), value);
    }
    return PyTuple_Pack(6, config_id.get(), path.get(), scope.get(), vdom.get(), parents.get(), cli_path.get());
}

PyObject* MaterializeIndexedBatch(const CompactAST& ast, const std::vector<uint32_t>& ids,
                                  Py_ssize_t offset, Py_ssize_t limit) {
    const auto start = static_cast<size_t>(offset);
    const auto count = std::min(static_cast<size_t>(limit), ids.size() - start);
    PyRef rows(PyList_New(static_cast<Py_ssize_t>(count)));
    if (!rows) return nullptr;
    for (size_t i = 0; i < count; ++i) {
        PyObject* row = MaterializeIndexedRecord(ast, ast.indexed_sections[ids[start + i]]);
        if (!row) return nullptr;
        PyList_SET_ITEM(rows.get(), static_cast<Py_ssize_t>(i), row);
    }
    return rows.release();
}

PyObject* MaterializeInventoryBatch(const CompactAST& ast, Py_ssize_t offset, Py_ssize_t limit) {
    const auto start = static_cast<size_t>(offset);
    const auto count = std::min(static_cast<size_t>(limit), ast.indexed_sections.size() - start);
    PyRef rows(PyList_New(static_cast<Py_ssize_t>(count)));
    if (!rows) return nullptr;
    for (size_t i = 0; i < count; ++i) {
        PyObject* row = MaterializeIndexedRecord(ast, ast.indexed_sections[start + i]);
        if (!row) return nullptr;
        PyList_SET_ITEM(rows.get(), static_cast<Py_ssize_t>(i), row);
    }
    return rows.release();
}

}  // namespace

PyObject* PyCompactGetSectionPaths(PyObject* /*self*/, PyObject* capsule) {
    CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    ScopedRead read(*ast);
    ast->BuildSectionIndex();
    PyRef paths(PyTuple_New(static_cast<Py_ssize_t>(ast->indexed_paths.size())));
    if (!paths) return nullptr;
    for (size_t i = 0; i < ast->indexed_paths.size(); ++i) {
        PyObject* path = PyStrView(ast->index_strings[ast->indexed_paths[i]]);
        if (!path) return nullptr;
        PyTuple_SET_ITEM(paths.get(), static_cast<Py_ssize_t>(i), path);
    }
    return paths.release();
}

PyObject* PyCompactGetIndexCount(PyObject* /*self*/, PyObject* capsule) {
    CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    ScopedRead read(*ast);
    ast->BuildSectionIndex();
    return PyLong_FromSize_t(ast->indexed_sections.size());
}

PyObject* PyCompactReadInventory(PyObject* /*self*/, PyObject* args) {
    PyObject* capsule = nullptr;
    Py_ssize_t offset = 0;
    Py_ssize_t limit = 0;
    if (!PyArg_ParseTuple(args, "Onn", &capsule, &offset, &limit)) return nullptr;
    CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    if (offset < 0 || limit < 0) {
        PyErr_SetString(PyExc_ValueError, "offset and limit must be non-negative");
        return nullptr;
    }
    ScopedRead read(*ast);
    ast->BuildSectionIndex();
    if (static_cast<size_t>(offset) >= ast->indexed_sections.size() || limit == 0) return PyList_New(0);
    return MaterializeInventoryBatch(*ast, offset, limit);
}

PyObject* PyCompactReadSection(PyObject* /*self*/, PyObject* args) {
    PyObject* capsule = nullptr;
    const char* path_text = nullptr;
    Py_ssize_t path_size = 0;
    Py_ssize_t offset = 0;
    Py_ssize_t limit = 0;
    if (!PyArg_ParseTuple(args, "Os#nn", &capsule, &path_text, &path_size, &offset, &limit)) return nullptr;
    CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    if (offset < 0 || limit < 0) {
        PyErr_SetString(PyExc_ValueError, "offset and limit must be non-negative");
        return nullptr;
    }
    ScopedRead read(*ast);
    ast->BuildSectionIndex();
    auto path = ast->index_string_ids.find(std::string(path_text, static_cast<size_t>(path_size)));
    if (path == ast->index_string_ids.end()) return PyList_New(0);
    auto found = ast->sections_by_path.find(path->second);
    if (found == ast->sections_by_path.end() || static_cast<size_t>(offset) >= found->second.size() || limit == 0) return PyList_New(0);
    return MaterializeIndexedBatch(*ast, found->second, offset, limit);
}

PyObject* PyCompactGetConfigInfo(PyObject* /*self*/, PyObject* args) {
    PyObject* capsule = nullptr;
    unsigned long cfg_id = 0;
    if (!PyArg_ParseTuple(args, "Ok", &capsule, &cfg_id)) return nullptr;
    CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    ScopedRead read(*ast);
    if (cfg_id >= ast->configs.size()) {
        PyErr_SetString(PyExc_IndexError, "config_id out of range");
        return nullptr;
    }
    const CompactConfig& cfg = ast->configs[cfg_id];
    PyRef name(PyStrView(ast->View(cfg.name)));
    PyRef sl(PyLong_FromSsize_t(cfg.start_line));
    PyRef el(PyLong_FromSsize_t(cfg.end_line));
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
    CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    ScopedRead read(*ast);
    if (edit_id >= ast->edits.size()) {
        PyErr_SetString(PyExc_IndexError, "edit_id out of range");
        return nullptr;
    }
    const CompactEdit& ed = ast->edits[edit_id];
    PyRef name(PyStrView(ast->View(ed.name)));
    PyRef sl(PyLong_FromSsize_t(ed.start_line));
    PyRef el(PyLong_FromSsize_t(ed.end_line));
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
    CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    ScopedRead read(*ast);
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

PyObject* PyCompactGetComments(PyObject* /*self*/, PyObject* args) {
    PyObject* capsule = nullptr;
    PyObject* comment_cls = nullptr;
    int is_edit = 0;
    unsigned long node_id = 0;
    if (!PyArg_ParseTuple(args, "OpkO", &capsule, &is_edit, &node_id, &comment_cls)) return nullptr;
    CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    if (node_id >= (is_edit ? ast->edits.size() : ast->configs.size())) {
        PyErr_SetString(PyExc_IndexError, "node_id out of range");
        return nullptr;
    }
    ScopedRead read(*ast);
    const auto& ids = is_edit ? ast->edits[node_id].comments : ast->configs[node_id].comments;
    PyRef list(PyList_New(static_cast<Py_ssize_t>(ids.size())));
    if (!list) return nullptr;
    for (size_t i = 0; i < ids.size(); ++i) {
        const auto& comment = ast->comments[ids[i]];
        PyRef value(PyStrView(ast->View(comment.value)));
        PyRef line(PyLong_FromSsize_t(comment.line_number));
        if (!value || !line) return nullptr;
        PyObject* node = PyObject_CallFunctionObjArgs(comment_cls, value.get(), line.get(), nullptr);
        if (!node) return nullptr;
        PyList_SET_ITEM(list.get(), static_cast<Py_ssize_t>(i), node);
    }
    return list.release();
}

PyObject* PyCompactGetUnknownCommands(PyObject* /*self*/, PyObject* args) {
    PyObject* capsule = nullptr;
    PyObject* unknown_cls = nullptr;
    if (!PyArg_ParseTuple(args, "OO", &capsule, &unknown_cls)) return nullptr;
    CompactAST* ast = UnwrapCompactAST(capsule);
    if (!ast) return nullptr;
    ScopedRead read(*ast);
    return MaterializeCommandList(*ast, ast->top_unknown_commands, Py_None, unknown_cls);
}

PyObject* PyCompactMemoryUsageBytes(PyObject* /*self*/, PyObject* capsule) {
    const CompactAST* ast = UnwrapCompactAST(capsule, true);
    if (!ast) return nullptr;
    return PyLong_FromSize_t(ast->released ? 0 : ast->MemoryUsageBytes());
}

PyObject* PyCompactRelease(PyObject* /*self*/, PyObject* capsule) {
    CompactAST* ast = UnwrapCompactAST(capsule, true);
    if (!ast) return nullptr;
    if (ast->readers) {
        PyErr_SetString(PyExc_RuntimeError, "Compact AST is being read");
        return nullptr;
    }
    ast->Release();
    Py_RETURN_NONE;
}

}  // namespace fwmigrate::fortigate::bindings
