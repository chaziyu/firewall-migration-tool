#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include "bindings/entrypoints.h"

namespace {

using namespace fwmigrate::fortigate::bindings;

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
