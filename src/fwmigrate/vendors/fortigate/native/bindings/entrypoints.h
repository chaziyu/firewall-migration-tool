#pragma once

#define PY_SSIZE_T_CLEAN
#include <Python.h>

namespace fwmigrate::fortigate::bindings {

PyObject* PyParseFortiGateCompact(PyObject* self, PyObject* args);
PyObject* PyCompactGetTopInfo(PyObject* self, PyObject* capsule);
PyObject* PyCompactGetSectionPaths(PyObject* self, PyObject* capsule);
PyObject* PyCompactGetIndexCount(PyObject* self, PyObject* capsule);
PyObject* PyCompactReadInventory(PyObject* self, PyObject* args);
PyObject* PyCompactReadSection(PyObject* self, PyObject* args);
PyObject* PyCompactGetConfigInfo(PyObject* self, PyObject* args);
PyObject* PyCompactGetEditInfo(PyObject* self, PyObject* args);
PyObject* PyCompactGetCommands(PyObject* self, PyObject* args);
PyObject* PyCompactGetComments(PyObject* self, PyObject* args);
PyObject* PyCompactGetUnknownCommands(PyObject* self, PyObject* args);
PyObject* PyCompactMemoryUsageBytes(PyObject* self, PyObject* capsule);
PyObject* PyCompactRelease(PyObject* self, PyObject* capsule);

}  // namespace fwmigrate::fortigate::bindings
