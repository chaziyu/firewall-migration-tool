#include "../bindings/entrypoints.h"
#include "../common/python_ref.h"

#include <utility>

namespace fwmigrate::fortigate::bindings {

namespace {

using common::PyRef;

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

}  // namespace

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

}  // namespace fwmigrate::fortigate::bindings
