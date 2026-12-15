#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace {

PyObject* kAttrValue = nullptr;
PyObject* kAttrStyleId = nullptr;
PyObject* kAttrHyperlink = nullptr;
PyObject* kAttrTarget = nullptr;
PyObject* kAttrLocation = nullptr;

inline void AppendColLetters(std::string& out, size_t col_idx) {
    char buf[8];
    int len = 0;
    size_t n = col_idx;
    while (n > 0) {
        --n;
        buf[len++] = static_cast<char>('A' + (n % 26));
        n /= 26;
    }
    for (int i = len - 1; i >= 0; --i) {
        out.push_back(buf[i]);
    }
}

inline void AppendCoord(std::string& out, size_t col_idx, std::string_view row_str) {
    AppendColLetters(out, col_idx);
    out.append(row_str);
}

inline bool NeedsXmlPreserve(std::string_view s) noexcept {
    if (s.empty()) {
        return false;
    }
    const char f = s.front();
    const char b = s.back();
    return f == ' ' || f == '\t' || f == '\r' || f == '\n' ||
           b == ' ' || b == '\t' || b == '\r' || b == '\n';
}

inline void AppendXmlText(std::string& out, std::string_view s) {
    size_t last = 0;
    const size_t n = s.size();
    const char* p = s.data();
    for (size_t i = 0; i < n; ++i) {
        const char ch = p[i];
        if (ch == '&' || ch == '<' || ch == '>') {
            if (i > last) {
                out.append(p + last, i - last);
            }
            if (ch == '&') {
                out.append("&amp;");
            } else if (ch == '<') {
                out.append("&lt;");
            } else {
                out.append("&gt;");
            }
            last = i + 1;
        }
    }
    if (last < n) {
        out.append(p + last, n - last);
    }
}

inline void AppendInlineStrCell(
    std::string& out,
    size_t col_idx,
    std::string_view row_str,
    std::string_view s_attr,
    std::string_view text) {
    out.append("<c r=\"");
    AppendCoord(out, col_idx, row_str);
    out.push_back('"');
    out.append(s_attr);
    if (NeedsXmlPreserve(text)) {
        out.append(" t=\"inlineStr\"><is><t xml:space=\"preserve\">");
    } else {
        out.append(" t=\"inlineStr\"><is><t>");
    }
    AppendXmlText(out, text);
    out.append("</t></is></c>");
}

inline bool IsFormulaTrigger(unsigned char c) noexcept {
    return c == '=' || c == '+' || c == '-' || c == '@';
}

inline bool IsAsciiSpace(unsigned char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

inline bool IsXmlUnsafeAscii(unsigned char b) noexcept {
    return (b <= 0x08) || b == 0x0b || b == 0x0c || (b >= 0x0e && b <= 0x1f);
}

// Sanitize a pure-ASCII string matching excel_safe_value().
// Returns a string_view into scratch if modified, or into original s if unchanged.
std::string_view SanitizeAsciiExcelStr(std::string_view s, std::string& scratch) noexcept {
    if (s.empty()) {
        return s;
    }
    const char* p = s.data();
    const size_t n = s.size();

    bool all_printable = true;
    bool has_xml_unsafe = false;
    for (size_t i = 0; i < n; ++i) {
        const unsigned char b = static_cast<unsigned char>(p[i]);
        if (b < 0x20 || b == 0x7f) {
            all_printable = false;
            if (IsXmlUnsafeAscii(b)) {
                has_xml_unsafe = true;
            }
        }
    }

    if (all_printable) {
        const unsigned char first = static_cast<unsigned char>(p[0]);
        if (first == ' ' || IsFormulaTrigger(first)) {
            size_t k = 0;
            while (k < n && IsAsciiSpace(static_cast<unsigned char>(p[k]))) {
                ++k;
            }
            if (k < n && IsFormulaTrigger(static_cast<unsigned char>(p[k]))) {
                scratch.clear();
                scratch.reserve(n + 1);
                scratch.push_back('\'');
                scratch.append(p, n);
                return scratch;
            }
        }
        return s;
    }

    scratch.clear();
    scratch.reserve(n + 16);
    if (has_xml_unsafe) {
        static constexpr char kHex[] = "0123456789abcdef";
        for (size_t i = 0; i < n; ++i) {
            const unsigned char b = static_cast<unsigned char>(p[i]);
            if (IsXmlUnsafeAscii(b)) {
                scratch.append("\\u00");
                scratch.push_back(kHex[(b >> 4) & 0x0f]);
                scratch.push_back(kHex[b & 0x0f]);
            } else {
                scratch.push_back(static_cast<char>(b));
            }
        }
    } else {
        scratch.append(p, n);
    }

    if (!scratch.empty()) {
        const unsigned char first = static_cast<unsigned char>(scratch[0]);
        bool add_quote = false;
        if (first == '\t' || first == '\r' || first == '\n') {
            add_quote = true;
        } else if (first == ' ' || IsFormulaTrigger(first)) {
            size_t k = 0;
            while (k < scratch.size() && IsAsciiSpace(static_cast<unsigned char>(scratch[k]))) {
                ++k;
            }
            if (k < scratch.size() && IsFormulaTrigger(static_cast<unsigned char>(scratch[k]))) {
                add_quote = true;
            }
        }
        if (add_quote) {
            scratch.insert(scratch.begin(), '\'');
        }
    }
    return scratch;
}

int BoundedWrapLinesAscii(std::string_view s, int width) noexcept {
    if (width <= 0) {
        width = 1;
    }
    int lines = 0;
    const size_t max_single = static_cast<size_t>(width) * 27;
    size_t pos = 0;
    const size_t n = s.size();
    int segments = 0;

    while (pos <= n) {
        if (segments == 27) {
            // Match value.split("\n", 27): remaining tail is one final segment.
            const size_t rem_len = n - pos;
            if (rem_len <= static_cast<size_t>(width)) {
                lines += 1;
            } else if (rem_len > max_single) {
                return 27;
            } else {
                lines += static_cast<int>((rem_len + static_cast<size_t>(width) - 1) / static_cast<size_t>(width));
            }
            return std::min(27, lines);
        }

        const void* nl = std::memchr(s.data() + pos, '\n', n - pos);
        const size_t end = nl ? static_cast<size_t>(static_cast<const char*>(nl) - s.data()) : n;
        const size_t line_len = end - pos;
        if (line_len <= static_cast<size_t>(width)) {
            lines += 1;
        } else if (line_len > max_single) {
            return 27;
        } else {
            lines += static_cast<int>((line_len + static_cast<size_t>(width) - 1) / static_cast<size_t>(width));
        }
        if (lines >= 27) {
            return 27;
        }
        if (!nl) {
            break;
        }
        pos = end + 1;
        ++segments;
    }
    return lines;
}

int BoundedWrapLinesUtf8(std::string_view s, int width) noexcept {
    if (width <= 0) {
        width = 1;
    }
    int lines = 0;
    const size_t max_single = static_cast<size_t>(width) * 27;
    size_t pos = 0;
    const size_t n = s.size();
    int segments = 0;

    auto utf8_len = [](const char* p, size_t len) noexcept -> size_t {
        size_t chars = 0;
        for (size_t i = 0; i < len; ++i) {
            if ((static_cast<unsigned char>(p[i]) & 0xC0) != 0x80) {
                ++chars;
            }
        }
        return chars;
    };

    while (pos <= n) {
        if (segments == 27) {
            const size_t rem_chars = utf8_len(s.data() + pos, n - pos);
            if (rem_chars <= static_cast<size_t>(width)) {
                lines += 1;
            } else if (rem_chars > max_single) {
                return 27;
            } else {
                lines += static_cast<int>((rem_chars + static_cast<size_t>(width) - 1) / static_cast<size_t>(width));
            }
            return std::min(27, lines);
        }

        const void* nl = std::memchr(s.data() + pos, '\n', n - pos);
        const size_t end = nl ? static_cast<size_t>(static_cast<const char*>(nl) - s.data()) : n;
        const size_t line_chars = utf8_len(s.data() + pos, end - pos);
        if (line_chars <= static_cast<size_t>(width)) {
            lines += 1;
        } else if (line_chars > max_single) {
            return 27;
        } else {
            lines += static_cast<int>((line_chars + static_cast<size_t>(width) - 1) / static_cast<size_t>(width));
        }
        if (lines >= 27) {
            return 27;
        }
        if (!nl) {
            break;
        }
        pos = end + 1;
        ++segments;
    }
    return lines;
}

inline std::string_view FormatStyleAttr(long long style_id, char (&s_buf)[32]) noexcept {
    if (style_id == 0) {
        return std::string_view{};
    }
    s_buf[0] = ' ';
    s_buf[1] = 's';
    s_buf[2] = '=';
    s_buf[3] = '"';
    auto [send, sec] = std::to_chars(s_buf + 4, s_buf + sizeof(s_buf) - 1, style_id);
    if (sec != std::errc{}) {
        return std::string_view{};
    }
    *send++ = '"';
    return std::string_view(s_buf, static_cast<size_t>(send - s_buf));
}

bool AppendScalarCell(
    std::string& out,
    size_t col_idx,
    std::string_view row_str,
    std::string_view s_attr,
    PyObject* val) {
    if (PyUnicode_CheckExact(val)) {
        Py_ssize_t slen = 0;
        const char* sptr = PyUnicode_AsUTF8AndSize(val, &slen);
        if (!sptr) {
            return false;
        }
        if (slen > 0) {
            AppendInlineStrCell(out, col_idx, row_str, s_attr, std::string_view(sptr, static_cast<size_t>(slen)));
        } else if (!s_attr.empty()) {
            out.append("<c r=\"");
            AppendCoord(out, col_idx, row_str);
            out.push_back('"');
            out.append(s_attr);
            out.append("/>");
        }
        return true;
    }

    if (PyBool_Check(val)) {
        out.append("<c r=\"");
        AppendCoord(out, col_idx, row_str);
        out.push_back('"');
        out.append(s_attr);
        out.append(val == Py_True ? " t=\"b\"><v>1</v></c>" : " t=\"b\"><v>0</v></c>");
        return true;
    }

    if (PyLong_CheckExact(val)) {
        int overflow = 0;
        long long ival = PyLong_AsLongLongAndOverflow(val, &overflow);
        if (!overflow && !PyErr_Occurred()) {
            char num_buf[32];
            auto [ptr, ec] = std::to_chars(num_buf, num_buf + sizeof(num_buf), ival);
            if (ec == std::errc{}) {
                out.append("<c r=\"");
                AppendCoord(out, col_idx, row_str);
                out.push_back('"');
                out.append(s_attr);
                out.append(" t=\"n\"><v>");
                out.append(num_buf, static_cast<size_t>(ptr - num_buf));
                out.append("</v></c>");
                return true;
            }
        }
        if (PyErr_Occurred()) {
            PyErr_Clear();
        }
        PyObject* str_obj = PyObject_Str(val);
        if (!str_obj) {
            return false;
        }
        Py_ssize_t slen = 0;
        const char* sptr = PyUnicode_AsUTF8AndSize(str_obj, &slen);
        if (!sptr) {
            Py_DECREF(str_obj);
            return false;
        }
        out.append("<c r=\"");
        AppendCoord(out, col_idx, row_str);
        out.push_back('"');
        out.append(s_attr);
        out.append(" t=\"n\"><v>");
        out.append(sptr, static_cast<size_t>(slen));
        out.append("</v></c>");
        Py_DECREF(str_obj);
        return true;
    }

    if (PyFloat_CheckExact(val)) {
        double dval = PyFloat_AS_DOUBLE(val);
        if (std::isnan(dval) || std::isinf(dval)) {
            PyObject* str_obj = PyObject_Str(val);
            if (!str_obj) {
                return false;
            }
            Py_ssize_t slen = 0;
            const char* sptr = PyUnicode_AsUTF8AndSize(str_obj, &slen);
            if (!sptr) {
                Py_DECREF(str_obj);
                return false;
            }
            AppendInlineStrCell(out, col_idx, row_str, s_attr, std::string_view(sptr, static_cast<size_t>(slen)));
            Py_DECREF(str_obj);
            return true;
        }
        char* d_str = PyOS_double_to_string(dval, 'r', 0, Py_DTSF_ADD_DOT_0, nullptr);
        if (!d_str) {
            return false;
        }
        out.append("<c r=\"");
        AppendCoord(out, col_idx, row_str);
        out.push_back('"');
        out.append(s_attr);
        out.append(" t=\"n\"><v>");
        out.append(d_str);
        out.append("</v></c>");
        PyMem_Free(d_str);
        return true;
    }

    if (PyUnicode_Check(val)) {
        Py_ssize_t slen = 0;
        const char* sptr = PyUnicode_AsUTF8AndSize(val, &slen);
        if (!sptr) {
            return false;
        }
        if (slen > 0) {
            AppendInlineStrCell(out, col_idx, row_str, s_attr, std::string_view(sptr, static_cast<size_t>(slen)));
        } else if (!s_attr.empty()) {
            out.append("<c r=\"");
            AppendCoord(out, col_idx, row_str);
            out.push_back('"');
            out.append(s_attr);
            out.append("/>");
        }
        return true;
    }

    PyObject* str_obj = PyObject_Str(val);
    if (!str_obj) {
        return false;
    }
    Py_ssize_t slen = 0;
    const char* sptr = PyUnicode_AsUTF8AndSize(str_obj, &slen);
    if (!sptr) {
        Py_DECREF(str_obj);
        return false;
    }
    AppendInlineStrCell(out, col_idx, row_str, s_attr, std::string_view(sptr, static_cast<size_t>(slen)));
    Py_DECREF(str_obj);
    return true;
}

bool GetOptionalAttr(PyObject* obj, PyObject* attr_name, PyObject** out_val) {
    PyObject* v = PyObject_GetAttr(obj, attr_name);
    if (v) {
        *out_val = v;
        return true;
    }
    if (PyErr_ExceptionMatches(PyExc_AttributeError)) {
        PyErr_Clear();
        *out_val = nullptr;
        return true;
    }
    *out_val = nullptr;
    return false;
}

bool HandleCellObject(
    std::string& out,
    size_t col_idx,
    std::string_view row_str,
    PyObject* item,
    PyObject* val,
    bool is_fast_cell,
    PyObject* register_cell_fn,
    PyObject* hyperlinks_list) {
    long long style_id = 0;
    bool got_style = false;
    if (is_fast_cell) {
        PyObject* sid_obj = PyObject_GetAttr(item, kAttrStyleId);
        if (!sid_obj) {
            return false;
        }
        if (sid_obj != Py_None && PyLong_Check(sid_obj)) {
            style_id = PyLong_AsLongLong(sid_obj);
            if (PyErr_Occurred()) {
                Py_DECREF(sid_obj);
                return false;
            }
            got_style = true;
        }
        Py_DECREF(sid_obj);
    }
    if (!got_style) {
        PyObject* sid_obj = PyObject_CallOneArg(register_cell_fn, item);
        if (!sid_obj) {
            return false;
        }
        style_id = PyLong_AsLongLong(sid_obj);
        Py_DECREF(sid_obj);
        if (PyErr_Occurred()) {
            return false;
        }
    }

    PyObject* hl_obj = nullptr;
    if (!GetOptionalAttr(item, kAttrHyperlink, &hl_obj)) {
        return false;
    }
    if (hl_obj && hl_obj != Py_None) {
        const int hl_true = PyObject_IsTrue(hl_obj);
        if (hl_true < 0) {
            Py_DECREF(hl_obj);
            return false;
        }
        if (hl_true == 1) {
            PyObject* target_obj = nullptr;
            if (PyUnicode_Check(hl_obj)) {
                Py_INCREF(hl_obj);
                target_obj = hl_obj;
            } else {
                if (!GetOptionalAttr(hl_obj, kAttrTarget, &target_obj)) {
                    Py_DECREF(hl_obj);
                    return false;
                }
                int t_true = (target_obj && target_obj != Py_None) ? PyObject_IsTrue(target_obj) : 0;
                if (t_true < 0) {
                    Py_DECREF(target_obj);
                    Py_DECREF(hl_obj);
                    return false;
                }
                if (t_true == 0) {
                    Py_XDECREF(target_obj);
                    target_obj = nullptr;
                    if (!GetOptionalAttr(hl_obj, kAttrLocation, &target_obj)) {
                        Py_DECREF(hl_obj);
                        return false;
                    }
                    t_true = (target_obj && target_obj != Py_None) ? PyObject_IsTrue(target_obj) : 0;
                    if (t_true < 0) {
                        Py_XDECREF(target_obj);
                        Py_DECREF(hl_obj);
                        return false;
                    }
                    if (t_true == 0) {
                        Py_XDECREF(target_obj);
                        target_obj = nullptr;
                    }
                }
            }
            if (target_obj != nullptr) {
                std::string coord;
                coord.reserve(12);
                AppendCoord(coord, col_idx, row_str);
                PyObject* coord_py = PyUnicode_FromStringAndSize(
                    coord.data(), static_cast<Py_ssize_t>(coord.size()));
                if (!coord_py) {
                    Py_DECREF(target_obj);
                    Py_DECREF(hl_obj);
                    return false;
                }
                PyObject* tup = PyTuple_New(2);
                if (!tup) {
                    Py_DECREF(coord_py);
                    Py_DECREF(target_obj);
                    Py_DECREF(hl_obj);
                    return false;
                }
                PyTuple_SET_ITEM(tup, 0, coord_py);
                PyTuple_SET_ITEM(tup, 1, target_obj);
                const int app_rc = PyList_Append(hyperlinks_list, tup);
                Py_DECREF(tup);
                if (app_rc < 0) {
                    Py_DECREF(hl_obj);
                    return false;
                }
            }
        }
    }
    Py_XDECREF(hl_obj);

    char s_buf[32];
    std::string_view s_attr = FormatStyleAttr(style_id, s_buf);

    if (val == Py_None) {
        if (!s_attr.empty()) {
            out.append("<c r=\"");
            AppendCoord(out, col_idx, row_str);
            out.push_back('"');
            out.append(s_attr);
            out.append("/>");
        }
        return true;
    }

    return AppendScalarCell(out, col_idx, row_str, s_attr, val);
}

bool AppendRowXml(
    std::string& out,
    Py_ssize_t row_num,
    std::string_view row_open,
    PyObject* values_obj,
    PyObject* fast_cell_type,
    PyObject* register_cell_fn,
    PyObject* hyperlinks_list
) {
    char row_buf[32];
    auto [row_end, ec] = std::to_chars(row_buf, row_buf + sizeof(row_buf), static_cast<long long>(row_num));
    if (ec != std::errc{}) {
        PyErr_SetString(PyExc_ValueError, "invalid row number");
        return false;
    }
    std::string_view row_str(row_buf, static_cast<size_t>(row_end - row_buf));

    PyObject* seq = PySequence_Fast(values_obj, "row values must be iterable");
    if (!seq) {
        return false;
    }

    const Py_ssize_t n_cols = PySequence_Fast_GET_SIZE(seq);
    PyObject** items = PySequence_Fast_ITEMS(seq);

    out.append(row_open);

    for (Py_ssize_t i = 0; i < n_cols; ++i) {
        PyObject* item = items[i];
        if (item == Py_None) {
            continue;
        }
        const size_t col_idx = static_cast<size_t>(i + 1);
        PyTypeObject* itype = Py_TYPE(item);

        if (itype == &PyUnicode_Type || itype == &PyLong_Type ||
            itype == &PyBool_Type || itype == &PyFloat_Type) {
            if (!AppendScalarCell(out, col_idx, row_str, std::string_view{}, item)) {
                Py_DECREF(seq);
                return false;
            }
            continue;
        }

        PyObject* val = nullptr;
        const bool is_fast_cell = (reinterpret_cast<PyObject*>(itype) == fast_cell_type);
        if (is_fast_cell) {
            val = PyObject_GetAttr(item, kAttrValue);
            if (!val) {
                Py_DECREF(seq);
                return false;
            }
        } else {
            if (!GetOptionalAttr(item, kAttrValue, &val)) {
                Py_DECREF(seq);
                return false;
            }
        }

        if (val != nullptr) {
            const bool ok = HandleCellObject(
                out, col_idx, row_str, item, val, is_fast_cell, register_cell_fn, hyperlinks_list);
            Py_DECREF(val);
            if (!ok) {
                Py_DECREF(seq);
                return false;
            }
            continue;
        }

        if (!AppendScalarCell(out, col_idx, row_str, std::string_view{}, item)) {
            Py_DECREF(seq);
            return false;
        }
    }
    Py_DECREF(seq);

    out.append("</row>");
    return true;
}

PyObject* PySerializeRow(PyObject* /*self*/, PyObject* args) {
    Py_ssize_t row_num = 0;
    const char* row_open_ptr = nullptr;
    Py_ssize_t row_open_len = 0;
    PyObject* values_obj = nullptr;
    PyObject* fast_cell_type = nullptr;
    PyObject* register_cell_fn = nullptr;
    PyObject* hyperlinks_list = nullptr;
    if (!PyArg_ParseTuple(
            args,
            "ns#OOOO",
            &row_num,
            &row_open_ptr,
            &row_open_len,
            &values_obj,
            &fast_cell_type,
            &register_cell_fn,
            &hyperlinks_list)) {
        return nullptr;
    }

    std::string out;
    out.reserve(static_cast<size_t>(row_open_len) + 256);
    if (!AppendRowXml(
            out,
            row_num,
            std::string_view(row_open_ptr, static_cast<size_t>(row_open_len)),
            values_obj,
            fast_cell_type,
            register_cell_fn,
            hyperlinks_list)) {
        return nullptr;
    }
    return PyBytes_FromStringAndSize(out.data(), static_cast<Py_ssize_t>(out.size()));
}

PyObject* PySerializeRowsBatch(PyObject* /*self*/, PyObject* args) {
    PyObject* batch_obj = nullptr;
    PyObject* fast_cell_type = nullptr;
    PyObject* register_cell_fn = nullptr;
    PyObject* hyperlinks_list = nullptr;
    if (!PyArg_ParseTuple(
            args,
            "OOOO",
            &batch_obj,
            &fast_cell_type,
            &register_cell_fn,
            &hyperlinks_list)) {
        return nullptr;
    }

    PyObject* batch_seq = PySequence_Fast(batch_obj, "batch must be a sequence of (row_num, row_open, values)");
    if (!batch_seq) {
        return nullptr;
    }
    const Py_ssize_t n_rows = PySequence_Fast_GET_SIZE(batch_seq);
    PyObject** row_items = PySequence_Fast_ITEMS(batch_seq);

    std::string out;
    out.reserve(static_cast<size_t>(n_rows) * 512 + 64);

    for (Py_ssize_t r = 0; r < n_rows; ++r) {
        PyObject* entry = PySequence_Fast(row_items[r], "row entry must be (row_num, row_open, values)");
        if (!entry) {
            Py_DECREF(batch_seq);
            return nullptr;
        }
        if (PySequence_Fast_GET_SIZE(entry) != 3) {
            Py_DECREF(entry);
            Py_DECREF(batch_seq);
            PyErr_SetString(PyExc_ValueError, "row entry must have 3 elements");
            return nullptr;
        }
        PyObject** fields = PySequence_Fast_ITEMS(entry);
        const Py_ssize_t row_num = PyLong_AsSsize_t(fields[0]);
        if (row_num == -1 && PyErr_Occurred()) {
            Py_DECREF(entry);
            Py_DECREF(batch_seq);
            return nullptr;
        }
        if (!PyUnicode_Check(fields[1])) {
            Py_DECREF(entry);
            Py_DECREF(batch_seq);
            PyErr_SetString(PyExc_TypeError, "row_open must be str");
            return nullptr;
        }
        Py_ssize_t row_open_len = 0;
        const char* row_open_ptr = PyUnicode_AsUTF8AndSize(fields[1], &row_open_len);
        if (!row_open_ptr) {
            Py_DECREF(entry);
            Py_DECREF(batch_seq);
            return nullptr;
        }
        const bool ok = AppendRowXml(
            out,
            row_num,
            std::string_view(row_open_ptr, static_cast<size_t>(row_open_len)),
            fields[2],
            fast_cell_type,
            register_cell_fn,
            hyperlinks_list);
        Py_DECREF(entry);
        if (!ok) {
            Py_DECREF(batch_seq);
            return nullptr;
        }
    }
    Py_DECREF(batch_seq);
    return PyBytes_FromStringAndSize(out.data(), static_cast<Py_ssize_t>(out.size()));
}

// Combined excel_safe_value + readable_report_row + serialize_row in one C++ pass.
// Args:
//   row_num (int)
//   values (sequence)
//   col_specs (tuple of (width: int, hidden: bool) tuples)
//   wrap_style_id (int)
//   outline_level (int, 0 = none)
//   explicit_height (float or None)
//   sanitize (bool: apply excel_safe_value on scalar strings)
//   fast_cell_type (type)
//   register_cell_fn (callable)
//   hyperlinks_list (list)
//   py_excel_safe_fn (callable, fallback only for non-ASCII str when sanitize=True)
PyObject* PySerializeReadableRow(PyObject* /*self*/, PyObject* args) {
    Py_ssize_t row_num = 0;
    PyObject* values_obj = nullptr;
    PyObject* col_specs_obj = nullptr;
    long long wrap_style_id = 0;
    int outline_level = 0;
    PyObject* explicit_height_obj = nullptr;
    int sanitize = 0;
    PyObject* fast_cell_type = nullptr;
    PyObject* register_cell_fn = nullptr;
    PyObject* hyperlinks_list = nullptr;
    PyObject* py_excel_safe_fn = nullptr;

    if (!PyArg_ParseTuple(
            args,
            "nOOLiOpOOOO",
            &row_num,
            &values_obj,
            &col_specs_obj,
            &wrap_style_id,
            &outline_level,
            &explicit_height_obj,
            &sanitize,
            &fast_cell_type,
            &register_cell_fn,
            &hyperlinks_list,
            &py_excel_safe_fn)) {
        return nullptr;
    }

    char row_buf[32];
    auto [row_end, ec] = std::to_chars(row_buf, row_buf + sizeof(row_buf), static_cast<long long>(row_num));
    if (ec != std::errc{}) {
        PyErr_SetString(PyExc_ValueError, "invalid row number");
        return nullptr;
    }
    std::string_view row_str(row_buf, static_cast<size_t>(row_end - row_buf));

    PyObject* seq = PySequence_Fast(values_obj, "row values must be iterable");
    if (!seq) {
        return nullptr;
    }
    PyObject* specs = PySequence_Fast(col_specs_obj, "col_specs must be a sequence");
    if (!specs) {
        Py_DECREF(seq);
        return nullptr;
    }

    const Py_ssize_t n_cols = std::min(PySequence_Fast_GET_SIZE(seq), PySequence_Fast_GET_SIZE(specs));
    PyObject** items = PySequence_Fast_ITEMS(seq);
    PyObject** spec_items = PySequence_Fast_ITEMS(specs);

    char wrap_s_buf[32];
    const std::string_view wrap_s_attr = FormatStyleAttr(wrap_style_id, wrap_s_buf);

    std::string cells_xml;
    cells_xml.reserve(static_cast<size_t>(n_cols) * 48 + 16);
    std::string safe_scratch;
    int max_lines = 1;

    for (Py_ssize_t i = 0; i < n_cols; ++i) {
        PyObject* item = items[i];
        if (item == Py_None) {
            continue;
        }
        const size_t col_idx = static_cast<size_t>(i + 1);
        PyObject* spec = spec_items[i];
        const int col_width = static_cast<int>(PyLong_AsLong(PyTuple_GET_ITEM(spec, 0)));
        if (PyErr_Occurred()) {
            Py_DECREF(specs);
            Py_DECREF(seq);
            return nullptr;
        }
        const bool col_hidden = (PyTuple_GET_ITEM(spec, 1) == Py_True);

        PyTypeObject* itype = Py_TYPE(item);
        if (itype == &PyUnicode_Type || PyUnicode_Check(item)) {
            PyObject* str_obj = item;
            Py_INCREF(str_obj);
            std::string_view text_sv;
            Py_ssize_t char_len = 0;
            bool is_ascii = false;

            if (PyUnicode_IS_ASCII(str_obj)) {
                is_ascii = true;
                Py_ssize_t blen = 0;
                const char* bptr = PyUnicode_AsUTF8AndSize(str_obj, &blen);
                if (!bptr) {
                    Py_DECREF(str_obj);
                    Py_DECREF(specs);
                    Py_DECREF(seq);
                    return nullptr;
                }
                std::string_view raw_sv(bptr, static_cast<size_t>(blen));
                text_sv = sanitize ? SanitizeAsciiExcelStr(raw_sv, safe_scratch) : raw_sv;
                char_len = static_cast<Py_ssize_t>(text_sv.size());
            } else {
                if (sanitize) {
                    PyObject* sanitized_obj = PyObject_CallOneArg(py_excel_safe_fn, str_obj);
                    Py_DECREF(str_obj);
                    if (!sanitized_obj) {
                        Py_DECREF(specs);
                        Py_DECREF(seq);
                        return nullptr;
                    }
                    str_obj = sanitized_obj;
                }
                Py_ssize_t blen = 0;
                const char* bptr = PyUnicode_AsUTF8AndSize(str_obj, &blen);
                if (!bptr) {
                    Py_DECREF(str_obj);
                    Py_DECREF(specs);
                    Py_DECREF(seq);
                    return nullptr;
                }
                text_sv = std::string_view(bptr, static_cast<size_t>(blen));
                char_len = PyUnicode_GET_LENGTH(str_obj);
            }

            if (!text_sv.empty()) {
                const bool has_nl = (std::memchr(text_sv.data(), '\n', text_sv.size()) != nullptr);
                if (!col_hidden && (has_nl || char_len > col_width)) {
                    AppendInlineStrCell(cells_xml, col_idx, row_str, wrap_s_attr, text_sv);
                    if (max_lines < 27) {
                        const int cell_lines = is_ascii
                            ? BoundedWrapLinesAscii(text_sv, col_width)
                            : BoundedWrapLinesUtf8(text_sv, col_width);
                        max_lines = std::max(max_lines, cell_lines);
                    }
                } else {
                    AppendInlineStrCell(cells_xml, col_idx, row_str, std::string_view{}, text_sv);
                }
            }
            Py_DECREF(str_obj);
            continue;
        }

        if (itype == &PyLong_Type || itype == &PyBool_Type || itype == &PyFloat_Type) {
            if (!AppendScalarCell(cells_xml, col_idx, row_str, std::string_view{}, item)) {
                Py_DECREF(specs);
                Py_DECREF(seq);
                return nullptr;
            }
            continue;
        }

        PyObject* val = nullptr;
        const bool is_fast_cell = (reinterpret_cast<PyObject*>(itype) == fast_cell_type);
        if (is_fast_cell) {
            val = PyObject_GetAttr(item, kAttrValue);
            if (!val) {
                Py_DECREF(specs);
                Py_DECREF(seq);
                return nullptr;
            }
        } else {
            if (!GetOptionalAttr(item, kAttrValue, &val)) {
                Py_DECREF(specs);
                Py_DECREF(seq);
                return nullptr;
            }
        }

        if (val != nullptr) {
            const bool ok = HandleCellObject(
                cells_xml, col_idx, row_str, item, val, is_fast_cell, register_cell_fn, hyperlinks_list);
            Py_DECREF(val);
            if (!ok) {
                Py_DECREF(specs);
                Py_DECREF(seq);
                return nullptr;
            }
            continue;
        }

        if (!AppendScalarCell(cells_xml, col_idx, row_str, std::string_view{}, item)) {
            Py_DECREF(specs);
            Py_DECREF(seq);
            return nullptr;
        }
    }

    Py_DECREF(specs);
    Py_DECREF(seq);

    std::string out;
    out.reserve(cells_xml.size() + 80);
    out.append("<row r=\"");
    out.append(row_str);
    out.push_back('"');
    if (outline_level > 0) {
        char obuf[16];
        auto [oend, oec] = std::to_chars(obuf, obuf + sizeof(obuf), outline_level);
        if (oec == std::errc{}) {
            out.append(" outlineLevel=\"");
            out.append(obuf, static_cast<size_t>(oend - obuf));
            out.push_back('"');
        }
    }

    if (explicit_height_obj != Py_None) {
        double h = PyFloat_AsDouble(explicit_height_obj);
        if (PyErr_Occurred()) {
            return nullptr;
        }
        out.append(" ht=\"");
        if (h == static_cast<long long>(h)) {
            char hbuf[32];
            auto [hend, hec] = std::to_chars(hbuf, hbuf + sizeof(hbuf), static_cast<long long>(h));
            if (hec == std::errc{}) {
                out.append(hbuf, static_cast<size_t>(hend - hbuf));
            }
        } else {
            char* hstr = PyOS_double_to_string(h, 'r', 0, Py_DTSF_ADD_DOT_0, nullptr);
            if (!hstr) {
                return nullptr;
            }
            out.append(hstr);
            PyMem_Free(hstr);
        }
        out.append("\" customHeight=\"1\"");
    } else if (max_lines > 1) {
        const int h = std::min(409, max_lines * 15 + 4);
        char hbuf[16];
        auto [hend, hec] = std::to_chars(hbuf, hbuf + sizeof(hbuf), h);
        if (hec == std::errc{}) {
            out.append(" ht=\"");
            out.append(hbuf, static_cast<size_t>(hend - hbuf));
            out.append("\" customHeight=\"1\"");
        }
    }

    out.push_back('>');
    out.append(cells_xml);
    out.append("</row>");
    return PyBytes_FromStringAndSize(out.data(), static_cast<Py_ssize_t>(out.size()));
}

PyMethodDef kMethods[] = {
    {"serialize_row", PySerializeRow, METH_VARARGS, "Serialize a worksheet row into UTF-8 OOXML bytes."},
    {"serialize_rows_batch", PySerializeRowsBatch, METH_VARARGS, "Serialize a bounded batch of worksheet rows into UTF-8 OOXML bytes."},
    {"serialize_readable_row", PySerializeReadableRow, METH_VARARGS, "Sanitize, wrap, and serialize a worksheet row into UTF-8 OOXML bytes."},
    {nullptr, nullptr, 0, nullptr},
};

struct PyModuleDef kModuleDef = {
    PyModuleDef_HEAD_INIT,
    "_fast_xlsx_native",
    "Native C++17 OOXML row serializer for fast_xlsx.",
    -1,
    kMethods,
};

}  // namespace

PyMODINIT_FUNC PyInit__fast_xlsx_native(void) {
    PyObject* mod = PyModule_Create(&kModuleDef);
    if (!mod) {
        return nullptr;
    }
    kAttrValue = PyUnicode_InternFromString("value");
    kAttrStyleId = PyUnicode_InternFromString("style_id");
    kAttrHyperlink = PyUnicode_InternFromString("hyperlink");
    kAttrTarget = PyUnicode_InternFromString("target");
    kAttrLocation = PyUnicode_InternFromString("location");
    if (!kAttrValue || !kAttrStyleId || !kAttrHyperlink || !kAttrTarget || !kAttrLocation) {
        Py_XDECREF(kAttrValue);
        Py_XDECREF(kAttrStyleId);
        Py_XDECREF(kAttrHyperlink);
        Py_XDECREF(kAttrTarget);
        Py_XDECREF(kAttrLocation);
        Py_DECREF(mod);
        return nullptr;
    }
    return mod;
}
