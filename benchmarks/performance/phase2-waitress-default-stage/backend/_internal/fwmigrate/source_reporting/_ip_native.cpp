#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string_view>
#include <utility>
#include <vector>

namespace {

inline bool IsAsciiSpace(unsigned char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

inline bool IsAsciiDigit(unsigned char c) noexcept {
    return c >= '0' && c <= '9';
}

inline std::string_view TrimAscii(std::string_view s) noexcept {
    while (!s.empty() && IsAsciiSpace(static_cast<unsigned char>(s.front()))) {
        s.remove_prefix(1);
    }
    while (!s.empty() && IsAsciiSpace(static_cast<unsigned char>(s.back()))) {
        s.remove_suffix(1);
    }
    return s;
}

static bool ParseStrictIPv4(std::string_view s, uint32_t& out) noexcept {
    uint32_t acc = 0;
    size_t pos = 0;
    const size_t len = s.size();
    for (int oct = 0; oct < 4; ++oct) {
        const size_t start = pos;
        uint32_t v = 0;
        while (pos < len && IsAsciiDigit(static_cast<unsigned char>(s[pos]))) {
            v = v * 10u + static_cast<uint32_t>(s[pos] - '0');
            if (v > 255u) {
                return false;
            }
            ++pos;
        }
        const size_t dlen = pos - start;
        if (dlen == 0 || dlen > 3 || (dlen > 1 && s[start] == '0')) {
            return false;
        }
        acc = (acc << 8) | v;
        if (oct < 3) {
            if (pos >= len || s[pos] != '.') {
                return false;
            }
            ++pos;
        }
    }
    if (pos != len) {
        return false;
    }
    out = acc;
    return true;
}

static bool ResolveNetmaskOrHostmask(uint32_t raw_mask, uint32_t& out_netmask) noexcept {
    if (raw_mask == 0u) {
        out_netmask = 0u;
        return true;
    }
    const uint32_t inv = (~raw_mask) & 0xFFFFFFFFu;
    if ((inv & (inv + 1u)) == 0u) {
        out_netmask = raw_mask;
        return true;
    }
    if ((raw_mask & (raw_mask + 1u)) == 0u) {
        out_netmask = inv;
        return true;
    }
    return false;
}

static bool ParseMaskOrPrefix(std::string_view s, uint32_t& out_netmask) noexcept {
    if (s.empty()) {
        return false;
    }
    bool all_digits = true;
    for (unsigned char c : s) {
        if (!IsAsciiDigit(c)) {
            all_digits = false;
            break;
        }
    }
    if (all_digits) {
        if (s.size() > 3) {
            return false;
        }
        uint32_t p = 0;
        for (unsigned char c : s) {
            p = p * 10u + static_cast<uint32_t>(c - '0');
        }
        if (p > 32u) {
            return false;
        }
        out_netmask = (p == 0u) ? 0u : (0xFFFFFFFFu << (32u - p));
        return true;
    }
    uint32_t raw = 0;
    if (!ParseStrictIPv4(s, raw)) {
        return false;
    }
    return ResolveNetmaskOrHostmask(raw, out_netmask);
}

static PyObject* MakeU64Pair(uint64_t lo, uint64_t hi) {
    PyObject* p0 = PyLong_FromUnsignedLongLong(lo);
    PyObject* p1 = PyLong_FromUnsignedLongLong(hi);
    if (!p0 || !p1) {
        Py_XDECREF(p0);
        Py_XDECREF(p1);
        return nullptr;
    }
    PyObject* tup = PyTuple_New(2);
    if (!tup) {
        Py_DECREF(p0);
        Py_DECREF(p1);
        return nullptr;
    }
    PyTuple_SET_ITEM(tup, 0, p0);
    PyTuple_SET_ITEM(tup, 1, p1);
    return tup;
}

struct IntervalU64 {
    uint64_t lo;
    uint64_t hi;
};

static bool ExtractIntervals(PyObject* seq, std::vector<IntervalU64>& out) {
    PyObject* fast = PySequence_Fast(seq, "expected sequence of (lo, hi) pairs");
    if (!fast) {
        return false;
    }
    const Py_ssize_t n = PySequence_Fast_GET_SIZE(fast);
    PyObject** items = PySequence_Fast_ITEMS(fast);
    out.reserve(static_cast<size_t>(n));
    for (Py_ssize_t i = 0; i < n; ++i) {
        PyObject* pair = PySequence_Fast(items[i], "interval must be a 2-tuple");
        if (!pair) {
            Py_DECREF(fast);
            return false;
        }
        if (PySequence_Fast_GET_SIZE(pair) != 2) {
            Py_DECREF(pair);
            Py_DECREF(fast);
            PyErr_SetString(PyExc_ValueError, "interval must contain exactly 2 elements");
            return false;
        }
        PyObject** pi = PySequence_Fast_ITEMS(pair);
        const unsigned long long lo = PyLong_AsUnsignedLongLong(pi[0]);
        if (lo == static_cast<unsigned long long>(-1) && PyErr_Occurred()) {
            Py_DECREF(pair);
            Py_DECREF(fast);
            return false;
        }
        const unsigned long long hi = PyLong_AsUnsignedLongLong(pi[1]);
        if (hi == static_cast<unsigned long long>(-1) && PyErr_Occurred()) {
            Py_DECREF(pair);
            Py_DECREF(fast);
            return false;
        }
        out.push_back({static_cast<uint64_t>(lo), static_cast<uint64_t>(hi)});
        Py_DECREF(pair);
    }
    Py_DECREF(fast);
    return true;
}

static PyObject* BuildIntervalTuple(const std::vector<IntervalU64>& ivs) {
    PyObject* tup = PyTuple_New(static_cast<Py_ssize_t>(ivs.size()));
    if (!tup) {
        return nullptr;
    }
    for (size_t i = 0; i < ivs.size(); ++i) {
        PyObject* pair = MakeU64Pair(ivs[i].lo, ivs[i].hi);
        if (!pair) {
            Py_DECREF(tup);
            return nullptr;
        }
        PyTuple_SET_ITEM(tup, static_cast<Py_ssize_t>(i), pair);
    }
    return tup;
}

static std::vector<IntervalU64> IntersectSorted(const std::vector<IntervalU64>& a, const std::vector<IntervalU64>& b) {
    std::vector<IntervalU64> out;
    out.reserve(std::min(a.size(), b.size()));
    size_t i = 0;
    size_t j = 0;
    while (i < a.size() && j < b.size()) {
        const uint64_t lo = std::max(a[i].lo, b[j].lo);
        const uint64_t hi = std::min(a[i].hi, b[j].hi);
        if (lo <= hi) {
            out.push_back({lo, hi});
        }
        if (a[i].hi < b[j].hi) {
            ++i;
        } else {
            ++j;
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// Python API
// ---------------------------------------------------------------------------

PyObject* PyParseIPv4Range(PyObject* /*self*/, PyObject* arg) {
    if (arg == Py_None || !PyUnicode_Check(arg)) {
        Py_RETURN_NONE;
    }
    Py_ssize_t slen = 0;
    const char* raw = PyUnicode_AsUTF8AndSize(arg, &slen);
    if (!raw) {
        return nullptr;
    }
    const std::string_view s = TrimAscii(std::string_view(raw, static_cast<size_t>(slen)));
    if (s.empty()) {
        Py_RETURN_NONE;
    }

    // 1. Range: "A-B" or "A–B" (UTF-8 en-dash 0xE2 0x80 0x93)
    size_t dash_pos = s.find('-');
    size_t dash_len = 1;
    if (dash_pos == std::string_view::npos) {
        const size_t edash = s.find("\xE2\x80\x93");
        if (edash != std::string_view::npos) {
            dash_pos = edash;
            dash_len = 3;
        }
    }
    if (dash_pos != std::string_view::npos) {
        // Reject if additional dash appears
        const std::string_view left = TrimAscii(s.substr(0, dash_pos));
        const std::string_view right = TrimAscii(s.substr(dash_pos + dash_len));
        uint32_t a = 0;
        uint32_t b = 0;
        if (ParseStrictIPv4(left, a) && ParseStrictIPv4(right, b)) {
            if (a <= b) {
                return MakeU64Pair(a, b);
            }
            return MakeU64Pair(b, a);
        }
        Py_RETURN_NONE;
    }

    // 2. Space-separated netmask: "IP MASK"
    for (size_t i = 0; i < s.size(); ++i) {
        if (IsAsciiSpace(static_cast<unsigned char>(s[i]))) {
            const std::string_view left = s.substr(0, i);
            const std::string_view right = TrimAscii(s.substr(i + 1));
            uint32_t ip = 0;
            uint32_t mask_ip = 0;
            uint32_t netmask = 0;
            if (ParseStrictIPv4(left, ip) && ParseStrictIPv4(right, mask_ip) &&
                ResolveNetmaskOrHostmask(mask_ip, netmask)) {
                const uint32_t lo = ip & netmask;
                const uint32_t hi = ip | ((~netmask) & 0xFFFFFFFFu);
                return MakeU64Pair(lo, hi);
            }
            Py_RETURN_NONE;
        }
    }

    // 3. Slash CIDR: "IP/PREFIX" or "IP/MASK"
    const size_t slash = s.find('/');
    if (slash != std::string_view::npos) {
        const std::string_view left = s.substr(0, slash);
        const std::string_view right = s.substr(slash + 1);
        uint32_t ip = 0;
        uint32_t netmask = 0;
        if (ParseStrictIPv4(left, ip) && ParseMaskOrPrefix(right, netmask)) {
            const uint32_t lo = ip & netmask;
            const uint32_t hi = ip | ((~netmask) & 0xFFFFFFFFu);
            return MakeU64Pair(lo, hi);
        }
        Py_RETURN_NONE;
    }

    // 4. Single IPv4
    uint32_t val = 0;
    if (ParseStrictIPv4(s, val)) {
        return MakeU64Pair(val, val);
    }
    Py_RETURN_NONE;
}

PyObject* PyMergeIntervalsU64(PyObject* /*self*/, PyObject* arg) {
    std::vector<IntervalU64> ivs;
    if (!ExtractIntervals(arg, ivs)) {
        return nullptr;
    }
    if (ivs.empty()) {
        return PyTuple_New(0);
    }
    std::sort(ivs.begin(), ivs.end(), [](const IntervalU64& a, const IntervalU64& b) {
        return a.lo != b.lo ? (a.lo < b.lo) : (a.hi < b.hi);
    });
    std::vector<IntervalU64> merged;
    merged.reserve(ivs.size());
    merged.push_back(ivs[0]);
    for (size_t i = 1; i < ivs.size(); ++i) {
        IntervalU64& prev = merged.back();
        if (prev.hi == std::numeric_limits<uint64_t>::max() || ivs[i].lo <= prev.hi + 1ULL) {
            if (ivs[i].hi > prev.hi) {
                prev.hi = ivs[i].hi;
            }
        } else {
            merged.push_back(ivs[i]);
        }
    }
    return BuildIntervalTuple(merged);
}

PyObject* PyIntersectIntervalsU64(PyObject* /*self*/, PyObject* args) {
    PyObject* a_obj = nullptr;
    PyObject* b_obj = nullptr;
    if (!PyArg_ParseTuple(args, "OO", &a_obj, &b_obj)) {
        return nullptr;
    }
    std::vector<IntervalU64> a;
    std::vector<IntervalU64> b;
    if (!ExtractIntervals(a_obj, a) || !ExtractIntervals(b_obj, b)) {
        return nullptr;
    }
    return BuildIntervalTuple(IntersectSorted(a, b));
}

PyObject* PyDifferenceIntervalsU64(PyObject* /*self*/, PyObject* args) {
    PyObject* a_obj = nullptr;
    PyObject* b_obj = nullptr;
    if (!PyArg_ParseTuple(args, "OO", &a_obj, &b_obj)) {
        return nullptr;
    }
    std::vector<IntervalU64> a;
    std::vector<IntervalU64> b;
    if (!ExtractIntervals(a_obj, a) || !ExtractIntervals(b_obj, b)) {
        return nullptr;
    }
    std::vector<IntervalU64> out;
    out.reserve(a.size());
    for (const auto& s1 : a) {
        uint64_t cur = s1.lo;
        for (const auto& s2 : b) {
            if (s2.hi < cur) {
                continue;
            }
            if (s2.lo > s1.hi) {
                break;
            }
            if (s2.lo > cur) {
                out.push_back({cur, std::min(s1.hi, s2.lo - uint64_t{1})});
            }
            if (s2.hi >= s1.hi) {
                cur = s1.hi + 1ULL;
                break;
            }
            if (s2.hi + 1ULL > cur) {
                cur = s2.hi + 1ULL;
            }
        }
        if (cur <= s1.hi) {
            out.push_back({cur, s1.hi});
        }
    }
    return BuildIntervalTuple(out);
}

PyObject* PyIntervalsOverlapU64(PyObject* /*self*/, PyObject* args) {
    PyObject* a_obj = nullptr;
    PyObject* b_obj = nullptr;
    if (!PyArg_ParseTuple(args, "OO", &a_obj, &b_obj)) {
        return nullptr;
    }
    std::vector<IntervalU64> a;
    std::vector<IntervalU64> b;
    if (!ExtractIntervals(a_obj, a) || !ExtractIntervals(b_obj, b)) {
        return nullptr;
    }
    size_t i = 0;
    size_t j = 0;
    while (i < a.size() && j < b.size()) {
        if (a[i].lo <= b[j].hi && b[j].lo <= a[i].hi) {
            Py_RETURN_TRUE;
        }
        if (a[i].hi < b[j].hi) {
            ++i;
        } else {
            ++j;
        }
    }
    Py_RETURN_FALSE;
}

PyObject* PyPartitionIntervalsU64(PyObject* /*self*/, PyObject* args) {
    PyObject* space_obj = nullptr;
    PyObject* bounds_obj = nullptr;
    if (!PyArg_ParseTuple(args, "OO", &space_obj, &bounds_obj)) {
        return nullptr;
    }
    std::vector<IntervalU64> space;
    if (!ExtractIntervals(space_obj, space)) {
        return nullptr;
    }
    PyObject* out = PyList_New(0);
    if (!out) {
        return nullptr;
    }
    if (space.empty()) {
        return out;
    }

    std::vector<uint64_t> cuts;
    cuts.reserve(space.size() * 2 + 16);
    for (const auto& iv : space) {
        cuts.push_back(iv.lo);
        cuts.push_back(iv.hi + 1ULL);
    }

    PyObject* b_fast = PySequence_Fast(bounds_obj, "boundaries must be a sequence");
    if (!b_fast) {
        Py_DECREF(out);
        return nullptr;
    }
    const Py_ssize_t bn = PySequence_Fast_GET_SIZE(b_fast);
    PyObject** bitems = PySequence_Fast_ITEMS(b_fast);
    std::vector<IntervalU64> b_ivs;
    for (Py_ssize_t k = 0; k < bn; ++k) {
        b_ivs.clear();
        if (!ExtractIntervals(bitems[k], b_ivs)) {
            Py_DECREF(b_fast);
            Py_DECREF(out);
            return nullptr;
        }
        for (const auto& iv : b_ivs) {
            cuts.push_back(iv.lo);
            cuts.push_back(iv.hi + 1ULL);
        }
    }
    Py_DECREF(b_fast);

    std::sort(cuts.begin(), cuts.end());
    cuts.erase(std::unique(cuts.begin(), cuts.end()), cuts.end());

    for (size_t idx = 0; idx + 1 < cuts.size(); ++idx) {
        const uint64_t a = cuts[idx];
        const uint64_t b = cuts[idx + 1] - 1ULL;
        if (a <= b) {
            const std::vector<IntervalU64> slice = IntersectSorted(space, {{a, b}});
            if (!slice.empty()) {
                PyObject* piece = BuildIntervalTuple(slice);
                if (!piece) {
                    Py_DECREF(out);
                    return nullptr;
                }
                if (PyList_Append(out, piece) < 0) {
                    Py_DECREF(piece);
                    Py_DECREF(out);
                    return nullptr;
                }
                Py_DECREF(piece);
            }
        }
    }
    return out;
}

PyMethodDef kMethods[] = {
    {"parse_ipv4_range", PyParseIPv4Range, METH_O, "Fast IPv4/CIDR/mask/range parser returning (start, end) or None."},
    {"merge_intervals_u64", PyMergeIntervalsU64, METH_O, "Sort and merge closed uint64 intervals."},
    {"intersect_intervals_u64", PyIntersectIntervalsU64, METH_VARARGS, "Two-pointer intersection of sorted closed uint64 intervals."},
    {"difference_intervals_u64", PyDifferenceIntervalsU64, METH_VARARGS, "Two-pointer difference of sorted closed uint64 intervals."},
    {"intervals_overlap_u64", PyIntervalsOverlapU64, METH_VARARGS, "Zero-allocation overlap check for sorted closed uint64 intervals."},
    {"partition_intervals_u64", PyPartitionIntervalsU64, METH_VARARGS, "Partition interval space by boundary intervals."},
    {nullptr, nullptr, 0, nullptr},
};

PyModuleDef kModule = {
    PyModuleDef_HEAD_INIT,
    "_ip_native",
    "Native C++17 IPv4 range parsing and closed-interval set algebra.",
    -1,
    kMethods,
};

}  // namespace

PyMODINIT_FUNC PyInit__ip_native(void) {
    return PyModule_Create(&kModule);
}
