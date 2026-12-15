#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#include <stdexcept>
#include <string>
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

constexpr const char* kIPIndexCapsuleName = "fwmigrate.ip_index";

struct UInt128 {
    uint64_t hi = 0;
    uint64_t lo = 0;

    bool operator==(const UInt128& o) const noexcept { return hi == o.hi && lo == o.lo; }
    bool operator<(const UInt128& o) const noexcept {
        return hi < o.hi || (hi == o.hi && lo < o.lo);
    }
    bool operator<=(const UInt128& o) const noexcept {
        return hi < o.hi || (hi == o.hi && lo <= o.lo);
    }
    bool operator>(const UInt128& o) const noexcept { return o < *this; }
    bool operator>=(const UInt128& o) const noexcept { return o <= *this; }
};

inline bool IsHexDigit(unsigned char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

inline uint32_t HexVal(unsigned char c) noexcept {
    if (c >= '0' && c <= '9') return static_cast<uint32_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint32_t>(c - 'a' + 10);
    return static_cast<uint32_t>(c - 'A' + 10);
}

static bool ParseIPv6(std::string_view s, UInt128& out) noexcept {
    if (s.empty()) return false;
    // Reject zone IDs or whitespace
    for (unsigned char c : s) {
        if (c == '%') return false;
    }
    const size_t dbl = s.find("::");
    if (dbl != std::string_view::npos && s.find("::", dbl + 2) != std::string_view::npos) {
        return false;
    }

    auto parse_groups = [](std::string_view part, std::vector<uint16_t>& dest) -> bool {
        if (part.empty()) return true;
        size_t pos = 0;
        while (pos <= part.size()) {
            const size_t colon = part.find(':', pos);
            const std::string_view tok = (colon == std::string_view::npos)
                ? part.substr(pos)
                : part.substr(pos, colon - pos);
            if (tok.empty() || tok.size() > 4) return false;
            uint32_t val = 0;
            for (unsigned char c : tok) {
                if (!IsHexDigit(c)) return false;
                val = (val << 4) | HexVal(c);
            }
            dest.push_back(static_cast<uint16_t>(val));
            if (colon == std::string_view::npos) break;
            pos = colon + 1;
            if (pos == part.size()) return false;
        }
        return true;
    };

    std::vector<uint16_t> head;
    std::vector<uint16_t> tail;
    if (dbl == std::string_view::npos) {
        if (!parse_groups(s, head) || head.size() != 8) return false;
    } else {
        if (!parse_groups(s.substr(0, dbl), head)) return false;
        if (!parse_groups(s.substr(dbl + 2), tail)) return false;
        if (head.size() + tail.size() >= 8) return false;
    }

    std::array<uint16_t, 8> words{};
    for (size_t i = 0; i < head.size(); ++i) words[i] = head[i];
    const size_t zeros = 8 - head.size() - tail.size();
    for (size_t i = 0; i < tail.size(); ++i) words[head.size() + zeros + i] = tail[i];

    out.hi = (static_cast<uint64_t>(words[0]) << 48) |
             (static_cast<uint64_t>(words[1]) << 32) |
             (static_cast<uint64_t>(words[2]) << 16) |
             static_cast<uint64_t>(words[3]);
    out.lo = (static_cast<uint64_t>(words[4]) << 48) |
             (static_cast<uint64_t>(words[5]) << 32) |
             (static_cast<uint64_t>(words[6]) << 16) |
             static_cast<uint64_t>(words[7]);
    return true;
}

static bool ParseIPv6Range(std::string_view s, UInt128& out_lo, UInt128& out_hi) noexcept {
    s = TrimAscii(s);
    if (s.empty()) return false;
    const size_t dash = s.find('-');
    if (dash != std::string_view::npos) {
        UInt128 a, b;
        if (ParseIPv6(TrimAscii(s.substr(0, dash)), a) &&
            ParseIPv6(TrimAscii(s.substr(dash + 1)), b)) {
            if (b < a) std::swap(a, b);
            out_lo = a;
            out_hi = b;
            return true;
        }
        return false;
    }
    const size_t slash = s.find('/');
    if (slash != std::string_view::npos) {
        UInt128 addr;
        if (!ParseIPv6(TrimAscii(s.substr(0, slash)), addr)) return false;
        std::string_view pstr = TrimAscii(s.substr(slash + 1));
        if (pstr.empty() || pstr.size() > 3) return false;
        uint32_t p = 0;
        for (unsigned char c : pstr) {
            if (!IsAsciiDigit(c)) return false;
            p = p * 10u + static_cast<uint32_t>(c - '0');
        }
        if (p > 128u) return false;
        uint64_t mask_hi = 0;
        uint64_t mask_lo = 0;
        if (p == 0) {
            mask_hi = 0;
            mask_lo = 0;
        } else if (p <= 64) {
            mask_hi = ~0ULL << (64u - p);
            mask_lo = 0;
        } else {
            mask_hi = ~0ULL;
            mask_lo = ~0ULL << (128u - p);
        }
        out_lo.hi = addr.hi & mask_hi;
        out_lo.lo = addr.lo & mask_lo;
        out_hi.hi = out_lo.hi | ~mask_hi;
        out_hi.lo = out_lo.lo | ~mask_lo;
        return true;
    }
    UInt128 addr;
    if (!ParseIPv6(s, addr)) return false;
    out_lo = addr;
    out_hi = addr;
    return true;
}

struct ParsedIPv4Spec {
    bool is_interval = false;
    uint32_t lo = 0;
    uint32_t hi = 0;
    uint32_t wc_value = 0;
    uint32_t wc_mask = 0;
};

static bool ParseIPv4Spec(std::string_view raw, ParsedIPv4Spec& out) noexcept {
    std::string_view s = TrimAscii(raw);
    if (s.empty()) return false;

    // Check space-separated wildcard/netmask if not contiguous
    const size_t sp = s.find(' ');
    if (sp != std::string_view::npos) {
        uint32_t ip = 0, raw_mask = 0;
        if (ParseStrictIPv4(TrimAscii(s.substr(0, sp)), ip) &&
            ParseStrictIPv4(TrimAscii(s.substr(sp + 1)), raw_mask)) {
            uint32_t netmask = 0;
            if (ResolveNetmaskOrHostmask(raw_mask, netmask)) {
                out.is_interval = true;
                out.lo = ip & netmask;
                out.hi = out.lo | ((~netmask) & 0xFFFFFFFFu);
                return true;
            }
            // Non-contiguous wildcard mask (value, mask)
            out.is_interval = false;
            out.wc_value = ip;
            out.wc_mask = raw_mask;
            return true;
        }
    }

    // Check slash with non-contiguous mask
    const size_t slash = s.find('/');
    if (slash != std::string_view::npos) {
        uint32_t ip = 0, raw_mask = 0;
        std::string_view mstr = TrimAscii(s.substr(slash + 1));
        if (ParseStrictIPv4(TrimAscii(s.substr(0, slash)), ip) &&
            ParseStrictIPv4(mstr, raw_mask)) {
            uint32_t netmask = 0;
            if (ResolveNetmaskOrHostmask(raw_mask, netmask)) {
                out.is_interval = true;
                out.lo = ip & netmask;
                out.hi = out.lo | ((~netmask) & 0xFFFFFFFFu);
                return true;
            }
            out.is_interval = false;
            out.wc_value = ip;
            out.wc_mask = raw_mask;
            return true;
        }
    }

    // Standard contiguous range/CIDR/IP via existing parser helper
    uint64_t lo64 = 0, hi64 = 0;
    // Reuse ParseIPv4Text logic inline: dash, slash-prefix, or single IP
    const size_t dash = s.find('-');
    if (dash != std::string_view::npos) {
        uint32_t a = 0, b = 0;
        if (ParseStrictIPv4(TrimAscii(s.substr(0, dash)), a) &&
            ParseStrictIPv4(TrimAscii(s.substr(dash + 1)), b)) {
            if (b < a) std::swap(a, b);
            out.is_interval = true;
            out.lo = a;
            out.hi = b;
            return true;
        }
        return false;
    }
    if (slash != std::string_view::npos) {
        uint32_t ip = 0, netmask = 0;
        if (ParseStrictIPv4(TrimAscii(s.substr(0, slash)), ip) &&
            ParseMaskOrPrefix(TrimAscii(s.substr(slash + 1)), netmask)) {
            out.is_interval = true;
            out.lo = ip & netmask;
            out.hi = out.lo | ((~netmask) & 0xFFFFFFFFu);
            return true;
        }
        return false;
    }
    uint32_t addr = 0;
    if (!ParseStrictIPv4(s, addr)) return false;
    lo64 = hi64 = addr;
    out.is_interval = true;
    out.lo = static_cast<uint32_t>(lo64);
    out.hi = static_cast<uint32_t>(hi64);
    return true;
}

struct IPv4Entry {
    uint32_t lo;
    uint32_t hi;
    uint32_t max_hi;
    uint64_t record_id;
};

struct IPv4WildcardEntry {
    uint32_t value;
    uint32_t mask;
    uint64_t record_id;
};

struct IPv6Entry {
    UInt128 lo;
    UInt128 hi;
    UInt128 max_hi;
    uint64_t record_id;
};

struct IPIndex {
    std::vector<IPv4Entry> v4_intervals;
    std::vector<IPv4WildcardEntry> v4_wildcards;
    std::vector<IPv6Entry> v6_intervals;

    void Build() {
        std::sort(v4_intervals.begin(), v4_intervals.end(), [](const IPv4Entry& a, const IPv4Entry& b) {
            if (a.lo != b.lo) return a.lo < b.lo;
            if (a.hi != b.hi) return a.hi < b.hi;
            return a.record_id < b.record_id;
        });
        uint32_t cur_v4 = 0;
        for (size_t i = 0; i < v4_intervals.size(); ++i) {
            if (i == 0 || v4_intervals[i].hi > cur_v4) {
                cur_v4 = v4_intervals[i].hi;
            }
            v4_intervals[i].max_hi = cur_v4;
        }

        std::sort(v6_intervals.begin(), v6_intervals.end(), [](const IPv6Entry& a, const IPv6Entry& b) {
            if (!(a.lo == b.lo)) return a.lo < b.lo;
            if (!(a.hi == b.hi)) return a.hi < b.hi;
            return a.record_id < b.record_id;
        });
        UInt128 cur_v6{};
        for (size_t i = 0; i < v6_intervals.size(); ++i) {
            if (i == 0 || cur_v6 < v6_intervals[i].hi) {
                cur_v6 = v6_intervals[i].hi;
            }
            v6_intervals[i].max_hi = cur_v6;
        }
    }

    void QueryV4(uint32_t q_lo, uint32_t q_hi, std::vector<uint64_t>& out) const {
        out.clear();
        if (!v4_intervals.empty()) {
            // Find first entry with lo > q_hi (upper bound)
            auto upper = std::upper_bound(
                v4_intervals.begin(),
                v4_intervals.end(),
                q_hi,
                [](uint32_t val, const IPv4Entry& e) { return val < e.lo; });
            size_t idx = static_cast<size_t>(upper - v4_intervals.begin());
            while (idx > 0) {
                --idx;
                const IPv4Entry& e = v4_intervals[idx];
                if (e.max_hi < q_lo) {
                    break;
                }
                if (e.hi >= q_lo) {
                    out.push_back(e.record_id);
                }
            }
        }
        // Check non-contiguous wildcard masks
        for (const auto& wc : v4_wildcards) {
            // If query is single IP, exact bitwise check; if range, check if any IP in [q_lo, q_hi] could match
            if (q_lo == q_hi) {
                if ((q_lo & wc.mask) == (wc.value & wc.mask)) {
                    out.push_back(wc.record_id);
                }
            } else {
                // Conservative check: bits fixed by mask where q_lo..q_hi has identical prefix
                const uint32_t diff = q_lo ^ q_hi;
                uint32_t varying = 0;
                if (diff != 0) {
                    // Highest differing bit and all lower bits can vary
                    uint32_t d = diff;
                    d |= d >> 1;
                    d |= d >> 2;
                    d |= d >> 4;
                    d |= d >> 8;
                    d |= d >> 16;
                    varying = d;
                }
                const uint32_t fixed_mask = wc.mask & ~varying;
                if ((q_lo & fixed_mask) == (wc.value & fixed_mask)) {
                    out.push_back(wc.record_id);
                }
            }
        }
        std::sort(out.begin(), out.end());
        out.erase(std::unique(out.begin(), out.end()), out.end());
    }

    void QueryV6(const UInt128& q_lo, const UInt128& q_hi, std::vector<uint64_t>& out) const {
        out.clear();
        if (v6_intervals.empty()) return;
        auto upper = std::upper_bound(
            v6_intervals.begin(),
            v6_intervals.end(),
            q_hi,
            [](const UInt128& val, const IPv6Entry& e) { return val < e.lo; });
        size_t idx = static_cast<size_t>(upper - v6_intervals.begin());
        while (idx > 0) {
            --idx;
            const IPv6Entry& e = v6_intervals[idx];
            if (e.max_hi < q_lo) {
                break;
            }
            if (q_lo <= e.hi) {
                out.push_back(e.record_id);
            }
        }
        std::sort(out.begin(), out.end());
        out.erase(std::unique(out.begin(), out.end()), out.end());
    }

    size_t MemoryUsageBytes() const noexcept {
        return sizeof(IPIndex) +
               v4_intervals.capacity() * sizeof(IPv4Entry) +
               v4_wildcards.capacity() * sizeof(IPv4WildcardEntry) +
               v6_intervals.capacity() * sizeof(IPv6Entry);
    }
};

void DeleteIPIndex(PyObject* capsule) {
    delete static_cast<IPIndex*>(PyCapsule_GetPointer(capsule, kIPIndexCapsuleName));
}

const IPIndex* UnwrapIPIndex(PyObject* capsule) {
    if (!PyCapsule_IsValid(capsule, kIPIndexCapsuleName)) {
        PyErr_SetString(PyExc_TypeError, "Expected a valid IPIndex capsule");
        return nullptr;
    }
    return static_cast<const IPIndex*>(PyCapsule_GetPointer(capsule, kIPIndexCapsuleName));
}

PyObject* PyBuildIPIndex(PyObject* /*self*/, PyObject* records_obj) {
    PyObject* fast = PySequence_Fast(records_obj, "records must be a sequence of (record_id, ip_text)");
    if (!fast) return nullptr;

    IPIndex* index = nullptr;
    try {
        index = new IPIndex();
        const Py_ssize_t n = PySequence_Fast_GET_SIZE(fast);
        PyObject** items = PySequence_Fast_ITEMS(fast);

        struct RawRecord {
            uint64_t record_id;
            std::string text;
        };
        std::vector<RawRecord> raw_records;
        raw_records.reserve(static_cast<size_t>(n));

        for (Py_ssize_t i = 0; i < n; ++i) {
            PyObject* tup = PySequence_Fast(items[i], "record must be (record_id, ip_text)");
            if (!tup) {
                delete index;
                Py_DECREF(fast);
                return nullptr;
            }
            if (PySequence_Fast_GET_SIZE(tup) != 2) {
                Py_DECREF(tup);
                delete index;
                Py_DECREF(fast);
                PyErr_SetString(PyExc_ValueError, "record must have 2 elements: (record_id, ip_text)");
                return nullptr;
            }
            PyObject** fields = PySequence_Fast_ITEMS(tup);
            const unsigned long long rid = PyLong_AsUnsignedLongLong(fields[0]);
            if (rid == static_cast<unsigned long long>(-1) && PyErr_Occurred()) {
                Py_DECREF(tup);
                delete index;
                Py_DECREF(fast);
                return nullptr;
            }
            if (!PyUnicode_Check(fields[1])) {
                Py_DECREF(tup);
                continue;
            }
            Py_ssize_t slen = 0;
            const char* sdata = PyUnicode_AsUTF8AndSize(fields[1], &slen);
            if (!sdata) {
                Py_DECREF(tup);
                delete index;
                Py_DECREF(fast);
                return nullptr;
            }
            raw_records.push_back(RawRecord{static_cast<uint64_t>(rid), std::string(sdata, static_cast<size_t>(slen))});
            Py_DECREF(tup);
        }
        Py_DECREF(fast);
        fast = nullptr;

        Py_BEGIN_ALLOW_THREADS
        for (const auto& rec : raw_records) {
            ParsedIPv4Spec v4;
            if (ParseIPv4Spec(rec.text, v4)) {
                if (v4.is_interval) {
                    index->v4_intervals.push_back(IPv4Entry{v4.lo, v4.hi, v4.hi, rec.record_id});
                } else {
                    index->v4_wildcards.push_back(IPv4WildcardEntry{v4.wc_value, v4.wc_mask, rec.record_id});
                }
                continue;
            }
            UInt128 v6_lo, v6_hi;
            if (ParseIPv6Range(rec.text, v6_lo, v6_hi)) {
                index->v6_intervals.push_back(IPv6Entry{v6_lo, v6_hi, v6_hi, rec.record_id});
            }
        }
        index->Build();
        Py_END_ALLOW_THREADS

        PyObject* capsule = PyCapsule_New(index, kIPIndexCapsuleName, DeleteIPIndex);
        if (!capsule) {
            delete index;
            return nullptr;
        }
        return capsule;
    } catch (const std::bad_alloc&) {
        delete index;
        Py_XDECREF(fast);
        return PyErr_NoMemory();
    } catch (const std::exception& exc) {
        delete index;
        Py_XDECREF(fast);
        PyErr_SetString(PyExc_RuntimeError, exc.what());
        return nullptr;
    }
}

PyObject* QuerySingleText(const IPIndex* index, std::string_view text) {
    std::vector<uint64_t> hits;
    ParsedIPv4Spec v4;
    if (ParseIPv4Spec(text, v4) && v4.is_interval) {
        Py_BEGIN_ALLOW_THREADS
        index->QueryV4(v4.lo, v4.hi, hits);
        Py_END_ALLOW_THREADS
    } else {
        UInt128 v6_lo, v6_hi;
        if (ParseIPv6Range(text, v6_lo, v6_hi)) {
            Py_BEGIN_ALLOW_THREADS
            index->QueryV6(v6_lo, v6_hi, hits);
            Py_END_ALLOW_THREADS
        }
    }
    PyObject* out = PyList_New(static_cast<Py_ssize_t>(hits.size()));
    if (!out) return nullptr;
    for (size_t i = 0; i < hits.size(); ++i) {
        PyObject* num = PyLong_FromUnsignedLongLong(hits[i]);
        if (!num) {
            Py_DECREF(out);
            return nullptr;
        }
        PyList_SET_ITEM(out, static_cast<Py_ssize_t>(i), num);
    }
    return out;
}

PyObject* PyQueryIPIndex(PyObject* /*self*/, PyObject* args) {
    PyObject* capsule = nullptr;
    PyObject* query_obj = nullptr;
    if (!PyArg_ParseTuple(args, "OO", &capsule, &query_obj)) return nullptr;
    const IPIndex* index = UnwrapIPIndex(capsule);
    if (!index) return nullptr;
    if (!PyUnicode_Check(query_obj)) {
        PyErr_SetString(PyExc_TypeError, "query must be str");
        return nullptr;
    }
    Py_ssize_t len = 0;
    const char* s = PyUnicode_AsUTF8AndSize(query_obj, &len);
    if (!s) return nullptr;
    try {
        return QuerySingleText(index, std::string_view(s, static_cast<size_t>(len)));
    } catch (const std::bad_alloc&) {
        return PyErr_NoMemory();
    }
}

PyObject* PyQueryRangeIPIndex(PyObject* /*self*/, PyObject* args) {
    PyObject* capsule = nullptr;
    PyObject* start_obj = nullptr;
    PyObject* end_obj = nullptr;
    if (!PyArg_ParseTuple(args, "OOO", &capsule, &start_obj, &end_obj)) return nullptr;
    const IPIndex* index = UnwrapIPIndex(capsule);
    if (!index) return nullptr;
    if (!PyUnicode_Check(start_obj) || !PyUnicode_Check(end_obj)) {
        PyErr_SetString(PyExc_TypeError, "start and end must be str");
        return nullptr;
    }
    Py_ssize_t s1 = 0, s2 = 0;
    const char* p1 = PyUnicode_AsUTF8AndSize(start_obj, &s1);
    const char* p2 = PyUnicode_AsUTF8AndSize(end_obj, &s2);
    if (!p1 || !p2) return nullptr;
    std::string combined;
    combined.reserve(static_cast<size_t>(s1 + s2 + 1));
    combined.append(p1, static_cast<size_t>(s1));
    combined.push_back('-');
    combined.append(p2, static_cast<size_t>(s2));
    try {
        return QuerySingleText(index, combined);
    } catch (const std::bad_alloc&) {
        return PyErr_NoMemory();
    }
}

PyObject* PyBatchMatchIPIndex(PyObject* /*self*/, PyObject* args) {
    PyObject* capsule = nullptr;
    PyObject* queries_obj = nullptr;
    if (!PyArg_ParseTuple(args, "OO", &capsule, &queries_obj)) return nullptr;
    const IPIndex* index = UnwrapIPIndex(capsule);
    if (!index) return nullptr;
    PyObject* fast = PySequence_Fast(queries_obj, "queries must be a sequence of strings");
    if (!fast) return nullptr;

    const Py_ssize_t n = PySequence_Fast_GET_SIZE(fast);
    PyObject** items = PySequence_Fast_ITEMS(fast);
    std::vector<std::string> queries;
    queries.reserve(static_cast<size_t>(n));
    for (Py_ssize_t i = 0; i < n; ++i) {
        if (!PyUnicode_Check(items[i])) {
            Py_DECREF(fast);
            PyErr_SetString(PyExc_TypeError, "each query must be str");
            return nullptr;
        }
        Py_ssize_t len = 0;
        const char* s = PyUnicode_AsUTF8AndSize(items[i], &len);
        if (!s) {
            Py_DECREF(fast);
            return nullptr;
        }
        queries.emplace_back(s, static_cast<size_t>(len));
    }
    Py_DECREF(fast);

    std::vector<std::vector<uint64_t>> results(queries.size());
    try {
        Py_BEGIN_ALLOW_THREADS
        for (size_t i = 0; i < queries.size(); ++i) {
            ParsedIPv4Spec v4;
            if (ParseIPv4Spec(queries[i], v4) && v4.is_interval) {
                index->QueryV4(v4.lo, v4.hi, results[i]);
            } else {
                UInt128 v6_lo, v6_hi;
                if (ParseIPv6Range(queries[i], v6_lo, v6_hi)) {
                    index->QueryV6(v6_lo, v6_hi, results[i]);
                }
            }
        }
        Py_END_ALLOW_THREADS
    } catch (const std::bad_alloc&) {
        return PyErr_NoMemory();
    }

    PyObject* outer = PyList_New(static_cast<Py_ssize_t>(results.size()));
    if (!outer) return nullptr;
    for (size_t i = 0; i < results.size(); ++i) {
        PyObject* inner = PyList_New(static_cast<Py_ssize_t>(results[i].size()));
        if (!inner) {
            Py_DECREF(outer);
            return nullptr;
        }
        for (size_t j = 0; j < results[i].size(); ++j) {
            PyObject* num = PyLong_FromUnsignedLongLong(results[i][j]);
            if (!num) {
                Py_DECREF(inner);
                Py_DECREF(outer);
                return nullptr;
            }
            PyList_SET_ITEM(inner, static_cast<Py_ssize_t>(j), num);
        }
        PyList_SET_ITEM(outer, static_cast<Py_ssize_t>(i), inner);
    }
    return outer;
}

PyObject* PyIPIndexMemoryUsageBytes(PyObject* /*self*/, PyObject* capsule) {
    const IPIndex* index = UnwrapIPIndex(capsule);
    if (!index) return nullptr;
    return PyLong_FromSize_t(index->MemoryUsageBytes());
}

PyMethodDef kMethods[] = {
    {"parse_ipv4_range", PyParseIPv4Range, METH_O, "Fast IPv4/CIDR/mask/range parser returning (start, end) or None."},
    {"merge_intervals_u64", PyMergeIntervalsU64, METH_O, "Sort and merge closed uint64 intervals."},
    {"intersect_intervals_u64", PyIntersectIntervalsU64, METH_VARARGS, "Two-pointer intersection of sorted closed uint64 intervals."},
    {"difference_intervals_u64", PyDifferenceIntervalsU64, METH_VARARGS, "Two-pointer difference of sorted closed uint64 intervals."},
    {"intervals_overlap_u64", PyIntervalsOverlapU64, METH_VARARGS, "Zero-allocation overlap check for sorted closed uint64 intervals."},
    {"partition_intervals_u64", PyPartitionIntervalsU64, METH_VARARGS, "Partition interval space by boundary intervals."},
    {"build_ip_index", PyBuildIPIndex, METH_O, "Build an immutable sorted interval IPv4/IPv6/wildcard index capsule."},
    {"query_ip", PyQueryIPIndex, METH_VARARGS, "Query matching record IDs for an IP/CIDR/range."},
    {"query_range", PyQueryRangeIPIndex, METH_VARARGS, "Query matching record IDs for a start-end IP range."},
    {"query_subnet", PyQueryIPIndex, METH_VARARGS, "Query matching record IDs for a subnet/CIDR."},
    {"batch_match", PyBatchMatchIPIndex, METH_VARARGS, "Batch query matching record IDs for multiple IP/CIDR/range strings."},
    {"ip_index_memory_usage_bytes", PyIPIndexMemoryUsageBytes, METH_O, "Return native IPIndex memory usage in bytes."},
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
