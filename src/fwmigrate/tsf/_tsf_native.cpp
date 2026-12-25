#define PY_SSIZE_T_CLEAN
#include <Python.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>
#ifndef __EMSCRIPTEN__
#include <thread>
#endif
#include <vector>

namespace {

constexpr size_t kBinaryDetectBytes = 8192;
constexpr size_t kReadChunkBytes = 64 * 1024;

inline unsigned char AsciiLower(unsigned char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c + ('a' - 'A')) : c;
}

inline unsigned char AsciiUpper(unsigned char c) noexcept {
    return (c >= 'a' && c <= 'z') ? static_cast<unsigned char>(c - ('a' - 'A')) : c;
}

bool IsBinaryBuffer(const char* data, size_t len) noexcept {
    const size_t sample_len = std::min(len, kBinaryDetectBytes);
    if (sample_len == 0) {
        return false;
    }
    if (std::memchr(data, '\0', sample_len) != nullptr) {
        return true;
    }
    size_t non_text = 0;
    for (size_t i = 0; i < sample_len; ++i) {
        const unsigned char b = static_cast<unsigned char>(data[i]);
        if (b < 9 || (b > 13 && b < 32)) {
            ++non_text;
        }
    }
    return (static_cast<double>(non_text) / static_cast<double>(sample_len)) > 0.10;
}

// Fast case-insensitive ASCII substring search using Boyer-Moore-Horspool.
bool ContainsAsciiCI(std::string_view haystack, std::string_view needle_lower) noexcept {
    const size_t nlen = needle_lower.size();
    if (nlen == 0) {
        return true;
    }
    if (haystack.size() < nlen) {
        return false;
    }
    const char* const hdata = haystack.data();
    const size_t hlen = haystack.size();
    if (nlen == 1) {
        const char lo = needle_lower[0];
        const char hi = static_cast<char>(AsciiUpper(static_cast<unsigned char>(lo)));
        if (std::memchr(hdata, lo, hlen) != nullptr) {
            return true;
        }
        return (hi != lo) && (std::memchr(hdata, hi, hlen) != nullptr);
    }

    size_t shift[256];
    for (size_t i = 0; i < 256; ++i) {
        shift[i] = nlen;
    }
    for (size_t i = 0; i + 1 < nlen; ++i) {
        const unsigned char lo = static_cast<unsigned char>(needle_lower[i]);
        const unsigned char hi = AsciiUpper(lo);
        const size_t step = nlen - 1 - i;
        shift[lo] = step;
        shift[hi] = step;
    }

    const size_t last = nlen - 1;
    const unsigned char last_lo = static_cast<unsigned char>(needle_lower[last]);
    size_t pos = 0;
    while (pos <= hlen - nlen) {
        const unsigned char tail = static_cast<unsigned char>(hdata[pos + last]);
        if (AsciiLower(tail) == last_lo) {
            size_t j = last;
            while (j > 0 &&
                   AsciiLower(static_cast<unsigned char>(hdata[pos + j - 1])) ==
                       static_cast<unsigned char>(needle_lower[j - 1])) {
                --j;
            }
            if (j == 0) {
                return true;
            }
        }
        pos += shift[tail];
    }
    return false;
}

std::string_view TrimAsciiWhitespace(std::string_view s) noexcept {
    auto is_ws = [](unsigned char c) noexcept {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
    };
    while (!s.empty() && is_ws(static_cast<unsigned char>(s.front()))) {
        s.remove_prefix(1);
    }
    while (!s.empty() && is_ws(static_cast<unsigned char>(s.back()))) {
        s.remove_suffix(1);
    }
    return s;
}

FILE* OpenBinaryFileUtf8(const std::string& path_utf8) {
#ifdef _WIN32
    int needed = MultiByteToWideChar(
        CP_UTF8, 0, path_utf8.data(), static_cast<int>(path_utf8.size()), nullptr, 0);
    if (needed <= 0) {
        return nullptr;
    }
    std::wstring wide(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, path_utf8.data(), static_cast<int>(path_utf8.size()), wide.data(), needed);
    FILE* fh = nullptr;
    if (_wfopen_s(&fh, wide.c_str(), L"rb") != 0) {
        return nullptr;
    }
    return fh;
#else
    return std::fopen(path_utf8.c_str(), "rb");
#endif
}

bool ReadTextFile(const std::string& path_utf8, std::string& out_buf) {
    FILE* fh = OpenBinaryFileUtf8(path_utf8);
    if (!fh) {
        return false;
    }

    char head[kBinaryDetectBytes];
    const size_t head_read = std::fread(head, 1, kBinaryDetectBytes, fh);
    if (head_read == 0 || IsBinaryBuffer(head, head_read)) {
        std::fclose(fh);
        return false;
    }

    out_buf.clear();
    out_buf.append(head, head_read);

    if (head_read == kBinaryDetectBytes) {
        char chunk[kReadChunkBytes];
        for (;;) {
            const size_t n = std::fread(chunk, 1, kReadChunkBytes, fh);
            if (n > 0) {
                out_buf.append(chunk, n);
            }
            if (n < kReadChunkBytes) {
                break;
            }
        }
    }

    std::fclose(fh);
    return true;
}

struct CandidateFile {
    std::string rel_path;
    std::string abs_path;
};

struct RawMatch {
    size_t file_index;
    Py_ssize_t line_number;
    std::string line_text;
};

void ScanSingleFile(
    size_t file_idx,
    const std::string& abs_path,
    std::string_view query_lower,
    size_t max_results,
    const std::atomic<bool>& stop_flag,
    std::string& scratch_buf,
    std::vector<RawMatch>& out_matches) {
    if (stop_flag.load(std::memory_order_relaxed)) {
        return;
    }
    if (!ReadTextFile(abs_path, scratch_buf)) {
        return;
    }
    if (stop_flag.load(std::memory_order_relaxed)) {
        return;
    }
    if (!ContainsAsciiCI(scratch_buf, query_lower)) {
        return;
    }

    const char* data = scratch_buf.data();
    const size_t len = scratch_buf.size();
    size_t pos = 0;
    Py_ssize_t line_no = 1;

    while (pos < len) {
        if (stop_flag.load(std::memory_order_relaxed)) {
            break;
        }
        size_t line_end = pos;
        while (line_end < len && data[line_end] != '\n' && data[line_end] != '\r') {
            ++line_end;
        }
        std::string_view line(data + pos, line_end - pos);
        if (ContainsAsciiCI(line, query_lower)) {
            std::string_view trimmed = TrimAsciiWhitespace(line);
            out_matches.push_back(RawMatch{
                file_idx,
                line_no,
                std::string(trimmed),
            });
            if (out_matches.size() >= max_results) {
                break;
            }
        }

        if (line_end < len) {
            if (data[line_end] == '\r' && line_end + 1 < len && data[line_end + 1] == '\n') {
                pos = line_end + 2;
            } else {
                pos = line_end + 1;
            }
        } else {
            pos = len;
        }
        ++line_no;
    }
}

PyObject* PySearchFiles(PyObject* /*self*/, PyObject* args) {
    PyObject* candidates_obj = nullptr;
    const char* query_ptr = nullptr;
    Py_ssize_t query_len = 0;
    Py_ssize_t max_results_raw = 500;

    if (!PyArg_ParseTuple(args, "Os#n", &candidates_obj, &query_ptr, &query_len, &max_results_raw)) {
        return nullptr;
    }
    if (query_len <= 0 || max_results_raw <= 0) {
        return PyList_New(0);
    }

    PyObject* seq = PySequence_Fast(candidates_obj, "candidates must be a sequence");
    if (!seq) {
        return nullptr;
    }

    const Py_ssize_t n_files = PySequence_Fast_GET_SIZE(seq);
    PyObject** items = PySequence_Fast_ITEMS(seq);

    std::vector<CandidateFile> candidates;
    candidates.reserve(static_cast<size_t>(n_files));

    for (Py_ssize_t i = 0; i < n_files; ++i) {
        PyObject* pair = items[i];
        if (!PyTuple_Check(pair) || PyTuple_GET_SIZE(pair) != 2) {
            Py_DECREF(seq);
            PyErr_SetString(PyExc_TypeError, "each candidate must be a (rel_path, abs_path) tuple");
            return nullptr;
        }
        PyObject* rel_obj = PyTuple_GET_ITEM(pair, 0);
        PyObject* abs_obj = PyTuple_GET_ITEM(pair, 1);

        Py_ssize_t rel_len = 0;
        const char* rel_c = PyUnicode_AsUTF8AndSize(rel_obj, &rel_len);
        if (!rel_c) {
            Py_DECREF(seq);
            return nullptr;
        }
        Py_ssize_t abs_len = 0;
        const char* abs_c = PyUnicode_AsUTF8AndSize(abs_obj, &abs_len);
        if (!abs_c) {
            Py_DECREF(seq);
            return nullptr;
        }
        candidates.push_back(CandidateFile{
            std::string(rel_c, static_cast<size_t>(rel_len)),
            std::string(abs_c, static_cast<size_t>(abs_len)),
        });
    }
    Py_DECREF(seq);

    if (candidates.empty()) {
        return PyList_New(0);
    }

    std::string query_lower(query_ptr, static_cast<size_t>(query_len));
    for (char& c : query_lower) {
        c = static_cast<char>(AsciiLower(static_cast<unsigned char>(c)));
    }

    const size_t max_results = static_cast<size_t>(max_results_raw);
    std::vector<RawMatch> collected;
    collected.reserve(std::min<size_t>(max_results, 512));

    Py_BEGIN_ALLOW_THREADS
    #ifndef __EMSCRIPTEN__
    unsigned int hw = std::thread::hardware_concurrency();
    if (hw == 0) {
        hw = 4;
    }
    const size_t num_workers = std::min<size_t>(
        candidates.size(),
        std::min<size_t>(8, std::max<size_t>(2, hw)));
    #endif

    std::atomic<size_t> next_index{0};
    std::atomic<size_t> total_hits{0};
    std::atomic<bool> stop_flag{false};
    std::mutex merge_mutex;

    auto worker_fn = [&]() {
        std::string scratch;
        scratch.reserve(64 * 1024);
        std::vector<RawMatch> local_hits;
        for (;;) {
            if (stop_flag.load(std::memory_order_relaxed)) {
                break;
            }
            const size_t idx = next_index.fetch_add(1, std::memory_order_relaxed);
            if (idx >= candidates.size()) {
                break;
            }
            local_hits.clear();
            ScanSingleFile(
                idx,
                candidates[idx].abs_path,
                query_lower,
                max_results,
                stop_flag,
                scratch,
                local_hits);
            if (!local_hits.empty()) {
                std::lock_guard<std::mutex> lock(merge_mutex);
                if (collected.size() < max_results) {
                    const size_t take = std::min(local_hits.size(), max_results - collected.size());
                    for (size_t k = 0; k < take; ++k) {
                        collected.push_back(std::move(local_hits[k]));
                    }
                    total_hits.store(collected.size(), std::memory_order_relaxed);
                    if (collected.size() >= max_results) {
                        stop_flag.store(true, std::memory_order_release);
                    }
                } else {
                    stop_flag.store(true, std::memory_order_release);
                }
            }
        }
    };

    #ifdef __EMSCRIPTEN__
    worker_fn();
    #else
    if (num_workers <= 1) {
        worker_fn();
    } else {
        std::vector<std::thread> threads;
        threads.reserve(num_workers);
        for (size_t t = 0; t < num_workers; ++t) {
            threads.emplace_back(worker_fn);
        }
        for (auto& th : threads) {
            th.join();
        }
    }
    #endif
    Py_END_ALLOW_THREADS

    PyObject* result_list = PyList_New(static_cast<Py_ssize_t>(collected.size()));
    if (!result_list) {
        return nullptr;
    }

    for (size_t i = 0; i < collected.size(); ++i) {
        const RawMatch& hit = collected[i];
        const std::string& rel = candidates[hit.file_index].rel_path;
        PyObject* py_rel = PyUnicode_FromStringAndSize(rel.data(), static_cast<Py_ssize_t>(rel.size()));
        PyObject* py_ln = PyLong_FromSsize_t(hit.line_number);
        PyObject* py_text = PyUnicode_DecodeUTF8(
            hit.line_text.data(), static_cast<Py_ssize_t>(hit.line_text.size()), "replace");
        if (!py_rel || !py_ln || !py_text) {
            Py_XDECREF(py_rel);
            Py_XDECREF(py_ln);
            Py_XDECREF(py_text);
            Py_DECREF(result_list);
            return nullptr;
        }
        PyObject* tup = PyTuple_New(3);
        if (!tup) {
            Py_DECREF(py_rel);
            Py_DECREF(py_ln);
            Py_DECREF(py_text);
            Py_DECREF(result_list);
            return nullptr;
        }
        PyTuple_SET_ITEM(tup, 0, py_rel);
        PyTuple_SET_ITEM(tup, 1, py_ln);
        PyTuple_SET_ITEM(tup, 2, py_text);
        PyList_SET_ITEM(result_list, static_cast<Py_ssize_t>(i), tup);
    }

    return result_list;
}

PyObject* PyIsBinary(PyObject* /*self*/, PyObject* args) {
    Py_buffer view;
    if (!PyArg_ParseTuple(args, "y*", &view)) {
        return nullptr;
    }
    const bool binary = IsBinaryBuffer(static_cast<const char*>(view.buf), static_cast<size_t>(view.len));
    PyBuffer_Release(&view);
    return PyBool_FromLong(binary ? 1 : 0);
}

PyObject* PyIndexPreviewOffsets(PyObject* /*self*/, PyObject* args) {
    const char* path_ptr = nullptr;
    Py_ssize_t path_len = 0;
    long long file_size = 0;
    Py_ssize_t lpp_raw = 500;
    if (!PyArg_ParseTuple(args, "s#Ln", &path_ptr, &path_len, &file_size, &lpp_raw)) {
        return nullptr;
    }

    const std::string path_utf8(path_ptr, static_cast<size_t>(path_len));
    const Py_ssize_t lpp = std::max<Py_ssize_t>(1, lpp_raw);
    std::vector<long long> page_offsets;
    page_offsets.push_back(0);
    Py_ssize_t total_lines = 0;
    bool open_ok = true;

    Py_BEGIN_ALLOW_THREADS
    FILE* fh = OpenBinaryFileUtf8(path_utf8);
    if (!fh) {
        open_ok = false;
    } else {
        if (file_size > 0) {
            constexpr size_t kChunk = 1024 * 1024;
            std::vector<char> buf(kChunk);
            long long offset = 0;
            Py_ssize_t lines_seen = 0;
            unsigned char last_byte = 0;
            bool have_bytes = false;

            for (;;) {
                const size_t n = std::fread(buf.data(), 1, kChunk, fh);
                if (n == 0) {
                    break;
                }
                have_bytes = true;
                last_byte = static_cast<unsigned char>(buf[n - 1]);
                size_t pos = 0;
                while (pos < n) {
                    const void* nl = std::memchr(buf.data() + pos, '\n', n - pos);
                    if (!nl) {
                        break;
                    }
                    const size_t nl_idx = static_cast<size_t>(static_cast<const char*>(nl) - buf.data());
                    ++lines_seen;
                    const long long next_off = offset + static_cast<long long>(nl_idx) + 1;
                    if ((lines_seen % lpp) == 0 && next_off < file_size) {
                        page_offsets.push_back(next_off);
                    }
                    pos = nl_idx + 1;
                }
                offset += static_cast<long long>(n);
            }
            if (have_bytes && last_byte != '\n') {
                ++lines_seen;
            }
            total_lines = lines_seen;
        }
        std::fclose(fh);
    }
    Py_END_ALLOW_THREADS

    if (!open_ok) {
        PyErr_SetFromErrnoWithFilename(PyExc_OSError, path_utf8.c_str());
        return nullptr;
    }

    PyObject* py_offsets = PyList_New(static_cast<Py_ssize_t>(page_offsets.size()));
    if (!py_offsets) {
        return nullptr;
    }
    for (size_t i = 0; i < page_offsets.size(); ++i) {
        PyObject* val = PyLong_FromLongLong(page_offsets[i]);
        if (!val) {
            Py_DECREF(py_offsets);
            return nullptr;
        }
        PyList_SET_ITEM(py_offsets, static_cast<Py_ssize_t>(i), val);
    }
    PyObject* py_total = PyLong_FromSsize_t(total_lines);
    if (!py_total) {
        Py_DECREF(py_offsets);
        return nullptr;
    }
    PyObject* res = PyTuple_New(2);
    if (!res) {
        Py_DECREF(py_total);
        Py_DECREF(py_offsets);
        return nullptr;
    }
    PyTuple_SET_ITEM(res, 0, py_total);
    PyTuple_SET_ITEM(res, 1, py_offsets);
    return res;
}

PyObject* PySearchSingleFile(PyObject* /*self*/, PyObject* args) {
    const char* path_ptr = nullptr;
    Py_ssize_t path_len = 0;
    const char* query_ptr = nullptr;
    Py_ssize_t query_len = 0;
    const char* encoding_ptr = nullptr;
    Py_ssize_t max_matches_raw = 200;

    if (!PyArg_ParseTuple(
            args, "s#s#sn", &path_ptr, &path_len, &query_ptr, &query_len, &encoding_ptr, &max_matches_raw)) {
        return nullptr;
    }
    if (query_len <= 0 || max_matches_raw <= 0) {
        return PyList_New(0);
    }

    const std::string path_utf8(path_ptr, static_cast<size_t>(path_len));
    std::string query_lower(query_ptr, static_cast<size_t>(query_len));
    for (char& c : query_lower) {
        c = static_cast<char>(AsciiLower(static_cast<unsigned char>(c)));
    }
    const bool is_latin1 = (std::strcmp(encoding_ptr, "latin-1") == 0);
    const size_t max_matches = static_cast<size_t>(max_matches_raw);

    struct SingleHit {
        Py_ssize_t line_no;
        std::string text;
    };
    std::vector<SingleHit> hits;
    bool open_ok = true;

    Py_BEGIN_ALLOW_THREADS
    FILE* fh = OpenBinaryFileUtf8(path_utf8);
    if (!fh) {
        open_ok = false;
    } else {
        constexpr size_t kChunk = 1024 * 1024;
        std::vector<char> chunk(kChunk);
        std::string carry;
        Py_ssize_t line_no = 1;

        auto process_line = [&](std::string_view raw_line) -> bool {
            while (!raw_line.empty() && (raw_line.back() == '\r' || raw_line.back() == '\n')) {
                raw_line.remove_suffix(1);
            }
            if (ContainsAsciiCI(raw_line, query_lower)) {
                std::string_view trimmed = TrimAsciiWhitespace(raw_line);
                hits.push_back(SingleHit{line_no, std::string(trimmed)});
                if (hits.size() >= max_matches) {
                    return false;
                }
            }
            ++line_no;
            return true;
        };

        bool keep_going = true;
        while (keep_going) {
            const size_t n = std::fread(chunk.data(), 1, kChunk, fh);
            if (n == 0) {
                break;
            }
            size_t pos = 0;
            while (pos < n) {
                const void* nl = std::memchr(chunk.data() + pos, '\n', n - pos);
                if (!nl) {
                    carry.append(chunk.data() + pos, n - pos);
                    break;
                }
                const size_t nl_idx = static_cast<size_t>(static_cast<const char*>(nl) - chunk.data());
                if (carry.empty()) {
                    if (!process_line(std::string_view(chunk.data() + pos, nl_idx - pos))) {
                        keep_going = false;
                        break;
                    }
                } else {
                    carry.append(chunk.data() + pos, nl_idx - pos);
                    const bool cont = process_line(carry);
                    carry.clear();
                    if (!cont) {
                        keep_going = false;
                        break;
                    }
                }
                pos = nl_idx + 1;
            }
        }
        if (keep_going && !carry.empty()) {
            process_line(carry);
        }
        std::fclose(fh);
    }
    Py_END_ALLOW_THREADS

    if (!open_ok) {
        return PyList_New(0);
    }

    PyObject* out = PyList_New(static_cast<Py_ssize_t>(hits.size()));
    if (!out) {
        return nullptr;
    }
    for (size_t i = 0; i < hits.size(); ++i) {
        PyObject* py_ln = PyLong_FromSsize_t(hits[i].line_no);
        PyObject* py_txt = is_latin1
            ? PyUnicode_DecodeLatin1(hits[i].text.data(), static_cast<Py_ssize_t>(hits[i].text.size()), nullptr)
            : PyUnicode_DecodeUTF8(hits[i].text.data(), static_cast<Py_ssize_t>(hits[i].text.size()), "replace");
        if (!py_ln || !py_txt) {
            Py_XDECREF(py_ln);
            Py_XDECREF(py_txt);
            Py_DECREF(out);
            return nullptr;
        }
        PyObject* tup = PyTuple_New(2);
        if (!tup) {
            Py_DECREF(py_ln);
            Py_DECREF(py_txt);
            Py_DECREF(out);
            return nullptr;
        }
        PyTuple_SET_ITEM(tup, 0, py_ln);
        PyTuple_SET_ITEM(tup, 1, py_txt);
        PyList_SET_ITEM(out, static_cast<Py_ssize_t>(i), tup);
    }
    return out;
}

PyMethodDef kMethods[] = {
    {"search_files", PySearchFiles, METH_VARARGS, "Parallel case-insensitive ASCII search across TSF files."},
    {"is_binary", PyIsBinary, METH_VARARGS, "Return True if buffer appears to be binary."},
    {"index_preview_offsets", PyIndexPreviewOffsets, METH_VARARGS, "Compute line count and byte page offsets for a file."},
    {"search_single_file", PySearchSingleFile, METH_VARARGS, "Stream-search a single text file for ASCII substring."},
    {nullptr, nullptr, 0, nullptr},
};

struct PyModuleDef kModuleDef = {
    PyModuleDef_HEAD_INIT,
    "_tsf_native",
    "Native C++17 accelerator for TSF Explorer content search.",
    -1,
    kMethods,
};

}  // namespace

PyMODINIT_FUNC PyInit__tsf_native(void) {
    return PyModule_Create(&kModuleDef);
}
