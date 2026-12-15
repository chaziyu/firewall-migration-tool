#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

constexpr const char* kCapsuleName = "fwmigrate.reference_graph";
constexpr uint32_t kInvalidId = std::numeric_limits<uint32_t>::max();

struct NodeRecord {
    uint32_t object_id_str = 0;
    uint32_t scope_str = 0;
    uint32_t kind_str = 0;
    uint32_t name_str = 0;
    uint8_t resolved = 0;
};

struct EdgeRecord {
    uint32_t src = 0;
    uint32_t dst = 0;
    uint32_t edge_type_str = 0;
    uint32_t field_str = 0;
    uint32_t status_str = 0;
};

struct ReferenceGraph {
    std::vector<std::string> strings;
    std::unordered_map<std::string, uint32_t> string_to_id;
    std::unordered_map<uint32_t, uint32_t> object_str_to_node;

    std::vector<NodeRecord> nodes;
    std::vector<EdgeRecord> edges;

    // Compressed Sparse Row (CSR) forward and reverse adjacency lists.
    // Entries are indices into `edges`, preserving insertion order.
    std::vector<uint32_t> fwd_offsets;
    std::vector<uint32_t> fwd_edge_ids;
    std::vector<uint32_t> rev_offsets;
    std::vector<uint32_t> rev_edge_ids;

    uint32_t InternString(const char* data, Py_ssize_t len) {
        std::string key(data, static_cast<size_t>(len));
        auto it = string_to_id.find(key);
        if (it != string_to_id.end()) {
            return it->second;
        }
        if (strings.size() >= kInvalidId - 1) {
            throw std::overflow_error("Too many interned strings in ReferenceGraph");
        }
        const uint32_t id = static_cast<uint32_t>(strings.size());
        strings.push_back(std::move(key));
        string_to_id.emplace(strings.back(), id);
        return id;
    }

    uint32_t EnsureNode(
        uint32_t obj_str_id,
        uint32_t scope_str_id,
        uint32_t kind_str_id,
        uint32_t name_str_id,
        uint8_t resolved,
        bool update_existing
    ) {
        auto it = object_str_to_node.find(obj_str_id);
        if (it != object_str_to_node.end()) {
            if (update_existing) {
                NodeRecord& rec = nodes[it->second];
                rec.scope_str = scope_str_id;
                rec.kind_str = kind_str_id;
                rec.name_str = name_str_id;
                rec.resolved = resolved;
            }
            return it->second;
        }
        if (nodes.size() >= kInvalidId - 1) {
            throw std::overflow_error("Too many nodes in ReferenceGraph");
        }
        const uint32_t node_id = static_cast<uint32_t>(nodes.size());
        nodes.push_back(NodeRecord{obj_str_id, scope_str_id, kind_str_id, name_str_id, resolved});
        object_str_to_node.emplace(obj_str_id, node_id);
        return node_id;
    }

    void BuildCSR() {
        const size_t n = nodes.size();
        const size_t e = edges.size();
        fwd_offsets.assign(n + 1, 0);
        rev_offsets.assign(n + 1, 0);

        for (const auto& edge : edges) {
            ++fwd_offsets[edge.src + 1];
            ++rev_offsets[edge.dst + 1];
        }
        for (size_t i = 0; i < n; ++i) {
            fwd_offsets[i + 1] += fwd_offsets[i];
            rev_offsets[i + 1] += rev_offsets[i];
        }

        fwd_edge_ids.resize(e);
        rev_edge_ids.resize(e);
        std::vector<uint32_t> fwd_cursor(fwd_offsets.begin(), fwd_offsets.begin() + n);
        std::vector<uint32_t> rev_cursor(rev_offsets.begin(), rev_offsets.begin() + n);

        for (uint32_t edge_idx = 0; edge_idx < static_cast<uint32_t>(e); ++edge_idx) {
            const auto& edge = edges[edge_idx];
            fwd_edge_ids[fwd_cursor[edge.src]++] = edge_idx;
            rev_edge_ids[rev_cursor[edge.dst]++] = edge_idx;
        }
    }

    size_t MemoryUsageBytes() const noexcept {
        size_t total = sizeof(ReferenceGraph);
        total += strings.capacity() * sizeof(std::string);
        for (const auto& s : strings) {
            if (s.capacity() > sizeof(std::string)) {
                total += s.capacity() + 1;
            }
        }
        // Approximate hash map storage: bucket pointers + node size per entry
        total += string_to_id.bucket_count() * sizeof(void*);
        total += string_to_id.size() * (sizeof(std::pair<const std::string, uint32_t>) + sizeof(void*) * 2);
        total += object_str_to_node.bucket_count() * sizeof(void*);
        total += object_str_to_node.size() * (sizeof(std::pair<const uint32_t, uint32_t>) + sizeof(void*) * 2);

        total += nodes.capacity() * sizeof(NodeRecord);
        total += edges.capacity() * sizeof(EdgeRecord);
        total += fwd_offsets.capacity() * sizeof(uint32_t);
        total += fwd_edge_ids.capacity() * sizeof(uint32_t);
        total += rev_offsets.capacity() * sizeof(uint32_t);
        total += rev_edge_ids.capacity() * sizeof(uint32_t);
        return total;
    }
};

void DeleteGraph(PyObject* capsule) {
    auto* graph = static_cast<ReferenceGraph*>(PyCapsule_GetPointer(capsule, kCapsuleName));
    delete graph;
}

const ReferenceGraph* UnwrapGraph(PyObject* capsule) {
    if (!PyCapsule_IsValid(capsule, kCapsuleName)) {
        PyErr_SetString(PyExc_TypeError, "Expected a valid ReferenceGraph capsule");
        return nullptr;
    }
    return static_cast<const ReferenceGraph*>(PyCapsule_GetPointer(capsule, kCapsuleName));
}

bool ExtractUtf8(PyObject* obj, const char*& data, Py_ssize_t& len) {
    if (!PyUnicode_Check(obj)) {
        PyErr_SetString(PyExc_TypeError, "Expected str");
        return false;
    }
    data = PyUnicode_AsUTF8AndSize(obj, &len);
    return data != nullptr;
}

bool ExtractStringIdList(
    const ReferenceGraph& graph,
    PyObject* seq_obj,
    std::vector<uint32_t>& out_ids,
    bool lookup_node_id
) {
    PyObject* fast = PySequence_Fast(seq_obj, "Expected a sequence of strings");
    if (!fast) {
        return false;
    }
    const Py_ssize_t n = PySequence_Fast_GET_SIZE(fast);
    PyObject** items = PySequence_Fast_ITEMS(fast);
    out_ids.clear();
    out_ids.reserve(static_cast<size_t>(n));
    for (Py_ssize_t i = 0; i < n; ++i) {
        const char* s = nullptr;
        Py_ssize_t slen = 0;
        if (!ExtractUtf8(items[i], s, slen)) {
            Py_DECREF(fast);
            return false;
        }
        std::string key(s, static_cast<size_t>(slen));
        auto sit = graph.string_to_id.find(key);
        if (sit == graph.string_to_id.end()) {
            out_ids.push_back(kInvalidId);
        } else if (lookup_node_id) {
            auto nit = graph.object_str_to_node.find(sit->second);
            out_ids.push_back(nit == graph.object_str_to_node.end() ? kInvalidId : nit->second);
        } else {
            out_ids.push_back(sit->second);
        }
    }
    Py_DECREF(fast);
    return true;
}

PyObject* MakePyStr(const std::string& s) {
    return PyUnicode_FromStringAndSize(s.data(), static_cast<Py_ssize_t>(s.size()));
}

PyObject* PyBuildGraph(PyObject* /*self*/, PyObject* args) {
    PyObject* nodes_obj = nullptr;
    PyObject* edges_obj = nullptr;
    if (!PyArg_ParseTuple(args, "OO", &nodes_obj, &edges_obj)) {
        return nullptr;
    }

    PyObject* nodes_fast = PySequence_Fast(nodes_obj, "nodes must be a sequence");
    if (!nodes_fast) {
        return nullptr;
    }
    PyObject* edges_fast = PySequence_Fast(edges_obj, "edges must be a sequence");
    if (!edges_fast) {
        Py_DECREF(nodes_fast);
        return nullptr;
    }

    ReferenceGraph* graph = nullptr;
    try {
        graph = new ReferenceGraph();
        const uint32_t empty_id = graph->InternString("", 0);

        const Py_ssize_t node_count = PySequence_Fast_GET_SIZE(nodes_fast);
        PyObject** node_items = PySequence_Fast_ITEMS(nodes_fast);
        graph->nodes.reserve(static_cast<size_t>(node_count));

        for (Py_ssize_t i = 0; i < node_count; ++i) {
            PyObject* item = node_items[i];
            if (PyUnicode_Check(item)) {
                const char* s = nullptr;
                Py_ssize_t slen = 0;
                if (!ExtractUtf8(item, s, slen)) {
                    throw std::runtime_error("Invalid node string");
                }
                const uint32_t oid = graph->InternString(s, slen);
                graph->EnsureNode(oid, empty_id, empty_id, empty_id, 1, true);
            } else {
                PyObject* tup = PySequence_Fast(item, "node must be str or 5-tuple");
                if (!tup) {
                    throw std::runtime_error("Invalid node entry");
                }
                const Py_ssize_t tlen = PySequence_Fast_GET_SIZE(tup);
                if (tlen < 1 || tlen > 5) {
                    Py_DECREF(tup);
                    PyErr_SetString(PyExc_ValueError, "node tuple must have 1 to 5 elements");
                    delete graph;
                    Py_DECREF(nodes_fast);
                    Py_DECREF(edges_fast);
                    return nullptr;
                }
                PyObject** fields = PySequence_Fast_ITEMS(tup);
                const char* s = nullptr;
                Py_ssize_t slen = 0;
                if (!ExtractUtf8(fields[0], s, slen)) {
                    Py_DECREF(tup);
                    delete graph;
                    Py_DECREF(nodes_fast);
                    Py_DECREF(edges_fast);
                    return nullptr;
                }
                const uint32_t oid = graph->InternString(s, slen);
                uint32_t scope_id = empty_id;
                uint32_t kind_id = empty_id;
                uint32_t name_id = empty_id;
                uint8_t resolved = 1;
                if (tlen >= 2 && fields[1] != Py_None) {
                    if (!ExtractUtf8(fields[1], s, slen)) {
                        Py_DECREF(tup);
                        delete graph;
                        Py_DECREF(nodes_fast);
                        Py_DECREF(edges_fast);
                        return nullptr;
                    }
                    scope_id = graph->InternString(s, slen);
                }
                if (tlen >= 3 && fields[2] != Py_None) {
                    if (!ExtractUtf8(fields[2], s, slen)) {
                        Py_DECREF(tup);
                        delete graph;
                        Py_DECREF(nodes_fast);
                        Py_DECREF(edges_fast);
                        return nullptr;
                    }
                    kind_id = graph->InternString(s, slen);
                }
                if (tlen >= 4 && fields[3] != Py_None) {
                    if (!ExtractUtf8(fields[3], s, slen)) {
                        Py_DECREF(tup);
                        delete graph;
                        Py_DECREF(nodes_fast);
                        Py_DECREF(edges_fast);
                        return nullptr;
                    }
                    name_id = graph->InternString(s, slen);
                }
                if (tlen >= 5) {
                    const int truth = PyObject_IsTrue(fields[4]);
                    if (truth < 0) {
                        Py_DECREF(tup);
                        delete graph;
                        Py_DECREF(nodes_fast);
                        Py_DECREF(edges_fast);
                        return nullptr;
                    }
                    resolved = truth ? 1 : 0;
                }
                Py_DECREF(tup);
                graph->EnsureNode(oid, scope_id, kind_id, name_id, resolved, true);
            }
        }

        const Py_ssize_t edge_count = PySequence_Fast_GET_SIZE(edges_fast);
        PyObject** edge_items = PySequence_Fast_ITEMS(edges_fast);
        graph->edges.reserve(static_cast<size_t>(edge_count));

        for (Py_ssize_t i = 0; i < edge_count; ++i) {
            PyObject* tup = PySequence_Fast(edge_items[i], "edge must be a sequence");
            if (!tup) {
                delete graph;
                Py_DECREF(nodes_fast);
                Py_DECREF(edges_fast);
                return nullptr;
            }
            const Py_ssize_t tlen = PySequence_Fast_GET_SIZE(tup);
            if (tlen < 2 || tlen > 5) {
                Py_DECREF(tup);
                PyErr_SetString(PyExc_ValueError, "edge tuple must have 2 to 5 elements");
                delete graph;
                Py_DECREF(nodes_fast);
                Py_DECREF(edges_fast);
                return nullptr;
            }
            PyObject** fields = PySequence_Fast_ITEMS(tup);
            const char* s = nullptr;
            Py_ssize_t slen = 0;
            if (!ExtractUtf8(fields[0], s, slen)) {
                Py_DECREF(tup);
                delete graph;
                Py_DECREF(nodes_fast);
                Py_DECREF(edges_fast);
                return nullptr;
            }
            const uint32_t src_str = graph->InternString(s, slen);
            if (!ExtractUtf8(fields[1], s, slen)) {
                Py_DECREF(tup);
                delete graph;
                Py_DECREF(nodes_fast);
                Py_DECREF(edges_fast);
                return nullptr;
            }
            const uint32_t dst_str = graph->InternString(s, slen);

            uint32_t etype_id = empty_id;
            uint32_t field_id = empty_id;
            uint32_t status_id = empty_id;
            if (tlen >= 3 && fields[2] != Py_None) {
                if (!ExtractUtf8(fields[2], s, slen)) {
                    Py_DECREF(tup);
                    delete graph;
                    Py_DECREF(nodes_fast);
                    Py_DECREF(edges_fast);
                    return nullptr;
                }
                etype_id = graph->InternString(s, slen);
            }
            if (tlen >= 4 && fields[3] != Py_None) {
                if (!ExtractUtf8(fields[3], s, slen)) {
                    Py_DECREF(tup);
                    delete graph;
                    Py_DECREF(nodes_fast);
                    Py_DECREF(edges_fast);
                    return nullptr;
                }
                field_id = graph->InternString(s, slen);
            }
            if (tlen >= 5 && fields[4] != Py_None) {
                if (!ExtractUtf8(fields[4], s, slen)) {
                    Py_DECREF(tup);
                    delete graph;
                    Py_DECREF(nodes_fast);
                    Py_DECREF(edges_fast);
                    return nullptr;
                }
                status_id = graph->InternString(s, slen);
            }
            Py_DECREF(tup);

            const uint32_t src_node = graph->EnsureNode(src_str, empty_id, empty_id, empty_id, 0, false);
            const uint32_t dst_node = graph->EnsureNode(dst_str, empty_id, empty_id, empty_id, 0, false);
            graph->edges.push_back(EdgeRecord{src_node, dst_node, etype_id, field_id, status_id});
        }

        Py_DECREF(nodes_fast);
        Py_DECREF(edges_fast);
        nodes_fast = nullptr;
        edges_fast = nullptr;

        Py_BEGIN_ALLOW_THREADS
        graph->BuildCSR();
        Py_END_ALLOW_THREADS

        PyObject* capsule = PyCapsule_New(graph, kCapsuleName, DeleteGraph);
        if (!capsule) {
            delete graph;
            return nullptr;
        }
        return capsule;
    } catch (const std::bad_alloc&) {
        delete graph;
        Py_XDECREF(nodes_fast);
        Py_XDECREF(edges_fast);
        return PyErr_NoMemory();
    } catch (const std::exception& exc) {
        delete graph;
        Py_XDECREF(nodes_fast);
        Py_XDECREF(edges_fast);
        if (!PyErr_Occurred()) {
            PyErr_SetString(PyExc_RuntimeError, exc.what());
        }
        return nullptr;
    }
}

PyObject* QueryAdjacencyBatch(PyObject* args, bool forward) {
    PyObject* capsule = nullptr;
    PyObject* ids_obj = nullptr;
    if (!PyArg_ParseTuple(args, "OO", &capsule, &ids_obj)) {
        return nullptr;
    }
    const ReferenceGraph* graph = UnwrapGraph(capsule);
    if (!graph) {
        return nullptr;
    }
    std::vector<uint32_t> node_ids;
    if (!ExtractStringIdList(*graph, ids_obj, node_ids, true)) {
        return nullptr;
    }

    PyObject* outer = PyList_New(static_cast<Py_ssize_t>(node_ids.size()));
    if (!outer) {
        return nullptr;
    }

    const auto& offsets = forward ? graph->fwd_offsets : graph->rev_offsets;
    const auto& edge_ids = forward ? graph->fwd_edge_ids : graph->rev_edge_ids;

    for (size_t i = 0; i < node_ids.size(); ++i) {
        const uint32_t nid = node_ids[i];
        if (nid == kInvalidId) {
            PyObject* empty = PyList_New(0);
            if (!empty) {
                Py_DECREF(outer);
                return nullptr;
            }
            PyList_SET_ITEM(outer, static_cast<Py_ssize_t>(i), empty);
            continue;
        }
        const uint32_t start = offsets[nid];
        const uint32_t end = offsets[nid + 1];
        PyObject* rows = PyList_New(static_cast<Py_ssize_t>(end - start));
        if (!rows) {
            Py_DECREF(outer);
            return nullptr;
        }
        for (uint32_t pos = start; pos < end; ++pos) {
            const EdgeRecord& edge = graph->edges[edge_ids[pos]];
            const uint32_t peer_node = forward ? edge.dst : edge.src;
            const std::string& peer_str = graph->strings[graph->nodes[peer_node].object_id_str];
            const std::string& etype_str = graph->strings[edge.edge_type_str];
            const std::string& field_str = graph->strings[edge.field_str];
            const std::string& status_str = graph->strings[edge.status_str];

            PyObject* tuple = PyTuple_New(4);
            if (!tuple) {
                Py_DECREF(rows);
                Py_DECREF(outer);
                return nullptr;
            }
            PyObject* p0 = MakePyStr(peer_str);
            PyObject* p1 = MakePyStr(etype_str);
            PyObject* p2 = MakePyStr(field_str);
            PyObject* p3 = MakePyStr(status_str);
            if (!p0 || !p1 || !p2 || !p3) {
                Py_XDECREF(p0);
                Py_XDECREF(p1);
                Py_XDECREF(p2);
                Py_XDECREF(p3);
                Py_DECREF(tuple);
                Py_DECREF(rows);
                Py_DECREF(outer);
                return nullptr;
            }
            PyTuple_SET_ITEM(tuple, 0, p0);
            PyTuple_SET_ITEM(tuple, 1, p1);
            PyTuple_SET_ITEM(tuple, 2, p2);
            PyTuple_SET_ITEM(tuple, 3, p3);
            PyList_SET_ITEM(rows, static_cast<Py_ssize_t>(pos - start), tuple);
        }
        PyList_SET_ITEM(outer, static_cast<Py_ssize_t>(i), rows);
    }
    return outer;
}

PyObject* PyGetReferences(PyObject* /*self*/, PyObject* args) {
    return QueryAdjacencyBatch(args, true);
}

PyObject* PyGetReverseReferences(PyObject* /*self*/, PyObject* args) {
    return QueryAdjacencyBatch(args, false);
}

PyObject* PyGetDependencies(PyObject* /*self*/, PyObject* args, PyObject* kwargs) {
    static char* kwlist[] = {
        const_cast<char*>("graph"),
        const_cast<char*>("object_ids"),
        const_cast<char*>("direction"),
        const_cast<char*>("edge_types"),
        nullptr,
    };
    PyObject* capsule = nullptr;
    PyObject* ids_obj = nullptr;
    const char* direction = "forward";
    PyObject* edge_types_obj = Py_None;
    if (!PyArg_ParseTupleAndKeywords(
            args, kwargs, "OO|sO", kwlist, &capsule, &ids_obj, &direction, &edge_types_obj)) {
        return nullptr;
    }
    const ReferenceGraph* graph = UnwrapGraph(capsule);
    if (!graph) {
        return nullptr;
    }
    bool forward = true;
    if (std::strcmp(direction, "forward") == 0) {
        forward = true;
    } else if (std::strcmp(direction, "reverse") == 0) {
        forward = false;
    } else {
        PyErr_SetString(PyExc_ValueError, "direction must be 'forward' or 'reverse'");
        return nullptr;
    }

    std::vector<uint32_t> seeds;
    if (!ExtractStringIdList(*graph, ids_obj, seeds, true)) {
        return nullptr;
    }

    bool filter_edges = false;
    std::vector<uint8_t> allowed_edge_type;
    if (edge_types_obj != Py_None) {
        std::vector<uint32_t> type_ids;
        if (!ExtractStringIdList(*graph, edge_types_obj, type_ids, false)) {
            return nullptr;
        }
        filter_edges = true;
        allowed_edge_type.assign(graph->strings.size(), 0);
        for (uint32_t tid : type_ids) {
            if (tid != kInvalidId && tid < allowed_edge_type.size()) {
                allowed_edge_type[tid] = 1;
            }
        }
    }

    std::vector<std::vector<uint32_t>> results(seeds.size());
    try {
        Py_BEGIN_ALLOW_THREADS
        const size_t n = graph->nodes.size();
        const auto& offsets = forward ? graph->fwd_offsets : graph->rev_offsets;
        const auto& edge_ids = forward ? graph->fwd_edge_ids : graph->rev_edge_ids;
        std::vector<uint32_t> visit_mark(n, 0);
        std::vector<uint32_t> queue;
        uint32_t stamp = 0;

        for (size_t i = 0; i < seeds.size(); ++i) {
            const uint32_t seed = seeds[i];
            if (seed == kInvalidId) {
                continue;
            }
            ++stamp;
            if (stamp == 0) {
                std::fill(visit_mark.begin(), visit_mark.end(), 0);
                stamp = 1;
            }
            queue.clear();
            visit_mark[seed] = stamp;
            queue.push_back(seed);
            size_t head = 0;
            while (head < queue.size()) {
                const uint32_t curr = queue[head++];
                const uint32_t start = offsets[curr];
                const uint32_t end = offsets[curr + 1];
                for (uint32_t pos = start; pos < end; ++pos) {
                    const EdgeRecord& edge = graph->edges[edge_ids[pos]];
                    if (filter_edges && !allowed_edge_type[edge.edge_type_str]) {
                        continue;
                    }
                    const uint32_t nxt = forward ? edge.dst : edge.src;
                    if (visit_mark[nxt] != stamp) {
                        visit_mark[nxt] = stamp;
                        queue.push_back(nxt);
                        results[i].push_back(nxt);
                    }
                }
            }
        }
        Py_END_ALLOW_THREADS
    } catch (const std::bad_alloc&) {
        return PyErr_NoMemory();
    } catch (const std::exception& exc) {
        PyErr_SetString(PyExc_RuntimeError, exc.what());
        return nullptr;
    }

    PyObject* outer = PyList_New(static_cast<Py_ssize_t>(results.size()));
    if (!outer) {
        return nullptr;
    }
    for (size_t i = 0; i < results.size(); ++i) {
        PyObject* inner = PyList_New(static_cast<Py_ssize_t>(results[i].size()));
        if (!inner) {
            Py_DECREF(outer);
            return nullptr;
        }
        for (size_t j = 0; j < results[i].size(); ++j) {
            const std::string& oid = graph->strings[graph->nodes[results[i][j]].object_id_str];
            PyObject* pstr = MakePyStr(oid);
            if (!pstr) {
                Py_DECREF(inner);
                Py_DECREF(outer);
                return nullptr;
            }
            PyList_SET_ITEM(inner, static_cast<Py_ssize_t>(j), pstr);
        }
        PyList_SET_ITEM(outer, static_cast<Py_ssize_t>(i), inner);
    }
    return outer;
}

PyObject* PyDetectCycles(PyObject* /*self*/, PyObject* args, PyObject* kwargs) {
    static char* kwlist[] = {
        const_cast<char*>("graph"),
        const_cast<char*>("edge_types"),
        nullptr,
    };
    PyObject* capsule = nullptr;
    PyObject* edge_types_obj = Py_None;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O|O", kwlist, &capsule, &edge_types_obj)) {
        return nullptr;
    }
    const ReferenceGraph* graph = UnwrapGraph(capsule);
    if (!graph) {
        return nullptr;
    }

    bool filter_edges = false;
    std::vector<uint8_t> allowed_edge_type;
    if (edge_types_obj != Py_None) {
        std::vector<uint32_t> type_ids;
        if (!ExtractStringIdList(*graph, edge_types_obj, type_ids, false)) {
            return nullptr;
        }
        filter_edges = true;
        allowed_edge_type.assign(graph->strings.size(), 0);
        for (uint32_t tid : type_ids) {
            if (tid != kInvalidId && tid < allowed_edge_type.size()) {
                allowed_edge_type[tid] = 1;
            }
        }
    }

    std::vector<std::vector<uint32_t>> cycles;
    try {
        Py_BEGIN_ALLOW_THREADS
        const size_t n = graph->nodes.size();
        std::vector<uint32_t> index(n, kInvalidId);
        std::vector<uint32_t> lowlink(n, kInvalidId);
        std::vector<uint8_t> on_stack(n, 0);
        std::vector<uint32_t> tarjan_stack;
        uint32_t next_index = 0;

        struct Frame {
            uint32_t node;
            uint32_t edge_pos;
        };
        std::vector<Frame> call_stack;

        for (uint32_t root = 0; root < static_cast<uint32_t>(n); ++root) {
            if (index[root] != kInvalidId) {
                continue;
            }
            index[root] = lowlink[root] = next_index++;
            tarjan_stack.push_back(root);
            on_stack[root] = 1;
            call_stack.push_back(Frame{root, graph->fwd_offsets[root]});

            while (!call_stack.empty()) {
                Frame& top = call_stack.back();
                const uint32_t u = top.node;
                const uint32_t end = graph->fwd_offsets[u + 1];
                if (top.edge_pos < end) {
                    const EdgeRecord& edge = graph->edges[graph->fwd_edge_ids[top.edge_pos++]];
                    if (filter_edges && !allowed_edge_type[edge.edge_type_str]) {
                        continue;
                    }
                    const uint32_t v = edge.dst;
                    if (index[v] == kInvalidId) {
                        index[v] = lowlink[v] = next_index++;
                        tarjan_stack.push_back(v);
                        on_stack[v] = 1;
                        call_stack.push_back(Frame{v, graph->fwd_offsets[v]});
                    } else if (on_stack[v]) {
                        if (index[v] < lowlink[u]) {
                            lowlink[u] = index[v];
                        }
                    }
                } else {
                    if (lowlink[u] == index[u]) {
                        std::vector<uint32_t> scc;
                        while (true) {
                            const uint32_t w = tarjan_stack.back();
                            tarjan_stack.pop_back();
                            on_stack[w] = 0;
                            scc.push_back(w);
                            if (w == u) {
                                break;
                            }
                        }
                        if (scc.size() > 1) {
                            std::reverse(scc.begin(), scc.end());
                            cycles.push_back(std::move(scc));
                        } else {
                            // Check for self-loop
                            const uint32_t single = scc[0];
                            for (uint32_t pos = graph->fwd_offsets[single];
                                 pos < graph->fwd_offsets[single + 1];
                                 ++pos) {
                                const EdgeRecord& edge = graph->edges[graph->fwd_edge_ids[pos]];
                                if (filter_edges && !allowed_edge_type[edge.edge_type_str]) {
                                    continue;
                                }
                                if (edge.dst == single) {
                                    cycles.push_back(std::move(scc));
                                    break;
                                }
                            }
                        }
                    }
                    call_stack.pop_back();
                    if (!call_stack.empty()) {
                        const uint32_t parent = call_stack.back().node;
                        if (lowlink[u] < lowlink[parent]) {
                            lowlink[parent] = lowlink[u];
                        }
                    }
                }
            }
        }
        Py_END_ALLOW_THREADS
    } catch (const std::bad_alloc&) {
        return PyErr_NoMemory();
    } catch (const std::exception& exc) {
        PyErr_SetString(PyExc_RuntimeError, exc.what());
        return nullptr;
    }

    PyObject* outer = PyList_New(static_cast<Py_ssize_t>(cycles.size()));
    if (!outer) {
        return nullptr;
    }
    for (size_t i = 0; i < cycles.size(); ++i) {
        PyObject* inner = PyList_New(static_cast<Py_ssize_t>(cycles[i].size()));
        if (!inner) {
            Py_DECREF(outer);
            return nullptr;
        }
        for (size_t j = 0; j < cycles[i].size(); ++j) {
            const std::string& oid = graph->strings[graph->nodes[cycles[i][j]].object_id_str];
            PyObject* pstr = MakePyStr(oid);
            if (!pstr) {
                Py_DECREF(inner);
                Py_DECREF(outer);
                return nullptr;
            }
            PyList_SET_ITEM(inner, static_cast<Py_ssize_t>(j), pstr);
        }
        PyList_SET_ITEM(outer, static_cast<Py_ssize_t>(i), inner);
    }
    return outer;
}

PyObject* PyMemoryUsageBytes(PyObject* /*self*/, PyObject* capsule) {
    const ReferenceGraph* graph = UnwrapGraph(capsule);
    if (!graph) {
        return nullptr;
    }
    return PyLong_FromSize_t(graph->MemoryUsageBytes());
}

PyMethodDef kMethods[] = {
    {"build_graph", PyBuildGraph, METH_VARARGS, "Build a compact CSR reference graph capsule."},
    {"get_references", PyGetReferences, METH_VARARGS, "Batch query outgoing references."},
    {"get_reverse_references", PyGetReverseReferences, METH_VARARGS, "Batch query incoming references."},
    {
        "get_dependencies",
        reinterpret_cast<PyCFunction>(PyGetDependencies),
        METH_VARARGS | METH_KEYWORDS,
        "Batch iterative BFS dependency traversal.",
    },
    {
        "detect_cycles",
        reinterpret_cast<PyCFunction>(PyDetectCycles),
        METH_VARARGS | METH_KEYWORDS,
        "Iterative Tarjan SCC cycle detection.",
    },
    {"memory_usage_bytes", PyMemoryUsageBytes, METH_O, "Return native memory usage in bytes."},
    {nullptr, nullptr, 0, nullptr},
};

PyModuleDef kModule = {
    PyModuleDef_HEAD_INIT,
    "_reference_graph_native",
    "Native C++17 CSR reference graph and traversal engine.",
    -1,
    kMethods,
};

}  // namespace

PyMODINIT_FUNC PyInit__reference_graph_native(void) {
    PyObject* module = PyModule_Create(&kModule);
    if (!module) {
        return nullptr;
    }
    if (PyModule_AddIntConstant(module, "API_VERSION", 1) < 0 ||
        PyModule_AddStringConstant(module, "BUILD_INFO", "cpp17-csr-v1") < 0) {
        Py_DECREF(module);
        return nullptr;
    }
    return module;
}
