"""Scoped reverse dependencies, built only on demand."""

from collections import defaultdict

from .reference_graph import ReferenceGraphIndex


class UsageIndex:
    def __init__(self, edges, complete):
        self.incoming = defaultdict(list)
        self.uncertain = []
        graph_edges = []
        for edge in edges:
            target = edge["target_object_id"]
            if edge["resolution_status"] != "resolved":
                self.uncertain.append(edge)
            elif target:
                self.incoming[target].append(edge)
                graph_edges.append((edge["source_object_id"], target))
        self.graph = ReferenceGraphIndex.build([], graph_edges)
        self.cycles = self.graph.detect_cycles()
        self.complete = complete and not self.uncertain and not self.cycles

    def references(self, oid):
        direct = self.incoming.get(oid, ())
        owners = {e["source_object_id"] for e in direct}
        dependencies = self.graph.get_dependencies([oid], direction="reverse")[0] if direct else ()
        indirect = [
            e
            for parent in dependencies
            if parent != oid
            for e in self.incoming.get(parent, ())
            if e["source_object_id"] not in owners and e["source_object_id"] != oid
        ]
        return direct, indirect

    def describe(self, oid, static):
        direct, indirect = self.references(oid)
        status = "referenced" if direct else "no_references_found" if static and self.complete else "unverified"
        return dict(
            usage_status=status,
            direct_reference_occurrences=len(direct),
            direct_count=len({edge["source_object_id"] for edge in direct}),
            indirect_count=len({edge["source_object_id"] for edge in indirect}),
            review_note="No references found does not establish that deletion is safe."
            if status == "no_references_found"
            else "",
        )
