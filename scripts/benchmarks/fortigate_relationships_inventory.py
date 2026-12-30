"""Inventory FortiGate relationship registration, rules, consumers and caches."""

from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
import subprocess
from typing import Any


RELEVANT_ROOTS = (
    "vendors/fortigate/",
    "conversion/fortigate_to_palo_alto/",
    "application/source/",
    "source_reporting/",
)
RELATIONSHIP_SYMBOLS = (
    "ReferenceIndex", "ReferenceKind", "build_reference_index", "collect_broken_references",
    "resolve_scoped_reference", "resolve_any", "resolve_any_in_scope", "reference_scope_for",
    "owned_vdom", "vip_policy_references", "build_interface_topology", "build_managed_switch_topology",
)


def _call_name(node: ast.Call) -> str:
    function = node.func
    if isinstance(function, ast.Name):
        return function.id
    if isinstance(function, ast.Attribute):
        return function.attr
    return ""


def _registration_inventory(registration_path: Path) -> list[dict[str, Any]]:
    source = registration_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    result = []
    # Include helper functions called by the canonical builder, such as the
    # parent-aware SD-WAN and managed-switch candidate registration routines.
    for node in ast.walk(tree):
        if not isinstance(node, ast.Attribute) or not isinstance(node.value, ast.Name) or node.value.id != "ReferenceKind":
            continue
        result.append({
            "line": node.lineno,
            "kind": node.attr,
            "source": source.splitlines()[node.lineno - 1].strip(),
            "operation": "reference candidate registration in registration module",
        })
    unique = {(item["line"], item["kind"]): item for item in result}
    return sorted(unique.values(), key=lambda item: (item["line"], item["kind"]))


def _broken_rule_inventory(broken_path: Path) -> list[dict[str, Any]]:
    source = broken_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    result = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or _call_name(node) != "check":
            continue
        context = []
        parent = parents.get(node)
        while parent is not None:
            if isinstance(parent, ast.If):
                context.append(ast.unparse(parent.test))
            parent = parents.get(parent)
        reference_kinds = []
        for item in ast.walk(node):
            if isinstance(item, ast.Attribute) and isinstance(item.value, ast.Name) and item.value.id == "ReferenceKind":
                reference_kinds.append(item.attr)
        result.append({
            "line": node.lineno,
            "source": ast.unparse(node),
            "if_context_nearest_first": context[:5],
            "reference_kinds": sorted(set(reference_kinds)),
        })
    return sorted(result, key=lambda item: item["line"])


def build_inventory(root: Path) -> dict[str, Any]:
    package = root / "src/fwmigrate"
    fortigate = package / "vendors/fortigate"
    models_path = fortigate / "relationships/references/models.py"
    models_source = models_path.read_text(encoding="utf-8")
    models_tree = ast.parse(models_source)
    enum = next(node for node in models_tree.body if isinstance(node, ast.ClassDef) and node.name == "ReferenceKind")
    kinds = [
        {"name": node.targets[0].id, "value": ast.literal_eval(node.value), "definition_line": node.lineno}
        for node in enum.body
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
    ]
    references: dict[str, list[dict[str, Any]]] = {item["name"]: [] for item in kinds}
    consumers = []
    legacy_access = []
    callback_sites = []
    special_resolvers = []
    identity_files = []
    for path in sorted(package.rglob("*.py")):
        relative = path.relative_to(package).as_posix()
        source = path.read_text(encoding="utf-8")
        if not any(root_name in relative for root_name in RELEVANT_ROOTS):
            continue
        lines = source.splitlines()
        symbols = [name for name in RELATIONSHIP_SYMBOLS if name in source]
        if symbols:
            consumers.append({"path": f"src/fwmigrate/{relative}", "symbols": symbols})
        if "FGSourceIdentity" in source or "FGSourceScope" in source:
            identity_files.append(f"src/fwmigrate/{relative}")
        for line_number, line in enumerate(lines, 1):
            for item in kinds:
                if f"ReferenceKind.{item['name']}" in line:
                    references[item["name"]].append({"path": f"src/fwmigrate/{relative}", "line": line_number})
            if any(f".{field}" in line for field in ("objects", "duplicate_keys", "scoped_objects")) and any(name in line for name in ("index", "references", "reference_index")):
                legacy_access.append({"path": f"src/fwmigrate/{relative}", "line": line_number, "source": line.strip()})
            if "on_reference" in line:
                callback_sites.append({"path": f"src/fwmigrate/{relative}", "line": line_number, "source": line.strip()})

        tree = ast.parse(source)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (node.name.startswith("resolve_") or node.name.startswith("index_")):
                special_resolvers.append({"path": f"src/fwmigrate/{relative}", "name": node.name, "line": node.lineno})

    registrations = _registration_inventory(fortigate / "relationships/references/registration.py")
    for item in kinds:
        item["registration_sites"] = [site for site in registrations if site["kind"] == item["name"]]
        item["registration_status"] = (
            "indexed" if item["registration_sites"]
            else "parent_scoped_special_resolver" if item["name"] == "SDWAN_HEALTH_CHECK_SLA"
            else "unregistered"
        )
        item["use_count"] = len(references[item["name"]])
        item["use_files"] = sorted({site["path"] for site in references[item["name"]]})

    def text(path: str) -> str:
        return (fortigate / path).read_text(encoding="utf-8")

    return {
        "schema_version": 2,
        "status": "complete_source_inventory",
        "baseline_source_revision": "4d899ccde5963e5feed37eec959d1dae5cddcc9b",
        "audited_checkout_revision": subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip(),
        "method": "AST inventory of the pinned FortiGate source and repository-wide direct consumer search. Function call lines and direct access sites are retained as evidence; feature-specific meanings are summarized below and in fortigate_relationships_r1.md.",
        "reference_kinds": kinds,
        "registration_sites": registrations,
        "broken_reference_check_sites": _broken_rule_inventory(fortigate / "relationships/references/broken.py"),
        "special_resolvers": sorted(special_resolvers, key=lambda item: (item["path"], item["line"])),
        "reference_consumers": sorted(consumers, key=lambda item: item["path"]),
        "legacy_reference_index_access": legacy_access,
        "on_reference_sites": callback_sites,
        "source_identity_files": sorted(set(identity_files)),
        "graph_contracts": {
            "where_used": {
                "path": "src/fwmigrate/vendors/fortigate/where_used.py",
                "node_id": "VDOM + NUL + object name",
                "edge_types": ["addrgrp_member", "vipgrp_member"],
                "cache_keys": ["fortigate.where_used.ip", "fortigate.where_used.groups"],
            },
            "policy_lookup": {
                "path": "src/fwmigrate/vendors/fortigate/policy_lookup.py",
                "node_id": "bare object names within one VDOM-keyed bundle",
                "edge_types": ["group_membership", "vip_membership"],
                "additional_indexes": ["source IP intervals", "destination IP intervals", "service ports"],
            },
            "shared_native_graph": "src/fwmigrate/analysis/objects/reference_graph.py; immutable CSR graph with forward/reverse edges, transitive traversal, cycles and memory_usage_bytes().",
        },
        "entrypoint_lifecycle": {
            "source_report": "FortiGateSourceReporter.analyze_source -> parse -> extract -> build_derived_views -> validate; its result is reused by preview and Excel.",
            "derived_views": "One ReferenceIndex is passed to broken-reference collection, interface/switch topology, NAT and VPN transforms; FSSO, multicast and VIP consumer work remains separate.",
            "application_cache": "application/source/analysis.py and preview.py use AnalysisCache.get_or_build_derived; source_report is not the owner of the application cache.",
            "fallback_builds": "Topology, NAT, VPN, Excel policy rows and standalone broken-reference entry points may build an index when no index is passed.",
        },
        "synthetic_fixtures": [
            *sorted(path.name for path in (root / "tests/fixtures/fortigate").glob("*.conf")),
            "r1-managed-switch-topology (generated: duplicate switch alias and cyclic groups)",
        ],
        "targeted_test_modules": sorted(path.relative_to(root).as_posix() for path in (root / "tests/vendors/fortigate").rglob("test_*.py") if any(tag in path.name for tag in ("reference", "topology", "sdwan", "source_identity", "scope", "ipv6", "vip", "domain", "validation", "vpn"))),
        "compatibility_behavior_source": text("relationships/references/models.py").split("class ReferenceIndex:", 1)[1].split("@dataclass", 1)[0],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    inventory = build_inventory(args.root.resolve())
    if args.output and args.output.exists():
        previous = json.loads(args.output.read_text(encoding="utf-8"))
        if previous.get("records"):
            inventory["pinned_static_records"] = previous["records"]
    payload = json.dumps(inventory, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")


if __name__ == "__main__":
    main()
