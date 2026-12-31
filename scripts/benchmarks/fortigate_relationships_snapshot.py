"""Emit a deterministic, value-free FortiGate relationship acceptance snapshot.

Only sanitized fixture names, stable identities, structural counters and SHA-256
fingerprints are written. Source text and raw report payloads are never emitted.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import fields, is_dataclass
from datetime import date, datetime
from enum import Enum
import hashlib
import io
import json
from pathlib import Path
from typing import Any

from openpyxl import load_workbook


DEFAULT_FIXTURES = (
    "identity_authentication_full.conf",
    "multi_vendor_explicit.conf",
    "p0_edge_cases.conf",
    "p0_migration_critical.conf",
    "r1-managed-switch-topology",
)


def semantic_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Exclude the ABI-dependent native memory estimate from semantic parity.

    The original measurement remains in the historical snapshot. The estimate
    uses C++ container capacities and sizeof(std::string), which vary by ABI.
    """
    return {
        **snapshot,
        'fixtures': {
            name: {**fixture, 'address_group_graph': {
                key: value for key, value in fixture['address_group_graph'].items() if key != 'memory_bytes'
            }}
            for name, fixture in snapshot['fixtures'].items()
        },
    }


def _plain(value: Any) -> Any:
    if type(value).__module__ == "fwmigrate.vendors.fortigate.transform.services.models" and type(value).__name__ == "ServiceTransformResult":
        from fwmigrate.vendors.fortigate.reporting.service_projection import project_service_rows

        services, groups = project_service_rows(value)
        return _plain({"services": services, "groups": groups, "issues": value.issues})
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (datetime, date)):
        return "<volatile-datetime>"
    if is_dataclass(value):
        return _plain({
            field.name: getattr(value, field.name)
            for field in fields(value) if field.metadata.get("snapshot", True)
        })
    if hasattr(value, "model_dump"):
        return _plain(value.model_dump(mode="python"))
    if isinstance(value, dict):
        return {
            str(key): (
                sorted(item) if key == "explicit_fields" and isinstance(item, (tuple, list, set))
                else _plain(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, (tuple, list)):
        return [_plain(item) for item in value]
    if isinstance(value, set):
        return sorted((_plain(item) for item in value), key=lambda item: json.dumps(item, sort_keys=True))
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _fingerprint(value: Any) -> str:
    payload = json.dumps(_plain(value), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _scope(scope: Any) -> dict[str, str | None]:
    return {"kind": scope.kind, "vdom": scope.vdom}


def _workbook_shape(payload: bytes) -> dict[str, Any]:
    workbook = load_workbook(io.BytesIO(payload), read_only=True, data_only=False)
    sheets = []
    for sheet in workbook.worksheets:
        cells = []
        for row in sheet.iter_rows():
            generated_label_column = next(
                (cell.column for cell in row if cell.value == "Generated UTC"),
                None,
            )
            for cell in row:
                if cell.value is None:
                    continue
                value = "<volatile-generated-time>" if (
                    generated_label_column is not None and cell.column > generated_label_column
                ) else _plain(cell.value)
                cells.append((cell.coordinate, value))
        sheets.append({
            "name": sheet.title,
            "dimensions": sheet.calculate_dimension(force=True),
            "cell_fingerprint": _fingerprint(cells),
            "populated_cells": len(cells),
        })
    workbook.close()
    return {"sheet_count": len(sheets), "sheets": sheets}


def _plan_summary(plan: Any) -> dict[str, Any]:
    planned_fields = (
        "addresses", "address_groups", "services", "service_groups", "schedules",
        "interfaces", "zones", "static_routes", "dhcp_servers", "security_rules",
        "nat_rules", "management_profiles", "ike_crypto_profiles", "ipsec_crypto_profiles",
        "ike_gateways", "ipsec_tunnels",
    )
    return {
        "counts": {name: len(getattr(plan, name)) for name in planned_fields},
        "items": [
            {
                "collection": name,
                "source_vdom": getattr(item, "source_vdom", None),
                "source_kind": getattr(item, "source_kind", None),
                "source_name": getattr(item, "source_name", None),
                "source_policy_id": getattr(item, "source_policy_id", None),
                "status": _plain(getattr(item, "status", None)),
                "warnings": list(getattr(item, "warnings", ())),
            }
            for name in planned_fields
            for item in getattr(plan, name)
        ],
        "issues": [
            {
                "code": issue.code,
                "status": _plain(issue.status),
                "source": _plain(issue.source),
            }
            for issue in plan.issues
        ],
    }


def _snapshot_fixture(root: Path, fixture_name: str) -> dict[str, Any]:
    from fwmigrate.conversion.fortigate_to_palo_alto.planner import FortiGateToPaloAltoPlanner
    from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind
    from fwmigrate.vendors.fortigate.relationships.vip_consumers import vip_policy_references
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
    from fwmigrate.vendors.fortigate.where_used import _get_group_graph, search_fortigate_where_used

    if fixture_name == "r1-managed-switch-topology":
        from scripts.benchmarks.benchmark_fortigate_topology_scaling import make_source

        source = make_source(5).replace(
            'set name "bench-switch-0004"', 'set name "bench-switch-0000"', 1,
        ) + '''\nconfig firewall addrgrp
    edit "R1-CYCLE-A"
        set member "R1-CYCLE-B"
    next
    edit "R1-CYCLE-B"
        set member "R1-CYCLE-A"
    next
end
'''
    else:
        source_path = root / "tests" / "fixtures" / "fortigate" / fixture_name
        source = source_path.read_text(encoding="utf-8")
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    config = analysis.extracted.config
    references = analysis.derived.references

    identities_by_object: dict[int, list[dict[str, Any]]] = {}
    for records in analysis.extracted.typed_inventory.values():
        for record in records:
            identities_by_object.setdefault(id(record.model), []).append({
                "scope": _scope(record.identity.scope),
                "source_path": record.identity.source_path,
                "object_name": record.identity.object_name,
                "parent_objects": list(record.identity.parent_objects),
            })

    visible_candidates = tuple(references.iter_visible_candidates())
    candidates = [
        {
            "scope": _scope(key.scope),
            "kind": key.kind.value,
            "name": key.name,
            "identity": sorted(identities_by_object.get(id(target), []), key=lambda item: json.dumps(item, sort_keys=True)),
        }
        for key, target in visible_candidates
    ]
    candidates.sort(key=lambda item: (item["scope"]["kind"], item["scope"]["vdom"] or "", item["kind"], item["name"]))
    duplicate_counts = Counter(
        (item.kind.value, item.vdom, item.name) for item in references.iter_duplicates()
    )
    duplicate_summary = [
        {"kind": kind, "scope": vdom, "name": name, "occurrences": count + 1}
        for (kind, vdom, name), count in sorted(duplicate_counts.items())
    ]
    resolution_summary = []
    for key, _ in visible_candidates:
        status, target = references.lookup(key.kind, scope=key.scope, name=key.name)
        resolution_summary.append({
            "scope": _scope(key.scope),
            "kind": key.kind.value,
            "name": key.name,
            "status": status,
            "target_identity": sorted(identities_by_object.get(id(target), []), key=lambda item: json.dumps(item, sort_keys=True)) if target else [],
        })

    preview = reporter.build_preview(analysis)
    group_graph = _get_group_graph(config)
    where_used = search_fortigate_where_used(config, "R1-CYCLE-A")
    excel_shapes = {}
    for profile in ("fast", "full"):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile, source_name=fixture_name)
        excel_shapes[profile] = _workbook_shape(output.getvalue())
    plan = FortiGateToPaloAltoPlanner().plan(config, analysis.derived)
    kinds = sorted(kind.value for kind in ReferenceKind)
    return {
        "source": {"fixture": fixture_name, "sha256": hashlib.sha256(source.encode("utf-8")).hexdigest()},
        "reference_kinds": kinds,
        "candidates": candidates,
        "candidate_fingerprint": _fingerprint(candidates),
        "duplicate_occurrences": duplicate_summary,
        "resolution_outcomes": resolution_summary,
        "resolution_fingerprint": _fingerprint(resolution_summary),
        "broken_references": _plain(analysis.derived.broken_references),
        "interface_topology": _plain(analysis.derived.topology),
        "managed_switch_topology": _plain(analysis.derived.managed_switch_topology),
        "fsso_evidence": _plain(analysis.derived.fsso_group_evidence),
        "vip_policy_references": _plain(vip_policy_references(config, references, analysis.derived.relationship_context)),
        "address_group_graph": {
            "memory_bytes": group_graph.memory_usage_bytes(),
            "cycles": sorted([sorted(cycle) for cycle in group_graph.detect_cycles(edge_types=("addrgrp_member",))]),
        },
        "where_used": {
            "total_matches": where_used["total_matches"],
            "resolved_objects": where_used["resolved_objects"],
            "fingerprint": _fingerprint(where_used),
        },
        "source_coverage": _plain(analysis.source_coverage),
        "web_report": {
            "sections": sorted(preview.get("sections", {}).keys()) if isinstance(preview.get("sections"), dict) else [],
            "fingerprint": _fingerprint(preview),
        },
        "excel": excel_shapes,
        "conversion": _plan_summary(plan),
        "conversion_fingerprint": _fingerprint(_plan_summary(plan)),
    }


def build_snapshot(root: Path, fixture_names: tuple[str, ...] = DEFAULT_FIXTURES) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "baseline_revision": "4d899ccde5963e5feed37eec959d1dae5cddcc9b",
        "fixtures": {name: _snapshot_fixture(root, name) for name in fixture_names},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--fixtures", nargs="*", default=list(DEFAULT_FIXTURES))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    snapshot = build_snapshot(args.root.resolve(), tuple(args.fixtures))
    payload = json.dumps(snapshot, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if args.output:
        args.output.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")


if __name__ == "__main__":
    main()
