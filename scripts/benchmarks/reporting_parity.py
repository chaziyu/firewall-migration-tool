"""Capture semantic reporting baselines using synthetic fixtures only."""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import enum
import hashlib
import io
import json
import os
import subprocess
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any

from openpyxl import load_workbook


ROOT = Path(__file__).resolve().parents[2]


@dataclasses.dataclass(frozen=True, slots=True)
class ScopedReferenceKey:
    scope: Any
    kind: Any
    name: str


def _value(value: Any) -> Any:
    if (type(value).__name__ == "ServiceTransformResult"
            and type(value).__module__ == "fwmigrate.vendors.fortigate.transform.services.models"):
        from fwmigrate.vendors.fortigate.reporting.service_projection import project_service_rows

        services, groups = project_service_rows(value)
        return _value({"services": services, "groups": groups, "issues": value.issues})
    if isinstance(value, enum.Enum):
        return _value(value.value)
    if (type(value).__name__ == "ValidationResult"
            and type(value).__module__ == "fwmigrate.vendors.fortigate.validation.models"):
        # Historical public snapshot contains the six displayed issue fields.
        return {"issues": [
            {name: _value(getattr(finding, name))
             for name in ("severity", "domain", "vdom", "object_name", "field", "message")}
            for finding in value.findings
        ]}
    if (
        type(value).__name__ == "ReferenceIndex"
        and type(value).__module__.endswith(".relationships.references.index")
        and hasattr(value, "iter_visible_candidates")
        and hasattr(value, "iter_duplicates")
    ):
        objects = {}
        scoped_objects = {}
        duplicate_keys = set()
        scoped_duplicates = set()
        for key, target in value.iter_visible_candidates():
            scoped_key = ScopedReferenceKey(key.scope, key.kind, key.name)
            scoped_objects.setdefault(scoped_key, target)
            if key.scope.kind == "vdom":
                objects.setdefault(key.kind, {}).setdefault((key.scope.vdom, key.name), target)
                if value.has_duplicate(key.kind, scope=key.scope, name=key.name):
                    duplicate_keys.add((key.kind, key.scope.vdom, key.name))
            if value.has_duplicate(key.kind, scope=key.scope, name=key.name):
                scoped_duplicates.add(scoped_key)
        return _value({
            "objects": objects,
            "duplicates": list(value.iter_duplicates()),
            "duplicate_keys": duplicate_keys,
            "scoped_objects": scoped_objects,
            "scoped_duplicates": scoped_duplicates,
        })
    if type(value).__name__ == "ReferenceGraphIndex":
        # The native CSR handle is an acceleration cache. Its semantic edges
        # are captured by the owning reference/relationship projections.
        return {"native_graph": "derived"}
    if type(value).__name__ == "InterfaceManagementAccess":
        return {"profiles": _value(value._profiles)}
    if type(value).__name__ == "SourceObjectRecord":
        # Source commands are stored in a shared backing sequence to avoid a
        # per-record tuple allocation. Keep the snapshot semantic and stable:
        # hash the public record view, not the storage implementation.
        return {
            "vdom": _value(value.vdom),
            "source_path": _value(value.source_path),
            "object_name": _value(value.object_name),
            "parent_objects": _value(value.parent_objects),
            "values": _value(value.values),
            "explicit_fields": _value(value.explicit_fields),
            "unset_fields": _value(value.unset_fields),
            "commands": _value(tuple(value.commands)),
            "start_line_number": _value(value.start_line_number),
            "end_line_number": _value(value.end_line_number),
            "cli_scope": _value(value.cli_scope),
            "cli_path": _value(value.cli_path),
            "values_sanitized": _value(value.values_sanitized),
        }
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: _value(getattr(value, field.name))
            for field in dataclasses.fields(value)
            if field.metadata.get("snapshot", True)
        }
    if hasattr(value, "model_dump"):
        return _value(value.model_dump(mode="python"))
    if type(value).__name__ == "ASAReferenceIndex":
        return _value(vars(value))
    if isinstance(value, dict):
        return {str(key): _value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_value(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_value(item) for item in value), key=lambda item: json.dumps(item, sort_keys=True))
    if isinstance(value, enum.Enum):
        return _value(value.value)
    if isinstance(value, (datetime.date, datetime.time)):
        return value.isoformat()
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError(f"Unsupported baseline value {type(value).__name__}")


def _digest(value: Any) -> str:
    data = json.dumps(_value(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(data.encode()).hexdigest()


def _derived_value(analysis: Any, vendor: str) -> Any:
    value = _value(getattr(analysis, "derived", None))
    if vendor == "checkpoint":
        # This index uses process-local object IDs. Compare its entries by
        # their positions in the immutable source model.
        positions = {}
        for field in type(analysis.config).model_fields:
            items = getattr(analysis.config, field)
            if isinstance(items, (list, tuple)):
                positions.update({str(id(item)): f"{field}/{index}" for index, item in enumerate(items)})
        index = value["references"]["kinds_by_object"]
        value["references"]["kinds_by_object"] = {positions[key]: kind for key, kind in index.items()}
    return value


def _workbook(data: bytes) -> Any:
    workbook = load_workbook(io.BytesIO(data), read_only=True, data_only=False)
    try:
        sheets = []
        for sheet in workbook:
            rows = []
            for row in sheet.iter_rows():
                cells = [(cell.data_type, cell.value) for cell in row]
                # The Summary generation time is intentionally different on every export.
                if sheet.title == "Summary" and len(cells) >= 3 and cells[1][1] == "Generated UTC":
                    cells[2] = (cells[2][0], "<generation time>")
                rows.append(cells)
            sheets.append((sheet.title, rows))
        return sheets
    finally:
        workbook.close()


def _reference_counts(derived: Any, preview: dict[str, Any]) -> dict[str, int]:
    counts = {
        key: len(derived[key])
        for key in ("resolved_references", "unresolved_references", "reference_resolutions", "broken_references")
        if isinstance(derived, dict) and isinstance(derived.get(key), (list, dict))
    }
    unresolved = preview.get("sections", {}).get("unresolved_references")
    if isinstance(unresolved, list):
        counts["preview_unresolved"] = len(unresolved)
    elif isinstance(preview.get("summary", {}).get("unresolved_references"), int):
        counts["preview_unresolved"] = preview["summary"]["unresolved_references"]
    return counts


def _sources() -> dict[str, tuple[str, str]]:
    fmc = {
        "format": "cisco-fmc-rest-export-v1", "source": "fmc-rest-api", "fmc_version": "7.6.0",
        "domain": {"id": "dom-1", "name": "Global"},
        "devices": [{"id": "dev-1", "name": "FTD-1", "resources": {}}],
        "objects": {
            "networkaddresses": [{"id": "n-1", "name": "Host-1", "type": "Host", "value": "10.0.0.1"}],
            "protocolportobjects": [{"id": "svc-1", "name": "HTTPS", "protocol": "TCP", "port": "443"}],
            "policy_assignments": [{"id": "pa-1", "policy": {"id": "acp-1"}, "targets": [{"id": "dev-1"}]}],
        },
        "access_policies": [{"id": "acp-1", "name": "Corp-ACP", "rules": [
            {"id": "r-1", "name": "Allow-HTTPS", "action": "ALLOW"},
        ]}],
        "nat_policies": [{"id": "nat-1", "name": "Corp-NAT", "manual_rules_before_auto": [
            {"id": "m-1", "name": "NAT-1", "natType": "STATIC"},
        ]}],
        "collection": {"status": "SUCCESS", "configuration_state": "configured", "parts": []},
    }
    checkpoint = {
        "format": "checkpoint-export-v1", "api-version": "1.8.1",
        "responses": [
            {"command": "show-hosts", "domain": "Corp", "domain_uid": "dom-1", "data": {"objects": [
                {"uid": "host-1", "name": "Host-1", "type": "host", "ipv4-address": "10.0.0.1"},
            ]}},
            {"command": "show-access-rulebase", "domain": "Corp", "domain_uid": "dom-1",
             "package_uid": "pkg-1", "data": {"uid": "layer-1", "name": "Network", "rulebase": [
                 {"uid": "rule-1", "name": "Allow", "type": "access-rule", "rule-number": 1,
                  "source": [{"uid": "host-1", "name": "Host-1"}],
                  "destination": [{"name": "Any"}], "service": [{"name": "Any"}],
                  "action": {"name": "Accept"}, "enabled": True},
             ]}},
        ],
    }
    return {
        "fortigate": ((ROOT / "tests/fixtures/fortigate/multi_vendor_explicit.conf").read_text(encoding="utf-8"), "fortigate.conf"),
        "cisco_ftd": (json.dumps(fmc), "fmc.json"),
        "checkpoint": (json.dumps(checkpoint), "checkpoint.json"),
        "palo_alto": ((ROOT / "tests/fixtures/palo_alto/integrated_firewall.xml").read_text(encoding="utf-8"), "pan.xml"),
        "juniper_srx": ((ROOT / "tests/fixtures/juniper_srx/coverage_smoke.set").read_text(encoding="utf-8"), "srx.set"),
        "cisco_asa": (
            "hostname ASA-SYNTHETIC\nobject network HOST_WEB\n host 10.0.0.1\n"
            "access-list INSIDE extended permit tcp object HOST_WEB any eq https\n"
            "access-group INSIDE in interface inside\n", "asa.cfg",
        ),
    }


def capture() -> dict[str, Any]:
    from fwmigrate.application.source.preview import DEFERRED_PREVIEW_SECTIONS_BY_VENDOR
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
    from fwmigrate.vendors.cisco_ftd.source_report import CiscoFTDSourceReporter
    from fwmigrate.vendors.checkpoint.source_report import CheckPointSourceReporter
    from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
    from fwmigrate.vendors.juniper_srx.source_report import JuniperSRXSourceReporter
    from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter

    reporters = {
        "fortigate": FortiGateSourceReporter(),
        "cisco_ftd": CiscoFTDSourceReporter(), "checkpoint": CheckPointSourceReporter(),
        "palo_alto": PaloAltoSourceReporter(), "juniper_srx": JuniperSRXSourceReporter(),
        "cisco_asa": CiscoASASourceReporter(),
    }
    result = {}
    for vendor, (source, name) in _sources().items():
        reporter = reporters[vendor]
        tracemalloc.start()
        started = time.perf_counter()
        analysis = reporter.analyze_source(source)
        analyzed = time.perf_counter()
        full = reporter.build_preview(analysis)
        previewed = time.perf_counter()
        initial = reporter.build_preview(analysis, defer_details=True)
        initial_done = time.perf_counter()
        deferred = initial.get("deferred_sections")
        if deferred is None:
            # Some reporters advertise deferred sections through the preview service.
            deferred = {
                section: True
                for section in DEFERRED_PREVIEW_SECTIONS_BY_VENDOR.get(vendor, ())
                if full.get("sections", {}).get(section)
            }
        sections = {}
        for section in deferred:
            sections[section] = _digest(reporter.build_preview(analysis, detail_section=section))
        exports = {}
        export_ms = {}
        for profile in ("fast", "full"):
            output = io.BytesIO()
            export_started = time.perf_counter()
            reporter.export_excel(analysis, output, profile=profile, source_name=name)
            export_ms[profile] = round((time.perf_counter() - export_started) * 1000, 2)
            exports[profile] = _digest(_workbook(output.getvalue()))
        finished = time.perf_counter()
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        derived = _derived_value(analysis, vendor)
        config = getattr(analysis, "config", None)
        if config is None and hasattr(analysis, "extracted"):
            config = analysis.extracted.config
        inventory = getattr(analysis, "source_inventory", None)
        if inventory is None and hasattr(analysis, "extracted"):
            inventory = getattr(analysis.extracted, "source_objects", None)
        result[vendor] = {
            "semantic": {
                "config": _digest(config),
                "derived": _digest(derived),
                "object_counts": _value(full.get("summary", {}).get("objects", {})),
                "reference_counts": _reference_counts(derived, full),
                "validation": _digest(getattr(analysis, "validation", None)),
                "inventory": _digest(inventory),
                "full_preview": _digest(full), "initial_preview": _digest(initial),
                "deferred_sections": sections, "excel": exports,
            },
            "measurement": {
                "analysis_ms": round((analyzed - started) * 1000, 2),
                "preview_ms": round((previewed - analyzed) * 1000, 2),
                "initial_preview_ms": round((initial_done - previewed) * 1000, 2),
                "export_ms": export_ms,
                "total_ms": round((finished - started) * 1000, 2), "peak_python_bytes": peak,
            },
        }
    return result


def main() -> int:
    if os.environ.get("PYTHONHASHSEED") != "0":
        env = {**os.environ, "PYTHONHASHSEED": "0"}
        env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + str(ROOT)
        return subprocess.run(
            [sys.executable, "-m", "scripts.benchmarks.reporting_parity", *sys.argv[1:]],
            cwd=ROOT, env=env, check=False,
        ).returncode
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = capture()
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.compare:
        baseline = json.loads(args.compare.read_text(encoding="utf-8"))
        changed = [vendor for vendor in result if vendor in baseline and result[vendor]["semantic"] != baseline[vendor]["semantic"]]
        missing = [vendor for vendor in result if vendor not in baseline]
        print("Semantic differences:", ", ".join(changed) or "none")
        if missing:
            print("Not in baseline:", ", ".join(missing))
        return int(bool(changed or missing))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
