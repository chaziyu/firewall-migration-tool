"""Capture the Cisco FTD source-model baseline using synthetic inputs only.

Run each plane in a fresh process with PYTHONHASHSEED=0. The output separates
exact semantic projections from timing and allocation measurements.
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import platform
import re
import sqlite3
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
import tracemalloc
import zipfile
from pathlib import Path
from importlib.metadata import distributions

from scripts.benchmarks.reporting_parity import _digest, _sources, _value, _workbook

PLANES = ("rest", "tar", "fdm", "cli")
CLI = """hostname SYNTHETIC-FTD
interface GigabitEthernet0/0
 nameif inside
 ip address 192.0.2.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 nameif outside
 ip address 198.51.100.1 255.255.255.0
route outside 0.0.0.0 0.0.0.0 198.51.100.254
access-list example extended permit ip any any
"""
QUERY = "192.0.2.1"


def _tar(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in entries:
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return buffer.getvalue()


def _archive(directory):
    """Use the same archive layout and SQLite tables as the route acceptance tests."""
    entries = []
    for revision, address in (("2", QUERY), ("3", "192.0.2.99")):
        database = directory / f"deployment-{revision}.db"
        uid = "11111111-1111-4111-8111-111111111111"
        rule_id = "22222222-2222-4222-8222-222222222222"
        policy_id = "33333333-3333-4333-8333-333333333333"
        url_id = "55555555-5555-4555-8555-555555555555"
        with sqlite3.connect(database) as connection:
            for table in ("objects", "policies"):
                connection.execute(f"CREATE TABLE {table}(uuid TEXT, name TEXT, type TEXT, data TEXT)")
            records = [
                ("objects", uid, "test-object", "NetworkObject",
                 {"uuid": uid, "name": "test-object", "isGroup": "false", "ip": [address]}),
                ("objects", rule_id, "test-rule", "FirewallRule",
                 {"uuid": rule_id, "id": 7, "name": "test-rule", "action": "ALLOW",
                  "disabled": "false", "sourceNetworks": {"objects": [uid, "44444444-4444-4444-8444-444444444444"], "literals": []}}),
                ("policies", policy_id, "test-policy", "FirewallPolicy",
                 {"uuid": policy_id, "name": "test-policy", "ruleSets": [{"name": "Rules", "rules": [rule_id]}]}),
                ("objects", url_id, "large-url", "URLObject",
                 {"uuid": url_id, "name": "large-url", "isGroup": False,
                  "url": [f"host{i}.example.test/path" for i in range(1200)]}),
                ("objects", "unsupported", "unsupported", "SyntheticUnknownType", {"unmodeled": 0}),
            ]
            for table, row_id, name, kind, payload in records:
                connection.execute(f"INSERT INTO {table} VALUES (?, ?, ?, ?)",
                                   (row_id, name, kind, json.dumps(payload)))
        prefix = f"var/opt/CSCOpx/files/vms/archive/devfiles/1/PRIMARY/RUNNING/{revision}/"
        package = gzip.compress(_tar([("deployment.db", database.read_bytes())]), mtime=0)
        epoch = 1735689600000 + int(revision) * 1000
        snapshot = io.BytesIO()
        with zipfile.ZipFile(snapshot, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("snapshot.xml", """<vms-policy-data version="3.0">
                <vms-reusable-objects>
                  <vms-object id="22"><type>Network</type><name>Protected</name><data><networks>
                    <address>198.51.100.0</address><mask>255.255.255.0</mask>
                  </networks></data></vms-object>
                </vms-reusable-objects>
              </vms-policy-data>""")
        entries.extend([(prefix + "assoc/policy_deployment.tgz", package),
                        (prefix + "config", CLI.encode()),
                        (prefix + f"1__SNAPSHOT_INFO__{epoch}.xml", b"<snapshot/>"),
                        (prefix + f"assoc/1_{epoch}_SNAPSHOT", snapshot.getvalue())])
    path = directory / "synthetic.tar"
    path.write_bytes(_tar([("var/tmp/backupSynthetic/0/vms/filebackup.tar.gz",
                            gzip.compress(_tar(entries), mtime=0))]))
    return path


def _text(plane):
    if plane == "rest":
        payload = json.loads(_sources()["cisco_ftd"][0])
        payload["objects"]["networkaddresses"][0]["value"] = QUERY
        payload["access_policies"][0]["rules"][0]["sourceNetworks"] = {
            "objects": [{"id": "n-1", "name": "Host-1"}, {"id": "missing", "name": "Missing"}]}
        return json.dumps(payload)
    if plane == "fdm":
        return json.dumps({
            "format": "cisco-fdm-rest-export-v1",
            "domain": {"id": "d1", "name": "Default"},
            "objects": {"networks": [{"id": "n1", "name": "LAN", "value": QUERY}]},
            "collection": {"status": "SUCCESS", "parts": []},
        })
    return CLI


def _timed(call):
    started = time.perf_counter()
    value = call()
    return value, round((time.perf_counter() - started) * 1000, 3)


def _rss_bytes():
    if sys.platform.startswith("linux"):
        import resource
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    return None


def _installed_packages():
    packages = {}
    for distribution in distributions():
        name = distribution.metadata.get("Name")
        if not name:
            continue
        normalized = re.sub(r"[-_.]+", "-", name).casefold()
        if normalized in {"firewall-migration-tool", "pip"}:
            continue
        packages[normalized] = f"{normalized}=={distribution.version}"
    return sorted(packages.values())


def _platform_fingerprint():
    libc_name, libc_version = platform.libc_ver()
    return {
        "system": platform.system(),
        "machine": platform.machine(),
        "libc": {"name": libc_name, "version": libc_version},
    }


def _capture(reporter, analysis, plane):
    from fwmigrate.application.source.preview import DEFERRED_PREVIEW_SECTIONS_BY_VENDOR
    from fwmigrate.vendors.cisco_ftd.where_used import FTDSearchIndex

    # Keep all native fields, including explicit nulls and unsupported evidence.
    # The workflow's temporary-disk diagnostics are operational, not source facts.
    config = analysis.config.model_dump(mode="json")
    disk = analysis.temporary_disk or None
    provenance = _source_provenance_projection(config)
    semantic_config = _native_config_semantics(config)
    before = _digest(analysis.config)
    full, preview_ms = _timed(lambda: reporter.build_preview(analysis))
    initial = reporter.build_preview(analysis, defer_details=True)
    deferred = initial.get("deferred_sections")
    if deferred is None:
        deferred = [name for name in DEFERRED_PREVIEW_SECTIONS_BY_VENDOR["cisco_ftd"]
                    if full.get("sections", {}).get(name)]
    details = {name: reporter.build_preview(analysis, detail_section=name) for name in deferred}
    index = FTDSearchIndex(analysis.config, analysis.derived)
    search = index.search(QUERY)
    workbooks = {}
    export_ms = {}
    for profile in ("fast", "full"):
        output = io.BytesIO()
        _, export_ms[profile] = _timed(
            lambda: reporter.export_excel(analysis, output, profile=profile, source_name=f"synthetic-{plane}"))
        workbooks[profile] = _workbook(output.getvalue())
    semantic = _value({
        "config": semantic_config,
        "inventory": analysis.inventory_items,
        "source_sections": analysis.source_sections,
        "unsupported_items": analysis.unsupported_items,
        "resolved_references": analysis.derived.resolved_references,
        "unresolved_references": analysis.derived.unresolved_references,
        "validation": analysis.validation,
        "full_preview": full,
        "initial_preview": initial,
        "deferred_sections": details,
        "search": search,
        "excel": workbooks,
        "reporting_mutated_config": before != _digest(analysis.config),
    })
    return semantic, {
        "preview_ms": preview_ms,
        "export_ms": export_ms,
        "temporary_disk": disk,
        "source_provenance": provenance,
    }


def _legacy_semantic_config(value):
    """Remove only the additive provenance namespace from the Phase A projection."""

    if isinstance(value, dict):
        projected = {}
        for key, item in value.items():
            if key == "source_attributes" and isinstance(item, dict):
                projected[key] = {
                    attr: _legacy_semantic_config(attr_value)
                    for attr, attr_value in item.items()
                    if attr != "source_provenance"
                }
            elif key == "source_metadata" and isinstance(item, dict):
                projected[key] = {
                    attr: _legacy_semantic_config(attr_value)
                    for attr, attr_value in item.items()
                    if attr != "temporary_disk"
                }
            else:
                projected[key] = _legacy_semantic_config(item)
        return projected
    if isinstance(value, list):
        return [_legacy_semantic_config(item) for item in value]
    return value


def _native_config_semantics(value):
    """Exclude analysis outputs from native source facts while retaining report parity."""
    projected = _legacy_semantic_config(value)
    metadata = projected.get("source_metadata") if isinstance(projected, dict) else None
    if isinstance(metadata, dict):
        for key in ("completeness_dimensions", "extraction_accounting", "processing_seconds"):
            metadata.pop(key, None)
    return projected


def _comparable_semantics(value):
    """Normalize native source facts without dropping public preview accounting."""
    projected = _legacy_semantic_config(value)
    if isinstance(projected, dict) and isinstance(projected.get("config"), dict):
        projected["config"] = _native_config_semantics(projected["config"])
    return projected


def _source_provenance_projection(config):
    records = []

    def visit(value, path="$"):
        if isinstance(value, dict):
            attributes = value.get("source_attributes")
            provenance = attributes.get("source_provenance") if isinstance(attributes, dict) else None
            if isinstance(provenance, dict):
                records.append({
                    "config_path": path,
                    "source_plane": value.get("source_plane") or provenance.get("source_plane"),
                    "source_id": value.get("source_id"),
                    "name": value.get("name"),
                    "provenance": provenance,
                })
            for key, item in value.items():
                if key == "source_attributes":
                    continue
                visit(item, f"{path}.{key}")
        elif isinstance(value, list):
            for index, item in enumerate(value):
                visit(item, f"{path}[{index}]")

    visit(config)
    return {"count": len(records), "digest": _digest(records), "records": records}


def capture(plane, repeat):
    from fwmigrate.native_runtime import native_status
    from fwmigrate.vendors.cisco_ftd.source_report import CiscoFTDSourceReporter
    from fwmigrate.application.source.cisco_ftd.fmc.backup.workflow import analyze_backup_revision
    from fwmigrate.collection.cisco_ftd.fmc.backup.archive import index_backup

    reporter = CiscoFTDSourceReporter()
    expected = {"rest": "fmc-rest-bundle", "tar": "fmc-backup",
                "fdm": "fdm-rest-bundle", "cli": "ftd-text-evidence"}[plane]
    runs = []
    stable = True
    first = None
    first_provenance = None
    with tempfile.TemporaryDirectory(prefix="ftd-model-baseline-") as directory:
        archive = _archive(Path(directory)) if plane == "tar" else None
        source = _text(plane) if plane != "tar" else None
        catalog = None
        archive_metadata = {}
        for iteration in range(repeat):
            tracemalloc.start()
            try:
                index_ms = None
                if archive is not None:
                    if catalog is None:
                        catalog, index_ms = _timed(lambda: index_backup(archive))
                        assert len(catalog.revisions) == 2
                    analysis, analysis_ms = _timed(lambda: analyze_backup_revision(
                        archive, catalog, "1", "2", archive_metadata=archive_metadata,
                        cli_member="var/opt/CSCOpx/files/vms/archive/devfiles/1/PRIMARY/RUNNING/2/config"))
                    assert analysis.config.source_metadata["revision"] == "2"
                    assert any(record.value == QUERY for record in analysis.config.network_addresses)
                    assert all(record.value != "192.0.2.99" for record in analysis.config.network_addresses)
                    assert analysis.config.snapshot_inventory is not None
                else:
                    analysis, analysis_ms = _timed(lambda: reporter.analyze_source(source))
                assert analysis.config.source_plane == expected
                if plane != "cli":
                    assert analysis.config.network_addresses
                else:
                    assert analysis.config.interfaces and analysis.config.static_routes
                semantic, metrics = _capture(reporter, analysis, plane)
                provenance = metrics.pop("source_provenance")
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            if first is None:
                first = semantic
                first_provenance = provenance
            elif _digest(first) != _digest(semantic) or _digest(first_provenance) != _digest(provenance):
                stable = False
            runs.append({"iteration": iteration, "archive_index_ms": index_ms,
                         "analysis_ms": analysis_ms, "peak_python_bytes": peak,
                         "process_peak_rss_bytes": _rss_bytes(), **metrics,
                         "semantic_digest": _digest(semantic)})
            del analysis, semantic
        archive_bytes = archive.stat().st_size if archive is not None else None
    return {
        "plane": plane, "revision": os.environ.get("BASELINE_REVISION") or subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True).strip(),
        "environment": {"python": sys.version, "platform": _platform_fingerprint(),
                        "native": _value(native_status()), "pythonhashseed": os.environ.get("PYTHONHASHSEED"),
                        "packages": _installed_packages()},
        "host_diagnostics": {"platform": platform.platform(), "kernel": platform.release()},
        "archive_bytes": archive_bytes, "semantic": first, "source_provenance": first_provenance,
        "repeat_stable": stable,
        "runs": runs, "warm_analysis_median_ms": statistics.median(r["analysis_ms"] for r in runs[1:]),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plane", choices=PLANES, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--repeat", type=int, default=3)
    args = parser.parse_args()
    if args.repeat < 2:
        parser.error("--repeat must include one cold and at least one warm run")
    if os.environ.get("PYTHONHASHSEED") != "0":
        parser.error("Set PYTHONHASHSEED=0 before starting the Python process")
    result = capture(args.plane, args.repeat)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    changed = []
    if args.compare:
        baseline = json.loads(args.compare.read_text(encoding="utf-8"))
        if baseline["plane"] != args.plane or not baseline["repeat_stable"]:
            raise ValueError("Comparison requires a stable baseline for the same plane")
        environment_differences = [
            key for key in sorted(result["environment"].keys() | baseline["environment"].keys())
            if result["environment"].get(key) != baseline["environment"].get(key)
        ]
        if environment_differences:
            raise ValueError(
                "Comparison requires the same baseline environment; changed fields: "
                + ", ".join(environment_differences)
            )
        current = _comparable_semantics(result["semantic"])
        previous = _comparable_semantics(baseline["semantic"])
        changed = [key for key in sorted(current.keys() | previous.keys())
                   if key not in current or key not in previous or
                   _digest(current[key]) != _digest(previous[key])]
    print(json.dumps({"plane": args.plane, "revision": result["revision"],
                      "repeat_stable": result["repeat_stable"], "changed": changed,
                      "source_provenance_count": result["source_provenance"]["count"],
                      "source_provenance_digest": result["source_provenance"]["digest"],
                      "runs": result["runs"], "archive_bytes": result["archive_bytes"]}, indent=2))
    return int(not result["repeat_stable"] or bool(changed))


if __name__ == "__main__":
    raise SystemExit(main())
