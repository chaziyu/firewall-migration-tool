"""Count-only local benchmark of actual catalog profiling and revision analysis."""
from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from fwmigrate.collection.cisco_ftd.fmc.backup_archive import RetainedArtifacts
from fwmigrate.vendors.cisco_ftd.source_report import CiscoFTDSourceReporter

from .fmc_backup import analyze_backup_revision
from .fmc_backup_acceptance import _memory
from .fmc_backup_profile import profile_backup


def benchmark_backup(path, archive_id, revision, *, retain_artifacts=True):
    """Benchmark local file processing; excludes HTTP upload and UI rendering."""
    with TemporaryDirectory(prefix="fwmigrate-fmc-benchmark-") as directory:
        retained = RetainedArtifacts(Path(directory)) if retain_artifacts else None
        archive_metadata = {}
        timings = {}
        started = perf_counter()
        profile_phases = {}
        catalog, profiles = profile_backup(path, retained=retained, archive_metadata=archive_metadata,
                                           timings=profile_phases)
        timings["profile"] = round(perf_counter() - started, 3)
        memory = {"after_profile": _memory()}
        started = perf_counter()
        phases = {}
        analysis = analyze_backup_revision(path, catalog, archive_id, revision, retained=retained,
                                           archive_metadata=archive_metadata, timings=phases)
        timings["analysis"] = round(perf_counter() - started, 3)
        memory["after_analysis"] = _memory()
        reporter = CiscoFTDSourceReporter()
        started = perf_counter()
        preview = reporter.build_preview(analysis, defer_details=True)
        payload_bytes = len(json.dumps(preview, default=str, ensure_ascii=False).encode("utf-8"))
        timings["preview_and_json"] = round(perf_counter() - started, 3)
        sections = {}
        for section in ("addresses", "address_groups", "policies", "generated_objects"):
            started = perf_counter()
            rows = reporter.build_preview(analysis, detail_section=section)["rows"]
            sections[section] = {"rows": len(rows), "seconds": round(perf_counter() - started, 3)}
            del rows
        return {
            "archive_groups": catalog.archive_group_count, "revisions": len(profiles),
            "retained_artifact_bytes": retained.bytes if retained is not None else 0,
            "seconds": timings, "profile_phases": profile_phases,
            "analysis_phases": phases, "memory": memory,
            "preview_json_bytes": payload_bytes, "sections": sections,
            "summary_counts": preview["summary"]["objects"],
            "temporary_disk": analysis.config.source_metadata.get("temporary_disk", {}),
            "scope": "LOCAL_FILE_PROCESSING_ONLY",
        }
