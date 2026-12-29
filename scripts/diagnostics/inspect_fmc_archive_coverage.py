"""Count deployment mapping outcomes across an FMC backup without exporting values."""

import argparse
from collections import Counter, defaultdict
import gc
import json
from pathlib import Path
import tempfile

from fwmigrate.collection.cisco_ftd.fmc.backup_archive import RetainedArtifacts, index_backup
from fwmigrate.collection.cisco_ftd.fmc.backup_deployment import (
    application_catalog_records,
    auxiliary_records,
    deployment_records,
    selected_deployment_database,
)
from fwmigrate.vendors.cisco_ftd.fmc.backup.application_catalog import project_application_catalog
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import add_auxiliary_settings, map_deployment


def add_revision(summary, metadata, deployment):
    """Aggregate fixed mapper labels and counts, never source values or identities."""
    summary["revisions"] += 1
    for info in deployment.values():
        summary["source_records"] += info["rows"]
        summary["outside_allowlist"] += info["rows"] - info["candidate_rows"]
        summary["invalid_candidates"] += info["invalid_candidate_rows"]
    for kind, info in metadata["record_accounting"].items():
        for status in ("discovered", "mapped", "rejected", "unsupported"):
            summary["records_by_type"][kind][status] += info[status]
    for row in metadata["field_accounting"]:
        summary["fields_by_outcome"][row["name"]][row["status"]] += row["count"]
    catalog = metadata.get("application_catalog_evidence", {})
    summary.setdefault("application_catalog", Counter()).update(catalog.get("counts", {}))
    auxiliary = summary.setdefault("auxiliary_records", defaultdict(Counter))
    for kind, counts in metadata.get("auxiliary_accounting", {}).items():
        auxiliary[kind].update(counts)
    summary.setdefault("device_info_fields", Counter()).update(metadata.get("auxiliary_device_field_counts", {}))
    identity = summary.setdefault("device_identity_candidates", Counter())
    for row in metadata.get("auxiliary_device_evidence", ()):
        for ref in row["identity_candidates"]:
            identity[ref["field"] + "." + ref["status"]] += 1


def inspect_archive(path):
    catalog = index_backup(path)
    summary = {
        "scope": "DEPLOYMENT_AND_AUXILIARY",
        "interpretation": "Mapped includes partial projections. Counts repeat across revisions.",
        "revisions": 0,
        "source_records": 0,
        "outside_allowlist": 0,
        "invalid_candidates": 0,
        "records_by_type": defaultdict(Counter),
        "fields_by_outcome": defaultdict(Counter),
        "application_catalog": Counter(),
        "auxiliary_records": defaultdict(Counter),
        "device_info_fields": Counter(),
        "device_identity_candidates": Counter(),
    }
    with tempfile.TemporaryDirectory(prefix="fwmigrate-fmc-coverage-") as directory:
        cache = RetainedArtifacts(Path(directory))
        for revision in catalog.revisions:
            with selected_deployment_database(
                path, catalog, revision.archive_id, revision.revision, retained=cache
            ) as (database, *_):
                accounting = {}
                config = map_deployment(
                    deployment_records(database, accounting=accounting),
                    revision.archive_id, revision.revision,
                    deployment_accounting=accounting,
                    intrusion_layer_rows=deployment_records(database, kinds={"IntrusionLayer"}),
                )
                project_application_catalog(config, application_catalog_records(database))
                add_auxiliary_settings(config, auxiliary_records(database))
                add_revision(summary, config.source_metadata, accounting)
                del config
            gc.collect()
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect_archive(args.archive), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
