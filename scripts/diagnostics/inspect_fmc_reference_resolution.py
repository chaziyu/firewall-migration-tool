"""Count deployment-only FMC reference outcomes without exporting source values."""

import argparse
from collections import Counter
import gc
import json
from pathlib import Path
import tempfile

from fwmigrate.collection.cisco_ftd.fmc.backup_archive import RetainedArtifacts, index_backup
from fwmigrate.collection.cisco_ftd.fmc.backup_deployment import deployment_records, selected_deployment_database
from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment


def add_resolution(summary, derived):
    """Aggregate resolver outcomes. Never include IDs, names or source values."""
    summary["revisions"] += 1
    for edge in derived.resolved_references:
        summary["resolved"][edge["field"] + "." + edge["kind"]] += 1
        if edge.get("target_name_explicit") and edge.get("target_name"):
            summary["resolved_explicit_name"] += 1
        else:
            summary["resolved_without_explicit_name"] += 1
    for issue in derived.unresolved_references:
        summary["issues"][issue.field + "." + issue.status + "." + issue.reason] += 1


def inspect_archive(path):
    catalog = index_backup(path)
    summary = {
        "scope": "DEPLOYMENT_ONLY",
        "interpretation": "Counts are occurrences across revisions. Resolution does not establish deployment.",
        "revisions": 0,
        "resolved_explicit_name": 0,
        "resolved_without_explicit_name": 0,
        "resolved": Counter(),
        "issues": Counter(),
    }
    with tempfile.TemporaryDirectory(prefix="fwmigrate-fmc-references-") as directory:
        cache = RetainedArtifacts(Path(directory))
        for revision in catalog.revisions:
            with selected_deployment_database(
                path, catalog, revision.archive_id, revision.revision, retained=cache
            ) as (database, *_):
                config = map_deployment(deployment_records(database), revision.archive_id, revision.revision)
                derived = build_ftd_derived_views(config)
                add_resolution(summary, derived)
                del config, derived
            gc.collect()
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect_archive(args.archive), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
