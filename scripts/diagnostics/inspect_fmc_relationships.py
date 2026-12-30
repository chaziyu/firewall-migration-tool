"""Count scoped FMC relationship candidates without exporting source identifiers."""
import argparse
from collections import Counter
import gc
import json
from pathlib import Path
import tempfile

from fwmigrate.application.source.cisco_ftd.fmc.backup.workflow import analyze_backup_revision
from fwmigrate.collection.cisco_ftd.fmc.backup.archive import RetainedArtifacts, index_backup


def add_revision(summary, metadata):
    summary["revisions"] += 1
    maps = metadata.get("revision_link_evidence", {}).get("maps", {})
    for table in ("OBJECT_OBJECT_MAP", "POLICY_OBJECT_MAP", "CSM_POLICY_OBJECT_MAP", "DEVICE_OBJECT_MAP"):
        info = maps.get(table, {})
        summary[table + ".rows"] += info.get("rows", 0)
        summary[table + ".matched_edges"] += info.get("matched_edge_count", 0)
    hierarchy = maps.get("DOMAIN_HIERARCHY", {})
    summary["domain_hierarchy_candidates"] += hierarchy.get("uuid_candidate_count", 0)
    for row in metadata.get("archived_device_evidence", {}).get("domain_records", ()):
        summary["domain_manager_candidates"] += len(row.get("manager_domain_candidates", ()))
    crosswalk = maps.get("DEVICE_POLICY_MAP", {}).get("manager_crosswalk", {})
    summary["device_crosswalk." + crosswalk.get("status", "UNAVAILABLE")] += 1
    for row in crosswalk.get("records", ()):
        tables = row.get("manager_tables", ())
        summary["manager_pair_rows" if tables else "sensor_only_rows"] += 1
        for table in ("active_device_policies", "device_policy_ref"):
            if table in tables:
                summary["manager_pair." + table] += 1
        for kind in ("device", "policy"):
            state = "observed" if row.get(kind + "_observed_in_revision") else "not_observed"
            summary[kind + "." + state] += 1


def inspect_archive(path):
    catalog = index_backup(path)
    summary = Counter()
    metadata_cache = {}
    with tempfile.TemporaryDirectory(prefix="fwmigrate-fmc-links-") as directory:
        retained = RetainedArtifacts(Path(directory))
        for revision in catalog.revisions:
            result = analyze_backup_revision(path, catalog, revision.archive_id, revision.revision,
                                             cli_member="", retained=retained, archive_metadata=metadata_cache)
            add_revision(summary, result.config.source_metadata)
            del result
            gc.collect()
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect_archive(args.archive), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
