"""Count projected FMC evidence and unresolved references without exporting values."""

import argparse
from collections import Counter, defaultdict
import gc
import json
from pathlib import Path
import tempfile

from fwmigrate.application.source.cisco_ftd.fmc.backup.workflow import analyze_backup_revision
from fwmigrate.collection.cisco_ftd.fmc.backup.archive import RetainedArtifacts, index_backup
from fwmigrate.vendors.cisco_ftd.derived.topology import collect_nat_rules


def inspect_archive(path):
    catalog = index_backup(path)
    counts = defaultdict(Counter)
    metadata = {}
    with tempfile.TemporaryDirectory(prefix="fwmigrate-fmc-scope-") as directory:
        retained = RetainedArtifacts(Path(directory))
        for revision in catalog.revisions:
            result = analyze_backup_revision(path, catalog, revision.archive_id, revision.revision,
                                             retained=retained, archive_metadata=metadata)
            config = result.config
            source = config.source_metadata
            counts["revisions"]["analyzed"] += 1
            for name in ("device_interfaces", "source_interfaces", "static_routes", "network_addresses",
                         "network_groups", "access_control_policies", "intrusion_policies",
                         "file_policies", "decryption_policies", "identity_policies", "realms",
                         "ra_vpn_policies", "s2s_vpn_topologies"):
                counts["projected"][name] += len(getattr(config, name) or ())
            counts["projected"]["nat_rules"] += len(collect_nat_rules(config))
            for section in ("lina_acl_counts", "lina_pool_counts", "lina_system_statement_counts", "lina_routing_accounting",
                            "lina_policy_map_counts"):
                for key, value in source.get(section, {}).items():
                    if isinstance(value, int):
                        counts[section][key] += value
            for section, coverage in source.get("coverage", {}).items():
                counts["coverage"][section + "." + coverage.get("status", "UNKNOWN")] += 1
            for key, value in source.get("vms_vpn", {}).get("counts", {}).items():
                if isinstance(value, int):
                    counts["vms_vpn"][key] += value
            for issue in result.derived.unresolved_references:
                key = ".".join((issue.source_plane, issue.field, issue.status, issue.reason,
                                "id" if issue.reference_id else "name"))
                counts["unresolved"][key] += 1
            for edge in result.derived.resolved_references:
                counts["resolved"][edge["source_plane"] + "." + edge["field"]] += 1
            del result, config, source
            gc.collect()
        manager = metadata.get("manager_settings", {}).get("file_catalog_links", {})
        for row in manager.get("group_memberships", ()):
            counts["manager_file_groups"]["rule." + row["rule_status"]] += 1
            counts["manager_file_groups"]["group." + row["group_status"]] += 1
        for row in manager.get("file_type_memberships", ()):
            counts["manager_file_types"]["rule." + row["rule_status"]] += 1
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect_archive(args.archive), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
