"""Local diagnostic entry point for the experimental FMC archive reader."""
from __future__ import annotations

import argparse
import json

from fwmigrate.collection.contracts import CollectionError
from fwmigrate.collection.cisco_ftd.fmc.backup.archive import index_backup
from fwmigrate.collection.cisco_ftd.fmc.backup.deployment import inspect_revision


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", help="Local FMC backup TAR")
    parser.add_argument("--device", help="Archive group ID (not a verified device UUID)")
    parser.add_argument("--revision", help="Archived numeric revision")
    parser.add_argument("--excel", help="Write an experimental partial FTD workbook for the selected revision")
    parser.add_argument("--benchmark", action="store_true", help="Count-only profile and selected-revision timing")
    parser.add_argument("--no-artifact-cache", action="store_true", help="Benchmark bounded streaming without retained artifacts")
    parser.add_argument("--acceptance", action="store_true", help="Count-only local index/report validation; no workbook retained")
    parser.add_argument("--expected-groups", type=int, help="Expected archive group count for acceptance")
    parser.add_argument("--expected-revisions", type=int, help="Expected revision count for acceptance")
    parser.add_argument("--list-members", action="store_true", help="List local member paths for the selected revision")
    parser.add_argument("--reference-bundle", help="Compare selected revision with a local FMC REST JSON bundle")
    parser.add_argument("--layer-states-csv", help="Write archived intrusion layer states to a new local CSV")
    parser.add_argument("--lina-member", help="Explicit unverified archived CLI member path for selected analysis")
    args = parser.parse_args()
    if (args.device is None) != (args.revision is None):
        parser.error("--device and --revision must be supplied together")
    if (args.excel or args.list_members or args.reference_bundle or args.layer_states_csv) and args.device is None:
        parser.error("Selected output requires --device and --revision")
    if args.layer_states_csv and (args.acceptance or args.benchmark or args.excel or args.list_members
                                  or args.reference_bundle or args.lina_member):
        parser.error("--layer-states-csv cannot be combined with other output modes or --lina-member")
    if args.lina_member and not (args.excel or args.reference_bundle or (args.acceptance and args.device is not None)):
        parser.error("--lina-member requires selected-revision analysis")
    if args.reference_bundle and (args.acceptance or args.benchmark or args.excel or args.list_members):
        parser.error("--reference-bundle cannot be combined with other output modes")
    if args.list_members and args.excel:
        parser.error("Choose either --list-members or --excel")
    if args.acceptance and (args.excel or args.list_members):
        parser.error("--acceptance cannot be combined with --excel or --list-members")
    if not args.acceptance and (args.expected_groups is not None or args.expected_revisions is not None):
        parser.error("Expected counts require --acceptance")
    if args.benchmark and (args.device is None or args.acceptance or args.excel or args.list_members):
        parser.error("--benchmark requires a selected revision and no other output mode")
    if args.no_artifact_cache and not args.benchmark:
        parser.error("--no-artifact-cache requires --benchmark")
    try:
        if args.layer_states_csv:
            from pathlib import Path
            from .cisco_ftd.fmc.backup.layer_export import export_layer_states

            output = Path(args.layer_states_csv)
            if output.suffix.lower() != ".csv" or output.exists():
                parser.error("--layer-states-csv must be a new .csv file")
            catalog = index_backup(args.backup)
            print(json.dumps(export_layer_states(args.backup, catalog, args.device, args.revision, output), indent=2))
            return 0
        if args.reference_bundle:
            from .cisco_ftd.fmc.backup.workflow import analyze_backup_revision
            from .cisco_ftd.fmc.backup.reference import compare_backup_reference, load_reference_bundle

            reference = load_reference_bundle(args.reference_bundle)
            catalog = index_backup(args.backup)
            analysis = analyze_backup_revision(args.backup, catalog, args.device, args.revision,
                                               cli_member=args.lina_member)
            print(json.dumps(compare_backup_reference(analysis.config, reference), indent=2))
            return 0
        if args.benchmark:
            from .cisco_ftd.fmc.backup.benchmark import benchmark_backup

            print(json.dumps(benchmark_backup(args.backup, args.device, args.revision,
                                              retain_artifacts=not args.no_artifact_cache), indent=2))
            return 0
        if args.acceptance:
            from .cisco_ftd.fmc.backup.acceptance import check_backup

            result = check_backup(args.backup, args.device, args.revision, cli_member=args.lina_member,
                                  expected_groups=args.expected_groups, expected_revisions=args.expected_revisions)
            print(json.dumps(result, indent=2))
            return int(result["status"] == "CHECK_FAILED")
        catalog = index_backup(args.backup)
        if args.list_members:
            selected = catalog.select(args.device, args.revision)
            result = {"archive_id": selected.archive_id, "revision": selected.revision,
                      "manifest_cli_candidate": selected.manifest_cli_candidate,
                      "cli_candidates": list(selected.cli_candidates),
                      "members": [{"path": member.path, "kind": member.kind, "size": member.size}
                                  for member in selected.members]}
        elif args.excel:
            from pathlib import Path
            from fwmigrate.application.source.cisco_ftd.fmc.backup.workflow import analyze_backup_revision
            from fwmigrate.vendors.cisco_ftd.source_report import CiscoFTDSourceReporter

            output = Path(args.excel)
            if output.suffix.lower() != ".xlsx" or output.exists():
                parser.error("--excel must be a new .xlsx file")
            analysis = analyze_backup_revision(args.backup, catalog, args.device, args.revision,
                                               cli_member=args.lina_member)
            with output.open("xb") as handle:
                try:
                    CiscoFTDSourceReporter().export_excel(
                        analysis, handle, source_name=f"FMC backup / {args.device} / {args.revision}",
                        collection_status="PARTIAL",
                        collection_warnings=["Experimental archived subset; deployment and completeness unverified"],
                    )
                except Exception:
                    handle.close()
                    output.unlink(missing_ok=True)
                    raise
            result = {"status": "PARTIAL", "configuration_state": "ARCHIVED_UNVERIFIED",
                      "inventory_count": len(analysis.inventory_items), "workbook_written": True,
                      "archived_device_evidence": analysis.config.source_metadata.get("archived_device_evidence"),
                      "lina_evidence": analysis.config.source_metadata.get("lina_evidence"),
                      "lina_system_evidence": analysis.config.source_metadata.get("lina_system_evidence"),
                      "lina_nat_evidence": analysis.config.source_metadata.get("lina_nat_evidence"),
                      "mapping_issues": analysis.config.source_metadata.get("mapping_issues")}
        elif args.device is not None:
            result = inspect_revision(args.backup, catalog, args.device, args.revision)
        else:
            result = {
                "archive_groups": catalog.archive_group_count,
                "revision_count": len(catalog.revisions),
                "revisions": [
                    {"archive_id": item.archive_id, "revision": item.revision,
                     "deployment_verified": item.deployment_verified,
                     "manifest_cli_candidate": item.manifest_cli_candidate,
                     "cli_candidate_count": len(item.cli_candidates),
                     "member_count": len(item.members),
                     "artifact_kinds": sorted({member.kind for member in item.members})}
                    for item in catalog.revisions
                ],
            }
        print(json.dumps(result, indent=2))
        return 0
    except CollectionError as exc:
        print(str(exc))
        return 1
    except Exception:
        if not args.acceptance:
            raise
        print(json.dumps({"status": "CHECK_FAILED", "error": "Local acceptance processing failed; review locally with synthetic data."}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
