"""Local diagnostic entry point for the experimental FMC archive reader."""
from __future__ import annotations

import argparse
import json

from fwmigrate.collection.contracts import CollectionError
from .backup_archive import index_backup
from .backup_deployment import inspect_revision


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", help="Local FMC backup TAR")
    parser.add_argument("--device", help="Archive group ID (not a verified device UUID)")
    parser.add_argument("--revision", help="Archived numeric revision")
    parser.add_argument("--excel", help="Write an experimental partial FTD workbook for the selected revision")
    args = parser.parse_args()
    if (args.device is None) != (args.revision is None):
        parser.error("--device and --revision must be supplied together")
    if args.excel and args.device is None:
        parser.error("--excel requires --device and --revision")
    try:
        catalog = index_backup(args.backup)
        if args.excel:
            from pathlib import Path
            from fwmigrate.application.source.fmc_backup import analyze_backup_revision
            from fwmigrate.vendors.cisco_ftd.source_report import CiscoFTDSourceReporter

            output = Path(args.excel)
            if output.suffix.lower() != ".xlsx" or output.exists():
                parser.error("--excel must be a new .xlsx file")
            analysis = analyze_backup_revision(args.backup, catalog, args.device, args.revision)
            CiscoFTDSourceReporter().export_excel(
                analysis, output, source_name=f"FMC backup / {args.device} / {args.revision}",
                collection_status="PARTIAL",
                collection_warnings=["Experimental archived subset; deployment and completeness unverified"],
            )
            result = {"status": "PARTIAL", "configuration_state": "ARCHIVED_UNVERIFIED",
                      "inventory_count": len(analysis.inventory_items), "workbook_written": True}
        elif args.device is not None:
            result = inspect_revision(args.backup, catalog, args.device, args.revision)
        else:
            result = {
                "archive_groups": catalog.archive_group_count,
                "revision_count": len(catalog.revisions),
                "revisions": [
                    {"archive_id": item.archive_id, "revision": item.revision,
                     "deployment_verified": item.deployment_verified,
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


if __name__ == "__main__":
    raise SystemExit(main())
