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
    args = parser.parse_args()
    if (args.device is None) != (args.revision is None):
        parser.error("--device and --revision must be supplied together")
    try:
        catalog = index_backup(args.backup)
        if args.device is not None:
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
