"""Count revision-scoped FQDN and numeric literal candidates without exporting values."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import tempfile

from fwmigrate.collection.cisco_ftd.fmc.backup_archive import (
    BackupLimits, RetainedArtifacts, checked_members, device_archive, eligible_cli_member, index_backup, recommended_cli,
)
from fwmigrate.collection.cisco_ftd.fmc.backup_deployment import deployment_records, selected_deployment_database
from fwmigrate.vendors.cisco_ftd.derived.reconciliation import reconcile_fqdn_evidence
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_objects import add_lina_objects
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment


def summarize_fqdn_revision(config):
    candidates = {}
    evidence = reconcile_fqdn_evidence(config, candidates)
    return Counter(evidence.values()), len(candidates)


def inspect_archive(path):
    catalog = index_backup(path)
    limits = BackupLimits()
    members = defaultdict(list)
    selection = Counter()
    for revision in catalog.revisions:
        name, status = recommended_cli(revision)
        if (not name and status != "AMBIGUOUS" and revision.manifest_cli_candidate
                and any(m.path == revision.manifest_cli_candidate and eligible_cli_member(m, limits)
                        for m in revision.members)):
            name = revision.manifest_cli_candidate
        if name:
            members[name].append(revision)
        else:
            selection["NO_CANDIDATE"] += 1

    cli = {}
    with device_archive(path, limits, outer_index=catalog.outer_index) as archive:
        for name, member in checked_members(archive, limits):
            if name not in members:
                continue
            if len(members[name]) != 1:
                selection["AMBIGUOUS_MEMBER"] += len(members[name])
                continue
            revision = members[name][0]
            with archive.extractfile(member) as stream:
                raw = stream.read(limits.cli_bytes + 1)
            if len(raw) > limits.cli_bytes or b"\x00" in raw:
                selection["UNREADABLE_MEMBER"] += 1
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeError:
                selection["UNREADABLE_MEMBER"] += 1
                continue
            config = map_deployment([], revision.archive_id, revision.revision)
            add_lina_objects(config, text, name)
            cli[(revision.archive_id, revision.revision)] = config.network_addresses
            selection["READ_CANDIDATE"] += 1

    totals = Counter()
    with tempfile.TemporaryDirectory(prefix="fwmigrate-fmc-fqdn-") as directory:
        retained = RetainedArtifacts(Path(directory))
        for revision in catalog.revisions:
            with selected_deployment_database(path, catalog, revision.archive_id, revision.revision,
                                              retained=retained) as (database, *_):
                rows = (row for row in deployment_records(database, kinds={"NetworkObject"})
                        if isinstance(row[3], dict) and row[3].get("fqdnId") is not None)
                config = map_deployment(rows, revision.archive_id, revision.revision)
            key = (revision.archive_id, revision.revision)
            config.network_addresses.extend(cli.pop(key, ()))
            counts, candidate_count = summarize_fqdn_revision(config)
            totals.update(counts)
            totals["candidate_details"] += candidate_count
            totals["revisions"] += 1
    return {"scope": "REVISION_CANDIDATES", "selection": dict(selection), "counts": dict(totals)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect_archive(args.archive), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
