"""Local experimental backup reporting; no changes to HTTP or live collection."""
from __future__ import annotations

from fwmigrate.collection.cisco_ftd.fmc.backup_archive import BackupLimits, recommended_cli, eligible_cli_member
from fwmigrate.collection.contracts import CollectionError
from fwmigrate.collection.cisco_ftd.fmc.backup_deployment import (
    deployment_records, selected_deployment_database,
)
from fwmigrate.extraction.models import ExtractionStatus, SourceSectionResult
from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina import add_selected_lina
from fwmigrate.vendors.cisco_ftd.source_analysis import FTDSourceResult
from fwmigrate.vendors.cisco_ftd.source_inventory import build_ftd_source_inventory
from fwmigrate.vendors.cisco_ftd.validation import validate_ftd_config


def analyze_backup_revision(path, catalog, archive_id, revision, limits=BackupLimits(), *, cli_member=None):
    selected = catalog.select(archive_id, revision)
    selection = "MANUAL_UNVERIFIED"
    if cli_member == "":
        cli_member, selection = None, "STRUCTURED_ONLY"
    elif cli_member is None:
        cli_member, selection = recommended_cli(selected)
        if cli_member is None and selected.manifest_cli_candidate and any(
                member.path == selected.manifest_cli_candidate and eligible_cli_member(member, limits)
                for member in selected.members):
            # Manifest-only candidates remain experimental; do not override
            # conflicting CLI sample evidence.
            if selection != "AMBIGUOUS":
                cli_member, selection = selected.manifest_cli_candidate, "MANIFEST_CANDIDATE"
    with selected_deployment_database(path, catalog, archive_id, revision, limits,
                                      cli_member=cli_member) as (connection, cli_path):
        accounting = {}
        config = map_deployment(deployment_records(connection, accounting=accounting), archive_id, revision)
        config.source_metadata["deployment_accounting"] = accounting
        unsupported_count = sum(item["rows"] - item["candidate_rows"] for item in accounting.values())
        if unsupported_count:
            config.unsupported_evidence.append({"source_path": "fmc-backup/deployment",
                "reason": f"{unsupported_count} source records have types outside the experimental mapping allowlist."})
        if cli_path is not None:
            try:
                add_selected_lina(config, cli_path, cli_member, byte_limit=limits.cli_bytes, selection=selection)
            except CollectionError:
                if selection == "MANUAL_UNVERIFIED":
                    raise
                config.unsupported_evidence.append({
                    "source_path": "fmc-backup/lina",
                    "reason": "Automatic CLI candidate could not be parsed; structured deployment evidence retained.",
                })
    derived = build_ftd_derived_views(config)
    inventory = build_ftd_source_inventory(config)
    sections = [SourceSectionResult(
        path="fmc-backup/source", status=ExtractionStatus.PARTIAL,
        source_context=f"archive:{archive_id}/revision:{revision}",
        object_count_extracted=len(inventory),
        review_reasons=["Archived deployment subset; completeness and configuration state unverified"],
    )]
    return FTDSourceResult(config, sections, inventory, config.unsupported_evidence,
                           derived, validate_ftd_config(config, derived))
