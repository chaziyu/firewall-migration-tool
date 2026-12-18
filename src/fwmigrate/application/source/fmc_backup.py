"""Local experimental backup reporting; no changes to HTTP or live collection."""
from __future__ import annotations

from fwmigrate.collection.cisco_ftd.fmc.backup_archive import BackupLimits
from fwmigrate.collection.cisco_ftd.fmc.backup_deployment import (
    deployment_records, selected_deployment_database,
)
from fwmigrate.extraction.models import ExtractionStatus, SourceSectionResult
from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.source_analysis import FTDSourceResult
from fwmigrate.vendors.cisco_ftd.source_inventory import build_ftd_source_inventory
from fwmigrate.vendors.cisco_ftd.validation import validate_ftd_config


def analyze_backup_revision(path, catalog, archive_id, revision, limits=BackupLimits()):
    with selected_deployment_database(path, catalog, archive_id, revision, limits) as connection:
        config = map_deployment(deployment_records(connection), archive_id, revision)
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
