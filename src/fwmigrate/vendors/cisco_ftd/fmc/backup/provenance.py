"""Construct typed, revision-bound locators for archived FMC evidence."""

from __future__ import annotations

from typing import Any

from ...model.evidence.provenance import CiscoFTDSourceProvenance, source_provenance_attributes
from ...model.scope import CiscoFTDSourceScope, Ownership


def backup_source_provenance(
    config: Any,
    *,
    source_plane: str,
    source_path: str,
    resource_kind: str,
    archive_member: str | None = None,
    record_position: int | None = None,
    line_range: tuple[int, int] | None = None,
    parent_keys: tuple[str, ...] = (),
    occurrence: int | None = None,
    ownership: Ownership = "unknown",
    domain_id: str | None = None,
    device_id: str | None = None,
    source_context: str | None = None,
) -> dict[str, Any]:
    """Return a safe locator with the selected archive and revision attached."""

    metadata = getattr(config, "source_metadata", {}) or {}
    archive_id = metadata.get("archive_id")
    revision = metadata.get("revision")
    context = source_context or (
        f"archive:{archive_id}/revision:{revision}" if archive_id is not None and revision is not None else None
    )
    scope = CiscoFTDSourceScope(
        ownership=ownership,
        domain_id=domain_id,
        device_id=device_id,
        archive_id=str(archive_id) if archive_id is not None else None,
        revision=str(revision) if revision is not None else None,
        source_context=context,
    )
    return source_provenance_attributes(CiscoFTDSourceProvenance(
        source_plane=source_plane,
        source_path=source_path,
        table_or_resource_kind=resource_kind,
        archive_member=archive_member,
        record_position=record_position,
        line_range=line_range,
        parent_keys=parent_keys,
        occurrence=occurrence,
        scope=scope,
    ))


def lina_source_provenance(
    config: Any,
    *,
    member: str,
    source_path: str,
    resource_kind: str,
    line_start: int,
    line_end: int | None = None,
    parent_keys: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Return source location for one projected record from an archived CLI member."""

    end = line_end if line_end is not None else line_start
    metadata = getattr(config, "source_metadata", {}) or {}
    context = None
    if metadata.get("archive_id") is not None and metadata.get("revision") is not None:
        context = f"archive:{metadata['archive_id']}/revision:{metadata['revision']}/lina"
    return backup_source_provenance(
        config,
        source_plane="fmc-backup-lina",
        source_path=source_path,
        resource_kind=resource_kind,
        archive_member=member,
        record_position=line_start,
        line_range=(line_start, end),
        parent_keys=parent_keys,
        source_context=context,
    )
