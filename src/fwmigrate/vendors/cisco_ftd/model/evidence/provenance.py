"""Typed source origin and safe record locators."""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..scope import CiscoFTDSourceScope, Ownership

_OWNERSHIPS = {"global", "domain", "device", "unknown"}


class CiscoFTDSourceProvenance(BaseModel):
    """Origin and locator fields without source payloads or workstation paths."""

    model_config = ConfigDict(frozen=True)

    source_plane: str = Field(min_length=1)
    source_path: str = Field(min_length=1)
    table_or_resource_kind: str | None = None
    archive_member: str | None = None
    record_position: int | None = Field(default=None, ge=0)
    line_range: tuple[int, int] | None = None
    parent_keys: tuple[str, ...] = ()
    occurrence: int | None = Field(default=None, ge=0)
    scope: CiscoFTDSourceScope = Field(default_factory=CiscoFTDSourceScope)

    @field_validator("source_path")
    @classmethod
    def validate_source_path(cls, value: str) -> str:
        if (
            "\\" in value
            or value.startswith("/")
            or re.match(r"^[A-Za-z]:", value)
            or "://" in value
            or "?" in value
            or "#" in value
        ):
            raise ValueError("source_path must be a relative logical path")
        if ".." in PurePosixPath(value).parts:
            raise ValueError("source_path cannot contain parent traversal")
        return value

    @field_validator("archive_member")
    @classmethod
    def validate_archive_member(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if (
            not value
            or "\\" in value
            or value.startswith("/")
            or re.match(r"^[A-Za-z]:", value)
            or "://" in value
            or "?" in value
            or "#" in value
        ):
            raise ValueError("archive_member must be a non-empty relative POSIX path")
        if ".." in PurePosixPath(value).parts:
            raise ValueError("archive_member cannot contain parent traversal")
        return value

    @field_validator("line_range")
    @classmethod
    def validate_line_range(cls, value: tuple[int, int] | None) -> tuple[int, int] | None:
        if value is not None and (value[0] < 1 or value[1] < value[0]):
            raise ValueError("line_range must contain positive, ordered line numbers")
        return value


def source_scope_from_record(record: Any) -> CiscoFTDSourceScope:
    attributes = getattr(record, "source_attributes", None)
    if not isinstance(attributes, dict):
        attributes = {}
    locator = attributes.get("source_provenance")
    if not isinstance(locator, dict):
        locator = {}
    nested_scope = locator.get("scope")
    if not isinstance(nested_scope, dict):
        nested_scope = {}
    domain_id = getattr(record, "domain_id", None)
    if domain_id is None:
        domain_id = attributes.get("domain_id")
    if domain_id is None:
        domain_id = nested_scope.get("domain_id")
    device_id = getattr(record, "device_id", None)
    if device_id is None:
        device_id = attributes.get("device_id")
    if device_id is None:
        device_id = nested_scope.get("device_id")
    archive_id = nested_scope.get("archive_id", attributes.get("archive_id"))
    revision = nested_scope.get("revision", attributes.get("revision"))
    source_context = getattr(record, "source_context", None) or nested_scope.get("source_context")

    ownership: Ownership = nested_scope.get(
        "ownership", attributes.get("source_ownership", attributes.get("ownership", "unknown"))
    )
    if ownership not in _OWNERSHIPS:
        ownership = "unknown"
    if ownership == "global":
        domain_id = None
        device_id = None
    elif (
        ownership == "unknown"
        and "ownership" not in nested_scope
        and "source_ownership" not in attributes
        and "ownership" not in attributes
    ):
        ownership = "device" if device_id else "domain" if domain_id else "unknown"

    try:
        return CiscoFTDSourceScope(
            ownership=ownership,
            domain_id=domain_id,
            device_id=device_id,
            archive_id=archive_id,
            revision=revision,
            source_context=source_context,
        )
    except ValueError:
        # Preserve partial legacy evidence without inferring global ownership.
        return CiscoFTDSourceScope(
            ownership="unknown",
            domain_id=domain_id,
            device_id=device_id,
            archive_id=archive_id,
            revision=revision,
            source_context=source_context,
        )


def source_provenance_from_record(record: Any) -> CiscoFTDSourceProvenance | None:
    """Rebuild typed provenance from the record's serialized evidence fields.

    This is a computed view so the existing record constructor and serialized
    field set remain unchanged. Producers add safe locator values to
    ``source_attributes`` as they are migrated.
    """

    attributes = getattr(record, "source_attributes", None)
    if not isinstance(attributes, dict):
        return None
    locator = attributes.get("source_provenance")
    if not isinstance(locator, dict):
        locator = attributes
    source_path = locator.get("source_path")
    source_plane = getattr(record, "source_plane", None) or locator.get("source_plane")
    if not isinstance(source_path, str) or not source_path or not isinstance(source_plane, str):
        return None

    position = locator.get("record_position", locator.get("source_index"))
    if not isinstance(position, int) or isinstance(position, bool) or position < 0:
        position = None
    line_range = locator.get("line_range")
    line_number = locator.get("source_line_number")
    if line_range is None and isinstance(line_number, int) and not isinstance(line_number, bool):
        line_range = (line_number, line_number)
    parent_keys = locator.get("parent_keys", ())
    if isinstance(parent_keys, str):
        parent_keys = (parent_keys,)
    elif not isinstance(parent_keys, (list, tuple)):
        parent_keys = ()
    occurrence = locator.get("occurrence", locator.get("source_occurrence"))
    if not isinstance(occurrence, int) or isinstance(occurrence, bool) or occurrence < 0:
        occurrence = None

    try:
        return CiscoFTDSourceProvenance(
            source_plane=source_plane,
            source_path=source_path,
            table_or_resource_kind=(
                locator.get("table_or_resource_kind")
                or locator.get("source_resource_kind")
                or locator.get("backup_table")
            ),
            archive_member=locator.get("archive_member"),
            record_position=position,
            line_range=line_range,
            parent_keys=tuple(str(key) for key in parent_keys),
            occurrence=occurrence,
            scope=source_scope_from_record(record),
        )
    except (TypeError, ValueError):
        return None


def source_provenance_attributes(provenance: CiscoFTDSourceProvenance) -> dict[str, Any]:
    """Serialize one safe provenance block under a reserved source attribute."""

    return {
        "source_provenance": provenance.model_dump(mode="json", exclude_none=True),
    }
