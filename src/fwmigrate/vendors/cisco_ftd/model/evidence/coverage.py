"""Typed source extraction and coverage accounting evidence."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, RootModel


class CiscoFTDSourceCoverageArea(BaseModel):
    """One source area's observed coverage status and explanation."""

    model_config = ConfigDict(extra="allow")

    status: str | None = None
    source: str | None = None
    reason: str | None = None


class CiscoFTDSourceCoverage(
    RootModel[dict[str, CiscoFTDSourceCoverageArea | str | int | float | bool | list[Any] | None]],
):
    """Coverage keyed by source area, retaining unrecognized area names."""


class CiscoFTDFieldAccounting(BaseModel):
    """One sanitized field assessment emitted by the backup field observer."""

    model_config = ConfigDict(extra="allow")

    name: str
    target: str | None = None
    status: str
    count: int
    verification: str | None = None
    source_plane: str | None = None


class CiscoFTDFieldShapes(RootModel[dict[str, dict[str, int]]]):
    """Field shape counters keyed by sanitized native field path."""


class CiscoFTDRecordAccountingEntry(BaseModel):
    """Discovered, mapped and unsupported counts for one native record kind."""

    model_config = ConfigDict(extra="allow")

    discovered: int | None = None
    mapped: int | None = None
    rejected: int | None = None
    unsupported: int | None = None
    reasons: dict[str, int] = Field(default_factory=dict)


class CiscoFTDRecordAccounting(RootModel[dict[str, CiscoFTDRecordAccountingEntry]]):
    """Record counters keyed by native type, including unknown type labels."""


class CiscoFTDDeploymentTableAccounting(BaseModel):
    """Aggregate counts read from one selected deployment database table."""

    model_config = ConfigDict(extra="allow")

    type_counts: dict[str, int] = Field(default_factory=dict)
    rows: int | None = None
    candidate_rows: int | None = None
    invalid_candidate_rows: int | None = None
    binary_uuid_encoding: str | None = None


class CiscoFTDDeploymentAccounting(RootModel[dict[str, CiscoFTDDeploymentTableAccounting]]):
    """Deployment database counters keyed by selected source table."""
