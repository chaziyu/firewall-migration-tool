"""Typed projections for archived relationship and crosswalk evidence."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class CiscoFTDRevisionLinkPair(BaseModel):
    model_config = ConfigDict(extra="allow")

    device_uuid: str | None = None
    policy_uuid: str | None = None


class CiscoFTDRevisionLinkMapEvidence(BaseModel):
    """One selected-revision link table's counts and candidate interpretation."""

    model_config = ConfigDict(extra="allow")

    status: str | None = None
    rows: int | None = None
    valid_rows: int | None = None
    unsupported_rows: int | None = None
    duplicate_rows: int | None = None
    device_matches: int | None = None
    policy_candidates: int | None = None
    explicit_pairs: int | None = None
    candidate_encoding: str | None = None
    encoding: str | None = None
    matched_edges: list[list[Any]] = Field(default_factory=list)
    matched_edge_count: int | None = None
    source_field_match_counts: dict[str, int] = Field(default_factory=dict)
    records: list[dict[str, Any]] = Field(default_factory=list)
    uuid_candidate_count: int | None = None
    manager_crosswalk: dict[str, Any] | None = None


class CiscoFTDRevisionLinkEvidence(BaseModel):
    """Candidate links read from one selected revision's policy database."""

    model_config = ConfigDict(extra="allow")

    status: str | None = None
    links: list[CiscoFTDRevisionLinkPair] = Field(default_factory=list)
    maps: dict[str, CiscoFTDRevisionLinkMapEvidence] = Field(default_factory=dict)
    scope: str | None = None
    policy_uuid_crosswalk: str | None = None


class CiscoFTDManagerLinkCandidate(BaseModel):
    """A separately scoped manager-backup relationship candidate."""

    model_config = ConfigDict(extra="allow")

    table: str
    policy_uuid: str | None = None
    device_uuid: str | None = None
    master_policy_uuid: str | None = None
    primary_uuid: str | None = None
    member_uuid: str | None = None
    domain_uuid: str | None = None
    parent_uuid: str | None = None
    matched_domain_fields: list[str] | None = None


class CiscoFTDManagerLinkEvidence(BaseModel):
    """Manager relationships that remain unverified for a selected revision."""

    model_config = ConfigDict(extra="allow")

    scope: str | None = None
    references: list[CiscoFTDManagerLinkCandidate] = Field(default_factory=list)


class CiscoFTDPolicyMapReferenceCandidate(BaseModel):
    """A link-table edge corroborating fields on a native policy reference."""

    model_config = ConfigDict(extra="allow")

    policy_uuid: str | None = None
    target_uuid: str | None = None
    source_fields: list[str] = Field(default_factory=list)
    tables: list[str] = Field(default_factory=list)
