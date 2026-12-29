"""Source-faithful Check Point inventory evidence."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class CheckPointSourceRecord(BaseModel):
    """An unsupported or unmodeled Check Point source object."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    uid: str | None = None
    name: str | None = None
    object_type: str | None = Field(default=None, alias="type")
    source_plane: str | None = None
    command: str | None = None
    domain: str | None = None
    domain_uid: str | None = None
    package: str | None = None
    package_uid: str | None = None
    layer: str | None = None
    layer_uid: str | None = None
    gateway: str | None = None
    gateway_uid: str | None = None
    cluster_member: str | None = None
    order: int | None = None
    values: dict[str, Any] = Field(default_factory=dict)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: tuple[str, ...] = ()


_PROMOTED_OR_TELEMETRY_INVENTORY_TYPES = frozenset({
    "gaia-show-evidence",
    "gaia-system",
    "gaia-pwcontrol",
    "gaia-dns",
    "gaia-ntp",
    "gaia-hosts",
    "gaia-syslog",
    "gaia-snmp",
    "gaia-aaa",
    "gaia-backup-scheduled",
    "gaia-snapshot-scheduled",
    "gaia-routing-options",
    "backup-cpm-skipped-schema",
    "backup-cpm-schema-coverage",
    "backup-candidate-table-count",
    "backup-candidate-security-record",
    "backup-candidate-interface-record",
    "backup-reference-coverage",
    "backup-policy-placement-coverage",
    "backup-policy-scope-coverage",
    "backup-policy-domain-coverage",
    "backup-native-evidence",
    "backup-native-interface-coverage",
    "backup-normalized-interface-coverage",
    "backup-native-evidence-diagnostics",
    "backup-native-candidate-coverage",
    "backup-native-sqlite-coverage",
    "backup-data-awareness-link-coverage",
    "backup-service-port-index-coverage",
    "backup-normalized-object-coverage",
    "backup-gateway-settings-coverage",
    "backup-parser-activation-link-coverage",
    "backup-vpn-cloud-link-coverage",
    "backup-reference-definition-evidence",
    "backup-reference-definition-evidence-overflow",
    "backup-application-reference-coverage",
    "backup-revision-conflict",
    "backup-candidate-management-relationship",
    "backup-policy-ambiguous-placement",
    "backup-policy-unresolved-owner",
    "backup-policy-unresolved-owner-overflow",
    "backup-nat-unmatched-owner",
    "backup-nat-unmatched-owner-overflow",
})


def is_unsupported_inventory_item(item: CheckPointSourceRecord) -> bool:
    """Distinguish diagnostic evidence from unmodeled source configuration."""
    return item.object_type not in _PROMOTED_OR_TELEMETRY_INVENTORY_TYPES


def inventory_extraction_status(item: CheckPointSourceRecord) -> str | None:
    # Diagnostic/telemetry records do not establish configuration extraction coverage.
    return "SOURCE_ONLY" if is_unsupported_inventory_item(item) else None


__all__ = ["CheckPointSourceRecord", "is_unsupported_inventory_item", "inventory_extraction_status"]
