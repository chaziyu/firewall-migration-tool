"""FortiGate web report shared helpers."""

from __future__ import annotations

from typing import Any, Iterable

from ..model.config import FortiGateConfig
from ..relationships.references import ReferenceIndex, ReferenceKind
from ..relationships.references.dns import resolve_dns_domain_filter_table
from ..relationships.references.resolver import resolve_scoped_reference
from ..reporting.evidence import (
    _diagnostic_status,
    classify_source_evidence,
    diagnostic_inventory_rows,
    source_evidence as _source_evidence,
)
from ..reporting.source_details import (
    _all_model_field_specs,
    _allowed_field_set,
    _convert_and_sanitize_list,
    _projected_model_field_specs,
    _sanitize_inspected_detail,
    sanitize_pre_sanitized_field as _sanitize_pre_sanitized_field,
    source_details as _source_details,
    source_rows as _source_rows,
)
from ..reporting.validation import issue_messages as _messages


def _dnsfilter_profile_details(config: FortiGateConfig, profile: Any, tables) -> dict[str, Any]:
    details = _source_details(profile)
    status, table = resolve_dns_domain_filter_table(
        config, vdom=profile.vdom or "root", table_id=profile.domain_filter_table, tables=tables
    )
    details["domain_filter_table_resolution"] = status
    details["domain_filter_table_name"] = table.name if table is not None else None
    return details


def _ssl_ssh_profile_details(index: ReferenceIndex, profile: Any) -> dict[str, Any]:
    details = _source_details(profile)
    for exemption in details.get("exemptions") or []:
        selector = exemption.get("address") if exemption.get("type") == "address" else exemption.get("address6")
        kind = ReferenceKind.ADDRESS if exemption.get("type") == "address" else ReferenceKind.ADDRESS6
        exemption["address_resolution"] = (
            [resolve_scoped_reference(index, kind=kind, vdom=profile.vdom or "root", name=selector)[0]]
            if selector and exemption.get("type") in {"address", "address6"}
            else []
        )
    return details


def _review(*groups: Iterable[str]) -> str | None:
    messages = list(dict.fromkeys(message for group in groups for message in group))
    return "; ".join(messages) or None


__all__ = [
    "_all_model_field_specs",
    "_allowed_field_set",
    "_convert_and_sanitize_list",
    "_diagnostic_status",
    "_dnsfilter_profile_details",
    "_messages",
    "_projected_model_field_specs",
    "_review",
    "_sanitize_inspected_detail",
    "_sanitize_pre_sanitized_field",
    "_source_details",
    "_source_evidence",
    "_source_rows",
    "_ssl_ssh_profile_details",
    "classify_source_evidence",
    "diagnostic_inventory_rows",
]
