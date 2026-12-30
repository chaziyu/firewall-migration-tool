"""DNS domain-filter table lookup scoped to its owning VDOM."""

from __future__ import annotations

from typing import Any

from ...model.config import FortiGateConfig
from .scope import reference_scope_for


def index_dns_domain_filter_tables(
    config: FortiGateConfig,
) -> dict[tuple[str, int | None], list[Any]]:
    tables: dict[tuple[str, int | None], list[Any]] = {}
    for item in config.security.dns_domain_filter_tables:
        scope = reference_scope_for(item)
        if scope.kind == "vdom":
            tables.setdefault((scope.vdom, item.id), []).append(item)
    return tables


def resolve_dns_domain_filter_table(
    config: FortiGateConfig,
    *,
    vdom: str | None,
    table_id: int | None,
    tables: dict[tuple[str, int | None], list[Any]] | None = None,
) -> tuple[str, Any | None]:
    if table_id is None:
        return "Not configured", None
    if tables is None:
        tables = index_dns_domain_filter_tables(config)
    if vdom is None:
        return "Scope unverified", None
    matches = tables.get((vdom, table_id), ())
    if not matches:
        return "Missing", None
    if len(matches) > 1:
        return "Ambiguous", None
    return "Resolved", matches[0]
