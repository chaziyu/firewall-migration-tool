"""PAN source-record ownership, including nested routing and rulebase context."""

import json
from typing import NamedTuple

from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity


class PANSourceIdentity(NamedTuple):
    """Named representation of the existing PAN-OS source match key."""

    scope_id: str | None
    source_path: str | None
    name: str | None
    source_order: int | None
    router_type: str | None
    router_name: str | None
    vrf_name: str | None
    rulebase_position: str | None

    @property
    def record_key(self) -> tuple[str | None, str | None, str | None, int | None]:
        """Key used to associate one inventory occurrence with its typed model."""
        return self.scope_id, self.source_path, self.name, self.source_order


def source_identity(item) -> PANSourceIdentity:
    if item is None:
        return PANSourceIdentity(None, None, None, None, None, None, None, None)
    existing = getattr(item, "source_identity", ()) or getattr(item, "owner_identity", ())
    if existing:
        if isinstance(existing, PANSourceIdentity):
            return existing
        values = tuple(existing)[:8]
        return PANSourceIdentity(*(values + (None,) * (8 - len(values))))
    scope = getattr(item, "scope", None) or getattr(item, "source_scope", None)
    return PANSourceIdentity(
        pan_scope_identity(scope) if scope else None,
        getattr(item, "source_path", None),
        getattr(item, "name", getattr(item, "source_name", None)),
        getattr(item, "source_order", None),
        getattr(item, "router_type", None), getattr(item, "router_name", None),
        getattr(item, "vrf_name", None), getattr(item, "rulebase_position", None),
    )


def source_identity_text(item) -> str:
    return json.dumps(source_identity(item).record_key, ensure_ascii=False, separators=(",", ":"))
