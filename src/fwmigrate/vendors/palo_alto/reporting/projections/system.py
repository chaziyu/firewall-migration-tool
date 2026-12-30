"""System domain report projections (administrators and roles)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..common.identity import report_scope_id


def project_administrators(context) -> Iterable[dict[str, Any]]:
    for admin in context.config.system.administrators:
        yield {
            "name": admin.name,
            "scope": report_scope_id(admin),
            "source_path": admin.source_path,
            "custom_admin_role": admin.custom_admin_role,
            "authentication_profile": admin.authentication_profile,
        }


__all__ = ["project_administrators"]
