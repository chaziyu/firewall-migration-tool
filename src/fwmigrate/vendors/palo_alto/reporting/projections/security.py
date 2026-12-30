"""Security profile domain report projections."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..common.identity import report_scope_id


def project_security_profile_groups(context) -> Iterable[dict[str, Any]]:
    for group in context.config.security.security_profile_groups:
        yield {
            "name": group.name,
            "scope": report_scope_id(group),
            "source_path": group.source_path,
        }


__all__ = ["project_security_profile_groups"]
