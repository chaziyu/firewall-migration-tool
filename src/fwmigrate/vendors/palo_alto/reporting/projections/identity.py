"""Identity domain report projections."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..common.identity import report_scope_id


def project_local_users(context) -> Iterable[dict[str, Any]]:
    for user in context.config.identity.local_users:
        yield {
            "name": user.name,
            "scope": report_scope_id(user),
            "source_path": user.source_path,
        }


__all__ = ["project_local_users"]
