"""Logging profile domain report projections."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..common.identity import report_scope_id


def project_log_profiles(context) -> Iterable[dict[str, Any]]:
    for profile in context.config.logging.log_forwarding_profiles:
        yield {
            "name": profile.name,
            "scope": report_scope_id(profile),
            "source_path": profile.source_path,
        }


__all__ = ["project_log_profiles"]
