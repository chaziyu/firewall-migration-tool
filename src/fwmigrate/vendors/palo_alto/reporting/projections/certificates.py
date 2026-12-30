"""Certificate domain report projections."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..common.identity import report_scope_id


def project_certificates(context) -> Iterable[dict[str, Any]]:
    for cert in context.config.certificates.certificates:
        yield {
            "name": cert.name,
            "scope": report_scope_id(cert),
            "source_path": cert.source_path,
        }


__all__ = ["project_certificates"]
