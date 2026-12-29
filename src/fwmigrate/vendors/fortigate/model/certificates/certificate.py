from __future__ import annotations

from typing import Literal

from ..common.base import FGScopedSourceModel


class FGCertificate(FGScopedSourceModel):
    """Public X.509 certificate metadata from vpn certificate {local,ca,remote}; private keys are never stored."""

    name: str
    store: Literal["local", "ca", "remote"]
    vdom: str | None = "root"
    certificate: str | None = None
    private_key_configured: bool = False
    password_configured: bool = False
    ca_identifier: str | None = None
    comments: str | None = None
    source: str | None = None
    source_ip: str | None = None
    range: str | None = None
    scep_url: str | None = None
