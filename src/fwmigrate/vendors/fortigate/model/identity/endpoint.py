from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGFCTEMSEntry(FGScopedSourceModel):
    id: int | None = None
    name: str | None = None
    status: str | None = None
    server: str | None = None
    https_port: int | None = None
    source_ip: str | None = None
    interface: str | None = None
    interface_select_method: str | None = None
    capabilities: list[str] = Field(default_factory=list)
    pull_tags: str | None = None
    pull_vulnerabilities: str | None = None
    pull_malware_hash: str | None = None
    pull_sysinfo: str | None = None
    certificate: str | None = None
    verifying_ca: str | None = None
    tenant_id: str | None = None
    access_key_configured: bool = False
    # Structural evidence: distinguish truly empty slots from explicit commands or child blocks.
    source_has_content: bool = False
