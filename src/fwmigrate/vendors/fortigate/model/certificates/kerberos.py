from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGKerberosKeytab(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    keytab_configured: bool = False
    ldap_server: list[str] = Field(default_factory=list)
    pac_data: str | None = None
    principal: str | None = None
