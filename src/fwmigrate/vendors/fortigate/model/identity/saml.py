from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGSAMLServer(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    cert: str | None = None
    entity_id: str | None = None
    single_sign_on_url: str | None = None
    single_logout_url: str | None = None
    idp_entity_id: str | None = None
    idp_single_sign_on_url: str | None = None
    idp_single_logout_url: str | None = None
    idp_cert: str | None = None
    user_name: str | None = None
    group_name: str | None = None
    digest_method: str | None = None
