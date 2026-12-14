"""FortiGate selected section models (vpn)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class FGKMIPServerEntry(BaseModel):
    id: int | None = None
    cert: str | None = None
    port: int | None = None
    server: str | None = None
    status: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGKMIPServer(BaseModel):
    name: str
    vdom: str | None = "root"
    interface: str | None = None
    interface_select_method: str | None = None
    password_configured: bool = False
    server_identity_check: str | None = None
    server_list: list[FGKMIPServerEntry] = Field(default_factory=list)
    source_ip: str | None = None
    ssl_min_proto_version: str | None = None
    username: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGCertificate(BaseModel):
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
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSAMLServer(BaseModel):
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
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
