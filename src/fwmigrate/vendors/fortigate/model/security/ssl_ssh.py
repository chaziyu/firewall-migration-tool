from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGSSLSSHProtocolConfig(FGScopedSourceModel):
    protocol: str
    ports: list[int] = Field(default_factory=list)
    status: str | None = None
    client_certificate: str | None = None
    unsupported_ssl_cipher: str | None = None
    unsupported_ssl_negotiation: str | None = None
    unsupported_ssl_version: str | None = None
    expired_server_cert: str | None = None
    revoked_server_cert: str | None = None
    untrusted_server_cert: str | None = None
    cert_validation_timeout: str | None = None
    cert_validation_failure: str | None = None
    sni_server_cert_check: str | None = None
    min_allowed_ssl_version: str | None = None
    quic: str | None = None
    proxy_after_tcp_handshake: str | None = None


class FGSSLSSHExemption(FGScopedSourceModel):
    id: int | None = None
    type: str | None = None
    address: str | None = None
    address6: str | None = None
    wildcard_fqdn: str | None = None
    regex: str | None = None
    fortiguard_category: int | None = None
    status: str | None = None


class FGSSLSSHProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    caname: str | None = None
    untrusted_caname: list[str] = Field(default_factory=list)
    server_cert_mode: str | None = None
    server_cert: str | None = None
    use_ssl_server: str | None = None
    ssl_exemption_ip_rating: str | None = None
    ssl_exemption_log: str | None = None
    ssl_anomaly_log: str | None = None
    ssl_negotiation_log: str | None = None
    ssl_server_cert_log: str | None = None
    ssl_handshake_log: str | None = None
    rpc_over_http: str | None = None
    mapi_over_https: str | None = None
    supported_alpn: str | None = None
    ech_outer_sni: str | None = None
    protocols: list[FGSSLSSHProtocolConfig] = Field(default_factory=list)
    exemptions: list["FGSSLSSHExemption"] = Field(default_factory=list)
