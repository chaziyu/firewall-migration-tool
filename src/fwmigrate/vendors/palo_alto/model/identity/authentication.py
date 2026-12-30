from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel


class PANAuthenticationProfile(PANNamedSourceModel):
    method: dict[str, Any] | None = None
    allow_list: list[str] | None = None
    username_modifier: str | None = None
    user_domain: str | None = None
    single_sign_on: dict[str, Any] | None = None
    lockout: dict[str, Any] | None = None
    multi_factor_auth: dict[str, Any] | None = None


class PANAuthenticationSequence(PANNamedSourceModel):
    authentication_profiles: list[str] | None = None
    use_domain_find_profile: str | None = None


class PANRadiusServerProfile(PANNamedSourceModel):
    protocol: dict[str, Any] | None = None
    timeout: str | None = None
    retries: str | None = None
    servers: list[dict[str, Any]] | None = None
    secret_configured: bool | None = None


class PANLDAPServerProfile(PANNamedSourceModel):
    ldap_type: str | None = None
    ssl: str | None = None
    verify_server_certificate: str | None = None
    base: str | None = None
    bind_dn: str | None = None
    bind_password_configured: bool | None = None
    bind_timelimit: str | None = None
    timelimit: str | None = None
    servers: list[dict[str, Any]] | None = None


class PANTACPlusServerProfile(PANNamedSourceModel):
    protocol: str | None = None
    timeout: str | None = None
    use_single_connection: str | None = None
    servers: list[dict[str, Any]] | None = None
    secret_configured: bool | None = None


class PANKerberosServerProfile(PANNamedSourceModel):
    servers: list[dict[str, Any]] | None = None


class PANSAMLIdPServerProfile(PANNamedSourceModel):
    entity_id: str | None = None
    sso_url: str | None = None
    slo_url: str | None = None
    sso_binding: str | None = None
    slo_binding: str | None = None
    certificate: str | None = None
    max_clock_skew: str | None = None


class PANMFAServerProfile(PANNamedSourceModel):
    mfa_vendor_type: str | None = None
    mfa_config: dict[str, Any] | None = None
    secret_configured: bool | None = None
