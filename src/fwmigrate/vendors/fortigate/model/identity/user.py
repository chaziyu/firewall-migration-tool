from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGLocalUser(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"

    # Explicit FortiOS field, not edit identity.
    id: int | None = None

    status: str | None = None
    type: str | None = None

    # Authentication/session behavior.
    auth_concurrent_override: str | None = None
    auth_concurrent_value: int | None = None
    authtimeout: int | None = None

    # Credential metadata.
    passwd_time: str | None = None
    passwd_policy: str | None = None

    ppk_identity: str | None = None
    qkd_profile: str | None = None

    # External authentication references.
    ldap_server: str | None = None
    radius_server: str | None = None
    tacacs_server: str | None = None

    # Two-factor.
    two_factor: str | None = None
    two_factor_authentication: str | None = None
    two_factor_notification: str | None = None

    fortitoken: str | None = None
    email_to: str | None = None

    sms_phone: str | None = None
    sms_server: str | None = None
    sms_custom_server: str | None = None

    workstation: str | None = None
    username_sensitivity: str | None = None

    # Secret presence only.
    password_configured: bool = False
    ppk_secret_configured: bool = False


class FGUserGroupMatch(FGScopedSourceModel):
    # Structural `edit <id>`.
    id: int | None = None

    server_name: str | None = None
    group_name: str | None = None


class FGUserGroupGuest(FGScopedSourceModel):
    # Structural `edit <id>`.
    id: int | None = None

    name: str | None = None
    user_id: str | None = None

    email: str | None = None
    mobile_phone: str | None = None

    expiration: str | None = None
    sponsor: str | None = None
    comment: str | None = None

    password_configured: bool = False


class FGUserSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    auth_type: str | None = None
    auth_cert: str | None = None
    auth_ca_cert: str | None = None
    auth_secure_http: str | None = None
    auth_http_basic: str | None = None
    auth_ssl_allow_renegotiation: str | None = None
    auth_timeout: int | None = None
    auth_timeout_type: str | None = None
    auth_portal_timeout: int | None = None
    auth_blackout_time: int | None = None
    auth_invalid_max: str | None = None
    auth_lockout_threshold: str | None = None
    auth_lockout_duration: str | None = None
    per_policy_disclaimer: str | None = None
    radius_ses_timeout_act: str | None = None
    auth_on_demand: str | None = None
    auth_ssl_min_proto_version: str | None = None
    auth_ssl_max_proto_version: str | None = None


class FGGuestUser(FGScopedSourceModel):
    id: str
    vdom: str | None = "root"
    user_id: str | None = None
    type: str | None = None
    sponsor: str | None = None
    company: str | None = None
    email: str | None = None
    mobile_phone: str | None = None
    expiration: int | None = None
    password_configured: bool = False
    comment: str | None = None


class FGUserGroup(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"

    # Explicit `set id`.
    id: int | None = None

    group_type: str | None = None

    # Direct FortiGate references.
    members: list[str] | None = None

    # Remote authentication matches.
    matches: list[FGUserGroupMatch] = Field(default_factory=list)

    # Guest users.
    guests: list[FGUserGroupGuest] = Field(default_factory=list)

    authtimeout: int | None = None
    auth_concurrent_override: str | None = None
    auth_concurrent_value: int | None = None
