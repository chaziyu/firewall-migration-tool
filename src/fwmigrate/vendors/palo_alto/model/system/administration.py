from __future__ import annotations

from ..common.base import PANNamedSourceModel, PANNestedSourceModel


class PANAdminRolePermission(PANNestedSourceModel):
    channel: str | None = None
    permission_path: str | None = None
    setting: str | None = None
    value: str | None = None


class PANAdminRole(PANNamedSourceModel):
    role_scope: str | None = None
    permissions: list[PANAdminRolePermission] | None = None


class PANAdministrator(PANNamedSourceModel):
    role_type: str | None = None
    built_in_role: str | None = None
    custom_admin_role: str | None = None
    authentication_profile: str | None = None
    password_configured: bool | None = None


class PANPasswordComplexity(PANNamedSourceModel):
    enabled: str | None = None
    minimum_length: str | None = None
    minimum_uppercase_letters: str | None = None
    minimum_lowercase_letters: str | None = None
    minimum_numeric_letters: str | None = None
    minimum_special_characters: str | None = None
    block_username_inclusion: str | None = None
    new_password_differs_by_characters: str | None = None
    password_history_count: str | None = None


class PANPasswordProfile(PANNamedSourceModel):
    expiration_period: str | None = None
    expiration_warning_period: str | None = None
    post_expiration_grace_period: str | None = None
    post_expiration_admin_login_count: str | None = None
