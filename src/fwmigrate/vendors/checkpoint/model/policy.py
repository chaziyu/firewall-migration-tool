from __future__ import annotations

from pydantic import Field

from .common import CheckPointObjectReference, CheckPointSourceObject


class CPPolicyPackage(CheckPointSourceObject):
    access_layers: list[CheckPointObjectReference | str] | None = None
    installation_targets: list[CheckPointObjectReference | str] | None = Field(
        default=None, alias="installation-targets"
    )
    access: bool | None = None
    nat_policy: bool | None = Field(default=None, alias="nat-policy")


class CPAccessLayer(CheckPointSourceObject):
    implicit_cleanup_action: str | None = Field(default=None, alias="implicit-cleanup-action")
    shared: bool | None = None
    firewall: bool | None = None
    applications_and_url_filtering: bool | None = Field(
        default=None, alias="applications-and-url-filtering"
    )
    add_default_rule: bool | None = Field(default=None, alias="add-default-rule")


class CPAccessSection(CheckPointSourceObject):
    pass


class _CPOrderedPolicyRule(CheckPointSourceObject):
    rule_number: int | None = Field(default=None, alias="rule-number")
    enabled: bool | None = None


class CPAccessRule(_CPOrderedPolicyRule):
    backup_captive_portal_enabled: bool | None = Field(default=None, alias="backup-captive-portal-enabled")
    source: list[CheckPointObjectReference | str] | None = None
    destination: list[CheckPointObjectReference | str] | None = None
    service: list[CheckPointObjectReference | str] | None = None
    services_and_applications: list[CheckPointObjectReference | str] | None = Field(default=None, alias="services-and-applications")
    vpn: list[CheckPointObjectReference | str] | None = None
    content: list[CheckPointObjectReference | str] | None = None
    source_negate: bool | None = Field(default=None, alias="source-negate")
    destination_negate: bool | None = Field(default=None, alias="destination-negate")
    service_negate: bool | None = Field(default=None, alias="service-negate")
    content_negate: bool | None = Field(default=None, alias="content-negate")
    install_on: list[CheckPointObjectReference | str] | None = Field(default=None, alias="install-on")
    time: list[CheckPointObjectReference | str] | None = None
    action: CheckPointObjectReference | str | None = None
    action_settings: dict | None = Field(default=None, alias="action-settings")
    track: CheckPointObjectReference | str | None = None
    inline_layer: CheckPointObjectReference | str | None = Field(default=None, alias="inline-layer")


class CPNATSection(CheckPointSourceObject):
    pass


class CPManualNATRule(_CPOrderedPolicyRule):
    original_source: list[CheckPointObjectReference | str] | None = None
    original_destination: list[CheckPointObjectReference | str] | None = None
    original_service: list[CheckPointObjectReference | str] | None = None
    translated_source: list[CheckPointObjectReference | str] | None = None
    translated_destination: list[CheckPointObjectReference | str] | None = None
    translated_service: list[CheckPointObjectReference | str] | None = None
    install_on: list[CheckPointObjectReference | str] | None = Field(default=None, alias="install-on")


class CPNATRule(CPManualNATRule):
    method: str | None = None
    translation_metadata: dict | None = None
    auto_generated: bool | None = Field(default=None, alias="auto-generated")
    automatic: bool | None = None


__all__ = [
    "CPAccessLayer", "CPAccessRule", "CPManualNATRule", "CPNATRule",
    "CPNATSection", "CPPolicyPackage", "CPAccessSection",
]
