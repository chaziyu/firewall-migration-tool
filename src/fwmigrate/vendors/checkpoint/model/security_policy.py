"""Source evidence for implied and Mobile Access policies."""

from __future__ import annotations

from pydantic import Field

from .common import CheckPointObjectReference, CheckPointSourceObject


class CPImpliedRule(CheckPointSourceObject):
    section_path: list[str] = Field(default_factory=list, alias="section-path")
    section_uids: list[str] = Field(default_factory=list, alias="section-uids")
    backup_ordering: str | None = Field(default=None, alias="backup-ordering")
    backup_position: str | None = Field(default=None, alias="backup-position")
    rule_number: int | None = Field(default=None, alias="rule-number")
    position_code: str | None = Field(default=None, alias="position-code")
    enabled: bool | None = None
    source: list[CheckPointObjectReference | str] | None = None
    destination: list[CheckPointObjectReference | str] | None = None
    service: list[CheckPointObjectReference | str] | None = None
    vpn: list[CheckPointObjectReference | str] | None = None
    install_on: list[CheckPointObjectReference | str] | None = Field(default=None, alias="install-on")
    action: CheckPointObjectReference | str | None = None
    track: CheckPointObjectReference | str | None = None
    source_negate: bool | None = Field(default=None, alias="source-negate")
    destination_negate: bool | None = Field(default=None, alias="destination-negate")
    service_negate: bool | None = Field(default=None, alias="service-negate")


class CPMobileAccessRule(CheckPointSourceObject):
    section_path: list[str] = Field(default_factory=list, alias="section-path")
    section_uids: list[str] = Field(default_factory=list, alias="section-uids")
    backup_ordering: str | None = Field(default=None, alias="backup-ordering")
    backup_position: str | None = Field(default=None, alias="backup-position")
    rule_number: int | None = Field(default=None, alias="rule-number")
    enabled: bool | None = None
    policy_kind: str | None = Field(default=None, alias="policy-kind")
    rule_type: str | None = Field(default=None, alias="rule-type")
    condition: str | None = None
    implied: bool | None = None
    mobile_profile: CheckPointObjectReference | str | None = Field(default=None, alias="mobile-profile")
    applications: list[CheckPointObjectReference | str] | None = None
    user_groups: list[CheckPointObjectReference | str] | None = Field(default=None, alias="user-groups")
    install_on: list[CheckPointObjectReference | str] | None = Field(default=None, alias="install-on")


__all__ = ["CPImpliedRule", "CPMobileAccessRule"]
