from __future__ import annotations

from pydantic import Field

from .common import CheckPointObjectReference, CheckPointSourceObject


class CPThreatProfile(CheckPointSourceObject):
    settings: dict | None = None


class CPThreatLayer(CheckPointSourceObject):
    profiles: list[CheckPointObjectReference | str] | None = None


class CPThreatSection(CheckPointSourceObject):
    pass


class CPThreatPreventionRule(CheckPointSourceObject):
    rule_number: int | None = Field(default=None, alias="rule-number")
    enabled: bool | None = None
    profile: str | None = None
    action: CheckPointObjectReference | str | None = None
    track: CheckPointObjectReference | str | None = None
    source: list[CheckPointObjectReference | str] | None = None
    destination: list[CheckPointObjectReference | str] | None = None
    service: list[CheckPointObjectReference | str] | None = None
    protected_scope: list[CheckPointObjectReference | str] | None = Field(default=None, alias="protected-scope")
    source_negate: bool | None = Field(default=None, alias="source-negate")
    destination_negate: bool | None = Field(default=None, alias="destination-negate")
    service_negate: bool | None = Field(default=None, alias="service-negate")
    protected_scope_negate: bool | None = Field(default=None, alias="protected-scope-negate")
    install_on: list[CheckPointObjectReference | str] | None = Field(default=None, alias="install-on")


class CPThreatRule(CPThreatPreventionRule):
    backup_exception_rulebase_evidence: dict | None = Field(
        default=None, alias="backup-exception-rulebase-evidence"
    )


class CPThreatRuleException(CPThreatPreventionRule):
    exception: str | None = None


class CPHTTPSInspectionRule(CheckPointSourceObject):
    section_path: list[str] = Field(default_factory=list)
    section_uids: list[str] = Field(default_factory=list, alias="section-uids")
    backup_ordering: str | None = Field(default=None, alias="backup-ordering")
    backup_position: str | None = Field(default=None, alias="backup-position")
    rule_number: int | None = Field(default=None, alias="rule-number")
    enabled: bool | None = None
    profile: str | None = None
    action: CheckPointObjectReference | str | None = None
    track: CheckPointObjectReference | str | None = None
    certificate: CheckPointObjectReference | str | None = None
    source: list[CheckPointObjectReference | str] | None = None
    destination: list[CheckPointObjectReference | str] | None = None
    service: list[CheckPointObjectReference | str] | None = None
    site_categories: list[CheckPointObjectReference | str] | None = Field(default=None, alias="site-categories")
    blades: list[CheckPointObjectReference | str] | None = None
    source_negate: bool | None = Field(default=None, alias="source-negate")
    destination_negate: bool | None = Field(default=None, alias="destination-negate")
    service_negate: bool | None = Field(default=None, alias="service-negate")
    site_category_negate: bool | None = Field(default=None, alias="site-category-negate")
    install_on: list[CheckPointObjectReference | str] | None = Field(default=None, alias="install-on")


__all__ = [
    "CPHTTPSInspectionRule", "CPThreatLayer", "CPThreatPreventionRule", "CPThreatProfile",
    "CPThreatRule", "CPThreatRuleException", "CPThreatSection",
]
