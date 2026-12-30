from __future__ import annotations

from ..common.base import PANNestedSourceModel


class PANOSPFInterface(PANNestedSourceModel):
    name: str | None = None
    metric: str | None = None
    cost: str | None = None
    priority: str | None = None
    passive: str | None = None
    link_type: str | None = None
    bfd_profile: str | None = None


class PANOSPFAreaRange(PANNestedSourceModel):
    prefix: str | None = None
    advertise: str | None = None


class PANOSPFArea(PANNestedSourceModel):
    name: str | None = None
    area_type: str | None = None
    ranges: list[PANOSPFAreaRange] | None = None
    interfaces: list[PANOSPFInterface] | None = None


class PANOSPFExportRule(PANNestedSourceModel):
    name: str | None = None
    new_path_type: list[str] | None = None


class PANOSPFConfig(PANNestedSourceModel):
    enable: str | None = None
    router_id: str | None = None
    areas: list[PANOSPFArea] | None = None
    reject_default_route: str | None = None
    allow_redist_default_route: str | None = None
    export_rules: list[PANOSPFExportRule] | None = None


class PANOSPFv3Config(PANOSPFConfig):
    pass
