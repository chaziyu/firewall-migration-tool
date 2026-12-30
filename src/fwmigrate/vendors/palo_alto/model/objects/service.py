from __future__ import annotations

from ..common.base import PANNamedSourceModel, PANNestedSourceModel


class PANServiceOverride(PANNestedSourceModel):
    enabled: str | None = None
    timeout: str | None = None
    halfclose_timeout: str | None = None
    timewait_timeout: str | None = None


class PANServiceProtocol(PANNestedSourceModel):
    port: str | None = None
    source_port: str | None = None
    override: PANServiceOverride | None = None


class PANService(PANNamedSourceModel):
    tcp: PANServiceProtocol | None = None
    udp: PANServiceProtocol | None = None
    sctp: PANServiceProtocol | None = None
    description: str | None = None
    tags: list[str] | None = None


class PANServiceGroup(PANNamedSourceModel):
    members: list[str] | None = None
    description: str | None = None
    tags: list[str] | None = None
    disable_override: str | None = None
