from __future__ import annotations

from typing import Any

from ..common.base import PANNestedSourceModel


class PANDNSRewrite(PANNestedSourceModel):
    enabled: str | None = None
    direction: str | None = None


class PANDynamicIPAndPortTranslation(PANNestedSourceModel):
    translation_type: str | None = None
    translated_addresses: list[str] | None = None
    interface: str | None = None
    ip: str | None = None


class PANDynamicIPTranslation(PANNestedSourceModel):
    translation_type: str | None = None
    translated_addresses: list[str] | None = None
    interface: str | None = None
    ip: str | None = None
    fallback: dict[str, Any] | None = None


class PANStaticIPTranslation(PANNestedSourceModel):
    translation_type: str | None = None
    translated_address: str | None = None
    bi_directional: str | None = None


class PANDestinationTranslation(PANNestedSourceModel):
    translated_address: str | None = None
    translated_port: str | None = None
    dns_rewrite: PANDNSRewrite | None = None


class PANDynamicDestinationTranslation(PANNestedSourceModel):
    translated_addresses: list[str] | None = None
    translated_port: str | None = None
    distribution: str | None = None
    dns_rewrite: PANDNSRewrite | None = None
