from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel


class PANHIPObject(PANNamedSourceModel):
    description: str | None = None
    host_info: dict[str, Any] | None = None
    network_info: dict[str, Any] | None = None
    patch_management: dict[str, Any] | None = None
    disk_backup: dict[str, Any] | None = None
    disk_encryption: dict[str, Any] | None = None
    mobile_device: dict[str, Any] | None = None
    certificate: dict[str, Any] | None = None


class PANHIPProfile(PANNamedSourceModel):
    match: str | None = None
    description: str | None = None
