"""Security profile group reference collection."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from ..index import ReferenceIndex
from ..models import PANReferenceResolution
from ..resolver import resolve_reference


def collect_security_references(
    config: PANOSConfig,
    index: ReferenceIndex,
    result: list[PANReferenceResolution],
) -> None:
    present_families = index.present_families
    for group in config.security.security_profile_groups:
        for name in group.vulnerability or ():
            result.append(resolve_reference(index, group, "vulnerability", name, ("vulnerability-profile",), owner_family="security-profile-group"))
        for field in (
            "antivirus",
            "anti_spyware",
            "url_filtering",
            "file_blocking",
            "wildfire_analysis",
            "data_filtering",
            "gtp",
            "sctp",
            "ai_security",
        ):
            family = field.replace("_", "-") + "-profile"
            source_only = family not in present_families
            for name in getattr(group, field) or ():
                result.append(
                    resolve_reference(index, group, field, name, (family,), owner_family="security-profile-group", source_only=source_only)
                )


__all__ = ["collect_security_references"]
