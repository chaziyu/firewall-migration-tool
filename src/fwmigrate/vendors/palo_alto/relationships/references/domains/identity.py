"""Identity, administrator, and certificate reference collection."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from ..index import ReferenceIndex
from ..models import PANReferenceResolution
from ..resolver import resolve_reference


def collect_identity_references(
    config: PANOSConfig,
    index: ReferenceIndex,
    result: list[PANReferenceResolution],
) -> None:
    present_families = index.present_families

    for administrator in config.system.administrators:
        if administrator.custom_admin_role:
            result.append(
                resolve_reference(index, administrator, "custom_admin_role", administrator.custom_admin_role, ("admin-role",), owner_family="administrator")
            )
        if administrator.authentication_profile:
            result.append(
                resolve_reference(
                    index,
                    administrator,
                    "authentication_profile",
                    administrator.authentication_profile,
                    ("authentication-profile",),
                    owner_family="administrator",
                    source_only="authentication-profile" not in present_families,
                )
            )

    for group in config.identity.local_user_groups:
        for name in group.members or ():
            result.append(resolve_reference(index, group, "members", name, ("local-user",), owner_family="local-user-group"))

    for profile in config.certificates.ssl_tls_service_profiles:
        if profile.certificate:
            result.append(
                resolve_reference(
                    index,
                    profile,
                    "certificate",
                    profile.certificate,
                    ("certificate",),
                    owner_family="ssl-tls-service-profile",
                    source_only="certificate" not in present_families,
                )
            )

    for profile in config.identity.saml_idp_server_profiles:
        if profile.certificate:
            result.append(
                resolve_reference(
                    index,
                    profile,
                    "certificate",
                    profile.certificate,
                    ("certificate",),
                    owner_family="saml-idp-server-profile",
                    source_only="certificate" not in present_families,
                )
            )


__all__ = ["collect_identity_references"]
