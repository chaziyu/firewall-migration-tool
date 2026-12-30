"""PAN-OS IKE and IPsec crypto proposal normalization."""

from __future__ import annotations

from ..common.normalization import normalize_algorithm_list
from .models import PANCryptoProposalSemantics


def derive_ike_crypto_profiles(profiles) -> tuple[PANCryptoProposalSemantics, ...]:
    return tuple(
        PANCryptoProposalSemantics(
            name=profile.name,
            kind="ike-crypto-profile",
            source_scope=profile.scope,
            source_path=profile.source_path,
            encryption=normalize_algorithm_list(profile.encryption_algorithms),
            authentication=normalize_algorithm_list(profile.authentication_algorithms),
            dh_groups=normalize_algorithm_list(profile.dh_groups),
            lifetime_value=profile.lifetime_value,
            lifetime_unit=profile.lifetime_unit,
        )
        for profile in profiles
    )


def derive_ipsec_crypto_profiles(profiles) -> tuple[PANCryptoProposalSemantics, ...]:
    result: list[PANCryptoProposalSemantics] = []
    for profile in profiles:
        protocols = (
            normalize_algorithm_list(profile.protocols)
            if profile.protocols
            else ((profile.protocol,) if profile.protocol else ())
        )
        dh_groups = (profile.dh_group,) if profile.dh_group else ()
        auth = normalize_algorithm_list(profile.esp_authentication) or normalize_algorithm_list(profile.ah_authentication)
        result.append(
            PANCryptoProposalSemantics(
                name=profile.name,
                kind="ipsec-crypto-profile",
                source_scope=profile.scope,
                source_path=profile.source_path,
                protocols=protocols,
                encryption=normalize_algorithm_list(profile.esp_encryption),
                authentication=auth,
                dh_groups=dh_groups,
                lifetime_value=profile.lifetime_value,
                lifetime_unit=profile.lifetime_unit,
            )
        )
    return tuple(result)


__all__ = ["derive_ike_crypto_profiles", "derive_ipsec_crypto_profiles"]
