"""Security posture audit rules (weak IKE/IPsec cryptography)."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..context import PANValidationContext

_WEAK_ENCRYPTION = frozenset({"des", "3des", "null"})
_WEAK_AUTH = frozenset({"md5", "sha1", "non-auth"})
_WEAK_DH = frozenset({"group1", "group2", "group5"})


def audit_posture(context: PANValidationContext, collector: PANValidationCollector) -> None:
    """Flag deprecated encryption, authentication, and DH groups in VPN crypto profiles."""
    for profile in context.config.vpn.ike_crypto_profiles:
        weak: list[str] = []
        weak.extend(a for a in (profile.encryption_algorithms or ()) if a.lower() in _WEAK_ENCRYPTION)
        weak.extend(a for a in (profile.authentication_algorithms or ()) if a.lower() in _WEAK_AUTH)
        weak.extend(g for g in (profile.dh_groups or ()) if g.lower() in _WEAK_DH)
        if weak:
            collector.add(
                "warning",
                "crypto",
                f"IKE crypto profile {profile.name!r} uses weak algorithms: {', '.join(sorted(set(weak)))}",
                profile,
                "algorithms",
                code="PAN_WEAK_CRYPTO",
                category="security",
                evidence=", ".join(sorted(set(weak))),
            )

    for profile in context.config.vpn.ipsec_crypto_profiles:
        weak = []
        weak.extend(a for a in (profile.esp_encryption or ()) if a.lower() in _WEAK_ENCRYPTION)
        weak.extend(a for a in (profile.esp_authentication or ()) if a.lower() in _WEAK_AUTH)
        weak.extend(a for a in (profile.ah_authentication or ()) if a.lower() in _WEAK_AUTH)
        if profile.dh_group and profile.dh_group.lower() in _WEAK_DH:
            weak.append(profile.dh_group)
        if weak:
            collector.add(
                "warning",
                "crypto",
                f"IPsec crypto profile {profile.name!r} uses weak algorithms: {', '.join(sorted(set(weak)))}",
                profile,
                "algorithms",
                code="PAN_WEAK_CRYPTO",
                category="security",
                evidence=", ".join(sorted(set(weak))),
            )


__all__ = ["audit_posture"]
