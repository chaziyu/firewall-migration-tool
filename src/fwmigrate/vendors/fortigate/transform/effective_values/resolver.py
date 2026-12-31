"""Version-verified effective-value resolution, separate from source state."""
from dataclasses import dataclass, field as dataclass_field
from fwmigrate.vendors.fortigate.model.address_families import (
    ipv4_dhcp_servers, ipv4_ip_pools, ipv4_vips,
)
from ...fortios.defaults import CLI_REFERENCES, GENERAL_DEFAULTS, GENERAL_DEFAULT_INDEX, VPN_DEFAULTS
from ...model.common.source_identity import FGSourceIdentity
from ...relationships.references.scope import owned_vdom
from ..contracts import EvidenceOrigin, FieldEvidence, SemanticStatus


def _normalized_evidence_keys(record, attribute: str) -> set[str]:
    values = getattr(record, attribute, ()) or ()
    if isinstance(values, dict):
        values = values.keys()
    return {str(key).replace("-", "_") for key in values}


def classify_source_field(record, field: str, *, kind: str | None = None, version: str | None = None) -> FieldEvidence:
    """Classify one field without conflating absent, unset and malformed input."""
    identity = getattr(record, "source_identity", None)
    scope = owned_vdom(record)
    if scope is None:
        return FieldEvidence(identity, field, EvidenceOrigin.UNKNOWN, version, reason="source scope is not established")

    normalized = field.replace("-", "_")
    explicit = _normalized_evidence_keys(record, "explicit_fields")
    unset = _normalized_evidence_keys(record, "unset_fields")
    raw = _normalized_evidence_keys(record, "raw_extra")
    explicit_match = any(key == normalized or key.endswith("_" + normalized) for key in explicit)
    unset_match = any(key == normalized or key.endswith("_" + normalized) for key in unset)
    raw_match = any(key == normalized or key.endswith("_" + normalized) for key in raw)
    value = getattr(record, field, None)
    if {f"unparsed_{normalized}", f"unsupported_append_{normalized}"} & raw:
        return FieldEvidence(identity, field, EvidenceOrigin.MALFORMED, version, reason="field contains unparsed or unsupported source syntax", status=SemanticStatus.UNSUPPORTED)
    if unset_match or getattr(record, "is_unset", lambda _: False)(field):
        return FieldEvidence(identity, field, EvidenceOrigin.UNSET, version, reason="field was explicitly unset")
    if explicit_match:
        if value is None:
            return FieldEvidence(identity, field, EvidenceOrigin.UNSET, version, reason="field was explicitly set without a usable value")
        return FieldEvidence(identity, field, EvidenceOrigin.EXPLICIT, version, status=SemanticStatus.RESOLVED)
    if raw_match:
        return FieldEvidence(identity, field, EvidenceOrigin.MALFORMED, version, reason="field is retained only in raw source evidence", status=SemanticStatus.UNSUPPORTED)
    if value is not None and value != []:
        return FieldEvidence(identity, field, EvidenceOrigin.DERIVED, version, reason="model contains a value without explicit-field evidence", status=SemanticStatus.RESOLVED)

    has_default = (version, kind, field) in GENERAL_DEFAULT_INDEX
    has_default = has_default or (version in VPN_DEFAULTS and kind in VPN_DEFAULTS.get(version, {})
                                  and field in VPN_DEFAULTS[version][kind])
    return FieldEvidence(
        identity,
        field,
        EvidenceOrigin.DOCUMENTED_DEFAULT if has_default else EvidenceOrigin.UNKNOWN,
        version,
        reason="field is absent; applicability is resolved by the caller",
        status=SemanticStatus.UNRESOLVED,
    )

@dataclass(frozen=True, slots=True)
class FGEffectiveValue:
    vdom: str
    kind: str
    name: str
    field: str
    value: str | int | bool | tuple[str, ...] | tuple[int, ...]
    version: str
    reference: str
    origin: str = 'FORTIOS_DEFAULT'
    source_identity: FGSourceIdentity | None = dataclass_field(
        default=None, repr=False, compare=False, metadata={"snapshot": False},
    )


def _can_infer(record, field):
    """Only infer a default for genuinely absent, scoped source evidence."""
    return (
        classify_source_field(record, field).origin is EvidenceOrigin.UNKNOWN
        and getattr(record, field, None) is None
    )

def resolve_vpn_field(record, kind, field, version, *, complete_source=False, source_identity=None):
    """Resolve a VPN field without replacing malformed or incomplete evidence."""
    evidence = classify_source_field(record, field, kind=kind, version=version)
    scope = owned_vdom(record)
    value = getattr(record, field, None)
    if scope is None or evidence.origin in {EvidenceOrigin.UNSET, EvidenceOrigin.MALFORMED, EvidenceOrigin.UNKNOWN}:
        return None
    if evidence.origin in {EvidenceOrigin.EXPLICIT, EvidenceOrigin.DERIVED}:
        return FGEffectiveValue(scope, kind, record.name, field,
                                tuple(value) if isinstance(value, list) else value,
                                version or '', '', 'EXPLICIT', source_identity) if value is not None else None
    if not complete_source:
        return None
    default = VPN_DEFAULTS.get(version, {}).get(kind, {}).get(field)
    if default is None:
        return None
    return FGEffectiveValue(scope, kind, record.name, field,
                            default, version, _vpn_reference(version, kind),
                            source_identity=source_identity)


def _vpn_reference(version: str, kind: str) -> str:
    page = 1896 if version == "7.2.13" else 1889
    if kind == "ipsec_phase2":
        page = 1934 if version == "7.2.13" else 1944
    return f"{CLI_REFERENCES[version]}#page={page}"


def derive_effective_values(config, source_metadata, *, source_identities):
    version = getattr(source_metadata, 'fortios_version', None)
    if version not in CLI_REFERENCES:
        return ()
    def identity_for(record):
        return source_identities.get(id(record))

    result: list[FGEffectiveValue] = []
    records = {
        "policy": config.firewall.firewall_policies,
        "vip": ipv4_vips(config),
        "address": tuple(item for item in config.objects.addresses if item.address_family == "ipv4"),
        "ip_pool": ipv4_ip_pools(config),
        "interface": config.network.interfaces,
        "static_route": config.routing.static_routes,
        "service": tuple(item for item in config.objects.services if item.protocol == "IP"),
        "dhcp_server": ipv4_dhcp_servers(config),
    }
    settings_by_scope = {}
    for item in config.system.system_settings:
        if (scope := owned_vdom(item)) is not None:
            settings_by_scope.setdefault(scope, []).append(item)
    records["system_settings"] = tuple(
        row for rows in settings_by_scope.values() if len(rows) == 1 for row in rows
    )

    for fact in GENERAL_DEFAULTS:
        if fact.version != version:
            continue
        for item in records.get(fact.kind, ()):
            if fact.kind == "address" and fact.field == "subnet" and item.type not in {None, "ipmask"}:
                continue
            if not _can_infer(item, fact.field):
                continue
            raw_name = (
                item.policy_id if fact.kind == "policy" else
                item.id if fact.kind == "dhcp_server" else
                item.seq_num if fact.kind == "static_route" else
                owned_vdom(item) if fact.kind == "system_settings" else item.name
            )
            value = fact.value
            result.append(FGEffectiveValue(
                owned_vdom(item), fact.kind, str(raw_name), fact.field, value,
                version, fact.reference,
                source_identity=identity_for(item),
            ))

    if version == "7.4.6":
        for item in config.vpn.ipsec_phase1:
            for field in ("keylife", "ike_version"):
                value = VPN_DEFAULTS[version]["ipsec_phase1"][field]
                if _can_infer(item, field):
                    result.append(FGEffectiveValue(
                        owned_vdom(item), "ipsec_phase1", item.name, field, value,
                        version, _vpn_reference(version, "ipsec_phase1"),
                        source_identity=identity_for(item),
                    ))
    for item in config.vpn.ipsec_phase2:
        for field in ("pfs", "keylifeseconds"):
            value = VPN_DEFAULTS[version]["ipsec_phase2"][field]
            if _can_infer(item, field):
                result.append(FGEffectiveValue(
                    owned_vdom(item), "ipsec_phase2", item.name, field, value,
                    version, _vpn_reference(version, "ipsec_phase2"),
                    source_identity=identity_for(item),
                ))
        if version == "7.4.6" and not item.dhgrp and _can_infer(item, "dhgrp"):
            result.append(FGEffectiveValue(
                owned_vdom(item), "ipsec_phase2", item.name, "dhgrp", 14,
                version, _vpn_reference(version, "ipsec_phase2"),
                source_identity=identity_for(item),
            ))
    # A settings block must be present and unambiguous in this VDOM. A
    # version header alone does not establish settings for a partial backup.
    settings_by_scope = {}
    for item in config.system.system_settings:
        if (owner := owned_vdom(item)) is not None:
            settings_by_scope.setdefault(owner, []).append(item)
    return tuple(item for item in result if item.vdom is not None)
