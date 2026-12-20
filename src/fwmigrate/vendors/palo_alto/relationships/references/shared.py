"""PAN-OS reference index and shared resolution helpers."""

from __future__ import annotations

from functools import partial
from ...identity import source_identity

from dataclasses import dataclass, field as dataclass_field
from collections.abc import Iterable
from ipaddress import ip_address, ip_network

from ...model.source import PANOSConfig
from ...source_model import PANScope, pan_scope_identity
from ..models import PANIndexedObject, PANReferenceResolution
from ..scopes import PANDeviceGroupHierarchy, build_scope_hierarchy, visible_scopes


_PREDEFINED_SERVICES = {"service-http", "service-https"}
_PREDEFINED_PROFILES = {"default", "strict", "best-practice", "basic-file-blocking", "Alert-Only", "Block-All"}
_PREDEFINED_IP_EDLS = {"panw-highrisk-ip-list", "panw-known-ip-list", "panw-bulletproof-ip-list", "panw-torexit-ip-list"}
_PREDEFINED_REGIONS = frozenset("""
AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR
GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO
JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS
MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU
RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA
UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW
""".split())



def _is_address_literal(name: str) -> bool:
    try:
        if "-" in name:
            start, end = name.split("-", 1)
            first, last = ip_address(start), ip_address(end)
            return first.version == last.version and first <= last
        ip_network(name, strict=False)
        return True
    except ValueError:
        return False

def _group_by_key(objects: tuple[PANIndexedObject, ...]) -> dict[tuple[str, str], tuple[PANIndexedObject, ...]]:
    grouped: dict[tuple[str, str], list[PANIndexedObject]] = {}
    for item in objects:
        grouped.setdefault((item.family, item.name), []).append(item)
    return {key: tuple(items) for key, items in grouped.items()}

@dataclass(frozen=True, slots=True)
class ReferenceIndex:
    objects: tuple[PANIndexedObject, ...]
    hierarchy: PANDeviceGroupHierarchy
    source_objects: tuple[PANIndexedObject, ...] = ()
    interface_imports: tuple[object, ...] = ()
    _objects_by_key: dict[tuple[str, str], tuple[PANIndexedObject, ...]] = dataclass_field(init=False, repr=False, compare=False)
    _source_objects_by_key: dict[tuple[str, str], tuple[PANIndexedObject, ...]] = dataclass_field(init=False, repr=False, compare=False)
    _visible_scope_cache: dict[str | None, frozenset[str]] = dataclass_field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_objects_by_key", _group_by_key(self.objects))
        object.__setattr__(self, "_source_objects_by_key", _group_by_key(self.source_objects))
        object.__setattr__(self, "_visible_scope_cache", {})

    def _allowed_scopes(self, scope: PANScope | None) -> frozenset[str]:
        cache_key = pan_scope_identity(scope) if scope is not None else None
        cached = self._visible_scope_cache.get(cache_key)
        if cached is not None:
            return cached
        allowed = frozenset(visible_scopes(scope, self.hierarchy))
        self._visible_scope_cache[cache_key] = allowed
        return allowed

    def candidates(self, family: str, name: str, scope: PANScope | None) -> tuple[PANIndexedObject, ...]:
        bucket = self._objects_by_key.get((family, name))
        return self._filter_visible(bucket, scope) if bucket else ()

    def source_candidates(self, family: str, name: str, scope: PANScope | None) -> tuple[PANIndexedObject, ...]:
        bucket = self._source_objects_by_key.get((family, name))
        return self._filter_visible(bucket, scope) if bucket else ()

    def interface_candidates(self, name: str, scope: PANScope | None) -> tuple[PANIndexedObject, ...]:
        """Resolve interface references by scope or explicit VSYS import."""
        direct = self.candidates("interface", name, scope)
        if direct or scope is None or scope.kind != "vsys":
            return direct
        device = _scope_device(scope)
        if device is None or not any(
            imported.scope is not None
            and pan_scope_identity(imported.scope) == pan_scope_identity(scope)
            and name in (imported.interfaces or ())
            for imported in self.interface_imports
        ):
            return ()
        return tuple(
            item for item in self.objects
            if item.family == "interface" and item.name == name and item.scope is not None
            and item.scope.kind in {"device", "template", "template-stack"}
            and _scope_device(item.scope) == device
        )

    def _filter_visible(
        self,
        bucket: tuple[PANIndexedObject, ...],
        scope: PANScope | None,
    ) -> tuple[PANIndexedObject, ...]:
        allowed = self._allowed_scopes(scope)
        has_shared = "shared:shared" in allowed
        return tuple(
            item
            for item in bucket
            if item.scope is not None
            and (has_shared if item.scope.kind == "shared" else pan_scope_identity(item.scope) in allowed)
        )

def _objects(config: PANOSConfig) -> Iterable[PANIndexedObject]:
    fields = {
        "address": config.addresses, "address-group": config.address_groups,
        "service": config.services, "service-group": config.service_groups,
        "schedule": config.schedules, "security-profile-group": config.security_profile_groups,
        "vulnerability-profile": config.vulnerability_profiles,
        "administrator": config.administrators, "admin-role": config.admin_roles,
        "ike-gateway": config.ike_gateways, "ike-crypto-profile": config.ike_crypto_profiles,
        "ipsec-crypto-profile": config.ipsec_crypto_profiles, "ipsec-tunnel": config.ipsec_tunnels,
        "sdwan-interface-profile": config.sdwan_interface_profiles,
        "sdwan-path-quality-profile": config.sdwan_path_quality_profiles,
        "sdwan-traffic-distribution-profile": config.sdwan_traffic_distribution_profiles,
        "sdwan-saas-quality-profile": config.sdwan_saas_quality_profiles,
        "sdwan-error-correction-profile": config.sdwan_error_correction_profiles,
        "sdwan-rule": config.sdwan_rules,
        "local-user": config.local_users, "local-user-group": config.local_user_groups,
        "interface": (*config.interfaces, *config.interface_units),
        "interface-management-profile": config.management_profiles,
        "virtual-router": config.virtual_routers, "logical-router": config.logical_routers,
        "globalprotect-gateway": config.globalprotect_gateways,
        "tag": config.tags, "zone": config.zones,
        "application-group": config.application_groups,
        "application": config.custom_applications,
        "external-list": config.external_lists,
        "custom-url-category": config.custom_url_categories,
        "dynamic-user-group": config.dynamic_user_groups,
        "antivirus-profile": config.antivirus_profiles,
        "anti-spyware-profile": config.anti_spyware_profiles,
        "url-filtering-profile": config.url_filtering_profiles,
        "file-blocking-profile": config.file_blocking_profiles,
        "wildfire-analysis-profile": config.wildfire_profiles,
        "data-filtering-profile": config.data_filtering_profiles,
        "dos-protection-profile": config.dos_protection_profiles,
        "decryption-profile": config.decryption_profiles,
        "log-setting": config.log_forwarding_profiles,
        "authentication-profile": config.authentication_profiles,
        "authentication-sequence": config.authentication_sequences,
        "ldap-server-profile": config.ldap_server_profiles,
        "radius-server-profile": config.radius_server_profiles,
        "tacplus-server-profile": config.tacplus_server_profiles,
        "kerberos-server-profile": config.kerberos_server_profiles,
        "saml-idp-server-profile": config.saml_idp_server_profiles,
        "mfa-server-profile": config.mfa_server_profiles,
        "qos-profile": config.qos_profiles,
        "zone-protection-profile": config.zone_protection_profiles,
        "netflow-server-profile": config.netflow_server_profiles,
        "bfd-profile": config.bfd_profiles,
        "certificate": config.certificates,
        "ssl-tls-service-profile": config.ssl_tls_service_profiles,
    }
    for family, values in fields.items():
        for item in values:
            name = getattr(item, "name", None)
            if name:
                yield PANIndexedObject(family, name, getattr(item, "scope", None), getattr(item, "source_path", ""))

def build_reference_index(config: PANOSConfig) -> ReferenceIndex:
    source_families = {"profile-group": "security-profile-group", "vulnerability": "vulnerability-profile",
                       "ike-crypto-profiles": "ike-crypto-profile", "ipsec-crypto-profiles": "ipsec-crypto-profile"}
    source_objects = tuple(PANIndexedObject(source_families.get(record.kind, record.kind), record.name, record.scope, record.source_path)
                           for record in config.source_inventory if record.name)
    return ReferenceIndex(tuple(_objects(config)), build_scope_hierarchy(config.scopes), source_objects,
                          tuple(config.interface_imports))

def _resolve(
    index: ReferenceIndex, owner, field: str, name: str, families: tuple[str, ...], *,
    owner_family: str, source_only: bool = False, owner_identity: tuple | None = None,
) -> PANReferenceResolution:
    owner_path = getattr(owner, "source_path", None)
    resolution = partial(PANReferenceResolution, owner_identity=source_identity(owner) if owner_identity is None else owner_identity)
    if name in {"any", "application-default"}:
        return resolution("SOURCE_ONLY", owner.name, field, name, families[0], owner.scope, resolution_reason="PAN-OS special value", owner_family=owner_family, owner_source_path=owner_path)
    if source_only:
        return resolution("SOURCE_ONLY", owner.name, field, name, families[0], owner.scope, resolution_reason="typed source coverage is not authoritative", owner_family=owner_family, owner_source_path=owner_path)

    # Explicit visible source state takes precedence over predefined PAN-OS
    # tokens.  This keeps custom objects source-faithful and avoids treating a
    # same-named explicit object as an implicit vendor object.
    candidates = tuple(candidate for family in families for candidate in index.candidates(family, name, owner.scope))
    if len(candidates) == 1:
        target = candidates[0]
        return resolution("RESOLVED", owner.name, field, name, target.family, owner.scope, target.scope, target.source_path, "one visible candidate", owner_family, owner_path)
    if len(candidates) > 1:
        return resolution("AMBIGUOUS", owner.name, field, name, families[0], owner.scope, resolution_reason="multiple visible candidates; precedence is not explicitly extracted", owner_family=owner_family, owner_source_path=owner_path)

    source_candidates = tuple(candidate for family in families for candidate in index.source_candidates(family, name, owner.scope))
    if len(source_candidates) == 1:
        target = source_candidates[0]
        reason = (
            "source-only PAN-OS region object"
            if target.family == "region"
            else "EXTRACTION_INCOMPLETE: visible source object lacks typed extraction"
        )
        return resolution(
            "SOURCE_ONLY", owner.name, field, name, target.family, owner.scope,
            target.scope, target.source_path, reason, owner_family, owner_path,
        )
    if len(source_candidates) > 1:
        return resolution("AMBIGUOUS", owner.name, field, name, families[0], owner.scope, resolution_reason="multiple visible source-only candidates", owner_family=owner_family, owner_source_path=owner_path)

    if families[0] == "address" and _is_address_literal(name):
        return resolution("SOURCE_ONLY", owner.name, field, name, "address", owner.scope, resolution_reason="PAN-OS address literal", owner_family=owner_family, owner_source_path=owner_path)
    if families[0] == "address" and name in _PREDEFINED_IP_EDLS:
        return resolution("SOURCE_ONLY", owner.name, field, name, "address", owner.scope, resolution_reason="PAN-OS predefined IP external dynamic list; version, content and license availability are unverified", owner_family=owner_family, owner_source_path=owner_path)
    if families[0] == "vulnerability-profile" and name in {"default", "strict"}:
        return resolution("SOURCE_ONLY", owner.name, field, name, "vulnerability-profile", owner.scope, resolution_reason="PAN-OS predefined vulnerability profile; effective content is not extracted", owner_family=owner_family, owner_source_path=owner_path)
    if families[0].endswith("-profile") and name in _PREDEFINED_PROFILES:
        return resolution("SOURCE_ONLY", owner.name, field, name, families[0], owner.scope, resolution_reason="PAN-OS predefined profile; effective content is not extracted", owner_family=owner_family, owner_source_path=owner_path)
    if families[0] == "address" and name in _PREDEFINED_REGIONS:
        return resolution("SOURCE_ONLY", owner.name, field, name, "region", owner.scope, resolution_reason="PAN-OS predefined country region", owner_family=owner_family, owner_source_path=owner_path)
    if families[0] == "service" and name in _PREDEFINED_SERVICES:
        return resolution("SOURCE_ONLY", owner.name, field, name, "service", owner.scope, resolution_reason="PAN-OS predefined service", owner_family=owner_family, owner_source_path=owner_path)
    return resolution("UNRESOLVED", owner.name, field, name, families[0], owner.scope, resolution_reason="no visible typed or source-only PAN-OS object", owner_family=owner_family, owner_source_path=owner_path)

def _scope_device(scope: PANScope | None) -> str | None:
    if scope is None:
        return None
    provenance = scope.template_provenance or {}
    return (
        scope.device_serial or scope.device_name
        or provenance.get("managed_device_serial") or provenance.get("managed_device")
    )
