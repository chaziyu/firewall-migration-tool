"""Unified PAN-OS typed object and source-inventory index."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field as dataclass_field

from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from ..scopes import (
    PANDeviceGroupHierarchy,
    build_scope_hierarchy,
    scope_device_identity,
    visible_scopes,
)
from .models import PANIndexedObject, SOURCE_FAMILY_ALIASES


def _group_by_key(
    objects: tuple[PANIndexedObject, ...],
) -> dict[tuple[str, str], tuple[PANIndexedObject, ...]]:
    grouped: dict[tuple[str, str], list[PANIndexedObject]] = {}
    for item in objects:
        grouped.setdefault((item.family, item.name), []).append(item)
    return {key: tuple(items) for key, items in grouped.items()}


@dataclass(frozen=True, slots=True)
class ReferenceIndex:
    """Read-only, scope-aware index over typed PAN-OS objects and source inventory."""

    objects: tuple[PANIndexedObject, ...]
    hierarchy: PANDeviceGroupHierarchy
    source_objects: tuple[PANIndexedObject, ...] = ()
    interface_imports: tuple[object, ...] = ()
    _objects_by_key: dict[tuple[str, str], tuple[PANIndexedObject, ...]] = dataclass_field(
        init=False, repr=False, compare=False
    )
    _source_objects_by_key: dict[tuple[str, str], tuple[PANIndexedObject, ...]] = dataclass_field(
        init=False, repr=False, compare=False
    )
    _visible_scope_cache: dict[str | None, frozenset[str]] = dataclass_field(
        init=False, repr=False, compare=False
    )
    _present_families: frozenset[str] = dataclass_field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_objects_by_key", _group_by_key(self.objects))
        object.__setattr__(self, "_source_objects_by_key", _group_by_key(self.source_objects))
        object.__setattr__(self, "_visible_scope_cache", {})
        object.__setattr__(self, "_present_families", frozenset(obj.family for obj in self.objects))

    @property
    def present_families(self) -> frozenset[str]:
        return self._present_families

    def _allowed_scopes(self, scope: PANSourceScope | None) -> frozenset[str]:
        cache_key = pan_scope_identity(scope) if scope is not None else None
        cached = self._visible_scope_cache.get(cache_key)
        if cached is not None:
            return cached
        allowed = frozenset(visible_scopes(scope, self.hierarchy))
        self._visible_scope_cache[cache_key] = allowed
        return allowed

    def candidates(
        self, family: str, name: str, scope: PANSourceScope | None
    ) -> tuple[PANIndexedObject, ...]:
        bucket = self._objects_by_key.get((family, name))
        return self._filter_visible(bucket, scope) if bucket else ()

    def source_candidates(
        self, family: str, name: str, scope: PANSourceScope | None
    ) -> tuple[PANIndexedObject, ...]:
        bucket = self._source_objects_by_key.get((family, name))
        return self._filter_visible(bucket, scope) if bucket else ()

    def visible_candidates(
        self, families: tuple[str, ...], name: str, scope: PANSourceScope | None
    ) -> tuple[PANIndexedObject, ...]:
        """Merge typed and evidence-only candidates before choosing a result."""
        typed = tuple(
            item for family in families for item in self.candidates(family, name, scope)
        )
        typed_record_ids = {item.source_record_id for item in typed if item.source_record_id is not None}
        source_only = tuple(
            item
            for family in families
            for item in self.source_candidates(family, name, scope)
            if item.source_record_id not in typed_record_ids
        )
        return (*typed, *source_only)

    def device_candidates(
        self, family: str, name: str, device: str | None
    ) -> tuple[PANIndexedObject, ...]:
        """Return candidates of the given family/name explicitly owned by a device."""
        if not device:
            return ()
        bucket = self._objects_by_key.get((family, name))
        if not bucket:
            return ()
        return tuple(
            item
            for item in bucket
            if item.scope is not None and scope_device_identity(item.scope) == device
        )

    def interface_candidates(
        self, name: str, scope: PANSourceScope | None
    ) -> tuple[PANIndexedObject, ...]:
        """Resolve interface references by scope or explicit VSYS import."""
        direct = self.candidates("interface", name, scope)
        if direct or scope is None or scope.kind != "vsys":
            return direct
        device = scope_device_identity(scope)
        if device is None or not any(
            imported.scope is not None
            and pan_scope_identity(imported.scope) == pan_scope_identity(scope)
            and name in (imported.interfaces or ())
            for imported in self.interface_imports
        ):
            return ()
        bucket = self._objects_by_key.get(("interface", name))
        if not bucket:
            return ()
        return tuple(
            item
            for item in bucket
            if item.scope is not None
            and item.scope.kind in {"device", "template", "template-stack"}
            and scope_device_identity(item.scope) == device
        )

    def _filter_visible(
        self,
        bucket: tuple[PANIndexedObject, ...],
        scope: PANSourceScope | None,
    ) -> tuple[PANIndexedObject, ...]:
        allowed = self._allowed_scopes(scope)
        has_shared = "shared:shared" in allowed
        return tuple(
            item
            for item in bucket
            if item.scope is not None
            and (has_shared if item.scope.kind == "shared" else pan_scope_identity(item.scope) in allowed)
        )


def _iter_indexed_objects(config: PANOSConfig) -> Iterable[PANIndexedObject]:
    fields = {
        "address": config.objects.addresses,
        "address-group": config.objects.address_groups,
        "service": config.objects.services,
        "service-group": config.objects.service_groups,
        "schedule": config.objects.schedules,
        "security-profile-group": config.security.security_profile_groups,
        "vulnerability-profile": config.security.vulnerability_profiles,
        "administrator": config.system.administrators,
        "admin-role": config.system.admin_roles,
        "ike-gateway": config.vpn.ike_gateways,
        "ike-crypto-profile": config.vpn.ike_crypto_profiles,
        "ipsec-crypto-profile": config.vpn.ipsec_crypto_profiles,
        "ipsec-tunnel": config.vpn.ipsec_tunnels,
        "sdwan-interface-profile": config.network.sdwan_interface_profiles,
        "sdwan-path-quality-profile": config.network.sdwan_path_quality_profiles,
        "sdwan-traffic-distribution-profile": config.network.sdwan_traffic_distribution_profiles,
        "sdwan-saas-quality-profile": config.network.sdwan_saas_quality_profiles,
        "sdwan-error-correction-profile": config.network.sdwan_error_correction_profiles,
        "sdwan-rule": config.network.sdwan_rules,
        "local-user": config.identity.local_users,
        "local-user-group": config.identity.local_user_groups,
        "interface": (*config.network.interfaces, *config.network.interface_units),
        "interface-management-profile": config.network.management_profiles,
        "virtual-router": config.routing.virtual_routers,
        "logical-router": config.routing.logical_routers,
        "globalprotect-gateway": config.vpn.globalprotect_gateways,
        "tag": config.objects.tags,
        "zone": config.network.zones,
        "application-group": config.objects.application_groups,
        "application": config.objects.custom_applications,
        "external-list": config.objects.external_lists,
        "custom-url-category": config.objects.custom_url_categories,
        "dynamic-user-group": config.identity.dynamic_user_groups,
        "antivirus-profile": config.security.antivirus_profiles,
        "anti-spyware-profile": config.security.anti_spyware_profiles,
        "url-filtering-profile": config.security.url_filtering_profiles,
        "file-blocking-profile": config.security.file_blocking_profiles,
        "wildfire-analysis-profile": config.security.wildfire_profiles,
        "data-filtering-profile": config.security.data_filtering_profiles,
        "dos-protection-profile": config.security.dos_protection_profiles,
        "decryption-profile": config.security.decryption_profiles,
        "log-setting": config.logging.log_forwarding_profiles,
        "authentication-profile": config.identity.authentication_profiles,
        "authentication-sequence": config.identity.authentication_sequences,
        "ldap-server-profile": config.identity.ldap_server_profiles,
        "radius-server-profile": config.identity.radius_server_profiles,
        "tacplus-server-profile": config.identity.tacplus_server_profiles,
        "kerberos-server-profile": config.identity.kerberos_server_profiles,
        "saml-idp-server-profile": config.identity.saml_idp_server_profiles,
        "mfa-server-profile": config.identity.mfa_server_profiles,
        "qos-profile": config.network.qos_profiles,
        "zone-protection-profile": config.network.zone_protection_profiles,
        "netflow-server-profile": config.logging.netflow_server_profiles,
        "bfd-profile": config.network.bfd_profiles,
        "certificate": config.certificates.certificates,
        "ssl-tls-service-profile": config.certificates.ssl_tls_service_profiles,
    }
    for family, values in fields.items():
        for item in values:
            name = getattr(item, "name", None)
            if name:
                yield PANIndexedObject(
                    family,
                    name,
                    getattr(item, "scope", None),
                    getattr(item, "source_path", ""),
                    getattr(item, "source_record_id", None),
                    True,
                    item,
                )


def build_reference_index(
    config: PANOSConfig,
    hierarchy: PANDeviceGroupHierarchy | None = None,
) -> ReferenceIndex:
    """Build the single authoritative ReferenceIndex for a PANOSConfig."""
    resolved_hierarchy = hierarchy if hierarchy is not None else build_scope_hierarchy(config.scopes, config.panorama.scopes)
    source_objects = tuple(
        PANIndexedObject(
            SOURCE_FAMILY_ALIASES.get(record.kind, record.kind),
            record.name,
            record.scope,
            record.source_path,
            record.record_id,
            False,
        )
        for record in config.source_inventory
        if record.name
    )
    return ReferenceIndex(
        tuple(_iter_indexed_objects(config)),
        resolved_hierarchy,
        source_objects,
        tuple(config.network.interface_imports),
    )


__all__ = ["ReferenceIndex", "build_reference_index"]
