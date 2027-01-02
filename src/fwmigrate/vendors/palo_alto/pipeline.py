"""PAN-OS authoritative analysis pipeline orchestrating extraction, relationships, transform, validation, and accounting."""

from __future__ import annotations

from dataclasses import dataclass, replace
from time import perf_counter
from typing import Any

from fwmigrate.source_reporting.metrics import SourceReportMetrics

from .model.common.scope import pan_scope_identity
from .model.config import PANOSConfig
from .relationships import build_relationship_result
from .relationships.models import PANRelationshipResult
from .source_accounting import PANSourceAccounting, build_source_accounting
from .source_builder import build_panos_config
from .source_model import PANOSDerivedViews
from .transform import build_transformation_result
from .transform.models import PANTransformationResult
from .validation import validate_panos_config
from .validation.models import PANOSValidationResult
from .xml_loader import load_pan_source


@dataclass(frozen=True)
class PaloAltoSourceResult:
    """Immutable PAN-OS analysis state retained across preview, search, export, and conversion."""

    config: PANOSConfig
    derived: PANOSDerivedViews
    validation: PANOSValidationResult
    relationships: PANRelationshipResult | None = None
    transformations: PANTransformationResult | None = None

    def __post_init__(self) -> None:
        relationships = self.relationships or self.derived.relationships
        if relationships is None:
            relationships = build_relationship_result(self.config)
            object.__setattr__(self, "relationships", relationships)
        transformations = self.transformations or self.derived.transformations
        if transformations is None:
            transformations = build_transformation_result(self.config)
            object.__setattr__(self, "transformations", transformations)
        if self.derived.relationships is None or self.derived.transformations is None:
            object.__setattr__(
                self,
                "derived",
                replace(
                    self.derived,
                    relationships=relationships,
                    transformations=transformations,
                ),
            )
        if self.config.source_accounting is None:
            self.config.source_accounting = build_source_accounting(self.config)

    @property
    def accounting(self) -> PANSourceAccounting:
        if self.config.source_accounting is None:
            raise ValueError("PAN-OS source accounting was not built")
        return self.config.source_accounting


def build_derived_views(
    config: PANOSConfig,
    *,
    relationships: PANRelationshipResult | None = None,
    transformations: PANTransformationResult | None = None,
) -> PANOSDerivedViews:
    """Build read-only relationships, transformations, and derived views over immutable PANOSConfig."""
    static_routes = tuple(
        route
        for router in config.routing.virtual_routers
        for route in router.static_routes or ()
    ) + tuple(
        route
        for router in config.routing.logical_routers
        for vrf in router.vrfs or ()
        for route in vrf.static_routes or ()
    )
    counts = {
        "tag": len(config.objects.tags),
        "address": len(config.objects.addresses),
        "address-group": len(config.objects.address_groups),
        "service": len(config.objects.services),
        "service-group": len(config.objects.service_groups),
        "schedule": len(config.objects.schedules),
        "security_rule": len(config.firewall.security_rules),
        "default_security_rule": len(config.firewall.default_security_rules),
        "interface": len(config.network.interfaces),
        "interface-unit": len(config.network.interface_units),
        "interface-import": len(config.network.interface_imports),
        "nat": len(config.nat.rules),
        "zone": len(config.network.zones),
        "route": len(static_routes),
        "virtual-router": len(config.routing.virtual_routers),
        "logical-router": len(config.routing.logical_routers),
        "vulnerability-profile": len(config.security.vulnerability_profiles),
        "security-profile-group": len(config.security.security_profile_groups),
        "dhcp-server": len(config.network.dhcp_servers),
        "sdwan-interface-profile": len(config.network.sdwan_interface_profiles),
        "sdwan-path-quality-profile": len(config.network.sdwan_path_quality_profiles),
        "sdwan-traffic-distribution-profile": len(config.network.sdwan_traffic_distribution_profiles),
        "sdwan-saas-quality-profile": len(config.network.sdwan_saas_quality_profiles),
        "sdwan-error-correction-profile": len(config.network.sdwan_error_correction_profiles),
        "sdwan-rule": len(config.network.sdwan_rules),
        "administrator": len(config.system.administrators),
        "admin-role": len(config.system.admin_roles),
        "ike-gateway": len(config.vpn.ike_gateways),
        "ike-crypto-profile": len(config.vpn.ike_crypto_profiles),
        "ipsec-crypto-profile": len(config.vpn.ipsec_crypto_profiles),
        "ipsec-tunnel": len(config.vpn.ipsec_tunnels),
        "globalprotect-portal": len(config.vpn.globalprotect_portals),
        "globalprotect-gateway": len(config.vpn.globalprotect_gateways),
        "local-user": len(config.identity.local_users),
        "local-user-group": len(config.identity.local_user_groups),
        "group-mapping": len(config.identity.group_mappings),
        "qos-rule": len(config.firewall.qos_rules),
        "pbf-rule": len(config.routing.pbf_rules),
        "decryption-rule": len(config.firewall.decryption_rules),
        "tunnel-inspect-rule": len(config.firewall.tunnel_inspect_rules),
        "app-override-rule": len(config.firewall.app_override_rules),
        "authentication-rule": len(config.firewall.authentication_rules),
        "dos-rule": len(config.firewall.dos_rules),
        "application-group": len(config.objects.application_groups),
        "region": len(config.objects.regions),
        "dynamic-user-group": len(config.identity.dynamic_user_groups),
        "external-list": len(config.objects.external_lists),
        "antivirus-profile": len(config.security.antivirus_profiles),
        "anti-spyware-profile": len(config.security.anti_spyware_profiles),
        "url-filtering-profile": len(config.security.url_filtering_profiles),
        "file-blocking-profile": len(config.security.file_blocking_profiles),
        "wildfire-profile": len(config.security.wildfire_profiles),
        "data-filtering-profile": len(config.security.data_filtering_profiles),
        "dos-protection-profile": len(config.security.dos_protection_profiles),
        "decryption-profile": len(config.security.decryption_profiles),
        "log-forwarding-profile": len(config.logging.log_forwarding_profiles),
        "authentication-profile": len(config.identity.authentication_profiles),
        "certificate": len(config.certificates.certificates),
        "ssl-tls-service-profile": len(config.certificates.ssl_tls_service_profiles),
    }
    relationships = relationships or build_relationship_result(config)
    transformations = transformations or build_transformation_result(config)
    return PANOSDerivedViews(
        counts=counts,
        scope_identities=tuple(pan_scope_identity(scope) for scope in config.scopes),
        unresolved_references=tuple(
            f"{item.owner_name}.{item.owner_field}: {item.reference_name}"
            for item in relationships.reference_resolutions
            if item.status == "UNRESOLVED"
        ),
        scope_hierarchy=relationships.scope_hierarchy,
        reference_index=relationships.reference_index,
        reference_resolutions=relationships.reference_resolutions,
        shadowing=relationships.shadowing,
        interface_topology=relationships.interface_topology,
        topology_relationships=relationships.topology_relationships,
        static_routes=static_routes,
        policy_order=relationships.policy_order,
        nat=transformations.nat,
        nat_order=relationships.nat_order,
        relationship_issues=relationships.relationship_issues,
        effective_values=transformations.effective_values,
        dependency_graph=relationships.dependency_graph,
        relationships=relationships,
        transformations=transformations,
    )


def run_panos_pipeline(source: str, *, metrics: Any = None) -> PaloAltoSourceResult:
    """Execute the complete PAN-OS analysis pipeline from source XML text to immutable result."""
    if metrics is not None and not isinstance(metrics, SourceReportMetrics):
        raise TypeError("metrics must be SourceReportMetrics")
    started_total = perf_counter() if metrics is not None else None

    def timed(stage: str, operation):
        if metrics is None:
            return operation()
        started = perf_counter()
        try:
            return operation()
        finally:
            metrics.add(stage, (perf_counter() - started) * 1000)

    if metrics is not None:
        metrics.set_metadata("input_bytes", len(source.encode("utf-8")))
    config = build_panos_config(source, metrics=metrics)
    relationships = timed("source.relationships", lambda: build_relationship_result(config))
    transformations = timed("source.transform", lambda: build_transformation_result(config))
    derived = timed(
        "source.derive",
        lambda: build_derived_views(config, relationships=relationships, transformations=transformations),
    )
    validation = timed(
        "source.validate",
        lambda: validate_panos_config(config, relationships, transformations),
    )
    result = PaloAltoSourceResult(
        config=config,
        derived=derived,
        validation=validation,
        relationships=relationships,
        transformations=transformations,
    )
    if metrics is not None:
        from .model.config import COLLECTION_FIELD_OWNERS, get_panos_collection

        metrics.set_metadata("typed_object_count", sum(
            len(get_panos_collection(config, name))
            for name in set(COLLECTION_FIELD_OWNERS.keys()) - {"nat_rules", "panorama_scopes"}
        ))
        metrics.set_metadata("source_object_count", len(config.source_inventory))
        metrics.set_metadata("validation_issue_count", len(validation.issues))
        metrics.total_duration_ms = (perf_counter() - started_total) * 1000
    return result


__all__ = [
    "PaloAltoSourceResult",
    "build_derived_views",
    "build_panos_config",
    "load_pan_source",
    "run_panos_pipeline",
    "validate_panos_config",
]
