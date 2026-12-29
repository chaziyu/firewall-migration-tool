from __future__ import annotations

from time import perf_counter

from ..model._collections import iter_source_collections
from ..model.config import FortiGateConfig
from ..nodes import FortiGateConfigTree
from fwmigrate.source_reporting.metrics import SourceReportMetrics

from .address import extract_addresses
from .admin import extract_admin
from .dhcp import extract_dhcp
from .external_resource import extract_external_resources
from .dlp import extract_dlp
from .automation import extract_automation
from .interfaces import extract_interfaces, extract_software_switches
from .ip_pools import extract_ip_pools
from .central_snat import extract_central_snat
from .ips import extract_ips
from .policies import extract_policies
from .dos_policy import extract_dos_policies
from .internet_service import extract_internet_service_names
from .multicast import extract_multicast
from .protocol_options import extract_protocol_options
from .security_policy import extract_security_policies
from .session_helper import extract_session_helpers
from .selected_sections import extract_selected_sections
from .shapers import (
    extract_per_ip_shapers,
    extract_shaping_policies,
    extract_shaping_profiles,
    extract_traffic_classes,
)
from .profiles_group import extract_profile_groups
from .result import ExtractionResult
from .schedules import extract_schedules
from .source_inventory import capture_source_objects
from .source_metadata import capture_source_metadata
from .section_index import SectionIndex
from .routing import extract_routes
from .sdwan import extract_sdwan
from .services import extract_services
from .ssl_vpn import extract_ssl_vpn
from .user import extract_users
from .vips import extract_vips
from .vpn import extract_vpn
from .zones import extract_zones
from .common import CommandEvaluationCache, use_evaluation_cache


def extract_fortigate_config(
    tree: FortiGateConfigTree,
    *,
    metrics: SourceReportMetrics | None = None,
) -> ExtractionResult:
    """
    Extract explicit FortiGate source configuration into
    FortiGate source models.

    No canonical normalization, relationship resolution,
    FortiOS defaults, or target-vendor conversion occurs here.
    """

    source = FortiGateConfig()
    try:
        if metrics is None:
            index = SectionIndex.build(tree)
        else:
            started = perf_counter()
            index = SectionIndex.build(tree)
            metrics.add("fortigate_section_index", (perf_counter() - started) * 1000)
        if metrics is not None:
            metrics.set_metadata("section_index_entries", len(index.entries))

        with use_evaluation_cache(CommandEvaluationCache()):
            started = perf_counter() if metrics is not None else None
            # Network/source topology.
            extract_interfaces(index, source.network)
            extract_software_switches(index, source.switching)
            extract_zones(index, source.network)

            # Reusable firewall objects.
            extract_addresses(index, source.objects)
            extract_services(index, source.objects)
            extract_schedules(index, source.objects)

            # NAT source objects.
            extract_ip_pools(index, source.nat)
            extract_central_snat(index, source.nat)
            extract_vips(index, source.nat)

            # Policies.
            extract_policies(index, source.firewall)
            extract_internet_service_names(index, source.objects)
            extract_dos_policies(index, source)
            extract_security_policies(index, source.firewall)
            extract_multicast(index, source)
            extract_protocol_options(index, source.security)
            extract_per_ip_shapers(index, source.network)
            extract_shaping_policies(index, source.network)
            extract_shaping_profiles(index, source.network)
            extract_traffic_classes(index, source.network)
            extract_session_helpers(index, source.firewall)
            extract_dhcp(index, source.network)
            extract_selected_sections(index, source)
            extract_dlp(index, source.security)
            extract_automation(index, source.automation)

            # Routing / VPN / SD-WAN.
            extract_routes(index, source.routing)
            extract_vpn(index, source.vpn)
            extract_sdwan(index, source.network)

            # SSL VPN.
            extract_ssl_vpn(index, source.vpn)

            # Identity / administration.
            extract_users(index, source.identity)
            extract_admin(index, source.system)

            # Security profiles.
            extract_ips(index, source.security)
            extract_profile_groups(index, source.security)

            extract_external_resources(index, source.objects)
            if metrics is not None:
                metrics.add("fortigate_typed_extraction", (perf_counter() - started) * 1000)

            started = perf_counter() if metrics is not None else None
            source_objects = capture_source_objects(index)
            if metrics is not None:
                metrics.add("fortigate_source_evidence", (perf_counter() - started) * 1000)
        if metrics is not None:
            metrics.set_metadata("source_object_count", len(source_objects))
            metrics.set_metadata(
                "typed_object_count",
                sum(
                    len(items) for _, _, items in iter_source_collections(source)
                    if isinstance(items, (list, tuple))
                ),
            )

        return ExtractionResult(
            config=source,
            source_objects=source_objects,
            source_metadata=capture_source_metadata(tree, index=index),
        )
    finally:
        release = getattr(tree, "release", None)
        if callable(release):
            release()
