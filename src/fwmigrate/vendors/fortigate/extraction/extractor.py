from __future__ import annotations

from time import perf_counter

from fwmigrate.source_reporting.metrics import SourceReportMetrics
from fwmigrate.vendors.fortigate.extraction.automation.stitch import (
    extract_automation_configuration,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    CommandEvaluationCache,
    use_evaluation_cache,
)
from fwmigrate.vendors.fortigate.extraction.firewall.dos_policy import (
    extract_dos_policies,
)
from fwmigrate.vendors.fortigate.extraction.firewall.multicast import (
    extract_multicast_policies,
)
from fwmigrate.vendors.fortigate.extraction.firewall.policy import (
    extract_firewall_policies,
)
from fwmigrate.vendors.fortigate.extraction.firewall.security_policy import (
    extract_security_policies,
)
from fwmigrate.vendors.fortigate.extraction.firewall.session_helper import (
    extract_session_helpers,
)
from fwmigrate.vendors.fortigate.extraction.identity.user import (
    extract_user_configuration,
)
from fwmigrate.vendors.fortigate.extraction.nat.central_snat import extract_central_snat
from fwmigrate.vendors.fortigate.extraction.nat.ip_pool import extract_ip_pools
from fwmigrate.vendors.fortigate.extraction.nat.vip import extract_vips
from fwmigrate.vendors.fortigate.extraction.network.dhcp import extract_dhcp_servers
from fwmigrate.vendors.fortigate.extraction.network.interface import extract_interfaces
from fwmigrate.vendors.fortigate.extraction.network.sdwan import extract_sdwan_settings
from fwmigrate.vendors.fortigate.extraction.network.traffic_shaping import (
    extract_per_ip_shapers,
    extract_shaping_policies,
    extract_shaping_profiles,
    extract_traffic_classes,
)
from fwmigrate.vendors.fortigate.extraction.network.zone import extract_zones
from fwmigrate.vendors.fortigate.extraction.objects.address import extract_addresses
from fwmigrate.vendors.fortigate.extraction.objects.external_resource import (
    extract_external_resources,
)
from fwmigrate.vendors.fortigate.extraction.objects.internet_service import (
    extract_internet_service_names,
)
from fwmigrate.vendors.fortigate.extraction.objects.multicast import (
    extract_multicast_addresses,
)
from fwmigrate.vendors.fortigate.extraction.objects.schedule import extract_schedules
from fwmigrate.vendors.fortigate.extraction.objects.service import extract_services
from fwmigrate.vendors.fortigate.extraction.routing.filters import (
    extract_router_access_lists,
)
from fwmigrate.vendors.fortigate.extraction.routing.static_route import (
    extract_static_routes,
)
from fwmigrate.vendors.fortigate.extraction.security.dlp import (
    extract_dlp_configuration,
)
from fwmigrate.vendors.fortigate.extraction.security.ips import (
    extract_ips_dos_profiles,
    extract_ips_sensors,
)
from fwmigrate.vendors.fortigate.extraction.security.profile_group import (
    extract_profile_groups,
)
from fwmigrate.vendors.fortigate.extraction.security.protocol_options import (
    extract_protocol_options,
)
from fwmigrate.vendors.fortigate.extraction.switching.switch import (
    extract_software_switches,
)
from fwmigrate.vendors.fortigate.extraction.system.admin import (
    extract_admin_configuration,
)
from fwmigrate.vendors.fortigate.extraction.vpn.ipsec import extract_ipsec
from fwmigrate.vendors.fortigate.extraction.vpn.ssl_vpn import (
    extract_ssl_vpn_configuration,
)

from ..model._collections import iter_source_collections
from ..model.config import FortiGateConfig
from ..nodes import FortiGateConfigTree
from .result import ExtractionResult
from .section_index import SectionIndex
from .selected_sections.registry import extract_selected_sections
from .source_inventory import capture_source_objects
from .source_metadata import capture_source_metadata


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
            extract_firewall_policies(index, source.firewall)
            extract_internet_service_names(index, source.objects)
            extract_dos_policies(index, source.firewall)
            extract_ips_dos_profiles(index, source.security)
            extract_security_policies(index, source.firewall)
            extract_multicast_addresses(index, source.objects)
            extract_multicast_policies(index, source.firewall)
            extract_protocol_options(index, source.security)
            extract_per_ip_shapers(index, source.network)
            extract_shaping_policies(index, source.network)
            extract_shaping_profiles(index, source.network)
            extract_traffic_classes(index, source.network)
            extract_session_helpers(index, source.firewall)
            extract_dhcp_servers(index, source.network)
            extract_selected_sections(index, source)
            extract_dlp_configuration(index, source.security)
            extract_automation_configuration(index, source.automation)

            # Routing / VPN / SD-WAN.
            extract_static_routes(index, source.routing)
            extract_router_access_lists(index, source.routing)
            extract_ipsec(index, source.vpn)
            extract_sdwan_settings(index, source.network)

            # SSL VPN.
            extract_ssl_vpn_configuration(index, source.vpn)

            # Identity / administration.
            extract_user_configuration(index, source.identity)
            extract_admin_configuration(index, source.system)

            # Security profiles.
            extract_ips_sensors(index, source.security)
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
