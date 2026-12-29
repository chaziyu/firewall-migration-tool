"""Explicit extraction ownership for the system domain."""

from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.binding import (
    ExtractionBinding,
    TypedSourceSpec,
)
from fwmigrate.vendors.fortigate.extraction.system.admin import (
    extract_admin_configuration,
)
from fwmigrate.vendors.fortigate.extraction.system.diagnostics import (
    extract_affinity_interrupts,
    extract_on_demand_sniffers,
    extract_serial_ports,
)
from fwmigrate.vendors.fortigate.extraction.system.dns import (
    extract_dns_databases,
    extract_dns_settings,
)
from fwmigrate.vendors.fortigate.extraction.system.email import extract_email_settings
from fwmigrate.vendors.fortigate.extraction.system.fortiguard import (
    extract_fortiguard_settings,
)
from fwmigrate.vendors.fortigate.extraction.system.ha import extract_ha_settings
from fwmigrate.vendors.fortigate.extraction.system.ntp import extract_ntp_settings
from fwmigrate.vendors.fortigate.extraction.system.settings import (
    extract_global_settings,
    extract_session_ttl_ports,
    extract_system_settings,
)
from fwmigrate.vendors.fortigate.extraction.system.snmp import (
    extract_snmp_communities,
    extract_snmp_sysinfo_settings,
    extract_snmp_users,
)
from fwmigrate.vendors.fortigate.extraction.system.storage import (
    extract_system_storage_entries,
)

BINDINGS = (
    ExtractionBinding(
        binding_id="system.session_ttl_ports",
        order=25,
        domain="system",
        handler=extract_session_ttl_ports,
        projections=(
            TypedSourceSpec(
                "system session-ttl port", ("system", "session_ttl_ports"), object_field="id", inventory_order=3
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.on_demand_sniffers",
        order=34,
        domain="system",
        handler=extract_on_demand_sniffers,
        projections=(
            TypedSourceSpec("firewall on-demand-sniffer", ("system", "on_demand_sniffers"), inventory_order=62),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.affinity_interrupts",
        order=35,
        domain="system",
        handler=extract_affinity_interrupts,
        projections=(
            TypedSourceSpec(
                "system affinity-interrupt", ("system", "affinity_interrupts"), object_field="id", inventory_order=63
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.serial_ports",
        order=36,
        domain="system",
        handler=extract_serial_ports,
        projections=(TypedSourceSpec("system serial-port", ("system", "serial_ports"), inventory_order=64),),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.global_settings",
        order=39,
        domain="system",
        handler=extract_global_settings,
        projections=(
            TypedSourceSpec("system global", ("system", "global_settings"), object_field=None, inventory_order=180),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.dns_settings",
        order=40,
        domain="system",
        handler=extract_dns_settings,
        projections=(
            TypedSourceSpec("system dns", ("system", "dns_settings"), object_field=None, inventory_order=181),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.dns_databases",
        order=41,
        domain="system",
        handler=extract_dns_databases,
        projections=(
            TypedSourceSpec("system dns-database", ("system", "dns_databases"), inventory_order=102),
            TypedSourceSpec(
                "system dns-database dns-entry",
                ("system", "dns_databases"),
                nested_fields=("dns_entries",),
                parent_fields=("name",),
                object_field="id",
                inventory_order=103,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.ntp_settings",
        order=42,
        domain="system",
        handler=extract_ntp_settings,
        projections=(
            TypedSourceSpec("system ntp", ("system", "ntp_settings"), object_field=None, inventory_order=184),
            TypedSourceSpec(
                "system ntp ntpserver",
                ("system", "ntp_settings"),
                nested_fields=("ntpservers",),
                object_field="id",
                inventory_order=185,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.email_settings",
        order=43,
        domain="system",
        handler=extract_email_settings,
        projections=(
            TypedSourceSpec(
                "alertemail setting", ("system", "email_alert_settings"), object_field=None, inventory_order=182
            ),
            TypedSourceSpec("system email-server", ("system", "email_servers"), object_field=None, inventory_order=183),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.system_settings",
        order=45,
        domain="system",
        handler=extract_system_settings,
        projections=(
            TypedSourceSpec("system settings", ("system", "system_settings"), object_field=None, inventory_order=9),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.ha_settings",
        order=54,
        domain="system",
        handler=extract_ha_settings,
        projections=(
            TypedSourceSpec("system ha", ("system", "ha_settings"), object_field=None, inventory_order=179),
            TypedSourceSpec(
                "system ha ha-mgmt-interfaces",
                ("system", "ha_settings"),
                nested_fields=("ha_mgmt_interfaces",),
                object_field="id",
                inventory_order=188,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.snmp_sysinfo_settings",
        order=55,
        domain="system",
        handler=extract_snmp_sysinfo_settings,
        projections=(
            TypedSourceSpec("system snmp sysinfo", ("system", "snmp_sysinfo"), object_field=None, inventory_order=189),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.snmp_communities",
        order=56,
        domain="system",
        handler=extract_snmp_communities,
        projections=(
            TypedSourceSpec(
                "system snmp community", ("system", "snmp_communities"), object_field="id", inventory_order=190
            ),
            TypedSourceSpec(
                "system snmp community hosts",
                ("system", "snmp_communities"),
                nested_fields=("hosts",),
                parent_fields=("id",),
                object_field="id",
                inventory_order=191,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.snmp_users",
        order=57,
        domain="system",
        handler=extract_snmp_users,
        projections=(TypedSourceSpec("system snmp user", ("system", "snmp_users"), inventory_order=192),),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.fortiguard_settings",
        order=58,
        domain="system",
        handler=extract_fortiguard_settings,
        projections=(
            TypedSourceSpec("system fortiguard", ("system", "fortiguard"), object_field=None, inventory_order=193),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.system_storage_entries",
        order=123,
        domain="system",
        handler=extract_system_storage_entries,
        projections=(TypedSourceSpec("system storage", ("system", "system_storage_entries"), inventory_order=377),),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="system.admin_configuration",
        order=133,
        domain="system",
        handler=extract_admin_configuration,
        projections=(
            TypedSourceSpec("system admin", ("system", "administrators"), inventory_order=167),
            TypedSourceSpec("system accprofile", ("system", "admin_profiles"), inventory_order=168),
            TypedSourceSpec(
                "system accprofile fwgrp-permission",
                ("system", "admin_profiles"),
                nested_fields=("firewall_permission",),
                parent_fields=("name",),
                object_field=None,
                inventory_order=169,
            ),
            TypedSourceSpec(
                "system accprofile loggrp-permission",
                ("system", "admin_profiles"),
                nested_fields=("log_permission",),
                parent_fields=("name",),
                object_field=None,
                inventory_order=170,
            ),
            TypedSourceSpec(
                "system accprofile netgrp-permission",
                ("system", "admin_profiles"),
                nested_fields=("network_permission",),
                parent_fields=("name",),
                object_field=None,
                inventory_order=171,
            ),
            TypedSourceSpec(
                "system accprofile sysgrp-permission",
                ("system", "admin_profiles"),
                nested_fields=("system_permission",),
                parent_fields=("name",),
                object_field=None,
                inventory_order=172,
            ),
            TypedSourceSpec(
                "system accprofile utmgrp-permission",
                ("system", "admin_profiles"),
                nested_fields=("utm_permission",),
                parent_fields=("name",),
                object_field=None,
                inventory_order=173,
            ),
        ),
    ),
)
