"""Explicit extraction ownership for the logging domain."""

from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.binding import (
    ExtractionBinding,
    TypedSourceSpec,
)
from fwmigrate.vendors.fortigate.extraction.logging.fortiguard import (
    extract_log_fortiguard_settings,
)
from fwmigrate.vendors.fortigate.extraction.logging.netflow import (
    extract_netflow_settings,
)
from fwmigrate.vendors.fortigate.extraction.logging.settings import (
    extract_fortianalyzer_settings,
    extract_log_disk_settings,
    extract_log_memory_settings,
    extract_log_settings,
    extract_syslog_settings,
)
from fwmigrate.vendors.fortigate.extraction.logging.threat_weight import (
    extract_log_threat_weight,
)

BINDINGS = (
    ExtractionBinding(
        binding_id="logging.netflow_settings",
        order=44,
        domain="logging",
        handler=extract_netflow_settings,
        projections=(
            TypedSourceSpec("system netflow", ("logging", "netflow_settings"), object_field=None, inventory_order=186),
            TypedSourceSpec(
                "system netflow collectors",
                ("logging", "netflow_settings"),
                nested_fields=("collectors",),
                object_field="id",
                inventory_order=187,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="logging.syslog_settings",
        order=107,
        domain="logging",
        handler=extract_syslog_settings,
        projections=(
            TypedSourceSpec(
                "log syslogd setting",
                ("logging", "syslog_settings"),
                object_field=None,
                filter_field="syslog_name",
                filter_value="syslogd",
                inventory_order=347,
            ),
            TypedSourceSpec(
                "log syslogd2 setting",
                ("logging", "syslog_settings"),
                object_field=None,
                filter_field="syslog_name",
                filter_value="syslogd2",
                inventory_order=348,
            ),
            TypedSourceSpec(
                "log syslogd3 setting",
                ("logging", "syslog_settings"),
                object_field=None,
                filter_field="syslog_name",
                filter_value="syslogd3",
                inventory_order=349,
            ),
            TypedSourceSpec(
                "log syslogd4 setting",
                ("logging", "syslog_settings"),
                object_field=None,
                filter_field="syslog_name",
                filter_value="syslogd4",
                inventory_order=350,
            ),
        ),
        invocations=(
            ("log syslogd setting", "syslogd"),
            ("log syslogd2 setting", "syslogd2"),
            ("log syslogd3 setting", "syslogd3"),
            ("log syslogd4 setting", "syslogd4"),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="logging.log_memory_settings",
        order=108,
        domain="logging",
        handler=extract_log_memory_settings,
        projections=(
            TypedSourceSpec(
                "log memory setting", ("logging", "log_memory_settings"), object_field=None, inventory_order=351
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="logging.log_disk_settings",
        order=109,
        domain="logging",
        handler=extract_log_disk_settings,
        projections=(
            TypedSourceSpec(
                "log disk setting", ("logging", "log_disk_settings"), object_field=None, inventory_order=352
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="logging.log_settings",
        order=110,
        domain="logging",
        handler=extract_log_settings,
        projections=(
            TypedSourceSpec("log setting", ("logging", "log_settings"), object_field=None, inventory_order=353),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="logging.log_threat_weight",
        order=111,
        domain="logging",
        handler=extract_log_threat_weight,
        projections=(
            TypedSourceSpec(
                "log threat-weight", ("logging", "log_threat_weights"), object_field=None, inventory_order=354
            ),
            TypedSourceSpec(
                "log threat-weight level",
                ("logging", "log_threat_weights"),
                nested_fields=("level",),
                object_field=None,
                inventory_order=355,
            ),
            TypedSourceSpec(
                "log threat-weight ips",
                ("logging", "log_threat_weights"),
                nested_fields=("ips",),
                object_field=None,
                inventory_order=356,
            ),
            TypedSourceSpec(
                "log threat-weight malware",
                ("logging", "log_threat_weights"),
                nested_fields=("malware",),
                object_field=None,
                inventory_order=357,
            ),
            TypedSourceSpec(
                "log threat-weight web",
                ("logging", "log_threat_weights"),
                nested_fields=("web",),
                object_field="id",
                inventory_order=358,
            ),
            TypedSourceSpec(
                "log threat-weight application",
                ("logging", "log_threat_weights"),
                nested_fields=("application",),
                object_field="id",
                inventory_order=359,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="logging.fortianalyzer_settings",
        order=121,
        domain="logging",
        handler=extract_fortianalyzer_settings,
        projections=(
            TypedSourceSpec(
                "log fortianalyzer setting",
                ("logging", "fortianalyzer_settings"),
                object_field=None,
                filter_field="target_name",
                filter_value="fortianalyzer",
                inventory_order=373,
            ),
            TypedSourceSpec(
                "log fortianalyzer2 setting",
                ("logging", "fortianalyzer_settings"),
                object_field=None,
                filter_field="target_name",
                filter_value="fortianalyzer2",
                inventory_order=374,
            ),
            TypedSourceSpec(
                "log fortianalyzer3 setting",
                ("logging", "fortianalyzer_settings"),
                object_field=None,
                filter_field="target_name",
                filter_value="fortianalyzer3",
                inventory_order=375,
            ),
        ),
        invocations=(
            ("log fortianalyzer setting", "fortianalyzer"),
            ("log fortianalyzer2 setting", "fortianalyzer2"),
            ("log fortianalyzer3 setting", "fortianalyzer3"),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="logging.log_fortiguard_settings",
        order=122,
        domain="logging",
        handler=extract_log_fortiguard_settings,
        projections=(
            TypedSourceSpec(
                "log fortiguard setting", ("logging", "log_fortiguard_settings"), object_field=None, inventory_order=376
            ),
        ),
        extended=True,
    ),
)
