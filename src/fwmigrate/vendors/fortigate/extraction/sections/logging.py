"""FortiGate logging section declarations."""

from fwmigrate.vendors.fortigate.extraction.logging.netflow import (
    extract_netflow_settings,
)
from fwmigrate.vendors.fortigate.extraction.logging.settings import (
    extract_fortianalyzer_settings,
    extract_log_disk_settings,
    extract_syslog_settings,
)
from fwmigrate.vendors.fortigate.extraction.logging.threat_weight import (
    extract_log_threat_weight,
)
from fwmigrate.vendors.fortigate.model.logging.fortiguard import FGLogFortiGuardSettings
from fwmigrate.vendors.fortigate.model.logging.settings import (
    FGLogMemorySettings,
    FGLogSettings,
)

from ..schema import SectionSpec, field_shapes, register_section

register_section(
    SectionSpec(
        path="system netflow",
        cli_overrides=field_shapes(
            integers=(
                "active-flow-timeout",
                "inactive-flow-timeout",
                "template-tx-counter",
                "template-tx-timeout",
            ),
        ),
        destination=("logging", "netflow_settings"),
        identity=None,
        inventory_order=186,
        handler=extract_netflow_settings,
        order=(44, 0),
    )
)

register_section(
    SectionSpec(
        path="system netflow collectors",
        cli_overrides=field_shapes(
            scalars=(
                "collector-ip",
                "interface",
                "interface-select-method",
                "source-ip",
            ),
            integers=("collector-port",),
        ),
        destination=("logging", "netflow_settings"),
        identity="id",
        inventory_order=187,
        nested_fields=("collectors",),
        owner="system netflow",
    )
)

register_section(
    SectionSpec(
        path="log syslogd setting",
        cli_overrides=field_shapes(
            scalars=(
                "certificate",
                "enc-algorithm",
                "facility",
                "format",
                "interface",
                "interface-select-method",
                "mode",
                "priority",
                "server",
                "source-ip",
                "ssl-min-proto-version",
                "status",
            ),
            integers=(
                "max-log-rate",
                "port",
            ),
        ),
        destination=("logging", "syslog_settings"),
        identity=None,
        inventory_order=347,
        filter_field="syslog_name",
        filter_value="syslogd",
        handler=extract_syslog_settings,
        order=(107, 0),
        invocations=(
            ("log syslogd setting", "syslogd"),
            ("log syslogd2 setting", "syslogd2"),
            ("log syslogd3 setting", "syslogd3"),
            ("log syslogd4 setting", "syslogd4"),
        ),
    )
)

register_section(
    SectionSpec(
        path="log syslogd2 setting",
        cli_overrides=field_shapes(
            scalars=(
                "certificate",
                "enc-algorithm",
                "facility",
                "format",
                "interface",
                "interface-select-method",
                "mode",
                "priority",
                "server",
                "source-ip",
                "ssl-min-proto-version",
                "status",
            ),
            integers=(
                "max-log-rate",
                "port",
            ),
        ),
        destination=("logging", "syslog_settings"),
        identity=None,
        inventory_order=348,
        filter_field="syslog_name",
        filter_value="syslogd2",
        owner="log syslogd setting",
    )
)

register_section(
    SectionSpec(
        path="log syslogd3 setting",
        cli_overrides=field_shapes(
            scalars=(
                "certificate",
                "enc-algorithm",
                "facility",
                "format",
                "interface",
                "interface-select-method",
                "mode",
                "priority",
                "server",
                "source-ip",
                "ssl-min-proto-version",
                "status",
            ),
            integers=(
                "max-log-rate",
                "port",
            ),
        ),
        destination=("logging", "syslog_settings"),
        identity=None,
        inventory_order=349,
        filter_field="syslog_name",
        filter_value="syslogd3",
        owner="log syslogd setting",
    )
)

register_section(
    SectionSpec(
        path="log syslogd4 setting",
        cli_overrides=field_shapes(
            scalars=(
                "certificate",
                "enc-algorithm",
                "facility",
                "format",
                "interface",
                "interface-select-method",
                "mode",
                "priority",
                "server",
                "source-ip",
                "ssl-min-proto-version",
                "status",
            ),
            integers=(
                "max-log-rate",
                "port",
            ),
        ),
        destination=("logging", "syslog_settings"),
        identity=None,
        inventory_order=350,
        filter_field="syslog_name",
        filter_value="syslogd4",
        owner="log syslogd setting",
    )
)

register_section(
    SectionSpec(
        path="log memory setting",
        cli_fields=(
            "diskfull",
            "status",
        ),
        destination=("logging", "log_memory_settings"),
        identity=None,
        inventory_order=351,
        model=FGLogMemorySettings,
        mode="config",
        order=(108, 0),
    )
)

register_section(
    SectionSpec(
        path="log disk setting",
        cli_overrides=field_shapes(
            scalars=(
                "diskfull",
                "dlp-archive-quota",
                "interface",
                "interface-select-method",
                "ips-archive",
                "log-quota",
                "report-quota",
                "roll-schedule",
                "roll-time",
                "status",
                "upload",
                "upload-destination",
                "upload-folder",
                "upload-format",
                "upload-ip",
                "upload-ssl-conn",
                "upload-user",
            ),
            integers=(
                "full-final-warning-threshold",
                "full-first-warning-threshold",
                "full-second-warning-threshold",
                "max-log-file-size",
                "maximum-log-age",
                "roll-day",
                "upload-time",
            ),
        ),
        destination=("logging", "log_disk_settings"),
        identity=None,
        inventory_order=352,
        handler=extract_log_disk_settings,
        order=(109, 0),
    )
)

register_section(
    SectionSpec(
        path="log setting",
        cli_fields=(
            "brief-traffic-format",
            "custom-log-fields",
            "daemon-log",
            "expolicy-implicit-log",
            "faz-override",
            "fwpolicy-implicit-log",
            "fwpolicy6-implicit-log",
            "local-in-allow",
            "local-in-deny-broadcast",
            "local-in-deny-unicast",
            "local-out",
            "local-out-ioc-detection",
            "log-invalid-packet",
            "log-user-in-upper",
            "neighbor-event",
            "resolve-ip",
            "resolve-port",
            "rest-api-get",
            "rest-api-set",
            "syslog-override",
            "user-anonymize",
        ),
        cli_overrides=field_shapes(
            scalars=("anonymization-hash",),
        ),
        destination=("logging", "log_settings"),
        identity=None,
        inventory_order=353,
        model=FGLogSettings,
        mode="config",
        order=(110, 0),
    )
)

register_section(
    SectionSpec(
        path="log threat-weight",
        cli_overrides=field_shapes(
            scalars=(
                "blocked-connection",
                "botnet-connection-detected",
                "failed-connection",
                "status",
                "url-block-detect",
                "url-block-detected",
            ),
        ),
        destination=("logging", "log_threat_weights"),
        identity=None,
        inventory_order=354,
        handler=extract_log_threat_weight,
        order=(111, 0),
    )
)

register_section(
    SectionSpec(
        path="log threat-weight level",
        cli_overrides=field_shapes(
            integers=(
                "critical",
                "high",
                "low",
                "medium",
            ),
        ),
        destination=("logging", "log_threat_weights"),
        identity=None,
        inventory_order=355,
        nested_fields=("level",),
        owner="log threat-weight",
    )
)

register_section(
    SectionSpec(
        path="log threat-weight ips",
        cli_overrides=field_shapes(
            scalars=(
                "critical-severity",
                "high-severity",
                "info-severity",
                "low-severity",
                "medium-severity",
            ),
        ),
        destination=("logging", "log_threat_weights"),
        identity=None,
        inventory_order=356,
        nested_fields=("ips",),
        owner="log threat-weight",
    )
)

register_section(
    SectionSpec(
        path="log threat-weight malware",
        cli_overrides=field_shapes(
            scalars=(
                "botnet-connection",
                "command-blocked",
                "content-disarm",
                "ems-threat-feed",
                "file-blocked",
                "fortindr",
                "fortisandbox",
                "fsa-high-risk",
                "fsa-malicious",
                "fsa-medium-risk",
                "inline-block",
                "malware-list",
                "mimefragmented",
                "oversize",
                "switch-proto",
                "virus-file-type-executable",
                "virus-infected",
                "virus-outbreak-prevention",
                "virus-scan-error",
            ),
        ),
        destination=("logging", "log_threat_weights"),
        identity=None,
        inventory_order=357,
        nested_fields=("malware",),
        owner="log threat-weight",
    )
)

register_section(
    SectionSpec(
        path="log threat-weight web",
        cli_overrides=field_shapes(
            scalars=("level",),
            integers=("category",),
        ),
        destination=("logging", "log_threat_weights"),
        identity="id",
        inventory_order=358,
        nested_fields=("web",),
        owner="log threat-weight",
    )
)

register_section(
    SectionSpec(
        path="log threat-weight application",
        cli_overrides=field_shapes(
            scalars=("level",),
            integers=("category",),
        ),
        destination=("logging", "log_threat_weights"),
        identity="id",
        inventory_order=359,
        nested_fields=("application",),
        owner="log threat-weight",
    )
)

register_section(
    SectionSpec(
        path="log fortianalyzer setting",
        cli_overrides=field_shapes(
            scalars=(
                "certificate",
                "enc-algorithm",
                "interface",
                "interface-select-method",
                "reliable",
                "server",
                "source-ip",
                "ssl-min-proto-version",
                "status",
                "upload-option",
            ),
        ),
        destination=("logging", "fortianalyzer_settings"),
        identity=None,
        inventory_order=373,
        filter_field="target_name",
        filter_value="fortianalyzer",
        handler=extract_fortianalyzer_settings,
        order=(121, 0),
        invocations=(
            ("log fortianalyzer setting", "fortianalyzer"),
            ("log fortianalyzer2 setting", "fortianalyzer2"),
            ("log fortianalyzer3 setting", "fortianalyzer3"),
        ),
    )
)

register_section(
    SectionSpec(
        path="log fortianalyzer2 setting",
        cli_overrides=field_shapes(
            scalars=(
                "certificate",
                "enc-algorithm",
                "interface",
                "interface-select-method",
                "reliable",
                "server",
                "source-ip",
                "ssl-min-proto-version",
                "status",
                "upload-option",
            ),
        ),
        destination=("logging", "fortianalyzer_settings"),
        identity=None,
        inventory_order=374,
        filter_field="target_name",
        filter_value="fortianalyzer2",
        owner="log fortianalyzer setting",
    )
)

register_section(
    SectionSpec(
        path="log fortianalyzer3 setting",
        cli_overrides=field_shapes(
            scalars=(
                "certificate",
                "enc-algorithm",
                "interface",
                "interface-select-method",
                "reliable",
                "server",
                "source-ip",
                "ssl-min-proto-version",
                "status",
                "upload-option",
            ),
        ),
        destination=("logging", "fortianalyzer_settings"),
        identity=None,
        inventory_order=375,
        filter_field="target_name",
        filter_value="fortianalyzer3",
        owner="log fortianalyzer setting",
    )
)

register_section(
    SectionSpec(
        path="log fortiguard setting",
        cli_fields=(
            "enc-algorithm",
            "interface",
            "interface-select-method",
            "status",
            "upload-day",
            "upload-interval",
            "upload-option",
            "upload-time",
        ),
        destination=("logging", "log_fortiguard_settings"),
        identity=None,
        inventory_order=376,
        model=FGLogFortiGuardSettings,
        mode="config",
        order=(122, 0),
    )
)
