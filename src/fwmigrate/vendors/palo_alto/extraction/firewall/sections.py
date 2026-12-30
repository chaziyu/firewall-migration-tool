"""PAN-OS firewall domain section specifications."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.firewall.application_override import PANApplicationOverrideRule
from fwmigrate.vendors.palo_alto.model.firewall.authentication import PANAuthenticationRule
from fwmigrate.vendors.palo_alto.model.firewall.decryption import PANDecryptionRule, PANTunnelInspectRule
from fwmigrate.vendors.palo_alto.model.firewall.dos import PANDoSRule
from fwmigrate.vendors.palo_alto.model.firewall.qos import PANQoSRule
from fwmigrate.vendors.palo_alto.model.firewall.security_rule import PANDefaultSecurityRule, PANSecurityRule

from ..common import extract_structured
from ..registry import section_spec
from .rules import extract_dos_rule, extract_qos_rule
from .security_rule import extract_default_security_rule, extract_security_rule

SECTIONS = (
    section_spec(
        "security_rule",
        (("security", "rules", "entry"),),
        "firewall.security_rules",
        model_type=PANSecurityRule,
        members=(
            "from", "to", "source", "destination", "source-user", "application", "service",
            "category", "source-hip", "destination-hip", "hip-profiles", "tag",
            "saas-user-list", "saas-tenant-list",
        ),
        scalar=(
            "negate-source", "negate-destination", "schedule", "action", "rule-type",
            "description", "group-tag", "log-start", "log-end", "log-setting", "disabled",
            "disable-inspect", "disable-server-response-inspection", "icmp-unreachable",
        ),
        nested=("profile-setting",),
        field_map={
            "from": "from_zones", "to": "to_zones", "source-user": "source_user",
            "source-hip": "source_hip", "destination-hip": "destination_hip",
            "hip-profiles": "hip_profiles", "tag": "tags", "group-tag": "group_tag",
            "negate-source": "negate_source", "negate-destination": "negate_destination",
            "log-start": "log_start", "log-end": "log_end", "log-setting": "log_setting",
            "rule-type": "rule_type", "disable-inspect": "disable_inspect",
            "disable-server-response-inspection": "disable_server_response_inspection",
            "saas-user-list": "saas_user_list", "saas-tenant-list": "saas_tenant_list",
            "profile-setting": "profile_setting", "icmp-unreachable": "icmp_unreachable",
        },
        extractor=extract_security_rule,
    ),
    section_spec(
        "default_security_rule",
        (("default-security-rules", "rules", "entry"),),
        "firewall.default_security_rules",
        model_type=PANDefaultSecurityRule,
        members=("tag",),
        scalar=(
            "action", "disabled", "log-start", "log-end", "log-setting", "description",
            "group-tag", "disable-server-response-inspection", "icmp-unreachable",
        ),
        nested=("option", "profile-setting"),
        field_map={
            "tag": "tags", "group-tag": "group_tag", "log-start": "log_start",
            "log-end": "log_end", "log-setting": "log_setting",
            "disable-server-response-inspection": "disable_server_response_inspection",
            "profile-setting": "profile_setting", "icmp-unreachable": "icmp_unreachable",
        },
        extractor=extract_default_security_rule,
    ),
    section_spec(
        "qos_rule",
        (("qos", "rules", "entry"),),
        "firewall.qos_rules",
        model_type=PANQoSRule,
        members=("from", "to", "source", "destination", "source-user", "application", "service", "category", "tag"),
        scalar=("schedule", "class", "negate-source", "negate-destination", "disabled", "description"),
        nested=("dscp-marking", "action"),
        field_map={
            "from": "from_zones", "to": "to_zones", "source-user": "source_user",
            "tag": "tags", "class": "qos_class", "dscp-marking": "dscp_marking",
            "negate-source": "negate_source", "negate-destination": "negate_destination",
        },
        extractor=extract_qos_rule,
    ),
    section_spec(
        "decryption_rule",
        (("decryption", "rules", "entry"),),
        "firewall.decryption_rules",
        model_type=PANDecryptionRule,
        members=("from", "to", "source", "destination", "source-user", "service", "category", "source-hip", "destination-hip", "tag"),
        scalar=("action", "profile", "log-setting", "negate-source", "negate-destination", "disabled", "description"),
        nested=("type",),
        field_map={
            "from": "from_zones", "to": "to_zones", "source-user": "source_user",
            "source-hip": "source_hip", "destination-hip": "destination_hip",
            "tag": "tags", "log-setting": "log_setting",
            "negate-source": "negate_source", "negate-destination": "negate_destination",
        },
        extractor=extract_structured(PANDecryptionRule, rulebase=True, dict_fields={"type": "type"}),
    ),
    section_spec(
        "tunnel_inspect_rule",
        (("tunnel-inspect", "rules", "entry"),),
        "firewall.tunnel_inspect_rules",
        model_type=PANTunnelInspectRule,
        members=("from", "to", "source", "destination", "tag"),
        scalar=("tunnel-protocol", "action", "profile", "disabled", "description"),
        field_map={"from": "from_zones", "to": "to_zones", "tag": "tags", "tunnel-protocol": "tunnel_protocol"},
        extractor=extract_structured(PANTunnelInspectRule, rulebase=True),
    ),
    section_spec(
        "app_override_rule",
        (("application-override", "rules", "entry"),),
        "firewall.app_override_rules",
        model_type=PANApplicationOverrideRule,
        members=("from", "to", "source", "destination", "tag"),
        scalar=("protocol", "port", "application", "negate-source", "negate-destination", "disabled", "description"),
        field_map={
            "from": "from_zones", "to": "to_zones", "tag": "tags",
            "negate-source": "negate_source", "negate-destination": "negate_destination",
        },
        extractor=extract_structured(PANApplicationOverrideRule, rulebase=True),
    ),
    section_spec(
        "authentication_rule",
        (("authentication", "rules", "entry"),),
        "firewall.authentication_rules",
        model_type=PANAuthenticationRule,
        members=("from", "to", "source", "destination", "source-user", "service", "category", "source-hip", "destination-hip", "tag"),
        scalar=("authentication-enforcement", "action", "timeout", "log-setting", "negate-source", "negate-destination", "disabled", "description"),
        field_map={
            "from": "from_zones", "to": "to_zones", "source-user": "source_user",
            "source-hip": "source_hip", "destination-hip": "destination_hip",
            "tag": "tags", "authentication-enforcement": "authentication_enforcement",
            "log-setting": "log_setting", "negate-source": "negate_source",
            "negate-destination": "negate_destination",
        },
        extractor=extract_structured(PANAuthenticationRule, rulebase=True),
    ),
    section_spec(
        "dos_rule",
        (("dos", "rules", "entry"),),
        "firewall.dos_rules",
        model_type=PANDoSRule,
        members=("source", "destination", "source-user", "service", "tag"),
        scalar=("schedule", "log-setting", "disabled", "description"),
        nested=("from", "to", "action", "protection"),
        field_map={"source-user": "source_user", "tag": "tags", "log-setting": "log_setting"},
        extractor=extract_dos_rule,
    ),
)
