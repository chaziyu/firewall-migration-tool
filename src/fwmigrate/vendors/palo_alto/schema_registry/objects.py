"""PAN-OS schema registry definitions (objects)."""

from __future__ import annotations

from .shared import _spec

_spec("address", ("address", "entry"), scalar=("ip-netmask", "ip-range", "ip-wildcard", "fqdn", "description"), members=("tag",), field_map={"ip-netmask": "ip_netmask", "ip-range": "ip_range", "ip-wildcard": "ip_wildcard", "tag": "tags"})

_spec("tag", ("tag", "entry"), scalar=("color", "comments"))

_spec("address_group", ("address-group", "entry"), scalar=("description",), nested=("static", "dynamic"), members=("tag",), field_map={"static": "static_members", "dynamic": "dynamic_filter", "tag": "tags"})

_spec("service", ("service", "entry"), scalar=("description",), members=("tag",), nested=("protocol", "protocol/tcp", "protocol/udp", "protocol/sctp", "protocol/*/port", "protocol/*/source-port", "protocol/*/override"), field_map={"tag": "tags"})

_spec("service_group", ("service-group", "entry"), scalar=("description", "disable-override"), members=("members", "tag"), field_map={"tag": "tags", "disable-override": "disable_override"})

_spec("schedule", ("schedule", "entry"), nested=("schedule-type", "schedule-type/recurring", "schedule-type/recurring/daily", "schedule-type/recurring/weekly", "schedule-type/non-recurring"), field_map={"schedule-type": "recurring"})

_spec("security_rule", ("security", "rules", "entry"), members=("from", "to", "source", "destination", "source-user", "application", "service", "category", "source-hip", "destination-hip", "hip-profiles", "tag", "saas-user-list", "saas-tenant-list"), scalar=("negate-source", "negate-destination", "schedule", "action", "rule-type", "description", "group-tag", "log-start", "log-end", "log-setting", "disabled", "disable-inspect", "disable-server-response-inspection", "icmp-unreachable"), nested=("profile-setting",), field_map={"from": "from_zones", "to": "to_zones", "source-user": "source_user", "source-hip": "source_hip", "destination-hip": "destination_hip", "hip-profiles": "hip_profiles", "tag": "tags", "group-tag": "group_tag", "negate-source": "negate_source", "negate-destination": "negate_destination", "log-start": "log_start", "log-end": "log_end", "log-setting": "log_setting", "rule-type": "rule_type", "disable-inspect": "disable_inspect", "disable-server-response-inspection": "disable_server_response_inspection", "saas-user-list": "saas_user_list", "saas-tenant-list": "saas_tenant_list", "profile-setting": "profile_setting", "icmp-unreachable": "icmp_unreachable"})

_spec("default_security_rule", ("default-security-rules", "rules", "entry"), members=("tag",), scalar=("action", "disabled", "log-start", "log-end", "log-setting", "description", "group-tag", "disable-server-response-inspection", "icmp-unreachable"), nested=("option", "profile-setting"), field_map={"tag": "tags", "group-tag": "group_tag", "log-start": "log_start", "log-end": "log_end", "log-setting": "log_setting", "disable-server-response-inspection": "disable_server_response_inspection", "profile-setting": "profile_setting", "icmp-unreachable": "icmp_unreachable"})

_spec("nat_rule", ("nat", "rules", "entry"), members=("from", "to", "source", "destination", "tag"), scalar=("service", "disabled", "active-active-device-binding", "nat-type", "to-interface", "description", "group-tag"), nested=("source-translation", "source-translation/dynamic-ip-and-port", "source-translation/persistent-dynamic-ip-and-port", "source-translation/dynamic-ip", "source-translation/static-ip", "destination-translation", "dynamic-destination-translation", "dynamic-destination-translation/distribution", "dynamic-destination-translation/dns-rewrite"), field_map={"from": "from_zones", "to": "to_zones", "tag": "tags", "group-tag": "group_tag", "nat-type": "nat_type", "to-interface": "to_interface", "active-active-device-binding": "active_active_device_binding", "source-translation": "source_translation", "destination-translation": "destination_translation", "dynamic-destination-translation": "dynamic_destination_translation"})

_spec("interface_unit", ("units", "entry"), scalar=("tag", "interface-management-profile", "comment"), nested=("ip", "ipv6"), field_map={"interface-management-profile": "management_profile", "ip": "ipv4_addresses", "ipv6": "ipv6_addresses"})

_spec("sdwan_rule", ("sdwan", "rules", "entry"), members=("from", "to", "source", "source-user", "destination", "application", "service", "tag"), scalar=("path-quality-profile", "saas-quality-profile", "error-correction-profile", "traffic-distribution-profile", "nat-session-failover-action", "group-tag", "description", "disabled", "negate-source", "negate-destination"), field_map={"from": "from_zones", "to": "to_zones", "source-user": "source_user", "tag": "tags", "path-quality-profile": "path_quality_profile", "saas-quality-profile": "saas_quality_profile", "error-correction-profile": "error_correction_profile", "traffic-distribution-profile": "traffic_distribution_profile", "nat-session-failover-action": "nat_session_failover_action", "group-tag": "group_tag", "negate-source": "negate_source", "negate-destination": "negate_destination"})

_spec("system_settings", ("deviceconfig", "system"), scalar=("hostname", "ip-address", "netmask", "default-gateway", "ipv6-address", "ipv6-default-gateway", "ipv6-link-local-address", "speed-duplex", "timezone", "domain", "update-server", "advanced-routing", "login-banner", "type"), nested=("dns-setting", "ntp-servers", "service", "route", "panorama", "snmp-setting", "permitted-ip", "update-schedule"), field_map={"ip-address": "ip_address", "default-gateway": "default_gateway", "ipv6-address": "ipv6_address", "ipv6-default-gateway": "ipv6_default_gateway", "ipv6-link-local-address": "ipv6_link_local_address", "speed-duplex": "speed_duplex", "update-server": "update_server", "advanced-routing": "advanced_routing", "login-banner": "login_banner", "dns-setting": "dns_setting", "ntp-servers": "ntp_servers", "snmp-setting": "snmp_setting", "permitted-ip": "permitted_ip", "update-schedule": "update_schedule"})

_spec("device_setup_setting", ("deviceconfig", "setting"), scalar=("gtp", "sctp"), nested=("config", "management", "wildfire", "tcp", "session", "logging", "ctd", "application", "alarm", "user-id-collector", "advanced-routing"), field_map={"user-id-collector": "user_id_collector", "advanced-routing": "advanced_routing"})

_spec("qos_rule", ("qos", "rules", "entry"), members=("from", "to", "source", "destination", "source-user", "application", "service", "category", "tag"), scalar=("schedule", "class", "negate-source", "negate-destination", "disabled", "description"), nested=("dscp-marking", "action"), field_map={"from": "from_zones", "to": "to_zones", "source-user": "source_user", "tag": "tags", "class": "qos_class", "dscp-marking": "dscp_marking", "negate-source": "negate_source", "negate-destination": "negate_destination"})

_spec("pbf_rule", ("pbf", "rules", "entry"), members=("source", "destination", "source-user", "application", "service", "tag"), scalar=("schedule", "active-active-device-binding", "negate-source", "negate-destination", "disabled", "description"), nested=("from", "action", "enforce-symmetric-return"), field_map={"source-user": "source_user", "tag": "tags", "active-active-device-binding": "active_active_device_binding", "enforce-symmetric-return": "enforce_symmetric_return", "negate-source": "negate_source", "negate-destination": "negate_destination"})

_spec("decryption_rule", ("decryption", "rules", "entry"), members=("from", "to", "source", "destination", "source-user", "service", "category", "source-hip", "destination-hip", "tag"), scalar=("action", "profile", "log-setting", "negate-source", "negate-destination", "disabled", "description"), nested=("type",), field_map={"from": "from_zones", "to": "to_zones", "source-user": "source_user", "source-hip": "source_hip", "destination-hip": "destination_hip", "tag": "tags", "log-setting": "log_setting", "negate-source": "negate_source", "negate-destination": "negate_destination"})

_spec("tunnel_inspect_rule", ("tunnel-inspect", "rules", "entry"), members=("from", "to", "source", "destination", "tag"), scalar=("tunnel-protocol", "action", "profile", "disabled", "description"), field_map={"from": "from_zones", "to": "to_zones", "tag": "tags", "tunnel-protocol": "tunnel_protocol"})

_spec("app_override_rule", ("application-override", "rules", "entry"), members=("from", "to", "source", "destination", "tag"), scalar=("protocol", "port", "application", "negate-source", "negate-destination", "disabled", "description"), field_map={"from": "from_zones", "to": "to_zones", "tag": "tags", "negate-source": "negate_source", "negate-destination": "negate_destination"})

_spec("authentication_rule", ("authentication", "rules", "entry"), members=("from", "to", "source", "destination", "source-user", "service", "category", "source-hip", "destination-hip", "tag"), scalar=("authentication-enforcement", "action", "timeout", "log-setting", "negate-source", "negate-destination", "disabled", "description"), field_map={"from": "from_zones", "to": "to_zones", "source-user": "source_user", "source-hip": "source_hip", "destination-hip": "destination_hip", "tag": "tags", "authentication-enforcement": "authentication_enforcement", "log-setting": "log_setting", "negate-source": "negate_source", "negate-destination": "negate_destination"})

_spec("dos_rule", ("dos", "rules", "entry"), members=("source", "destination", "source-user", "service", "tag"), scalar=("schedule", "log-setting", "disabled", "description"), nested=("from", "to", "action", "protection"), field_map={"source-user": "source_user", "tag": "tags", "log-setting": "log_setting"})

_spec("application_group", ("application-group", "entry"), members=("members",), scalar=("disable-override",), field_map={"disable-override": "disable_override"})

_spec("custom_application", ("application", "entry"), scalar=("category", "subcategory", "technology", "risk", "description", "tunnel-other-application"), nested=("signature",), field_map={"tunnel-other-application": "tunnel_other_application"})

_spec("region", ("region", "entry"), members=("address",), nested=("geo-location",), field_map={"address": "addresses", "geo-location": "geo_location"})

_spec("dynamic_user_group", ("dynamic-user-group", "entry"), scalar=("filter", "description"), members=("tag",), field_map={"tag": "tags"})

_spec("hip_object", ("hip-objects", "entry"), scalar=("description",), nested=("host-info", "network-info", "patch-management", "disk-backup", "disk-encryption", "mobile-device", "certificate"), field_map={"host-info": "host_info", "network-info": "network_info", "patch-management": "patch_management", "disk-backup": "disk_backup", "disk-encryption": "disk_encryption", "mobile-device": "mobile_device"})

_spec("hip_profile", ("hip-profiles", "entry"), scalar=("match", "description"))

_spec("external_list", ("external-list", "entry"), scalar=("description", "url", "certificate-profile", "username"), nested=("type", "recurring"), field_map={"certificate-profile": "certificate_profile"})

_spec("custom_url_category", ("custom-url-category", "entry"), members=("list",), scalar=("type", "description"), field_map={"list": "list_entries"})

_spec("data_pattern", ("data-patterns", "entry"), scalar=("description",), nested=("pattern-type",), field_map={"pattern-type": "pattern_type"})

_spec("custom_threat_vulnerability", ("threats", "vulnerability", "entry"), scalar=("threatname", "severity", "category", "comment"), nested=("default-action",), field_map={"default-action": "default_action"})

_spec("custom_threat_spyware", ("threats", "spyware", "entry"), scalar=("threatname", "severity", "category", "comment"), nested=("default-action",), field_map={"default-action": "default_action"})

_spec("antivirus_profile", ("profiles", "virus", "entry"), scalar=("description", "packet-capture", "wfrt-hold-mode"), nested=("decoder", "application", "threat-exception"), field_map={"packet-capture": "packet_capture", "wfrt-hold-mode": "wildfire_hold_mode", "decoder": "decoders", "application": "applications", "threat-exception": "threat_exceptions"})

_spec("device_object_shared", ("shared", "devices", "entry"), scalar=("description", "source"), members=("tag",), field_map={"tag": "tags"})

_spec("device_object_vsys", ("vsys", "entry", "devices", "entry"), scalar=("description", "source"), members=("tag",), field_map={"tag": "tags"})
