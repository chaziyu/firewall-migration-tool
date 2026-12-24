"""Vendor-owned extraction coverage, independent of preview and Excel."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from pydantic import BaseModel

from .identity import source_identity
from .schema_registry import match_path_spec, registered_paths
from .source_model import pan_scope_identity


_TYPED_COUNT_FIELDS = {
    "tag": "tags",
    "address": "addresses",
    "address_group": "address_groups",
    "service": "services",
    "service_group": "service_groups",
    "schedule": "schedules",
    "security_rule": "security_rules",
    "default_security_rule": "default_security_rules",
    "nat_rule": "nat_rules",
    "interface_import": "interface_imports",
    "virtual_router_import": "interface_imports",
    "interface_ethernet": "interfaces",
    "interface_aggregate-ethernet": "interfaces",
    "interface_loopback": "interfaces",
    "interface_tunnel": "interfaces",
    "interface_vlan": "interfaces",
    "zone": "zones",
    "security_profile_group": "security_profile_groups",
    "interface_unit": "interface_units",
    "management_profile": "management_profiles",
    "virtual_router": "virtual_routers",
    "logical_router": "logical_routers",
    "ipsec_tunnel": "ipsec_tunnels",
    "vulnerability_profile": "vulnerability_profiles",
    "administrator": "administrators",
    "administrator_mgt_config": "administrators",
    "admin_role": "admin_roles",
    "ike_gateway": "ike_gateways",
    "ike_crypto_profile": "ike_crypto_profiles",
    "ipsec_crypto_profile": "ipsec_crypto_profiles",
    "dhcp_server": "dhcp_servers",
    "dhcp_interface": "dhcp_servers",
    "sdwan_interface_profile": "sdwan_interface_profiles",
    "sdwan_path_quality_profile": "sdwan_path_quality_profiles",
    "sdwan_traffic_distribution_profile": "sdwan_traffic_distribution_profiles",
    "sdwan_saas_quality_profile": "sdwan_saas_quality_profiles",
    "sdwan_error_correction_profile": "sdwan_error_correction_profiles",
    "sdwan_interface_profile_cli": "sdwan_interface_profiles",
    "sdwan_path_quality_profile_cli": "sdwan_path_quality_profiles",
    "sdwan_traffic_distribution_profile_cli": "sdwan_traffic_distribution_profiles",
    "sdwan_saas_quality_profile_cli": "sdwan_saas_quality_profiles",
    "sdwan_error_correction_profile_cli": "sdwan_error_correction_profiles",
    "sdwan_rule": "sdwan_rules",
    "local_user": "local_users",
    "local_user_database": "local_users",
    "local_user_group": "local_user_groups",
    "local_user_group_compat": "local_user_groups",
    "group_mapping": "group_mappings",
    "globalprotect_portal": "globalprotect_portals",
    "globalprotect_gateway": "globalprotect_gateways",
    "globalprotect_portal_selected": "globalprotect_portals",
    "globalprotect_gateway_selected": "globalprotect_gateways",
    "system_settings": "system_settings",
    "ha_config": "ha_configs",
    "device_setup_setting": "device_setup_settings",
    "qos_rule": "qos_rules",
    "pbf_rule": "pbf_rules",
    "decryption_rule": "decryption_rules",
    "tunnel_inspect_rule": "tunnel_inspect_rules",
    "app_override_rule": "app_override_rules",
    "authentication_rule": "authentication_rules",
    "dos_rule": "dos_rules",
    "application_group": "application_groups",
    "custom_application": "custom_applications",
    "region": "regions",
    "dynamic_user_group": "dynamic_user_groups",
    "hip_object": "hip_objects",
    "hip_profile": "hip_profiles",
    "external_list": "external_lists",
    "custom_url_category": "custom_url_categories",
    "data_pattern": "data_patterns",
    "custom_threat_vulnerability": "custom_threats",
    "custom_threat_spyware": "custom_threats",
    "antivirus_profile": "antivirus_profiles",
    "anti_spyware_profile": "anti_spyware_profiles",
    "url_filtering_profile": "url_filtering_profiles",
    "file_blocking_profile": "file_blocking_profiles",
    "wildfire_profile": "wildfire_profiles",
    "data_filtering_profile": "data_filtering_profiles",
    "dos_protection_profile": "dos_protection_profiles",
    "decryption_profile": "decryption_profiles",
    "log_forwarding_profile": "log_forwarding_profiles",
    "authentication_profile": "authentication_profiles",
    "authentication_sequence": "authentication_sequences",
    "vlan": "vlans",
    "virtual_wire": "virtual_wires",
    "gre_tunnel": "gre_tunnels",
    "dns_proxy": "dns_proxies",
    "qos_interface": "qos_interfaces",
    "qos_profile": "qos_profiles",
    "zone_protection_profile": "zone_protection_profiles",
    "monitor_profile": "monitor_profiles",
    "lldp_profile": "lldp_profiles",
    "bfd_profile": "bfd_profiles",
    "gp_clientless_app": "gp_clientless_apps",
    "gp_clientless_app_group": "gp_clientless_app_groups",
    "gp_mdm": "gp_mdms",
    "radius_server_profile": "radius_server_profiles",
    "ldap_server_profile": "ldap_server_profiles",
    "tacplus_server_profile": "tacplus_server_profiles",
    "kerberos_server_profile": "kerberos_server_profiles",
    "saml_idp_server_profile": "saml_idp_server_profiles",
    "mfa_server_profile": "mfa_server_profiles",
    "certificate": "certificates",
    "ssl_tls_service_profile": "ssl_tls_service_profiles",
    "syslog_server_profile": "syslog_server_profiles",
    "email_server_profile": "email_server_profiles",
    "snmptrap_server_profile": "snmptrap_server_profiles",
    "http_server_profile": "http_server_profiles",
    "syslog_server_profile_compat": "syslog_server_profiles",
    "email_server_profile_compat": "email_server_profiles",
    "snmptrap_server_profile_compat": "snmptrap_server_profiles",
    "http_server_profile_compat": "http_server_profiles",
    "netflow_server_profile": "netflow_server_profiles",
    "password_complexity": "password_complexities",
    "password_profile": "password_profiles",
    "user_id_agent": "user_id_agents",
    "device_object_shared": "device_objects",
    "device_object_vsys": "device_objects",
    "scp_server_profile": "scp_server_profiles",
    "ssh_server_profile": "ssh_server_profiles",
    "user_identification": "user_id_settings",
    "user_id_collector": "user_id_settings",
    "log_system_setting": "log_setting_categories",
    "log_config_setting": "log_setting_categories",
    "log_threat_setting": "log_setting_categories",
    "log_traffic_setting": "log_setting_categories",
    "log_wildfire_setting": "log_setting_categories",
    "log_userid_setting": "log_setting_categories",
}


@dataclass(frozen=True)
class PANDomainCoverage:
    domain: str
    source_records: int
    typed_objects: int
    status: str
    unknown_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class PANSourceAccounting:
    record_statuses: dict[tuple, str]
    coverage: tuple[PANDomainCoverage, ...]
    typed_counts: dict[str, int]
    source_domains: Counter
    extracted_domains: Counter
    domain_statuses: dict[str, tuple[str, ...]]
    typed_paths: frozenset[str]

    def inventory_status(self, record) -> str:
        return self.record_statuses[source_identity(record)[:4]]


def _has_raw_extra(value, *, ignore_rule_uuid: bool = False) -> bool:
    if isinstance(value, BaseModel):
        fields = type(value).model_fields
        for name, child in vars(value).items():
            if name not in fields:
                continue
            if name == "raw_extra":
                attributes = child.get("@attributes", {}) if isinstance(child, dict) else {}
                if (ignore_rule_uuid and type(value).__name__ in {"PANSecurityRule", "PANNATRule", "PANPBFRule", "PANDefaultSecurityRule"}
                        and set(child) == {"@attributes"} and set(attributes) <= {"uuid"}):
                    continue
                if child:
                    return True
            elif _has_raw_extra(child, ignore_rule_uuid=ignore_rule_uuid):
                return True
        return False
    if isinstance(value, dict):
        return any(_has_raw_extra(child, ignore_rule_uuid=ignore_rule_uuid) for child in value.values())
    if isinstance(value, (list, tuple)):
        return any(_has_raw_extra(child, ignore_rule_uuid=ignore_rule_uuid) for child in value)
    return False


def _accounting_domain(record, spec, parts) -> str:
    if parts[-8:] == ("deviceconfig", "high-availability", "group", "monitoring", "path-monitoring", "path-group", "virtual-router", "entry"):
        return "ha_path_monitor_virtual_router"
    if (parts[-3:] == ("match", "address-prefix", "entry") and "bgp" in parts and
            any(parts[index:index + 2] in (("policy", "import"), ("policy", "export"))
                for index in range(len(parts) - 1))):
        return "bgp_prefix_match"
    if (parts[-4:] == ("split-tunneling", "include-domains", "list", "entry") and
            "global-protect-gateway" in parts and
            any(tag in parts for tag in ("remote-user-tunnel-configs", "remote-user-tunnel-config"))):
        return "globalprotect_split_tunnel_include_domain"
    if parts[-5:] == ("deviceconfig", "system", "route", "service", "entry"):
        return "management_service_route"
    if parts[-5:] == ("profiles", "vulnerability", "entry", "rules", "entry"):
        return "vulnerability_rule"
    if parts[-5:] == ("profiles", "spyware", "entry", "rules", "entry"):
        return "anti_spyware_rule"
    if parts in (("config", "shared", "service"), ("config", "shared", "service-group")):
        return "service_container"
    if parts[-7:] == ("network", "tunnel", "ipsec", "entry", "auto-key", "ike-gateway", "entry"):
        return "ipsec_ike_gateway_reference"
    if parts[-4:] == ("deviceconfig", "system", "permitted-ip", "entry"):
        return "system_permitted_ip"
    if "ethernet" in parts and parts[-2:] == ("ip", "entry") and "layer3" in parts:
        return "interface_ipv4_address"
    if "log-settings" in parts and parts[-4:] == ("profiles", "entry", "match-list", "entry"):
        return "log_forwarding_match_list"
    return spec.name if spec else record.kind.replace("-", "_")


def _nested_owner_lookup(config):
    lookup = defaultdict(list)
    for field in ("virtual_routers", "globalprotect_gateways", "system_settings", "interfaces", "log_forwarding_profiles",
                  "vulnerability_profiles", "anti_spyware_profiles", "ipsec_tunnels"):
        for item in getattr(config, field):
            lookup[(item.source_path, item.name, pan_scope_identity(item.scope) if item.scope else None)].append(item)
    for items in lookup.values():
        items.sort(key=lambda item: item.source_order or 0)
    return lookup


def _nested_child_status(record, owner_lookup, domain, parts, scope) -> str | None:
    ancestry = {path: (name, index) for path, name, index in record.source_ancestry}

    def owner_at(path, name):
        return next((item for item in reversed(owner_lookup.get((path, name, scope), ()))
                     if item.source_order is not None and item.source_order < record.source_order), None)

    def ancestor_owner(suffix):
        match = next(((path, name) for path, (name, _index) in ancestry.items() if path.endswith(suffix)), None)
        return owner_at(*match) if match else None

    if domain == "bgp_prefix_match":
        # Direction is encoded by the path; use exact path segments to avoid fuzzy matches.
        direction = next((parts[i + 1] for i, part in enumerate(parts[:-1])
                          if part == "policy" and i + 1 < len(parts) and parts[i + 1] in {"import", "export"}), None)
        router = ancestor_owner("/virtual-router/entry")
        rule_path = next((path for path, _name_index in ancestry.items()
                          if path.endswith("/rules/entry")), None)
        prefix_path = record.source_path
        rule_index = ancestry.get(rule_path, (None, -1))[1] if rule_path else -1
        prefix_index = ancestry.get(prefix_path, (None, -1))[1]
        if router and direction and rule_index >= 0 and prefix_index >= 0:
            rules = getattr(router.bgp, f"{direction}_rules", None) if router.bgp else None
            if rules and rule_index < len(rules) and rules[rule_index].name == ancestry[rule_path][0]:
                prefixes = rules[rule_index].prefix_matches or ()
                if prefix_index < len(prefixes) and prefixes[prefix_index].prefix == record.name:
                    return "PARTIAL" if set(record.values) - {"exact"} or prefixes[prefix_index].raw_extra else "EXTRACTED"
        return None
    if domain == "globalprotect_split_tunnel_include_domain":
        gateway = ancestor_owner("/global-protect-gateway/entry")
        tunnel_parent = next((path for path in ancestry if path.endswith(("/remote-user-tunnel-configs/entry", "/remote-user-tunnel-config/entry"))), None)
        tunnel_name, tunnel_index = ancestry.get(tunnel_parent, (None, -1)) if tunnel_parent else (None, -1)
        entry_index = ancestry.get(record.source_path, (None, -1))[1]
        if gateway and tunnel_index >= 0 and entry_index >= 0:
            tunnels = gateway.remote_user_tunnels or ()
            if tunnel_index < len(tunnels) and tunnels[tunnel_index].name == tunnel_name:
                domains = tunnels[tunnel_index].split_tunnel_include_domains or ()
                if entry_index < len(domains) and domains[entry_index] == record.name:
                    return "PARTIAL" if record.values else "EXTRACTED"
        return None
    child_index = ancestry.get(record.source_path, (None, -1))[1]
    if domain == "vulnerability_rule":
        profile = ancestor_owner("/profiles/vulnerability/entry")
        rules = profile.rules or () if profile else ()
        if 0 <= child_index < len(rules) and rules[child_index].name == record.name:
            return "PARTIAL" if _has_raw_extra(rules[child_index], ignore_rule_uuid=True) else "EXTRACTED"
    elif domain == "anti_spyware_rule":
        profile = ancestor_owner("/profiles/spyware/entry")
        rules = profile.rules or () if profile else ()
        if 0 <= child_index < len(rules) and rules[child_index].get("name") == record.name:
            return "EXTRACTED"
    elif domain == "ipsec_ike_gateway_reference":
        tunnel = ancestor_owner("/network/tunnel/ipsec/entry")
        gateways = tunnel.ike_gateways or () if tunnel else ()
        if 0 <= child_index < len(gateways) and gateways[child_index] == record.name:
            return "EXTRACTED"
    elif domain == "system_permitted_ip":
        settings = owner_at("/".join(parts[:-2]), "system")
        values = settings.permitted_ip if settings else None
        if values is not None and 0 <= child_index < len(values) and values[child_index] == record.name:
            return "PARTIAL" if record.values else "EXTRACTED"
    elif domain == "interface_ipv4_address":
        interface = ancestor_owner("/network/interface/ethernet/entry")
        values = interface.ipv4_addresses if interface else None
        if values is not None and 0 <= child_index < len(values) and values[child_index] == record.name:
            return "PARTIAL" if record.values else "EXTRACTED"
    elif domain == "log_forwarding_match_list":
        profile = ancestor_owner("/log-settings/profiles/entry")
        entries = profile.match_list if profile else None
        if entries is not None and 0 <= child_index < len(entries):
            entry = entries[child_index]
            if entry.get("name") == record.name:
                return "EXTRACTED"
    return None


def build_source_accounting(config, derived) -> PANSourceAccounting:
    typed = [item for name in set(_TYPED_COUNT_FIELDS.values()) for item in getattr(config, name)]
    typed.extend(derived.static_routes)
    by_identity = defaultdict(list)
    typed_counts = Counter()
    for item in typed:
        by_identity[source_identity(item)[:4]].append(item)
        spec = match_path_spec(tuple(item.source_path.split("/")))
        if spec:
            typed_counts[spec.name] += 1
    # Keep all registered typed domains visible, including explicit zero counts.
    for domain in _TYPED_COUNT_FIELDS:
        typed_counts.setdefault(domain, 0)
    typed_counts["static_route"] = len(derived.static_routes)
    failures = {source_identity(issue)[:4] for issue in config.extraction_issues}
    owner_lookup = _nested_owner_lookup(config)
    record_statuses, domain_statuses = {}, defaultdict(list)
    source_domains, extracted_domains = Counter(), Counter()
    nested_counts = Counter()
    for record in config.source_inventory:
        key = source_identity(record)[:4]
        items = by_identity.get(key, ())
        parts = tuple(record.source_path.split("/"))
        domain = _accounting_domain(record, match_path_spec(parts), parts)
        nested_status = _nested_child_status(record, owner_lookup, domain, parts, key[0])
        status = ("UNSUPPORTED" if record.unsupported or key in failures else
                  nested_status if nested_status else
                  "PARTIAL" if items and any(_has_raw_extra(item, ignore_rule_uuid=True) for item in items) else
                  "EXTRACTED" if items else "SOURCE_ONLY")
        record_statuses[key] = status
        if nested_status:
            nested_counts[domain] += 1
        source_domains[domain] += 1
        domain_statuses[domain].append(status)
        if status == "EXTRACTED":
            extracted_domains[domain] += 1
    typed_counts.update(nested_counts)
    coverage = []
    for domain in sorted(set(registered_paths()) | set(source_domains) | set(typed_counts)):
        statuses = domain_statuses.get(domain, ())
        status = (statuses[0] if statuses and len(set(statuses)) == 1 else
                  "PARTIAL" if statuses else "NOT_PRESENT")
        coverage.append(PANDomainCoverage(domain, source_domains[domain], typed_counts[domain], status,
            tuple(path for path in config.unknown_paths if domain.replace("_", "-") in path)))
    return PANSourceAccounting(record_statuses, tuple(coverage), dict(typed_counts), source_domains,
                               extracted_domains, {key: tuple(value) for key, value in domain_statuses.items()},
                               frozenset(item.source_path for item in typed))
