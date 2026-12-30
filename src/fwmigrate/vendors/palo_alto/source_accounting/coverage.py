"""PAN-OS source coverage and nested child status accounting."""

from collections import defaultdict
from pydantic import BaseModel

from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from fwmigrate.vendors.palo_alto.model.config import get_panos_collection



def _has_raw_extra(value, *, ignore_rule_uuid: bool = False) -> bool:
    if isinstance(value, BaseModel):
        fields = type(value).model_fields
        for name, child in vars(value).items():
            if name not in fields:
                continue
            if name == "raw_extra":
                attributes = child.get("@attributes", {}) if isinstance(child, dict) else {}
                if (ignore_rule_uuid and type(value).__name__ in {"PANSecurityRule", "PANNATRule", "PANPolicyBasedForwardingRule", "PANDefaultSecurityRule", "PANApplicationOverrideRule"}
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
    if parts[-5:] == ("profiles", "virus", "entry", "decoder", "entry"):
        return "antivirus_decoder"
    if parts[-5:] == ("profiles", "virus", "entry", "mlav-engine-filebased-enabled", "entry"):
        return "antivirus_inline_model"
    if parts[-5:] == ("profiles", "vulnerability", "entry", "mica-engine-vulnerability-enabled", "entry"):
        return "vulnerability_inline_model"
    if parts[-5:] == ("profiles", "vulnerability", "entry", "threat-exception", "entry"):
        return "vulnerability_exception"
    if parts[-7:] == ("profiles", "vulnerability", "entry", "threat-exception", "entry", "exempt-ip", "entry"):
        return "vulnerability_exempt_ip"
    if parts[-5:] == ("profiles", "wildfire-analysis", "entry", "rules", "entry"):
        return "wildfire_rule"
    if parts[-4:] == ("zone-protection-profile", "entry", "scan", "entry"):
        return "zone_protection_scan"
    if parts[-3:] == ("bgp", "dampening-profile", "entry") and "virtual-router" in parts:
        return "bgp_dampening_profile"
    if parts[-3:] == ("bgp", "peer-group", "entry") and "virtual-router" in parts:
        return "bgp_peer_group"
    if parts[-5:] == ("bgp", "peer-group", "entry", "peer", "entry") and "virtual-router" in parts:
        return "bgp_peer"
    if parts[-3:] == ("bgp", "redist-rules", "entry") and "virtual-router" in parts:
        return "bgp_redist_rule"
    if (len(parts) >= 5 and parts[-5:-2] in (("bgp", "policy", "import"), ("bgp", "policy", "export"))
            and parts[-2:] == ("rules", "entry") and "virtual-router" in parts):
        return "bgp_policy_rule"
    if parts[-3:] == ("ospf", "area", "entry") and "virtual-router" in parts:
        return "ospf_area"
    if parts[-5:] == ("ospf", "area", "entry", "interface", "entry") and "virtual-router" in parts:
        return "ospf_interface"
    if parts[-5:] == ("ospf", "area", "entry", "range", "entry") and "virtual-router" in parts:
        return "ospf_area_range"
    if parts[-3:] == ("ospf", "export-rules", "entry") and "virtual-router" in parts:
        return "ospf_export_rule"
    if "deviceconfig" in parts and "system" in parts and parts[-2:] in (("server-profiles", "entry"), ("views", "entry"), ("view", "entry"), ("users", "entry")):
        return "system_" + parts[-2].replace("-", "_")
    if parts[-2:] == ("class", "entry") and "qos" in parts and "class-bandwidth-type" in parts:
        return "qos_bandwidth_class"
    if parts[-4:] == ("monitoring", "link-monitoring", "link-group", "entry") and "high-availability" in parts:
        return "ha_link_monitor_group"
    if parts[-2:] == ("destination-ip-group", "entry") and "path-monitoring" in parts and "high-availability" in parts:
        return "ha_path_monitor_destination_group"
    if parts[-2:] == ("server", "entry") and "log-settings" in parts and "syslog" in parts:
        return "syslog_server"
    if parts[-2:] == ("server", "entry") and "snmptrap" in parts:
        return "snmptrap_server"
    if parts[-2:] == ("server", "entry") and "netflow" in parts and "server-profile" in parts:
        return "netflow_server"
    if parts[-2:] == ("server", "entry") and "email" in parts and ("log-settings" in parts or "server-profile" in parts):
        return "email_server"
    if (len(parts) >= 5 and parts[-5] == "server-profile"
            and parts[-4] in {"ldap", "tacplus", "radius", "kerberos"} and parts[-2:] == ("server", "entry")):
        return f"{parts[-4]}_server"
    if parts[-5:] == ("profiles", "file-blocking", "entry", "rules", "entry"):
        return "file_blocking_rule"
    if parts[-4:] == ("mode", "active-active", "virtual-address", "entry") and "high-availability" in parts:
        return "ha_active_active_virtual_address"
    if parts[-6:] == ("mode", "active-active", "virtual-address", "entry", "ip", "entry") and "high-availability" in parts:
        return "ha_active_active_virtual_address_ip"
    if len(parts) >= 4 and parts[-4] == "log-settings" and parts[-3] in {"system", "config", "threat", "traffic", "wildfire", "userid"} and parts[-2:] == ("match-list", "entry"):
        return "log_category_match_list"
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
    if "global-protect" in parts and parts[-2:] in (("remote-user-tunnel-configs", "entry"), ("remote-user-tunnel", "entry")):
        return "globalprotect_remote_user_tunnel"
    if "global-protect" in parts and parts[-2:] in (("client-auth", "entry"), ("client-authentication", "entry")):
        return "globalprotect_client_authentication"
    if "global-protect" in parts and parts[-2:] in (("configs", "entry"), ("client-config", "entry")):
        return "globalprotect_portal_client_config"
    if "global-protect" in parts and parts[-2:] == ("gateways", "entry"):
        return "globalprotect_portal_gateway_entry"
    if "application" in parts and "signature" in parts and parts[-1] == "entry":
        return "custom_application_signature_entry"
    if parts[-5:] == ("deviceconfig", "system", "route", "service", "entry"):
        return "management_service_route"
    if parts[-5:] == ("profiles", "vulnerability", "entry", "rules", "entry"):
        return "vulnerability_rule"
    if parts[-6:-2] == ("profiles", "spyware", "entry", "botnet-domains") and parts[-2:] in (("dns-security-categories", "entry"), ("advanced-dns-security-categories", "entry")):
        return parts[-2].replace("-", "_")
    if parts[-6:-2] == ("profiles", "spyware", "entry", "botnet-domains") and parts[-1] == "entry":
        domain = {"lists": "dns_signature_lists", "whitelist": "dns_allow_list",
                  "threat-exception": "dns_threat_exceptions"}.get(parts[-2])
        if domain:
            return domain
    if parts[-5:] == ("profiles", "spyware", "entry", "mica-engine-spyware-enabled", "entry"):
        return "inline_cloud_models"
    if parts[-5:] == ("profiles", "spyware", "entry", "threat-exception", "entry"):
        return "signature_exceptions"
    if parts[-7:] == ("profiles", "spyware", "entry", "threat-exception", "entry", "exempt-ip", "entry"):
        return "spyware_exception_exempt_ip"
    if parts[-5:] == ("profiles", "spyware", "entry", "rules", "entry"):
        return "anti_spyware_rule"
    if parts in (("config", "shared", "service"), ("config", "shared", "service-group")):
        return "service_container"
    if parts[-7:] == ("network", "tunnel", "ipsec", "entry", "auto-key", "ike-gateway", "entry"):
        return "ipsec_ike_gateway_reference"
    if parts[-2:] == ("proxy-id", "entry") or parts[-2:] == ("proxy-id-v6", "entry"):
        return "ipsec_proxy_id"
    if parts[-2:] == ("monitor-destinations", "entry") and "static-route" in parts:
        return "route_path_monitor_target"
    if parts[-2:] == ("redist-profile", "entry") or parts[-3:] == ("protocol", "redist-profile", "entry"):
        return "redistribution_profile"
    if parts[-4:] == ("deviceconfig", "system", "permitted-ip", "entry"):
        return "system_permitted_ip"
    if parts[-2:] == ("ip", "entry") and ("layer3" in parts or any(parts[index:index + 2] in (("tunnel", "units"), ("loopback", "units")) for index in range(len(parts) - 1))) and any(
        parts[index:index + 2] in {(family, "entry") for family in ("ethernet", "aggregate-ethernet", "tunnel", "loopback")}
        or parts[index:index + 2] in (("tunnel", "units"), ("loopback", "units"))
        for index in range(len(parts) - 1)
    ):
        return "interface_ipv4_address"
    if "log-settings" in parts and parts[-4:] == ("profiles", "entry", "match-list", "entry"):
        return "log_forwarding_match_list"
    if parts[-2:] == ("ssl-exclude-cert", "entry") and "ssl-decrypt" in parts:
        return "ssl_decrypt_exclude_cert"
    if parts in {
        ("config", "shared", "ssl-decrypt", "forward-trust-certificate"),
        ("config", "shared", "ssl-decrypt", "forward-untrust-certificate"),
        ("config", "shared", "ssl-decrypt", "trusted-root-CA"),
    }:
        return "ssl_decrypt_child"
    if parts[-3:] == ("certificate-profile", "entry", "CA") or parts[-4:] == ("certificate-profile", "entry", "CA", "entry"):
        return "certificate_profile_ca"
    return spec.name if spec else record.kind.replace("-", "_")


def _nested_owner_lookup(config):
    lookup = defaultdict(list)
    for field in ("virtual_routers", "globalprotect_gateways", "globalprotect_portals", "system_settings", "interfaces", "interface_units", "log_forwarding_profiles", "ha_configs", "syslog_server_profiles", "snmp_trap_server_profiles", "netflow_server_profiles", "email_server_profiles", "radius_server_profiles", "ldap_server_profiles", "tacplus_server_profiles", "kerberos_server_profiles", "log_setting_categories", "ssl_decrypt_settings", "certificate_profiles",
                  "vulnerability_profiles", "anti_spyware_profiles", "antivirus_profiles", "file_blocking_profiles", "wildfire_profiles", "zone_protection_profiles", "qos_profiles", "ipsec_tunnels"):
        for item in get_panos_collection(config, field):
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

    def captured_entry(root, relative_parts):
        value = root
        absolute = list(parts[:len(parts) - len(relative_parts)])
        for segment in relative_parts:
            absolute.append(segment)
            if not isinstance(value, dict) or segment not in value:
                return None
            value = value[segment]
            if segment == "entry":
                name, occurrence = ancestry.get("/".join(absolute), (None, -1))
                entries = value if isinstance(value, list) else [value]
                if occurrence < 0 or occurrence >= len(entries):
                    return None
                value = entries[occurrence]
                if not isinstance(value, dict) or value.get("@attributes", {}).get("name") != name:
                    return None
        return value

    if domain in {"antivirus_decoder", "antivirus_inline_model", "vulnerability_inline_model", "wildfire_rule", "zone_protection_scan"}:
        choices = {
            "antivirus_decoder": ("/profiles/virus/entry", "decoders"),
            "antivirus_inline_model": ("/profiles/virus/entry", "inline_file_models"),
            "vulnerability_inline_model": ("/profiles/vulnerability/entry", "inline_models"),
            "wildfire_rule": ("/profiles/wildfire-analysis/entry", "rules"),
            "zone_protection_scan": ("/zone-protection-profile/entry", "scan"),
        }
        suffix, field = choices[domain]
        owner = ancestor_owner(suffix)
        entries = getattr(owner, field, None) or () if owner else ()
        occurrence = ancestry.get(record.source_path, (None, -1))[1]
        if 0 <= occurrence < len(entries) and isinstance(entries[occurrence], dict) and entries[occurrence].get("name") == record.name:
            return "EXTRACTED"
    elif domain in {"vulnerability_exception", "vulnerability_exempt_ip"}:
        owner = ancestor_owner("/profiles/vulnerability/entry")
        exception_path = next((path for path in ancestry if path.endswith("/threat-exception/entry")), None)
        name, occurrence = ancestry.get(exception_path, (None, -1))
        entries = owner.exceptions or () if owner else ()
        if 0 <= occurrence < len(entries) and entries[occurrence].name == name:
            exception = entries[occurrence]
            if domain == "vulnerability_exception":
                return "PARTIAL" if _has_raw_extra(exception) else "EXTRACTED"
            index = ancestry.get(record.source_path, (None, -1))[1]
            ips = exception.exempt_ips or ()
            if 0 <= index < len(ips) and ips[index] == record.name:
                return "PARTIAL" if record.values else "EXTRACTED"
    elif domain == "bgp_dampening_profile":
        owner = ancestor_owner("/virtual-router/entry")
        if owner and owner.bgp:
            parent_parts = tuple(owner.source_path.split("/"))
            root = {"protocol": {"bgp": {"dampening-profile": owner.bgp.dampening_profiles}}}
            if isinstance(captured_entry(root, parts[len(parent_parts):]), dict):
                return "EXTRACTED"
    elif domain == "qos_bandwidth_class":
        owner = ancestor_owner("/qos/profile/entry")
        if owner:
            parent_parts = tuple(owner.source_path.split("/"))
            if isinstance(captured_entry({"class-bandwidth-type": owner.class_bandwidth_type}, parts[len(parent_parts):]), dict):
                return "EXTRACTED"
    elif domain in {"system_server_profiles", "system_views", "system_view", "system_users"} and "deviceconfig" in parts:
        prefix = next(i + 2 for i in range(len(parts) - 1) if parts[i:i + 2] == ("deviceconfig", "system"))
        owner = owner_at("/".join(parts[:prefix]), "system")
        if owner and isinstance(captured_entry({"ssh": owner.ssh, "snmp-setting": owner.snmp_setting}, parts[prefix:]), dict):
            return "EXTRACTED"

    if domain in {"ha_link_monitor_group", "ha_path_monitor_virtual_router", "ha_path_monitor_destination_group", "ha_active_active_virtual_address", "ha_active_active_virtual_address_ip"}:
        prefix = parts.index("high-availability") + 1
        owner = owner_at("/".join(parts[:prefix]), "high-availability")
        captured = captured_entry({"group": owner.group, "monitoring": owner.monitoring, "mode": owner.mode} if owner else {}, parts[prefix:])
        if isinstance(captured, dict):
            return "EXTRACTED"
    elif domain in {"syslog_server", "netflow_server", "email_server", "ldap_server", "tacplus_server", "radius_server", "kerberos_server", "log_category_match_list"}:
        if domain == "log_category_match_list":
            owner = owner_at("/".join(parts[:-2]), parts[-3])
            entries = owner.match_list or () if owner else ()
        else:
            suffix = {
                "syslog_server": "/syslog/entry",
                "netflow_server": "/netflow/entry",
                "email_server": "/email/entry",
                "ldap_server": "/ldap/entry",
                "tacplus_server": "/tacplus/entry",
                "radius_server": "/radius/entry",
                "kerberos_server": "/kerberos/entry",
            }[domain]
            parent = ancestor_owner(suffix)
            entries = parent.servers or () if parent else ()
        occurrence = ancestry.get(record.source_path, (None, -1))[1]
        if 0 <= occurrence < len(entries) and entries[occurrence].get("name") == record.name:
            return "EXTRACTED"
    elif domain == "snmptrap_server":
        parent = ancestor_owner("/snmptrap/entry")
        if parent:
            parent_parts = tuple(parent.source_path.split("/"))
            captured = captured_entry({"version": parent.version}, parts[len(parent_parts):])
            if isinstance(captured, dict):
                return "EXTRACTED"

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
    elif domain in {"dns_security_categories", "advanced_dns_security_categories",
                    "dns_signature_lists", "dns_allow_list", "dns_threat_exceptions",
                    "inline_cloud_models", "signature_exceptions"}:
        profile = ancestor_owner("/profiles/spyware/entry")
        categories = getattr(profile, domain, None) or () if profile else ()
        if 0 <= child_index < len(categories) and categories[child_index].name == record.name:
            return "PARTIAL" if _has_raw_extra(categories[child_index]) else "EXTRACTED"
    elif domain == "spyware_exception_exempt_ip":
        profile = ancestor_owner("/profiles/spyware/entry")
        parent_path = next((path for path in ancestry if path.endswith("/threat-exception/entry")), None)
        parent_name, parent_index = ancestry.get(parent_path, (None, -1)) if parent_path else (None, -1)
        exceptions = profile.signature_exceptions or () if profile else ()
        if 0 <= parent_index < len(exceptions) and exceptions[parent_index].name == parent_name:
            ips = exceptions[parent_index].exempt_ips or ()
            ip = next((ip for ip in ips if ip.source_index == child_index and ip.name == record.name), None)
            if ip is not None:
                return "PARTIAL" if _has_raw_extra(ip) else "EXTRACTED"
    elif domain == "ssl_decrypt_child":
        owner = owner_at("/".join(parts[:-1]), "ssl-decrypt") or owner_at("/shared/ssl-decrypt", "ssl-decrypt")
        field_name = {
            "forward-trust-certificate": "forward_trust_certificate",
            "forward-untrust-certificate": "forward_untrust_certificate",
            "trusted-root-CA": "trusted_root_ca",
        }.get(parts[-1])
        if owner and field_name and getattr(owner, field_name, None) is not None:
            return "EXTRACTED"
    elif domain == "ssl_decrypt_exclude_cert":
        owner = owner_at("/".join(parts[:-2]), "ssl-decrypt")
        entries = owner.ssl_exclude_cert or () if owner else ()
        if 0 <= child_index < len(entries) and entries[child_index].get("name") == record.name:
            return "EXTRACTED"
    elif domain == "certificate_profile_ca":
        owner = ancestor_owner("/certificate-profile/entry")
        entries = owner.ca_certificates or () if owner else ()
        if 0 <= child_index < len(entries) and entries[child_index].get("name") == record.name:
            return "EXTRACTED"
    elif domain == "file_blocking_rule":
        profile = ancestor_owner("/profiles/file-blocking/entry")
        rules = profile.rules or () if profile else ()
        if 0 <= child_index < len(rules) and rules[child_index].get("name") == record.name:
            return "EXTRACTED"
    elif domain == "bgp_peer_group":
        router = ancestor_owner("/virtual-router/entry")
        groups = router.bgp.peer_groups or () if router and router.bgp else ()
        if 0 <= child_index < len(groups) and groups[child_index].name == record.name:
            return "PARTIAL" if _has_raw_extra(groups[child_index]) else "EXTRACTED"
    elif domain == "bgp_peer":
        router = ancestor_owner("/virtual-router/entry")
        pg_path = next((path for path in ancestry if path.endswith("/peer-group/entry")), None)
        pg_name, pg_index = ancestry.get(pg_path, (None, -1)) if pg_path else (None, -1)
        groups = router.bgp.peer_groups or () if router and router.bgp else ()
        if 0 <= pg_index < len(groups) and groups[pg_index].name == pg_name:
            peers = groups[pg_index].peers or ()
            if 0 <= child_index < len(peers) and peers[child_index].name == record.name:
                return "PARTIAL" if _has_raw_extra(peers[child_index]) else "EXTRACTED"
    elif domain == "bgp_redist_rule":
        router = ancestor_owner("/virtual-router/entry")
        rules = router.bgp.redistribution_rules or () if router and router.bgp else ()
        if 0 <= child_index < len(rules) and rules[child_index] == record.name:
            return "EXTRACTED"
    elif domain == "bgp_policy_rule":
        direction = next((parts[i + 1] for i, part in enumerate(parts[:-1])
                          if part == "policy" and i + 1 < len(parts) and parts[i + 1] in {"import", "export"}), None)
        router = ancestor_owner("/virtual-router/entry")
        rules = getattr(router.bgp, f"{direction}_rules", None) or () if router and router.bgp and direction else ()
        if 0 <= child_index < len(rules) and rules[child_index].name == record.name:
            return "PARTIAL" if _has_raw_extra(rules[child_index]) else "EXTRACTED"
    elif domain == "ospf_area":
        router = ancestor_owner("/virtual-router/entry")
        areas = router.ospf.areas or () if router and router.ospf else ()
        if 0 <= child_index < len(areas) and areas[child_index].name == record.name:
            return "PARTIAL" if _has_raw_extra(areas[child_index]) else "EXTRACTED"
    elif domain == "ospf_interface":
        router = ancestor_owner("/virtual-router/entry")
        area_path = next((path for path in ancestry if path.endswith("/ospf/area/entry")), None)
        area_name, area_index = ancestry.get(area_path, (None, -1)) if area_path else (None, -1)
        areas = router.ospf.areas or () if router and router.ospf else ()
        if 0 <= area_index < len(areas) and areas[area_index].name == area_name:
            intfs = areas[area_index].interfaces or ()
            if 0 <= child_index < len(intfs) and intfs[child_index].name == record.name:
                return "PARTIAL" if _has_raw_extra(intfs[child_index]) else "EXTRACTED"
    elif domain == "ospf_area_range":
        router = ancestor_owner("/virtual-router/entry")
        area_path = next((path for path in ancestry if path.endswith("/ospf/area/entry")), None)
        area_name, area_index = ancestry.get(area_path, (None, -1)) if area_path else (None, -1)
        areas = router.ospf.areas or () if router and router.ospf else ()
        if 0 <= area_index < len(areas) and areas[area_index].name == area_name:
            ranges = areas[area_index].ranges or ()
            if 0 <= child_index < len(ranges) and ranges[child_index].prefix == record.name:
                return "PARTIAL" if _has_raw_extra(ranges[child_index]) else "EXTRACTED"
    elif domain == "ospf_export_rule":
        router = ancestor_owner("/virtual-router/entry")
        rules = router.ospf.export_rules or () if router and router.ospf else ()
        if 0 <= child_index < len(rules) and rules[child_index].name == record.name:
            return "PARTIAL" if _has_raw_extra(rules[child_index]) else "EXTRACTED"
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
    elif domain == "ipsec_proxy_id":
        tunnel = ancestor_owner("/network/tunnel/ipsec/entry")
        proxies = tunnel.proxy_ids or () if tunnel else ()
        if 0 <= child_index < len(proxies) and proxies[child_index].name == record.name:
            return "PARTIAL" if _has_raw_extra(proxies[child_index]) else "EXTRACTED"
    elif domain == "route_path_monitor_target":
        router = ancestor_owner("/network/virtual-router/entry")
        route_path = next((path for path in ancestry if path.endswith("/static-route/entry")), None)
        route_name, route_index = ancestry.get(route_path, (None, -1)) if route_path else (None, -1)
        target_index = ancestry.get(record.source_path, (None, -1))[1]
        routes = router.static_routes or () if router else ()
        if 0 <= route_index < len(routes) and routes[route_index].name == route_name and 0 <= target_index:
            targets = routes[route_index].path_monitor.targets or () if routes[route_index].path_monitor else ()
            if target_index < len(targets) and targets[target_index].name == record.name:
                return "PARTIAL" if _has_raw_extra(targets[target_index]) else "EXTRACTED"
    elif domain == "redistribution_profile":
        router = ancestor_owner("/network/virtual-router/entry")
        profile_index = child_index
        profiles = router.redistribution_profiles or () if router else ()
        if 0 <= profile_index < len(profiles) and profiles[profile_index].name == record.name:
            return "PARTIAL" if _has_raw_extra(profiles[profile_index]) else "EXTRACTED"
    elif domain == "globalprotect_remote_user_tunnel":
        gateway = ancestor_owner("/global-protect/gateway/entry") or ancestor_owner("/global-protect/global-protect-gateway/entry")
        tunnels = gateway.remote_user_tunnels or () if gateway else ()
        if 0 <= child_index < len(tunnels) and tunnels[child_index].name == record.name:
            return "PARTIAL" if _has_raw_extra(tunnels[child_index]) else "EXTRACTED"
    elif domain == "globalprotect_client_authentication":
        portal = ancestor_owner("/global-protect/portal/entry") or ancestor_owner("/global-protect/global-protect-portal/entry")
        gateway = ancestor_owner("/global-protect/gateway/entry") or ancestor_owner("/global-protect/global-protect-gateway/entry")
        parent = gateway or portal
        values = (parent.client_authentication or ()) if parent else ()
        if 0 <= child_index < len(values) and values[child_index].name == record.name:
            return "PARTIAL" if _has_raw_extra(values[child_index]) else "EXTRACTED"
    elif domain == "globalprotect_portal_client_config":
        portal = ancestor_owner("/global-protect/portal/entry") or ancestor_owner("/global-protect/global-protect-portal/entry")
        configs = portal.client_configs or () if portal else ()
        if 0 <= child_index < len(configs) and configs[child_index].name == record.name:
            return "PARTIAL" if _has_raw_extra(configs[child_index]) else "EXTRACTED"
    elif domain == "globalprotect_portal_gateway_entry":
        portal = ancestor_owner("/global-protect/portal/entry") or ancestor_owner("/global-protect/global-protect-portal/entry")
        config_path = next((path for path in ancestry if path.endswith(("/configs/entry", "/client-config/entry"))), None)
        config_name, config_index = ancestry.get(config_path, (None, -1)) if config_path else (None, -1)
        configs = portal.client_configs or () if portal else ()
        if 0 <= config_index < len(configs) and configs[config_index].name == config_name:
            gateways = configs[config_index].gateways or ()
            if 0 <= child_index < len(gateways):
                return "PARTIAL" if _has_raw_extra(gateways[child_index]) else "EXTRACTED"
    elif domain == "system_permitted_ip":
        settings = owner_at("/".join(parts[:-2]), "system")
        values = settings.permitted_ip if settings else None
        if values is not None and 0 <= child_index < len(values) and values[child_index] == record.name:
            return "PARTIAL" if record.values else "EXTRACTED"
    elif domain == "management_service_route":
        settings = owner_at("/".join(parts[:-3]), "system")
        routes = settings.service_routes or () if settings else ()
        if 0 <= child_index < len(routes) and routes[child_index].name == record.name:
            return "EXTRACTED"
    elif domain == "interface_ipv4_address":
        interface_path = next((path for path in reversed(ancestry) if path.endswith((
            "/network/interface/ethernet/entry", "/network/interface/aggregate-ethernet/entry",
            "/network/interface/tunnel/entry", "/network/interface/loopback/entry",
            "/network/interface/ethernet/entry/layer3/units/entry",
            "/network/interface/aggregate-ethernet/entry/layer3/units/entry",
            "/network/interface/tunnel/entry/units/entry", "/network/interface/tunnel/units/entry",
            "/network/interface/loopback/entry/units/entry", "/network/interface/loopback/units/entry"))), None)
        interface_name = ancestry.get(interface_path, (None, -1))[0] if interface_path else None
        interface = owner_at(interface_path, interface_name) if interface_path and interface_name else None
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

