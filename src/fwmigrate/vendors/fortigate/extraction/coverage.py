from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from pydantic import BaseModel

from ..model.config import FortiGateConfig
from ..model.common.scope import source_scope
from ..model.common.source_identity import FGSourceIdentity
from ..section_registry import WAF_CHILD_PATHS
from .source_inventory import SourceObjectRecord


@dataclass(frozen=True, slots=True)
class TypedSourceSpec:
    source_path: str
    config_field: str
    nested_fields: tuple[str, ...] = ()
    parent_fields: tuple[str, ...] = ()
    object_field: str | None = "name"
    filter_field: str | None = None
    filter_value: Any = None
    child_filter_field: str | None = None
    child_filter_value: Any = None


@dataclass(frozen=True, slots=True)
class TypedSourceObject:
    identity: FGSourceIdentity
    model: BaseModel | Mapping[str, Any]


TypedSourceIdentity = FGSourceIdentity
TypedSourceInventory = dict[str, tuple[TypedSourceObject, ...]]
TypedSourceIdentityIndex = dict[TypedSourceIdentity, tuple[TypedSourceObject, ...]]


_SPECS = (
    TypedSourceSpec("dnsfilter profile ftgd-dns", 'dns_filter_profiles', ("ftgd_dns",), ("name",), None),
    TypedSourceSpec("dnsfilter profile domain-filter", 'dns_filter_profiles', ("domain_filter",), ("name",), None),
    TypedSourceSpec("webfilter profile override", 'web_filter_profiles', ("override_settings",), ("name",), None),
    TypedSourceSpec("system session-ttl port", "session_ttl_ports", object_field="id"),
    TypedSourceSpec("authentication scheme", 'authentication_schemes', object_field="name"),
    TypedSourceSpec("authentication rule", 'authentication_rules', object_field="name"),
    TypedSourceSpec("firewall central-snat-map", 'central_snat_rules', object_field="policy_id"),
    TypedSourceSpec("system interface", "interfaces"),
    TypedSourceSpec("system switch-interface", "software_switches"),
    TypedSourceSpec("system settings", "system_settings", object_field=None),
    TypedSourceSpec("system ike", 'ike_settings', object_field=None),
    *(TypedSourceSpec(f"system ike dh-group-{group}", 'ike_settings', ("dh_groups",), (), None) for group in range(1, 33)),
    TypedSourceSpec("system dhcp6 server", 'dhcp_servers', object_field="id", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("system dhcp6 server ip-range", 'dhcp_servers', ("ip_ranges",), ("id",), "id", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("system dhcp6 server prefix-range", 'dhcp_servers', ("prefix_ranges",), ("id",), "id", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("system dhcp6 server options", 'dhcp_servers', ("options",), ("id",), "id", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("system virtual-switch", "virtual_switches"),
    TypedSourceSpec("system virtual-switch port", "virtual_switches", ("ports",), ("name",)),
    TypedSourceSpec("system physical-switch", "physical_switches"),
    TypedSourceSpec("system session-helper", "session_helpers", object_field="id"),
    TypedSourceSpec("user nac-policy", "nac_policies", filter_field="source_path", filter_value="user nac-policy"),
    TypedSourceSpec("switch-controller nac-settings", "nac_policies", object_field=None, filter_field="source_path", filter_value="switch-controller nac-settings"),
    TypedSourceSpec("firewall address6-template", 'address_templates_ipv6'),
    TypedSourceSpec("firewall address6-template subnet-segment", 'address_templates_ipv6', ("segments",), ("name",), "id"),
    TypedSourceSpec("firewall address6-template subnet-segment values", 'address_templates_ipv6', ("segments", "values"), ("name", "id"), "name"),
    TypedSourceSpec("ips settings", "ips_settings", object_field=None),
    TypedSourceSpec("vpn kmip-server", "kmip_servers"),
    TypedSourceSpec("vpn kmip-server server-list", "kmip_servers", ("server_list",), ("name",), "id"),
    TypedSourceSpec("user krb-keytab", "kerberos_keytabs"),
    TypedSourceSpec("router setting", "router_settings", object_field=None),
    TypedSourceSpec("system sdn-proxy", "sdn_proxies"),
    TypedSourceSpec("firewall on-demand-sniffer", "on_demand_sniffers"),
    TypedSourceSpec("system affinity-interrupt", "affinity_interrupts", object_field="id"),
    TypedSourceSpec("system serial-port", "serial_ports"),
    TypedSourceSpec("firewall region", "firewall_regions", object_field="id"),
    TypedSourceSpec("firewall vendor-mac", "vendor_macs", object_field="id"),
    TypedSourceSpec("system interface secondaryip", "interfaces", ("secondary_ips",), ("name",), "id"),
    TypedSourceSpec("system interface ipv6", "interfaces", ("ipv6",), ("name",), None),
    TypedSourceSpec("system zone", "zones"),
    TypedSourceSpec("system zone tagging", "zones", ("tagging",), ("name",)),
    TypedSourceSpec("firewall address", "addresses", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall address6", "addresses", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("firewall address tagging", "addresses", ("tagging",), ("name",), filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall addrgrp", "address_groups", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall addrgrp6", "address_groups", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("firewall addrgrp tagging", "address_groups", ("tagging",), ("name",), filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall wildcard-fqdn custom", "wildcard_fqdns"),
    TypedSourceSpec("firewall service category", "service_categories"),
    TypedSourceSpec("firewall service custom", "services"),
    TypedSourceSpec("firewall service group", "service_groups"),
    TypedSourceSpec("firewall schedule group", "schedule_groups"),
    TypedSourceSpec("firewall schedule onetime", "one_time_schedules"),
    TypedSourceSpec("firewall schedule recurring", "recurring_schedules"),
    TypedSourceSpec("firewall ippool", "ip_pools", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall ippool6", 'ip_pools', filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("firewall vip", "vips", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall vip6", 'vips', filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("firewall vip realservers", "vips", ("realservers",), ("name",), "id", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall vipgrp", "vip_groups", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall vipgrp6", 'vip_groups', filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("firewall policy", 'firewall_policies', object_field="policy_id"),
    TypedSourceSpec("firewall internet-service-name", "internet_service_names"),
    TypedSourceSpec("firewall internet-service-custom", 'custom_internet_services'),
    TypedSourceSpec("firewall internet-service-custom entry", 'custom_internet_services', ("entries",), ("name",), "id"),
    TypedSourceSpec(
        "firewall internet-service-custom entry port-range",
        'custom_internet_services',
        ("entries", "port_ranges"),
        ("name", "id"),
        "id",
    ),
    TypedSourceSpec("firewall DoS-policy", "dos_policies", object_field="policy_id"),
    TypedSourceSpec("firewall DoS-policy anomaly", "dos_policies", ("anomalies",), ("policy_id",), "name"),
    TypedSourceSpec("ips DoS", "ips_dos_profiles"),
    TypedSourceSpec("ips DoS anomaly", "ips_dos_profiles", ("anomalies",), ("name",), "name"),
    TypedSourceSpec("router access-list", "router_access_lists"),
    TypedSourceSpec("router access-list rule", "router_access_lists", ("rules",), ("name",), "id"),
    TypedSourceSpec("system dns-database", "dns_databases"),
    TypedSourceSpec("system dns-database dns-entry", "dns_databases", ("dns_entries",), ("name",), "id"),
    TypedSourceSpec("firewall shaping-policy", "shaping_policies", object_field="policy_id"),
    TypedSourceSpec("firewall security-policy", "security_policies", object_field="policy_id"),
    TypedSourceSpec("firewall profile-protocol-options", 'protocol_options_profiles'),
    *(TypedSourceSpec(f"firewall profile-protocol-options {proto}", 'protocol_options_profiles', ("protocols",), ("name",), None, child_filter_field="protocol", child_filter_value=proto)
      for proto in (
          "cifs", "dns", "ftp", "ftps", "http", "https", "imap", "imaps",
          "mapi", "nntp", "pop3", "pop3s", "smtp", "smtps", "ssh",
      )),
    TypedSourceSpec("firewall shaper per-ip-shaper", "per_ip_shapers"),
    TypedSourceSpec("firewall shaping-profile", "shaping_profiles"),
    TypedSourceSpec(
        "firewall shaping-profile shaping-entries",
        "shaping_profiles",
        ("shaping_entries",),
        ("name",),
        "id",
    ),
    TypedSourceSpec("firewall traffic-class", "traffic_classes", object_field="class_id"),
    TypedSourceSpec("router static", "static_routes", object_field="seq_num", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("router static6", "static_routes", object_field="seq_num", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("vpn ipsec phase1-interface", "ipsec_phase1"),
    TypedSourceSpec("vpn ipsec phase1", "ipsec_policy_phase1"),
    TypedSourceSpec("vpn ipsec phase2-interface", "ipsec_phase2"),
    TypedSourceSpec("vpn ipsec phase2", "ipsec_policy_phase2"),
    TypedSourceSpec("system dhcp server", "dhcp_servers", object_field="id", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("system dhcp server ip-range", "dhcp_servers", ("ip_ranges",), ("id",), "id", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("system dhcp server exclude-range", "dhcp_servers", ("exclude_ranges",), ("id",), "id", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("system dhcp server reserved-address", "dhcp_servers", ("reserved_addresses",), ("id",), "id", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("system sdwan", 'sdwan_settings', object_field=None),
    TypedSourceSpec("system sdwan zone", 'sdwan_settings', ("zones",), object_field="name"),
    TypedSourceSpec("system sdwan members", 'sdwan_settings', ("members",), object_field="seq_num"),
    TypedSourceSpec("system sdwan health-check", 'sdwan_settings', ("health_checks",)),
    TypedSourceSpec("system sdwan health-check sla", 'sdwan_settings', ("health_checks", "sla"), ("name", "name"), "id"),
    TypedSourceSpec("system sdwan service sla", 'sdwan_settings', ("services", "sla"), ("", "id"), "health_check"),
    TypedSourceSpec("system sdwan service", 'sdwan_settings', ("services",), object_field="id"),
    TypedSourceSpec("system virtual-wan-link", "virtual_wan_links", object_field=None),
    TypedSourceSpec("system virtual-wan-link members", "virtual_wan_links", ("members",), object_field="seq_num"),
    TypedSourceSpec("system virtual-wan-link health-check", "virtual_wan_links", ("health_checks",)),
    TypedSourceSpec("system virtual-wan-link health-check sla", "virtual_wan_links", ("health_checks", "sla"), ("name", "name"), "id"),
    TypedSourceSpec("system virtual-wan-link service sla", "virtual_wan_links", ("services", "sla"), ("", "id"), "health_check"),
    TypedSourceSpec("system virtual-wan-link service", "virtual_wan_links", ("services",), object_field="id"),
    TypedSourceSpec("vpn ssl settings", "ssl_vpn_settings", object_field=None),
    TypedSourceSpec("vpn ssl web realm", "ssl_vpn_realms", object_field="url_path"),
    TypedSourceSpec("vpn ssl client", "ssl_vpn_clients"),
    TypedSourceSpec("vpn ssl web user-bookmark", "ssl_vpn_user_bookmarks", object_field="owner_name"),
    TypedSourceSpec("vpn ssl web user-bookmark bookmarks", "ssl_vpn_user_bookmarks", ("bookmarks",), ("owner_name",), "name"),
    TypedSourceSpec("vpn ssl web user-bookmark bookmarks form-data", "ssl_vpn_user_bookmarks", ("bookmarks", "form_data"), ("owner_name", "name"), "name"),
    TypedSourceSpec("vpn ssl web user-group-bookmark", "ssl_vpn_user_group_bookmarks", object_field="owner_name"),
    TypedSourceSpec("vpn ssl web user-group-bookmark bookmarks", "ssl_vpn_user_group_bookmarks", ("bookmarks",), ("owner_name",), "name"),
    TypedSourceSpec("vpn ssl web user-group-bookmark bookmarks form-data", "ssl_vpn_user_group_bookmarks", ("bookmarks", "form_data"), ("owner_name", "name"), "name"),
    TypedSourceSpec("vpn ssl settings authentication-rule", "ssl_vpn_settings", ("authentication_rules",), object_field="id"),
    TypedSourceSpec("vpn ssl web portal", "ssl_vpn_portals"),
    TypedSourceSpec("vpn ssl web host-check-software", "ssl_vpn_host_check_software"),
    TypedSourceSpec("vpn ssl web host-check-software check-item-list", "ssl_vpn_host_check_software", ("check_items",), ("name",), "id"),
    TypedSourceSpec("user local", "local_users"),
    TypedSourceSpec("user group", "user_groups"),
    TypedSourceSpec("user adgrp", "fsso_groups"),
    TypedSourceSpec("user group match", "user_groups", ("matches",), ("name",), "id"),
    TypedSourceSpec("user group guest", "user_groups", ("guests",), ("name",), "id"),
    TypedSourceSpec("system admin", "administrators"),
    TypedSourceSpec("system accprofile", "admin_profiles"),
    TypedSourceSpec("system accprofile fwgrp-permission", "admin_profiles", ("firewall_permission",), ("name",), None),
    TypedSourceSpec("system accprofile loggrp-permission", "admin_profiles", ("log_permission",), ("name",), None),
    TypedSourceSpec("system accprofile netgrp-permission", "admin_profiles", ("network_permission",), ("name",), None),
    TypedSourceSpec("system accprofile sysgrp-permission", "admin_profiles", ("system_permission",), ("name",), None),
    TypedSourceSpec("system accprofile utmgrp-permission", "admin_profiles", ("utm_permission",), ("name",), None),
    TypedSourceSpec("ips sensor", "ips_sensors"),
    TypedSourceSpec("ips sensor entries", "ips_sensors", ("entries",), ("name",), "id"),
    TypedSourceSpec("ips sensor entries exempt-ip", "ips_sensors", ("entries", "exempt_ips"), ("name", "id"), "id"),
    TypedSourceSpec("firewall profile-group", "profile_groups"),
    TypedSourceSpec("system external-resource", "external_resources"),
    TypedSourceSpec("system ha", 'ha_settings', object_field=None),
    TypedSourceSpec("system global", 'global_settings', object_field=None),
    TypedSourceSpec("system dns", 'dns_settings', object_field=None),
    TypedSourceSpec("alertemail setting", "email_alert_settings", object_field=None),
    TypedSourceSpec("system email-server", "email_servers", object_field=None),
    TypedSourceSpec("system ntp", 'ntp_settings', object_field=None),
    TypedSourceSpec("system ntp ntpserver", 'ntp_settings', ("ntpservers",), (), "id"),
    TypedSourceSpec("system netflow", 'netflow_settings', object_field=None),
    TypedSourceSpec("system netflow collectors", 'netflow_settings', ("collectors",), (), "id"),
    TypedSourceSpec("system ha ha-mgmt-interfaces", 'ha_settings', ("ha_mgmt_interfaces",), (), "id"),
    TypedSourceSpec("system snmp sysinfo", "snmp_sysinfo", object_field=None),
    TypedSourceSpec("system snmp community", "snmp_communities", object_field="id"),
    TypedSourceSpec("system snmp community hosts", "snmp_communities", ("hosts",), ("id",), "id"),
    TypedSourceSpec("system snmp user", "snmp_users"),
    TypedSourceSpec("system fortiguard", "fortiguard", object_field=None),
    TypedSourceSpec("router bgp", 'bgp_settings', object_field=None),
    TypedSourceSpec("router bgp neighbor", 'bgp_settings', ("neighbors",), (), "ip"),
    TypedSourceSpec("router bgp neighbor-group", 'bgp_settings', ("neighbor_groups",), (), "ip"),
    TypedSourceSpec("router bgp network", 'bgp_settings', ("networks",), (), "id"),
    TypedSourceSpec("router bgp network6", 'bgp_settings', ("networks6",), (), "id"),
    TypedSourceSpec("router bgp redistribute", 'bgp_settings', ("redistribute",), (), "name"),
    TypedSourceSpec("router bgp redistribute6", 'bgp_settings', ("redistribute6",), (), "name"),
    TypedSourceSpec("router ospf", 'ospf_settings', object_field=None),
    TypedSourceSpec("router ospf area", 'ospf_settings', ("areas",), (), "id"),
    TypedSourceSpec("router ospf ospf-interface", 'ospf_settings', ("ospf_interfaces",), (), "name"),
    TypedSourceSpec("router ospf network", 'ospf_settings', ("networks",), (), "id"),
    TypedSourceSpec("router ospf redistribute", 'ospf_settings', ("redistribute",), (), "name"),
    TypedSourceSpec("router ospf6", 'ospf_ipv6_settings', object_field=None),
    TypedSourceSpec("router rip", 'rip_settings', object_field=None),
    TypedSourceSpec("router policy", "policy_routes", object_field="seq_num", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("router policy6", "policy_routes", object_field="seq_num", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("router prefix-list", "prefix_lists", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("router prefix-list rule", "prefix_lists", ("rules",), ("name",), "id", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("router prefix-list6", "prefix_lists", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("router prefix-list6 rule", "prefix_lists", ("rules",), ("name",), "id", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("router route-map", "route_maps"),
    TypedSourceSpec("router route-map rule", "route_maps", ("rules",), ("name",), "id"),
    TypedSourceSpec("router aspath-list", 'as_path_lists'),
    TypedSourceSpec("router aspath-list rule", 'as_path_lists', ("rules",), ("name",), "id"),
    TypedSourceSpec("router community-list", "community_lists"),
    TypedSourceSpec("router community-list rule", "community_lists", ("rules",), ("name",), "id"),
    TypedSourceSpec("router multicast", "router_multicast", object_field=None),
    TypedSourceSpec("firewall multicast-address", "multicast_addresses", filter_field="family", filter_value="ipv4"),
    TypedSourceSpec("firewall multicast-address6", "multicast_addresses", filter_field="family", filter_value="ipv6"),
    TypedSourceSpec("firewall multicast-policy", "multicast_policies", object_field="policy_id"),
    TypedSourceSpec("router multicast interface", "router_multicast", ("interfaces",), (), "name"),
    TypedSourceSpec("system ipam", 'ipam_settings', object_field=None),
    TypedSourceSpec("system ipam pools", 'ipam_settings', ("pools",)),
    TypedSourceSpec("system ipam pools exclude", 'ipam_settings', ("pools", "exclusions"), ("", "name"), "id"),
    TypedSourceSpec("system ipam rules", 'ipam_settings', ("rules",)),
    TypedSourceSpec("extender-controller extender", "fortiextenders"),
    TypedSourceSpec("firewall proxy-policy", "proxy_policies", object_field="policy_id"),
    TypedSourceSpec("firewall proxy-address", "proxy_addresses"),
    TypedSourceSpec("firewall auth-policy", "auth_policies", object_field="policy_id"),
    TypedSourceSpec("firewall shaper traffic-shaper", "traffic_shapers"),
    TypedSourceSpec("firewall ldb-monitor", "ldb_monitors"),
    TypedSourceSpec("antivirus profile", "antivirus_profiles"),
    TypedSourceSpec("antivirus settings", "antivirus_settings", object_field=None),
    *(TypedSourceSpec(f"antivirus profile {proto}", "antivirus_profiles", ("protocols",), ("name",), None, child_filter_field="protocol", child_filter_value=proto)
      for proto in ("http", "ftp", "imap", "pop3", "smtp", "mapi", "nntp", "cifs", "ssh")),
    TypedSourceSpec("webfilter profile", 'web_filter_profiles'),
    TypedSourceSpec("webfilter profile ftgd-wf", 'web_filter_profiles', ("ftgd_wf",), ("name",), None),
    TypedSourceSpec("webfilter profile ftgd-wf filters", 'web_filter_profiles', ("ftgd_filters",), ("name",), "id"),
    TypedSourceSpec("webfilter urlfilter", 'url_filter_tables', object_field="id"),
    TypedSourceSpec("webfilter urlfilter entries", 'url_filter_tables', ("entries",), ("id",), "id"),
    TypedSourceSpec("dnsfilter domain-filter", "dns_domain_filter_tables", object_field="id"),
    TypedSourceSpec("dnsfilter domain-filter entries", "dns_domain_filter_tables", ("entries",), ("id",), "id"),
    TypedSourceSpec("dlp sensitivity", "dlp_dependencies", filter_field="source_path", filter_value="dlp sensitivity"),
    TypedSourceSpec("dlp profile", "dlp_profiles"),
    TypedSourceSpec("dlp profile rule", "dlp_profiles", ("children",), ("name",)),
    TypedSourceSpec("dlp sensor", "dlp_dependencies", filter_field="source_path", filter_value="dlp sensor"),
    TypedSourceSpec(
        "dlp sensor entries", "dlp_dependencies", ("children",), ("name",),
        filter_field="source_path", filter_value="dlp sensor",
    ),
    TypedSourceSpec(
        "dlp sensor filter", "dlp_dependencies", ("children",), ("name",),
        filter_field="source_path", filter_value="dlp sensor",
    ),
    TypedSourceSpec("dlp dictionary", "dlp_dependencies", filter_field="source_path", filter_value="dlp dictionary"),
    TypedSourceSpec(
        "dlp dictionary entries", "dlp_dependencies", ("children",), ("name",),
        filter_field="source_path", filter_value="dlp dictionary",
    ),
    TypedSourceSpec("dlp data-type", "dlp_dependencies", filter_field="source_path", filter_value="dlp data-type"),
    TypedSourceSpec("dlp filepattern", "dlp_dependencies", filter_field="source_path", filter_value="dlp filepattern"),
    TypedSourceSpec(
        "dlp filepattern entries", "dlp_dependencies", ("children",), ("name",),
        filter_field="source_path", filter_value="dlp filepattern",
    ),
    TypedSourceSpec("system automation-trigger", "automation_triggers"),
    TypedSourceSpec("system automation-trigger fields", "automation_triggers", ("fields",), ("name",), "id"),
    TypedSourceSpec("system automation-action", "automation_actions"),
    TypedSourceSpec("system automation-action http-headers", "automation_actions", ("http_headers",), ("name",), "id"),
    TypedSourceSpec("system automation-stitch", "automation_stitches"),
    TypedSourceSpec("system automation-stitch actions", "automation_stitches", ("actions",), ("name",), "id"),
    TypedSourceSpec("webfilter ftgd-local-cat", 'web_filter_local_categories'),
    TypedSourceSpec("webfilter profile web", 'web_filter_profiles', ("web_settings",), ("name",), None),
    TypedSourceSpec("webfilter search-engine", 'web_filter_search_engines'),
    TypedSourceSpec("icap profile", "icap_profiles"),
    TypedSourceSpec("icap profile icap-headers", "icap_profiles", ("headers",), ("name",), "id"),
    TypedSourceSpec("virtual-patch profile", "virtual_patch_profiles"),
    TypedSourceSpec("endpoint-control fctems", 'forticlient_ems_entries', object_field="id"),
    TypedSourceSpec("firewall ssh setting", "ssh_settings", object_field=None),
    TypedSourceSpec("firewall ssh local-ca", "ssh_local_cas"),
    TypedSourceSpec("firewall ssh local-key", "ssh_local_keys"),
    TypedSourceSpec("webfilter ftgd-local-rating", 'web_filter_local_ratings', object_field="url"),
    TypedSourceSpec("webfilter override", 'web_filter_overrides', object_field="id"),
    TypedSourceSpec("dnsfilter profile", 'dns_filter_profiles'),
    TypedSourceSpec("dnsfilter profile ftgd-dns filters", 'dns_filter_profiles', ("ftgd_filters",), ("name",), "id"),
    TypedSourceSpec("application list", "application_lists"),
    TypedSourceSpec("application list entries", "application_lists", ("entries",), ("name",), "id"),
    TypedSourceSpec("file-filter profile", "file_filter_profiles"),
    TypedSourceSpec("file-filter profile rules", "file_filter_profiles", ("rules",), ("name",), "name"),
    TypedSourceSpec("emailfilter profile", 'email_filter_profiles'),
    TypedSourceSpec("voip profile", "voip_profiles"),
    TypedSourceSpec("voip profile sip", "voip_profiles", ("sip",), ("name",), None),
    TypedSourceSpec("waf profile", "waf_profiles"),
    *(TypedSourceSpec(path, "waf_profiles", ("children",), ("name",), None, child_filter_field="source_path", child_filter_value=path) for path in WAF_CHILD_PATHS),
    TypedSourceSpec("firewall ssl-ssh-profile", "ssl_ssh_profiles"),
    TypedSourceSpec("firewall ssl-ssh-profile ssl", "ssl_ssh_profiles", ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile https", "ssl_ssh_profiles", ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile ftps", "ssl_ssh_profiles", ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile imaps", "ssl_ssh_profiles", ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile pop3s", "ssl_ssh_profiles", ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile smtps", "ssl_ssh_profiles", ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile ssh", "ssl_ssh_profiles", ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile dot", "ssl_ssh_profiles", ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile ssl-exempt", "ssl_ssh_profiles", ("exemptions",), ("name",), "id"),
    TypedSourceSpec("user ldap", "ldap_servers"),
    TypedSourceSpec("user radius", "radius_servers"),
    TypedSourceSpec("user tacacs+", "tacacs_servers"),
    TypedSourceSpec("user fsso", "fsso_servers"),
    TypedSourceSpec("user fsso-polling", 'fsso_polling_entries', object_field="id"),
    TypedSourceSpec("user fortitoken", "fortitokens", object_field="serial_number"),
    TypedSourceSpec("user setting", "user_settings", object_field=None),
    TypedSourceSpec("user password-policy", "password_policies"),
    TypedSourceSpec("system password-policy", "system_password_policies", object_field=None),
    TypedSourceSpec("wireless-controller vap", "wireless_vaps"),
    TypedSourceSpec("wireless-controller wtp", "wireless_wtps", object_field="wtp_id"),
    TypedSourceSpec("wireless-controller wtp-profile", "wtp_profiles"),
    TypedSourceSpec("wireless-controller wtp-profile platform", "wtp_profiles", ("platform_config",), ("name",), None),
    TypedSourceSpec("wireless-controller wids-profile", "wids_profiles"),
    TypedSourceSpec("switch-controller managed-switch", "managed_switches", object_field="switch_id"),
    TypedSourceSpec("switch-controller fortilink-settings", "fortilink_settings"),
    TypedSourceSpec("switch-controller fortilink-settings nac-ports", "fortilink_settings", ("nac_ports",), ("name",), None),
    TypedSourceSpec("switch-controller security-policy 802-1X", "switch_8021x_policies"),
    TypedSourceSpec("switch-controller security-policy local-access", "switch_local_access_policies"),
    TypedSourceSpec("switch-controller managed-switch ports", "managed_switches", ("ports",), ("switch_id",), "port_name"),
    TypedSourceSpec("log syslogd setting", "syslog_settings", object_field=None, filter_field="syslog_name", filter_value="syslogd"),
    TypedSourceSpec("log syslogd2 setting", "syslog_settings", object_field=None, filter_field="syslog_name", filter_value="syslogd2"),
    TypedSourceSpec("log syslogd3 setting", "syslog_settings", object_field=None, filter_field="syslog_name", filter_value="syslogd3"),
    TypedSourceSpec("log syslogd4 setting", "syslog_settings", object_field=None, filter_field="syslog_name", filter_value="syslogd4"),
    TypedSourceSpec("log memory setting", "log_memory_settings", object_field=None),
    TypedSourceSpec("log disk setting", "log_disk_settings", object_field=None),
    TypedSourceSpec("log setting", "log_settings", object_field=None),
    TypedSourceSpec("log threat-weight", "log_threat_weights", object_field=None),
    TypedSourceSpec("log threat-weight level", "log_threat_weights", ("level",), (), None),
    TypedSourceSpec("log threat-weight ips", "log_threat_weights", ("ips",), (), None),
    TypedSourceSpec("log threat-weight malware", "log_threat_weights", ("malware",), (), None),
    TypedSourceSpec("log threat-weight web", "log_threat_weights", ("web",), (), "id"),
    TypedSourceSpec("log threat-weight application", "log_threat_weights", ("application",), (), "id"),
    TypedSourceSpec("user guest", "guest_users", object_field="id"),
    TypedSourceSpec("switch-controller port-policy", "switch_port_policies"),
    TypedSourceSpec("switch-controller lldp-profile", "switch_lldp_profiles"),
    TypedSourceSpec("switch-controller qos qos-policy", "switch_qos_policies"),
    TypedSourceSpec("switch-controller vlan-policy", "switch_vlan_policies"),
    TypedSourceSpec("vpn certificate local", "certificates", filter_field="store", filter_value="local"),
    TypedSourceSpec("vpn certificate ca", "certificates", filter_field="store", filter_value="ca"),
    TypedSourceSpec("vpn certificate remote", "certificates", filter_field="store", filter_value="remote"),
    TypedSourceSpec("certificate local", "certificates", filter_field="store", filter_value="local"),
    TypedSourceSpec("certificate ca", "certificates", filter_field="store", filter_value="ca"),
    TypedSourceSpec("certificate remote", "certificates", filter_field="store", filter_value="remote"),
    TypedSourceSpec("firewall local-in-policy", "local_in_policies", object_field="policy_id", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall local-in-policy6", "local_in_policies", object_field="policy_id", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("log fortianalyzer setting", "fortianalyzer_settings", object_field=None, filter_field="target_name", filter_value="fortianalyzer"),
    TypedSourceSpec("log fortianalyzer2 setting", "fortianalyzer_settings", object_field=None, filter_field="target_name", filter_value="fortianalyzer2"),
    TypedSourceSpec("log fortianalyzer3 setting", "fortianalyzer_settings", object_field=None, filter_field="target_name", filter_value="fortianalyzer3"),
    TypedSourceSpec("log fortiguard setting", "log_fortiguard_settings", object_field=None),
    TypedSourceSpec("system storage", 'system_storage_entries'),
    TypedSourceSpec("user saml", "saml_servers"),
)

_SPEC_BY_PATH = {spec.source_path: spec for spec in _SPECS}


def typed_source_paths() -> frozenset[str]:
    return frozenset(_SPEC_BY_PATH)


def supports_path(source_path: str) -> bool:
    return source_path in _SPEC_BY_PATH


def build_typed_source_inventory(config: FortiGateConfig, *, source_paths: set[str] | None = None) -> TypedSourceInventory:
    inventory: TypedSourceInventory = {}
    for spec in _SPECS:
        if source_paths is not None and spec.source_path not in source_paths:
            continue
        roots = getattr(config, spec.config_field)
        found: list[TypedSourceObject] = []
        for root in roots:
            if spec.filter_field and getattr(root, spec.filter_field) != spec.filter_value:
                continue
            root_vdom = getattr(root, "cli_vdom", getattr(root, "vdom", None))
            scope = getattr(root, "source_scope", None) or source_scope(getattr(root, "cli_scope", "vdom"), root_vdom)
            models = [(root, ())]
            for index, field in enumerate(spec.nested_fields):
                children = []
                parent_field = spec.parent_fields[index] if index < len(spec.parent_fields) else None
                for parent, ancestors in models:
                    parents = ancestors
                    if parent_field:
                        parent_name = _source_id(parent, parent_field)
                        if parent_name is not None:
                            parents = (*parents, parent_name)
                    value = getattr(parent, field)
                    children.extend((item, parents) for item in (value if isinstance(value, (list, tuple)) else [value]) if item is not None)
                models = children
            for model, parents in models:
                if spec.child_filter_field and getattr(model, spec.child_filter_field, None) != spec.child_filter_value:
                    continue
                object_name = _source_id(model, spec.object_field) if spec.object_field else None
                if not spec.nested_fields:
                    object_name = getattr(root, "source_key", None) or object_name
                if spec.object_field is not None and object_name is None:
                    continue
                identity = FGSourceIdentity(scope, spec.source_path, object_name, parents)
                found.append(TypedSourceObject(identity, model))
        inventory[spec.source_path] = tuple(found)
    return inventory


def _source_id(model: BaseModel | Mapping[str, Any], field: str) -> str | None:
    if isinstance(model, Mapping):
        value = model.get(field)
        return None if value is None else str(value)

    source_key = getattr(model, "source_key", None)
    if source_key is not None:
        return source_key
    value = getattr(model, field, None)
    if value is None:
        extra = getattr(model, "raw_extra", {})
        value = extra.get(f"unparsed_{field}")
    return None if value is None else str(value)


def find_typed_source_object(
    identity_index: Mapping[TypedSourceIdentity, tuple[TypedSourceObject, ...]],
    record: SourceObjectRecord,
) -> TypedSourceObject | None:
    candidates = identity_index.get(record.identity, ())
    return candidates[0] if len(candidates) == 1 else None


def build_typed_source_identity_index(
    inventory: Mapping[str, tuple[TypedSourceObject, ...]],
) -> TypedSourceIdentityIndex:
    candidates: dict[TypedSourceIdentity, list[TypedSourceObject]] = {}
    for typed_objects in inventory.values():
        for typed_object in typed_objects:
            candidates.setdefault(typed_object.identity, []).append(typed_object)
    return {identity: tuple(items) for identity, items in candidates.items()}


def extraction_status(
    typed_supported: bool, typed_object: TypedSourceObject | None,
    record: SourceObjectRecord | None = None,
) -> str:
    if record is not None and record.object_name is None and not record.commands:
        return "EMPTY_SECTION"
    if typed_object is None:
        return "MODEL_GAP" if typed_supported else "SOURCE_ONLY"
    return "TYPED_WITH_RAW_EXTRA" if getattr(typed_object.model, "raw_extra", {}) else "TYPED"
