from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from pydantic import BaseModel

from ..model._collections import collection_at
from ..model.common.scope import source_scope
from ..model.common.source_identity import FGSourceIdentity
from ..model.config import FortiGateConfig
from ..section_registry import WAF_CHILD_PATHS
from .source_inventory import SourceObjectRecord


@dataclass(frozen=True, slots=True)
class TypedSourceSpec:
    source_path: str
    config_path: tuple[str, str]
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
    TypedSourceSpec("dnsfilter profile ftgd-dns", ('security', 'dns_filter_profiles'), ("ftgd_dns",), ("name",), None),
    TypedSourceSpec("dnsfilter profile domain-filter", ('security', 'dns_filter_profiles'), ("domain_filter",), ("name",), None),
    TypedSourceSpec("webfilter profile override", ('security', 'web_filter_profiles'), ("override_settings",), ("name",), None),
    TypedSourceSpec("system session-ttl port", ('system', 'session_ttl_ports'), object_field="id"),
    TypedSourceSpec("authentication scheme", ('identity', 'authentication_schemes'), object_field="name"),
    TypedSourceSpec("authentication rule", ('identity', 'authentication_rules'), object_field="name"),
    TypedSourceSpec("firewall central-snat-map", ('nat', 'central_snat_rules'), object_field="policy_id"),
    TypedSourceSpec("system interface", ('network', 'interfaces')),
    TypedSourceSpec("system switch-interface", ('switching', 'software_switches')),
    TypedSourceSpec("system settings", ('system', 'system_settings'), object_field=None),
    TypedSourceSpec("system ike", ('vpn', 'ike_settings'), object_field=None),
    *(TypedSourceSpec(f"system ike dh-group-{group}", ('vpn', 'ike_settings'), ("dh_groups",), (), None) for group in range(1, 33)),
    TypedSourceSpec("system dhcp6 server", ('network', 'dhcp_servers'), object_field="id", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("system dhcp6 server ip-range", ('network', 'dhcp_servers'), ("ip_ranges",), ("id",), "id", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("system dhcp6 server prefix-range", ('network', 'dhcp_servers'), ("prefix_ranges",), ("id",), "id", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("system dhcp6 server options", ('network', 'dhcp_servers'), ("options",), ("id",), "id", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("system virtual-switch", ('switching', 'virtual_switches')),
    TypedSourceSpec("system virtual-switch port", ('switching', 'virtual_switches'), ("ports",), ("name",)),
    TypedSourceSpec("system physical-switch", ('switching', 'physical_switches')),
    TypedSourceSpec("system session-helper", ('firewall', 'session_helpers'), object_field="id"),
    TypedSourceSpec("user nac-policy", ('identity', 'nac_policies'), filter_field="source_path", filter_value="user nac-policy"),
    TypedSourceSpec("switch-controller nac-settings", ('identity', 'nac_policies'), object_field=None, filter_field="source_path", filter_value="switch-controller nac-settings"),
    TypedSourceSpec("firewall address6-template", ('objects', 'address_templates_ipv6')),
    TypedSourceSpec("firewall address6-template subnet-segment", ('objects', 'address_templates_ipv6'), ("segments",), ("name",), "id"),
    TypedSourceSpec("firewall address6-template subnet-segment values", ('objects', 'address_templates_ipv6'), ("segments", "values"), ("name", "id"), "name"),
    TypedSourceSpec("ips settings", ('security', 'ips_settings'), object_field=None),
    TypedSourceSpec("vpn kmip-server", ('certificates', 'kmip_servers')),
    TypedSourceSpec("vpn kmip-server server-list", ('certificates', 'kmip_servers'), ("server_list",), ("name",), "id"),
    TypedSourceSpec("user krb-keytab", ('certificates', 'kerberos_keytabs')),
    TypedSourceSpec("router setting", ('routing', 'router_settings'), object_field=None),
    TypedSourceSpec("system sdn-proxy", ('network', 'sdn_proxies')),
    TypedSourceSpec("firewall on-demand-sniffer", ('system', 'on_demand_sniffers')),
    TypedSourceSpec("system affinity-interrupt", ('system', 'affinity_interrupts'), object_field="id"),
    TypedSourceSpec("system serial-port", ('system', 'serial_ports')),
    TypedSourceSpec("firewall region", ('objects', 'firewall_regions'), object_field="id"),
    TypedSourceSpec("firewall vendor-mac", ('objects', 'vendor_macs'), object_field="id"),
    TypedSourceSpec("system interface secondaryip", ('network', 'interfaces'), ("secondary_ips",), ("name",), "id"),
    TypedSourceSpec("system interface ipv6", ('network', 'interfaces'), ("ipv6",), ("name",), None),
    TypedSourceSpec("system zone", ('network', 'zones')),
    TypedSourceSpec("system zone tagging", ('network', 'zones'), ("tagging",), ("name",)),
    TypedSourceSpec("firewall address", ('objects', 'addresses'), filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall address6", ('objects', 'addresses'), filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("firewall address tagging", ('objects', 'addresses'), ("tagging",), ("name",), filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall addrgrp", ('objects', 'address_groups'), filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall addrgrp6", ('objects', 'address_groups'), filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("firewall addrgrp tagging", ('objects', 'address_groups'), ("tagging",), ("name",), filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall wildcard-fqdn custom", ('objects', 'wildcard_fqdns')),
    TypedSourceSpec("firewall service category", ('objects', 'service_categories')),
    TypedSourceSpec("firewall service custom", ('objects', 'services')),
    TypedSourceSpec("firewall service group", ('objects', 'service_groups')),
    TypedSourceSpec("firewall schedule group", ('objects', 'schedule_groups')),
    TypedSourceSpec("firewall schedule onetime", ('objects', 'one_time_schedules')),
    TypedSourceSpec("firewall schedule recurring", ('objects', 'recurring_schedules')),
    TypedSourceSpec("firewall ippool", ('nat', 'ip_pools'), filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall ippool6", ('nat', 'ip_pools'), filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("firewall vip", ('nat', 'vips'), filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall vip6", ('nat', 'vips'), filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("firewall vip realservers", ('nat', 'vips'), ("realservers",), ("name",), "id", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall vipgrp", ('nat', 'vip_groups'), filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall vipgrp6", ('nat', 'vip_groups'), filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("firewall policy", ('firewall', 'firewall_policies'), object_field="policy_id"),
    TypedSourceSpec("firewall internet-service-name", ('objects', 'internet_service_names')),
    TypedSourceSpec("firewall internet-service-custom", ('objects', 'custom_internet_services')),
    TypedSourceSpec("firewall internet-service-custom entry", ('objects', 'custom_internet_services'), ("entries",), ("name",), "id"),
    TypedSourceSpec(
        "firewall internet-service-custom entry port-range",
        ('objects', 'custom_internet_services'),
        ("entries", "port_ranges"),
        ("name", "id"),
        "id",
    ),
    TypedSourceSpec("firewall DoS-policy", ('firewall', 'dos_policies'), object_field="policy_id"),
    TypedSourceSpec("firewall DoS-policy anomaly", ('firewall', 'dos_policies'), ("anomalies",), ("policy_id",), "name"),
    TypedSourceSpec("ips DoS", ('security', 'ips_dos_profiles')),
    TypedSourceSpec("ips DoS anomaly", ('security', 'ips_dos_profiles'), ("anomalies",), ("name",), "name"),
    TypedSourceSpec("router access-list", ('routing', 'router_access_lists')),
    TypedSourceSpec("router access-list rule", ('routing', 'router_access_lists'), ("rules",), ("name",), "id"),
    TypedSourceSpec("system dns-database", ('system', 'dns_databases')),
    TypedSourceSpec("system dns-database dns-entry", ('system', 'dns_databases'), ("dns_entries",), ("name",), "id"),
    TypedSourceSpec("firewall shaping-policy", ('network', 'shaping_policies'), object_field="policy_id"),
    TypedSourceSpec("firewall security-policy", ('firewall', 'security_policies'), object_field="policy_id"),
    TypedSourceSpec("firewall profile-protocol-options", ('security', 'protocol_options_profiles')),
    *(TypedSourceSpec(f"firewall profile-protocol-options {proto}", ('security', 'protocol_options_profiles'), ("protocols",), ("name",), None, child_filter_field="protocol", child_filter_value=proto)
      for proto in (
          "cifs", "dns", "ftp", "ftps", "http", "https", "imap", "imaps",
          "mapi", "nntp", "pop3", "pop3s", "smtp", "smtps", "ssh",
      )),
    TypedSourceSpec("firewall shaper per-ip-shaper", ('network', 'per_ip_shapers')),
    TypedSourceSpec("firewall shaping-profile", ('network', 'shaping_profiles')),
    TypedSourceSpec(
        "firewall shaping-profile shaping-entries",
        ('network', 'shaping_profiles'),
        ("shaping_entries",),
        ("name",),
        "id",
    ),
    TypedSourceSpec("firewall traffic-class", ('network', 'traffic_classes'), object_field="class_id"),
    TypedSourceSpec("router static", ('routing', 'static_routes'), object_field="seq_num", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("router static6", ('routing', 'static_routes'), object_field="seq_num", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("vpn ipsec phase1-interface", ('vpn', 'ipsec_phase1')),
    TypedSourceSpec("vpn ipsec phase1", ('vpn', 'ipsec_policy_phase1')),
    TypedSourceSpec("vpn ipsec phase2-interface", ('vpn', 'ipsec_phase2')),
    TypedSourceSpec("vpn ipsec phase2", ('vpn', 'ipsec_policy_phase2')),
    TypedSourceSpec("system dhcp server", ('network', 'dhcp_servers'), object_field="id", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("system dhcp server ip-range", ('network', 'dhcp_servers'), ("ip_ranges",), ("id",), "id", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("system dhcp server exclude-range", ('network', 'dhcp_servers'), ("exclude_ranges",), ("id",), "id", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("system dhcp server reserved-address", ('network', 'dhcp_servers'), ("reserved_addresses",), ("id",), "id", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("system sdwan", ('network', 'sdwan_settings'), object_field=None),
    TypedSourceSpec("system sdwan zone", ('network', 'sdwan_settings'), ("zones",), object_field="name"),
    TypedSourceSpec("system sdwan members", ('network', 'sdwan_settings'), ("members",), object_field="seq_num"),
    TypedSourceSpec("system sdwan health-check", ('network', 'sdwan_settings'), ("health_checks",)),
    TypedSourceSpec("system sdwan health-check sla", ('network', 'sdwan_settings'), ("health_checks", "sla"), ("name", "name"), "id"),
    TypedSourceSpec("system sdwan service sla", ('network', 'sdwan_settings'), ("services", "sla"), ("", "id"), "health_check"),
    TypedSourceSpec("system sdwan service", ('network', 'sdwan_settings'), ("services",), object_field="id"),
    TypedSourceSpec("system virtual-wan-link", ('network', 'virtual_wan_links'), object_field=None),
    TypedSourceSpec("system virtual-wan-link members", ('network', 'virtual_wan_links'), ("members",), object_field="seq_num"),
    TypedSourceSpec("system virtual-wan-link health-check", ('network', 'virtual_wan_links'), ("health_checks",)),
    TypedSourceSpec("system virtual-wan-link health-check sla", ('network', 'virtual_wan_links'), ("health_checks", "sla"), ("name", "name"), "id"),
    TypedSourceSpec("system virtual-wan-link service sla", ('network', 'virtual_wan_links'), ("services", "sla"), ("", "id"), "health_check"),
    TypedSourceSpec("system virtual-wan-link service", ('network', 'virtual_wan_links'), ("services",), object_field="id"),
    TypedSourceSpec("vpn ssl settings", ('vpn', 'ssl_vpn_settings'), object_field=None),
    TypedSourceSpec("vpn ssl web realm", ('vpn', 'ssl_vpn_realms'), object_field="url_path"),
    TypedSourceSpec("vpn ssl client", ('vpn', 'ssl_vpn_clients')),
    TypedSourceSpec("vpn ssl web user-bookmark", ('vpn', 'ssl_vpn_user_bookmarks'), object_field="owner_name"),
    TypedSourceSpec("vpn ssl web user-bookmark bookmarks", ('vpn', 'ssl_vpn_user_bookmarks'), ("bookmarks",), ("owner_name",), "name"),
    TypedSourceSpec("vpn ssl web user-bookmark bookmarks form-data", ('vpn', 'ssl_vpn_user_bookmarks'), ("bookmarks", "form_data"), ("owner_name", "name"), "name"),
    TypedSourceSpec("vpn ssl web user-group-bookmark", ('vpn', 'ssl_vpn_user_group_bookmarks'), object_field="owner_name"),
    TypedSourceSpec("vpn ssl web user-group-bookmark bookmarks", ('vpn', 'ssl_vpn_user_group_bookmarks'), ("bookmarks",), ("owner_name",), "name"),
    TypedSourceSpec("vpn ssl web user-group-bookmark bookmarks form-data", ('vpn', 'ssl_vpn_user_group_bookmarks'), ("bookmarks", "form_data"), ("owner_name", "name"), "name"),
    TypedSourceSpec("vpn ssl settings authentication-rule", ('vpn', 'ssl_vpn_settings'), ("authentication_rules",), object_field="id"),
    TypedSourceSpec("vpn ssl web portal", ('vpn', 'ssl_vpn_portals')),
    TypedSourceSpec("vpn ssl web host-check-software", ('vpn', 'ssl_vpn_host_check_software')),
    TypedSourceSpec("vpn ssl web host-check-software check-item-list", ('vpn', 'ssl_vpn_host_check_software'), ("check_items",), ("name",), "id"),
    TypedSourceSpec("user local", ('identity', 'local_users')),
    TypedSourceSpec("user group", ('identity', 'user_groups')),
    TypedSourceSpec("user adgrp", ('identity', 'fsso_groups')),
    TypedSourceSpec("user group match", ('identity', 'user_groups'), ("matches",), ("name",), "id"),
    TypedSourceSpec("user group guest", ('identity', 'user_groups'), ("guests",), ("name",), "id"),
    TypedSourceSpec("system admin", ('system', 'administrators')),
    TypedSourceSpec("system accprofile", ('system', 'admin_profiles')),
    TypedSourceSpec("system accprofile fwgrp-permission", ('system', 'admin_profiles'), ("firewall_permission",), ("name",), None),
    TypedSourceSpec("system accprofile loggrp-permission", ('system', 'admin_profiles'), ("log_permission",), ("name",), None),
    TypedSourceSpec("system accprofile netgrp-permission", ('system', 'admin_profiles'), ("network_permission",), ("name",), None),
    TypedSourceSpec("system accprofile sysgrp-permission", ('system', 'admin_profiles'), ("system_permission",), ("name",), None),
    TypedSourceSpec("system accprofile utmgrp-permission", ('system', 'admin_profiles'), ("utm_permission",), ("name",), None),
    TypedSourceSpec("ips sensor", ('security', 'ips_sensors')),
    TypedSourceSpec("ips sensor entries", ('security', 'ips_sensors'), ("entries",), ("name",), "id"),
    TypedSourceSpec("ips sensor entries exempt-ip", ('security', 'ips_sensors'), ("entries", "exempt_ips"), ("name", "id"), "id"),
    TypedSourceSpec("firewall profile-group", ('security', 'profile_groups')),
    TypedSourceSpec("system external-resource", ('objects', 'external_resources')),
    TypedSourceSpec("system ha", ('system', 'ha_settings'), object_field=None),
    TypedSourceSpec("system global", ('system', 'global_settings'), object_field=None),
    TypedSourceSpec("system dns", ('system', 'dns_settings'), object_field=None),
    TypedSourceSpec("alertemail setting", ('system', 'email_alert_settings'), object_field=None),
    TypedSourceSpec("system email-server", ('system', 'email_servers'), object_field=None),
    TypedSourceSpec("system ntp", ('system', 'ntp_settings'), object_field=None),
    TypedSourceSpec("system ntp ntpserver", ('system', 'ntp_settings'), ("ntpservers",), (), "id"),
    TypedSourceSpec("system netflow", ('logging', 'netflow_settings'), object_field=None),
    TypedSourceSpec("system netflow collectors", ('logging', 'netflow_settings'), ("collectors",), (), "id"),
    TypedSourceSpec("system ha ha-mgmt-interfaces", ('system', 'ha_settings'), ("ha_mgmt_interfaces",), (), "id"),
    TypedSourceSpec("system snmp sysinfo", ('system', 'snmp_sysinfo'), object_field=None),
    TypedSourceSpec("system snmp community", ('system', 'snmp_communities'), object_field="id"),
    TypedSourceSpec("system snmp community hosts", ('system', 'snmp_communities'), ("hosts",), ("id",), "id"),
    TypedSourceSpec("system snmp user", ('system', 'snmp_users')),
    TypedSourceSpec("system fortiguard", ('system', 'fortiguard'), object_field=None),
    TypedSourceSpec("router bgp", ('routing', 'bgp_settings'), object_field=None),
    TypedSourceSpec("router bgp neighbor", ('routing', 'bgp_settings'), ("neighbors",), (), "ip"),
    TypedSourceSpec("router bgp neighbor-group", ('routing', 'bgp_settings'), ("neighbor_groups",), (), "ip"),
    TypedSourceSpec("router bgp network", ('routing', 'bgp_settings'), ("networks",), (), "id"),
    TypedSourceSpec("router bgp network6", ('routing', 'bgp_settings'), ("networks6",), (), "id"),
    TypedSourceSpec("router bgp redistribute", ('routing', 'bgp_settings'), ("redistribute",), (), "name"),
    TypedSourceSpec("router bgp redistribute6", ('routing', 'bgp_settings'), ("redistribute6",), (), "name"),
    TypedSourceSpec("router ospf", ('routing', 'ospf_settings'), object_field=None),
    TypedSourceSpec("router ospf area", ('routing', 'ospf_settings'), ("areas",), (), "id"),
    TypedSourceSpec("router ospf ospf-interface", ('routing', 'ospf_settings'), ("ospf_interfaces",), (), "name"),
    TypedSourceSpec("router ospf network", ('routing', 'ospf_settings'), ("networks",), (), "id"),
    TypedSourceSpec("router ospf redistribute", ('routing', 'ospf_settings'), ("redistribute",), (), "name"),
    TypedSourceSpec("router ospf6", ('routing', 'ospf_ipv6_settings'), object_field=None),
    TypedSourceSpec("router rip", ('routing', 'rip_settings'), object_field=None),
    TypedSourceSpec("router policy", ('routing', 'policy_routes'), object_field="seq_num", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("router policy6", ('routing', 'policy_routes'), object_field="seq_num", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("router prefix-list", ('routing', 'prefix_lists'), filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("router prefix-list rule", ('routing', 'prefix_lists'), ("rules",), ("name",), "id", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("router prefix-list6", ('routing', 'prefix_lists'), filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("router prefix-list6 rule", ('routing', 'prefix_lists'), ("rules",), ("name",), "id", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("router route-map", ('routing', 'route_maps')),
    TypedSourceSpec("router route-map rule", ('routing', 'route_maps'), ("rules",), ("name",), "id"),
    TypedSourceSpec("router aspath-list", ('routing', 'as_path_lists')),
    TypedSourceSpec("router aspath-list rule", ('routing', 'as_path_lists'), ("rules",), ("name",), "id"),
    TypedSourceSpec("router community-list", ('routing', 'community_lists')),
    TypedSourceSpec("router community-list rule", ('routing', 'community_lists'), ("rules",), ("name",), "id"),
    TypedSourceSpec("router multicast", ('routing', 'router_multicast'), object_field=None),
    TypedSourceSpec("firewall multicast-address", ('objects', 'multicast_addresses'), filter_field="family", filter_value="ipv4"),
    TypedSourceSpec("firewall multicast-address6", ('objects', 'multicast_addresses'), filter_field="family", filter_value="ipv6"),
    TypedSourceSpec("firewall multicast-policy", ('firewall', 'multicast_policies'), object_field="policy_id"),
    TypedSourceSpec("router multicast interface", ('routing', 'router_multicast'), ("interfaces",), (), "name"),
    TypedSourceSpec("system ipam", ('network', 'ipam_settings'), object_field=None),
    TypedSourceSpec("system ipam pools", ('network', 'ipam_settings'), ("pools",)),
    TypedSourceSpec("system ipam pools exclude", ('network', 'ipam_settings'), ("pools", "exclusions"), ("", "name"), "id"),
    TypedSourceSpec("system ipam rules", ('network', 'ipam_settings'), ("rules",)),
    TypedSourceSpec("extender-controller extender", ('network', 'fortiextenders')),
    TypedSourceSpec("firewall proxy-policy", ('firewall', 'proxy_policies'), object_field="policy_id"),
    TypedSourceSpec("firewall proxy-address", ('objects', 'proxy_addresses')),
    TypedSourceSpec("firewall auth-policy", ('identity', 'auth_policies'), object_field="policy_id"),
    TypedSourceSpec("firewall shaper traffic-shaper", ('network', 'traffic_shapers')),
    TypedSourceSpec("firewall ldb-monitor", ('nat', 'ldb_monitors')),
    TypedSourceSpec("antivirus profile", ('security', 'antivirus_profiles')),
    TypedSourceSpec("antivirus settings", ('security', 'antivirus_settings'), object_field=None),
    *(TypedSourceSpec(f"antivirus profile {proto}", ('security', 'antivirus_profiles'), ("protocols",), ("name",), None, child_filter_field="protocol", child_filter_value=proto)
      for proto in ("http", "ftp", "imap", "pop3", "smtp", "mapi", "nntp", "cifs", "ssh")),
    TypedSourceSpec("webfilter profile", ('security', 'web_filter_profiles')),
    TypedSourceSpec("webfilter profile ftgd-wf", ('security', 'web_filter_profiles'), ("ftgd_wf",), ("name",), None),
    TypedSourceSpec("webfilter profile ftgd-wf filters", ('security', 'web_filter_profiles'), ("ftgd_filters",), ("name",), "id"),
    TypedSourceSpec("webfilter urlfilter", ('security', 'url_filter_tables'), object_field="id"),
    TypedSourceSpec("webfilter urlfilter entries", ('security', 'url_filter_tables'), ("entries",), ("id",), "id"),
    TypedSourceSpec("dnsfilter domain-filter", ('security', 'dns_domain_filter_tables'), object_field="id"),
    TypedSourceSpec("dnsfilter domain-filter entries", ('security', 'dns_domain_filter_tables'), ("entries",), ("id",), "id"),
    TypedSourceSpec("dlp sensitivity", ('security', 'dlp_dependencies'), filter_field="source_path", filter_value="dlp sensitivity"),
    TypedSourceSpec("dlp profile", ('security', 'dlp_profiles')),
    TypedSourceSpec("dlp profile rule", ('security', 'dlp_profiles'), ("children",), ("name",)),
    TypedSourceSpec("dlp sensor", ('security', 'dlp_dependencies'), filter_field="source_path", filter_value="dlp sensor"),
    TypedSourceSpec(
        "dlp sensor entries", ('security', 'dlp_dependencies'), ("children",), ("name",),
        filter_field="source_path", filter_value="dlp sensor",
    ),
    TypedSourceSpec(
        "dlp sensor filter", ('security', 'dlp_dependencies'), ("children",), ("name",),
        filter_field="source_path", filter_value="dlp sensor",
    ),
    TypedSourceSpec("dlp dictionary", ('security', 'dlp_dependencies'), filter_field="source_path", filter_value="dlp dictionary"),
    TypedSourceSpec(
        "dlp dictionary entries", ('security', 'dlp_dependencies'), ("children",), ("name",),
        filter_field="source_path", filter_value="dlp dictionary",
    ),
    TypedSourceSpec("dlp data-type", ('security', 'dlp_dependencies'), filter_field="source_path", filter_value="dlp data-type"),
    TypedSourceSpec("dlp filepattern", ('security', 'dlp_dependencies'), filter_field="source_path", filter_value="dlp filepattern"),
    TypedSourceSpec(
        "dlp filepattern entries", ('security', 'dlp_dependencies'), ("children",), ("name",),
        filter_field="source_path", filter_value="dlp filepattern",
    ),
    TypedSourceSpec("system automation-trigger", ('automation', 'automation_triggers')),
    TypedSourceSpec("system automation-trigger fields", ('automation', 'automation_triggers'), ("fields",), ("name",), "id"),
    TypedSourceSpec("system automation-action", ('automation', 'automation_actions')),
    TypedSourceSpec("system automation-action http-headers", ('automation', 'automation_actions'), ("http_headers",), ("name",), "id"),
    TypedSourceSpec("system automation-stitch", ('automation', 'automation_stitches')),
    TypedSourceSpec("system automation-stitch actions", ('automation', 'automation_stitches'), ("actions",), ("name",), "id"),
    TypedSourceSpec("webfilter ftgd-local-cat", ('security', 'web_filter_local_categories')),
    TypedSourceSpec("webfilter profile web", ('security', 'web_filter_profiles'), ("web_settings",), ("name",), None),
    TypedSourceSpec("webfilter search-engine", ('security', 'web_filter_search_engines')),
    TypedSourceSpec("icap profile", ('security', 'icap_profiles')),
    TypedSourceSpec("icap profile icap-headers", ('security', 'icap_profiles'), ("headers",), ("name",), "id"),
    TypedSourceSpec("virtual-patch profile", ('security', 'virtual_patch_profiles')),
    TypedSourceSpec("endpoint-control fctems", ('identity', 'forticlient_ems_entries'), object_field="id"),
    TypedSourceSpec("firewall ssh setting", ('certificates', 'ssh_settings'), object_field=None),
    TypedSourceSpec("firewall ssh local-ca", ('certificates', 'ssh_local_cas')),
    TypedSourceSpec("firewall ssh local-key", ('certificates', 'ssh_local_keys')),
    TypedSourceSpec("webfilter ftgd-local-rating", ('security', 'web_filter_local_ratings'), object_field="url"),
    TypedSourceSpec("webfilter override", ('security', 'web_filter_overrides'), object_field="id"),
    TypedSourceSpec("dnsfilter profile", ('security', 'dns_filter_profiles')),
    TypedSourceSpec("dnsfilter profile ftgd-dns filters", ('security', 'dns_filter_profiles'), ("ftgd_filters",), ("name",), "id"),
    TypedSourceSpec("application list", ('security', 'application_lists')),
    TypedSourceSpec("application list entries", ('security', 'application_lists'), ("entries",), ("name",), "id"),
    TypedSourceSpec("file-filter profile", ('security', 'file_filter_profiles')),
    TypedSourceSpec("file-filter profile rules", ('security', 'file_filter_profiles'), ("rules",), ("name",), "name"),
    TypedSourceSpec("emailfilter profile", ('security', 'email_filter_profiles')),
    TypedSourceSpec("voip profile", ('security', 'voip_profiles')),
    TypedSourceSpec("voip profile sip", ('security', 'voip_profiles'), ("sip",), ("name",), None),
    TypedSourceSpec("waf profile", ('security', 'waf_profiles')),
    *(TypedSourceSpec(path, ('security', 'waf_profiles'), ("children",), ("name",), None, child_filter_field="source_path", child_filter_value=path) for path in WAF_CHILD_PATHS),
    TypedSourceSpec("firewall ssl-ssh-profile", ('security', 'ssl_ssh_profiles')),
    TypedSourceSpec("firewall ssl-ssh-profile ssl", ('security', 'ssl_ssh_profiles'), ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile https", ('security', 'ssl_ssh_profiles'), ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile ftps", ('security', 'ssl_ssh_profiles'), ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile imaps", ('security', 'ssl_ssh_profiles'), ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile pop3s", ('security', 'ssl_ssh_profiles'), ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile smtps", ('security', 'ssl_ssh_profiles'), ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile ssh", ('security', 'ssl_ssh_profiles'), ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile dot", ('security', 'ssl_ssh_profiles'), ("protocols",), ("name",), None),
    TypedSourceSpec("firewall ssl-ssh-profile ssl-exempt", ('security', 'ssl_ssh_profiles'), ("exemptions",), ("name",), "id"),
    TypedSourceSpec("user ldap", ('identity', 'ldap_servers')),
    TypedSourceSpec("user radius", ('identity', 'radius_servers')),
    TypedSourceSpec("user tacacs+", ('identity', 'tacacs_servers')),
    TypedSourceSpec("user fsso", ('identity', 'fsso_servers')),
    TypedSourceSpec("user fsso-polling", ('identity', 'fsso_polling_entries'), object_field="id"),
    TypedSourceSpec("user fortitoken", ('identity', 'fortitokens'), object_field="serial_number"),
    TypedSourceSpec("user setting", ('identity', 'user_settings'), object_field=None),
    TypedSourceSpec("user password-policy", ('identity', 'password_policies')),
    TypedSourceSpec("system password-policy", ('identity', 'system_password_policies'), object_field=None),
    TypedSourceSpec("wireless-controller vap", ('wireless', 'wireless_vaps')),
    TypedSourceSpec("wireless-controller wtp", ('wireless', 'wireless_wtps'), object_field="wtp_id"),
    TypedSourceSpec("wireless-controller wtp-profile", ('wireless', 'wtp_profiles')),
    TypedSourceSpec("wireless-controller wtp-profile platform", ('wireless', 'wtp_profiles'), ("platform_config",), ("name",), None),
    TypedSourceSpec("wireless-controller wids-profile", ('wireless', 'wids_profiles')),
    TypedSourceSpec("switch-controller managed-switch", ('switching', 'managed_switches'), object_field="switch_id"),
    TypedSourceSpec("switch-controller fortilink-settings", ('switching', 'fortilink_settings')),
    TypedSourceSpec("switch-controller fortilink-settings nac-ports", ('switching', 'fortilink_settings'), ("nac_ports",), ("name",), None),
    TypedSourceSpec("switch-controller security-policy 802-1X", ('switching', 'switch_8021x_policies')),
    TypedSourceSpec("switch-controller security-policy local-access", ('switching', 'switch_local_access_policies')),
    TypedSourceSpec("switch-controller managed-switch ports", ('switching', 'managed_switches'), ("ports",), ("switch_id",), "port_name"),
    TypedSourceSpec("log syslogd setting", ('logging', 'syslog_settings'), object_field=None, filter_field="syslog_name", filter_value="syslogd"),
    TypedSourceSpec("log syslogd2 setting", ('logging', 'syslog_settings'), object_field=None, filter_field="syslog_name", filter_value="syslogd2"),
    TypedSourceSpec("log syslogd3 setting", ('logging', 'syslog_settings'), object_field=None, filter_field="syslog_name", filter_value="syslogd3"),
    TypedSourceSpec("log syslogd4 setting", ('logging', 'syslog_settings'), object_field=None, filter_field="syslog_name", filter_value="syslogd4"),
    TypedSourceSpec("log memory setting", ('logging', 'log_memory_settings'), object_field=None),
    TypedSourceSpec("log disk setting", ('logging', 'log_disk_settings'), object_field=None),
    TypedSourceSpec("log setting", ('logging', 'log_settings'), object_field=None),
    TypedSourceSpec("log threat-weight", ('logging', 'log_threat_weights'), object_field=None),
    TypedSourceSpec("log threat-weight level", ('logging', 'log_threat_weights'), ("level",), (), None),
    TypedSourceSpec("log threat-weight ips", ('logging', 'log_threat_weights'), ("ips",), (), None),
    TypedSourceSpec("log threat-weight malware", ('logging', 'log_threat_weights'), ("malware",), (), None),
    TypedSourceSpec("log threat-weight web", ('logging', 'log_threat_weights'), ("web",), (), "id"),
    TypedSourceSpec("log threat-weight application", ('logging', 'log_threat_weights'), ("application",), (), "id"),
    TypedSourceSpec("user guest", ('identity', 'guest_users'), object_field="id"),
    TypedSourceSpec("switch-controller port-policy", ('switching', 'switch_port_policies')),
    TypedSourceSpec("switch-controller lldp-profile", ('switching', 'switch_lldp_profiles')),
    TypedSourceSpec("switch-controller qos qos-policy", ('switching', 'switch_qos_policies')),
    TypedSourceSpec("switch-controller vlan-policy", ('switching', 'switch_vlan_policies')),
    TypedSourceSpec("vpn certificate local", ('certificates', 'certificates'), filter_field="store", filter_value="local"),
    TypedSourceSpec("vpn certificate ca", ('certificates', 'certificates'), filter_field="store", filter_value="ca"),
    TypedSourceSpec("vpn certificate remote", ('certificates', 'certificates'), filter_field="store", filter_value="remote"),
    TypedSourceSpec("certificate local", ('certificates', 'certificates'), filter_field="store", filter_value="local"),
    TypedSourceSpec("certificate ca", ('certificates', 'certificates'), filter_field="store", filter_value="ca"),
    TypedSourceSpec("certificate remote", ('certificates', 'certificates'), filter_field="store", filter_value="remote"),
    TypedSourceSpec("firewall local-in-policy", ('firewall', 'local_in_policies'), object_field="policy_id", filter_field="address_family", filter_value="ipv4"),
    TypedSourceSpec("firewall local-in-policy6", ('firewall', 'local_in_policies'), object_field="policy_id", filter_field="address_family", filter_value="ipv6"),
    TypedSourceSpec("log fortianalyzer setting", ('logging', 'fortianalyzer_settings'), object_field=None, filter_field="target_name", filter_value="fortianalyzer"),
    TypedSourceSpec("log fortianalyzer2 setting", ('logging', 'fortianalyzer_settings'), object_field=None, filter_field="target_name", filter_value="fortianalyzer2"),
    TypedSourceSpec("log fortianalyzer3 setting", ('logging', 'fortianalyzer_settings'), object_field=None, filter_field="target_name", filter_value="fortianalyzer3"),
    TypedSourceSpec("log fortiguard setting", ('logging', 'log_fortiguard_settings'), object_field=None),
    TypedSourceSpec("system storage", ('system', 'system_storage_entries')),
    TypedSourceSpec("user saml", ('identity', 'saml_servers')),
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
        roots = collection_at(config, spec.config_path)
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
