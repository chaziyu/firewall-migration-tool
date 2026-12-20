// Junos presentation only; retain common report section IDs.
export const JUNIPER_COLUMNS: Record<string, string[]> = {
  "unresolved_references": ["scope", "object_name", "field", "reference", "resolution_status", "severity"],
  "juniper_reference_compatibility": ["scope", "object_name", "field", "reference", "resolved_target", "version_compatibility"],
  "group_inheritance": ["record_type", "target_path", "status", "origin", "source_group", "scope"],
  "inheritance": ["record_type", "target_path", "status", "origin", "source_group", "scope"],
  "effective_objects": ["name", "object_type", "owner", "source_presence", "scope"],
  "policies": [
    "rule_order",
    "name",
    "policy_scope",
    "source_zones",
    "source_addresses",
    "destination_zones",
    "destination_addresses",
    "applications",
    "dynamic_applications",
    "action",
    "effective_state",
    "scope"
  ],
  "nat": [
    "translation_type",
    "rule_set",
    "rule_order",
    "policy_name",
    "from_zones",
    "from_interfaces",
    "to_zones",
    "to_interfaces",
    "source_addresses",
    "destination_addresses",
    "translation_method",
    "pool_name",
    "translated_addresses",
    "scope"
  ],
  "interfaces": [
    "name",
    "kind",
    "ip",
    "zone",
    "vlanid",
    "management_access",
    "routing_instances",
    "effective_state",
    "scope"
  ],
  "interface_topology": [
    "name",
    "kind",
    "ip",
    "zone",
    "vlanid",
    "management_access",
    "routing_instances",
    "effective_state",
    "scope"
  ],
  "addresses": [
    "name",
    "type",
    "value",
    "address_book",
    "zone",
    "scope",
    "effective_state"
  ],
  "address_groups": [
    "name",
    "members",
    "address_book",
    "zone",
    "scope"
  ],
  "services": [
    "name",
    "term",
    "protocol",
    "port",
    "source_port",
    "scope"
  ],
  "service_groups": [
    "name",
    "members",
    "scope"
  ],
  "schedules": [
    "name",
    "daily",
    "weekdays",
    "start_date",
    "stop_date",
    "scope"
  ],
  "routes": [
    "destination",
    "next_hop",
    "next_table",
    "qualified",
    "route_action",
    "preference",
    "next_hop_preference",
    "routing_instance",
    "rib",
    "effective_state",
    "scope"
  ],
  "zones": [
    "name",
    "interfaces",
    "host_inbound_system_services",
    "host_inbound_protocols",
    "screen",
    "scope"
  ],
  "routing_instances": [
    "name",
    "instance_type",
    "interfaces",
    "import_policies",
    "export_policies",
    "scope"
  ],
  "juniper_firewall_filters": [
    "filter_name",
    "family",
    "source_order",
    "name",
    "matches",
    "actions",
    "scope"
  ],
  "juniper_nat_pools": [
    "name",
    "translation_type",
    "addresses",
    "address_ranges",
    "ports",
    "routing_instance",
    "scope"
  ],
  "juniper_address_books": [
    "name",
    "attached_zones",
    "address_count",
    "address_set_count",
    "scope"
  ],
  "vpn_tunnels": [
    "name",
    "attachment",
    "ike_gateway",
    "ipsec_policy",
    "effective_state",
    "scope"
  ],
  "ike_gateways": [
    "name",
    "address",
    "external_interface",
    "ike_policy",
    "version",
    "scope"
  ],
  "juniper_dhcp_pools": [
    "name",
    "family",
    "ranges",
    "routers",
    "name_servers",
    "lease_time",
    "routing_instance",
    "scope"
  ],
  "juniper_dhcp_relay": [
    "name",
    "interfaces",
    "server_groups",
    "routing_instance",
    "scope"
  ],
  "dhcp_servers": [
    "name",
    "family",
    "interfaces",
    "routing_instance",
    "scope"
  ],
  "juniper_redundancy_groups": [
    "name",
    "nodes",
    "interface_monitors",
    "ip_monitoring",
    "scope"
  ],
  "idp_policies": [
    "name",
    "rulebases",
    "context"
  ],
  "idp_rules": [
    "policy",
    "rulebase",
    "order",
    "name",
    "action",
    "severity",
    "context"
  ],
  "utm_policies": [
    "name",
    "settings",
    "context"
  ],
  "utm_profiles": [
    "name",
    "profile_type",
    "context"
  ]
}

export const JUNIPER_DETAILS: Record<string, Array<[string, string[]]>> = {
  "policies": [
    [
      "Match",
      [
        "policy_scope",
        "source_zones",
        "destination_zones",
        "source_addresses",
        "destination_addresses",
        "source_address_excluded",
        "destination_address_excluded",
        "applications",
        "dynamic_applications",
        "source_identities",
        "schedule",
        "unknown_match_conditions"
      ]
    ],
    [
      "Action and logging",
      [
        "action",
        "count",
        "log_session_init",
        "log_session_close",
        "application_services",
        "security_profile_references",
        "vpn_action",
        "vpn_reference",
        "unknown_then_options"
      ]
    ],
    [
      "Source state",
      [
        "effective_state",
        "provenance",
        "description"
      ]
    ]
  ],
  "nat": [
    [
      "Rule set",
      [
        "translation_type",
        "rule_set",
        "rule_order",
        "from_zones",
        "from_interfaces",
        "from_routing_instances",
        "to_zones",
        "to_interfaces",
        "to_routing_instances"
      ]
    ],
    [
      "Match",
      [
        "source_addresses",
        "destination_addresses",
        "source_address_names",
        "destination_address_names",
        "source_ports",
        "destination_ports",
        "protocols",
        "applications",
        "unknown_match_conditions"
      ]
    ],
    [
      "Translation",
      [
        "translation_method",
        "pool_name",
        "translation",
        "translated_addresses"
      ]
    ]
  ],
  "routes": [
    [
      "Configured route",
      [
        "destination",
        "rib",
        "routing_instance",
        "route_action",
        "preference",
        "metric",
        "tag"
      ]
    ],
    [
      "Next hop",
      [
        "next_hop",
        "next_table",
        "qualified",
        "next_hop_preference",
        "next_hop_metric"
      ]
    ],
    [
      "Source state",
      [
        "effective_state",
        "provenance"
      ]
    ]
  ]
}

export const JUNIPER_SECTION_GROUPS: Record<string, string[]> = {
  "Policies & NAT": [
    "juniper_nat_pools",
    "juniper_nat_proxy",
    "juniper_firewall_filters"
  ],
  "Objects": [
    "juniper_address_books"
  ],
  "Interfaces & Network": [
    "juniper_dhcp_relay",
    "juniper_dhcp_pools",
    "juniper_apbr_path_groups",
    "juniper_apbr_sla_rules"
  ],
  "Security Profiles": [
    "utm_policies",
    "utm_profiles",
    "idp_policies",
    "idp_rules",
    "juniper_screens",
    "juniper_ssl_proxy",
    "juniper_security_intelligence"
  ],
  "VPN": [
    "juniper_ike_policies",
    "juniper_ike_proposals",
    "juniper_ipsec_policies",
    "juniper_ipsec_proposals",
    "juniper_remote_access",
    "juniper_traffic_selectors"
  ],
  "Users & Auth": [
    "login_classes",
    "juniper_access_profiles",
    "juniper_firewall_users"
  ],
  "System & Logs": [
    "juniper_chassis_cluster",
    "juniper_redundancy_groups"
  ],
  "Diagnostics & Coverage": [
    "juniper_reference_compatibility",
    "effective_objects",
    "inheritance",
    "group_inheritance",
    "detailed_provenance"
  ]
}

export const JUNIPER_SECTION_LABELS: Record<string, string> = {
  "juniper_reference_compatibility": "Reference Compatibility",
  "unresolved_references": "Reference Findings",
  "group_inheritance": "Configuration Inheritance",
  "inheritance": "Effective Statements",
  "effective_objects": "Effective Objects",
  "detailed_provenance": "Detailed Provenance",
  "addresses": "Addresses",
  "address_groups": "Address Sets",
  "services": "Applications",
  "service_groups": "Application Sets",
  "schedules": "Schedulers",
  "juniper_address_books": "Address Books",
  "juniper_nat_pools": "NAT Pools",
  "juniper_nat_proxy": "Proxy ARP / NDP",
  "juniper_firewall_filters": "Firewall Filters",
  "juniper_dhcp_relay": "DHCP Relay",
  "juniper_dhcp_pools": "Address Assignment Pools",
  "juniper_apbr_path_groups": "APBR Path Groups",
  "juniper_apbr_sla_rules": "APBR SLA Rules",
  "utm_policies": "UTM Policies",
  "utm_profiles": "UTM Profiles",
  "idp_policies": "IDP Policies",
  "idp_rules": "IDP Rules",
  "juniper_screens": "Screen Profiles",
  "juniper_ssl_proxy": "SSL Proxy",
  "juniper_security_intelligence": "Security Intelligence",
  "juniper_ike_policies": "IKE Policies",
  "juniper_ike_proposals": "IKE Proposals",
  "juniper_ipsec_policies": "IPsec Policies",
  "juniper_ipsec_proposals": "IPsec Proposals",
  "juniper_remote_access": "Secure Connect / Remote Access",
  "juniper_traffic_selectors": "Traffic Selectors",
  "login_classes": "Login Classes",
  "juniper_access_profiles": "Access Profiles",
  "juniper_firewall_users": "Firewall Users",
  "juniper_chassis_cluster": "Chassis Cluster",
  "juniper_redundancy_groups": "Redundancy Groups",
  "nat": "NAT Rules",
  "policies": "Security Policies",
  "routes": "Static Routes",
  "ike_gateways": "IKE Gateways"
}
