"""Presentation metadata for typed Check Point source and derived views."""

SOURCE_SHEETS = {
    "Domains": "domains", "Hosts": "hosts", "Networks": "networks",
    "Address Ranges": "address_ranges", "DNS Domains": "dns_domains",
    "Wildcard Addresses": "wildcard_addresses", "Dynamic Objects": "dynamic_addresses",
    "Updatable Objects": "updatable_objects", "Address Groups": "groups",
    "Groups With Exclusion": "groups_with_exclusion", "Services": "services",
    "Service Groups": "service_groups", "Applications": "applications",
    "Times": "times", "Time Groups": "time_groups", "Security Zones": "security_zones",
    "Users": "users", "User Groups": "user_groups", "Access Roles": "access_roles",
    "Permission Profiles": "permission_profiles", "Administrators": "administrators",
    "Gateways": "gateways", "Clusters": "clusters", "Interoperable Devices": "interoperable_devices",
    "VPN Communities": "vpn_communities", "VPN Domains": "vpn_domains",
    "Policy Packages": "policy_packages", "Access Layers": "access_layers",
    "Access Sections": "access_sections", "Access Rules": "access_rules",
    "NAT Sections": "nat_sections", "NAT Rules": "nat_rules",
    "Threat Prevention Profiles": "threat_profiles", "Threat Layers": "threat_layers",
    "Threat Sections": "threat_sections", "Threat Prevention Rules": "threat_rules",
    "Threat Prevention Exceptions": "threat_rule_exceptions", "HTTPS Inspection Rules": "https_inspection_rules",
    "Implied Rules": "implied_rules", "Mobile Access Rules": "mobile_access_rules",
    "Gaia Interfaces": "gaia_interfaces", "Static Routes": "gaia_static_routes",
    "Gaia DHCP Servers": "gaia_dhcp_servers", "Gaia Users": "gaia_users",
    "Gaia RBA Roles": "gaia_rba_roles", "Gaia RBA Assignments": "gaia_rba_user_assignments",
    "VTIs": "vtis",
}
DERIVED_SHEETS = ("NAT Migration Views", "Policy Traversal", "Interfaces", "VPN Community Inspector", "Unresolved References")
SHEET_ORDER = ("Summary", "Config Findings", "Collection Coverage", "Scope", *SOURCE_SHEETS,
               "Derived Coverage", *DERIVED_SHEETS,
               "Source Inventory", "Unsupported Source")
SHEET_HEADERS = {
    "Collection Coverage": ("Command", "Source Plane", "Domain", "Package", "Layer", "Status", "Complete", "Error"),
    "Scope": ("Selected Scope", "Value"),
    "Config Findings": ("Severity", "Area", "Object", "Scope", "Finding", "Code", "Domain", "Object Type", "UID", "Field", "Command", "Reference", "Source Sheet"),
    "Derived Coverage": ("Derived View", "Source Complete", "Coverage Unknown", "Incomplete Commands"),
    "NAT Migration Views": ("Source Kind", "Source Owner", "Translation Classification", "Resolved Source", "Resolved Destination", "Resolved Translation", "Issues", "Domain", "Package", "Rule Order", "Enabled", "Original Service", "Translated Destination", "Translated Service", "Install On", "Reconciled Owner UID", "Reconciled Rule UIDs", "Effective Precedence", "Ordering Evidence", "Stored Position"),
    "Policy Traversal": ("Package", "Layer", "Section", "Rule", "Source Rule Order", "Derived Traversal Position", "Parent Rule", "Inline Depth", "Issues", "Domain", "Rule UID", "Enabled", "VPN", "Track", "Time", "Install On", "Source Negated", "Destination Negated", "Service Negated", "Content Negated", "Ordering Evidence", "Stored Position"),
    "Interfaces": ("Device", "Device Kind", "Interface", "Resolved Zone", "Zone Assignment Source", "Management Source Present", "Gaia Source Present", "Topology Issues", "IPv4", "IPv6", "Gaia State", "Parent Interface", "VLAN ID", "Bond Members", "Bond Mode", "Anti-Spoofing", "Routing Instance", "IPv6 Mask Length", "Link Speed", "Speed", "Duplex", "Auto Negotiation", "MTU", "Label", "Depend On", "Monitor Mode", "Original MAC Address", "Bond Group", "Bond Member Of", "Bond Ports", "Bond LACP Rate", "Bond Xmit Hash Policy", "Bond MII Interval", "Bond Up Delay", "Bond Down Delay", "Bond Primary", "Duplicity", "Native Interface Candidate Evidence", "Normalized Interface Candidate Evidence"),
    "VPN Community Inspector": ("Community", "Community Type", "Gateways", "Clusters", "Interoperable Devices", "Centers", "Satellites", "VPN Domains", "VTIs", "Route Based", "Issues"),
    "Unresolved References": ("Source", "Field", "Reference", "Status", "Issue"),
    "Source Inventory": ("Source Plane", "Domain", "Domain UID", "Command", "Object Type", "UID", "Name", "Package", "Layer", "Gateway", "Order", "Explicit Fields", "Source Values", "Additional Settings", "Extraction Status"),
    "Unsupported Source": ("Source Area / Command", "Scope", "Object Count", "Reason / Status", "Inventory Reference"),
}
TECHNICAL_COLUMNS_BY_SHEET = {sheet: ("Source Explicit Fields", "Additional Settings") for sheet in SOURCE_SHEETS}
HIDDEN_UID_COLUMNS = ("Domain UID", "UID", "Package UID", "Layer UID", "Parent Layer Uid", "Parent Rule Uid", "Gateway Uid", "Section Uids")
HIDDEN_COLUMNS_BY_DEFAULT = {sheet: (*HIDDEN_UID_COLUMNS, *TECHNICAL_COLUMNS_BY_SHEET[sheet]) for sheet in SOURCE_SHEETS}
DERIVED_COLUMNS_BY_SHEET = {sheet: headers for sheet, headers in SHEET_HEADERS.items() if sheet in DERIVED_SHEETS}
REQUIRED_COLUMNS_BY_SHEET = {
    "Access Rules": (
        "Name", "Analysis Status", "Domain", "Package", "Layer", "Rule Number",
        "Source Order", "Enabled", "Source", "Destination", "Service", "Action",
    ),
    "NAT Rules": (
        "Name", "Analysis Status", "Domain", "Package", "Layer", "Rule Number",
        "Source Order", "Enabled", "Original Source", "Original Destination",
        "Original Service", "Translated Source", "Translated Destination",
        "Translated Service",
    ),
}
DERIVED_REQUIRED_COLUMNS = (
    "Domain", "Package", "Layer", "Rule UID", "Rule Order", "Ordering Evidence",
    "Stored Position", "Source Rule Order", "Derived Traversal Position",
    "Parent Rule", "Inline Depth", "Enabled", "Issues",
)
