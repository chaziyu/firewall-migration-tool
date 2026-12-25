"""PAN-OS-only Excel presentation schema."""

from __future__ import annotations

from fwmigrate.source_reporting.engineer_excel import ENGINEER_HEADERS, hidden_engineer_columns, order_engineer_sheets


SHEET_ORDER: tuple[str, ...] = (
    "Summary",
    "Review Required",

    # Objects
    "Tags",
    "Addresses",
    "Address Groups",
    "Services",
    "Service Groups",
    "Schedules",

    # Policy
    "Security Policies",
    "NAT Rules",
    "QoS Rules",
    "PBF Rules",
    "Decryption Rules",
    "Tunnel Inspect Rules",
    "App Override Rules",
    "Authentication Rules",
    "DoS Rules",

    # Extended Objects & Security profiles
    "Application Groups",
    "Custom Applications",
    "Regions",
    "Dynamic User Groups",
    "Device Objects",
    "HIP Objects",
    "HIP Profiles",
    "External Dynamic Lists",
    "Custom URL Categories",
    "Data Patterns",
    "Custom Threats",
    "Vulnerability Profiles",
    "Vulnerability Rules",
    "Vulnerability Exceptions",
    "Antivirus Profiles",
    "Anti-Spyware Profiles",
    "URL Filtering Profiles",
    "File Blocking Profiles",
    "WildFire Profiles",
    "Data Filtering Profiles",
    "DoS Protection Profiles",
    "Decryption Profiles",
    "Log Forwarding Profiles",
    "Security Profile Groups",
    "Authentication Profiles",
    "Authentication Sequences",

    # Network / topology
    "Interfaces",
    "Topology Relationships",
    "Management Profiles",
    "Interface Imports",
    "Zones",
    "VLANs",
    "Virtual Wires",
    "GRE Tunnels",
    "DNS Proxies",
    "QoS Interfaces",
    "QoS Profiles",
    "Zone Protection Profiles",
    "Monitor Profiles",
    "LLDP Profiles",
    "BFD Profiles",

    # Routing
    "Virtual Routers",
    "Logical Routers",
    "Virtual Router Routes",
    "Logical Router Routes",
    "Route Path Monitors",

    # DHCP
    "DHCP Servers",
    "DHCP IP Pools",
    "DHCP Reservations",
    "DHCP Options",

    # SD-WAN
    "SD-WAN Interface Profiles",
    "SD-WAN Interface Bindings",
    "SD-WAN Path Quality",
    "SD-WAN Traffic Distribution",
    "SD-WAN Distribution Links",
    "SD-WAN SaaS Quality",
    "SD-WAN Error Correction",
    "SD-WAN Rules",

    # Users / identity
    "Local Users",
    "Local User Groups",
    "Group Mappings",

    # Administration
    "Administrators",
    "Admin Roles",
    "Admin Role Permissions",

    # IPsec VPN
    "IKE Gateways",
    "IKE Crypto Profiles",
    "IPsec Crypto Profiles",
    "IPsec Tunnels",
    "IPsec Proxy IDs",

    # GlobalProtect
    "GlobalProtect Portals",
    "GP Portal Client Configs",
    "GP Portal Gateway Entries",
    "GP Clientless VPN",
    "GlobalProtect Gateways",
    "GP Gateway Client Auth",
    "GP Remote User Tunnels",
    "GP Clientless Apps",
    "GP Clientless App Groups",
    "GP MDM Servers",

    # System, Auth Servers, Certificates & Logging
    "System Settings",
    "High Availability",
    "Device Setup Settings",
    "Panorama Scopes",
    "RADIUS Server Profiles",
    "LDAP Server Profiles",
    "TACACS+ Server Profiles",
    "Kerberos Server Profiles",
    "SAML IdP Profiles",
    "MFA Server Profiles",
    "Certificates",
    "SSL-TLS Service Profiles",
    "Syslog Server Profiles",
    "Email Server Profiles",
    "SNMP Trap Profiles",
    "HTTP Server Profiles",
    "NetFlow Server Profiles",
    "SCP Server Profiles",
    "SSH Server Profiles",
    "Password Complexity",
    "Password Profiles",
    "User-ID Agents",
    "User-ID Settings",
    "Log Setting Categories",

    # Technical / traceability
    "Unresolved References",
    "Unsupported",
    "PAN-OS Source Inventory",
    "PAN-OS Source Appendix",
    "Extraction Coverage",
)


SHEET_HEADERS: dict[str, tuple[str, ...]] = {
    "Summary": (),

    "Review Required": (
        "Severity",
        "Category",
        "Object",
        "Scope Type",
        "Scope Name",
        "Field",
        "Issue / Review Reason",
        "Source Sheet",
        "Source Evidence",
    ),

    # ------------------------------------------------------------------
    # Objects
    # ------------------------------------------------------------------

    "Tags": (
        "Name",
        "Color",
        "Comments",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "Addresses": (
        "Name",
        "Type",
        "Value",
        "Interface",
        "Tags",
        "Description",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
        "Address Kind",
        "Normalized Value",
        "Effective Type",
        "Type Origin",
        "Definition Status",
        "Resolution Status",
        "Object ID",
        "Evidence IDs",
    ),

    "Address Groups": (
        "Name",
        "Group Type",
        "Static Members",
        "Dynamic Filter",
        "Tags",
        "Description",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
        "Object ID",
    ),

    "Services": (
        "Name",
        "Protocol",
        "Destination Port",
        "Source Port",
        "Override Enabled",
        "Timeout",
        "Half-Close Timeout",
        "Time-Wait Timeout",
        "Tags",
        "Description",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    "Service Groups": (
        "Name",
        "Members",
        "Tags",
        "Description",
        "Disable Override",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "Schedules": (
        "Name",
        "Schedule Type",
        "Daily Entries",
        "Weekly Entries",
        "Non-Recurring Entries",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    # ------------------------------------------------------------------
    # Policy
    # ------------------------------------------------------------------

    "Security Policies": (
        "Source Order",
        "Rulebase Position",
        "Effective Order",
        "Name",
        "Rule Type",
        "From Zones",
        "To Zones",
        "Source Addresses",
        "Source Negate",
        "Source Users",
        "Destination Addresses",
        "Destination Negate",
        "Applications",
        "Services",
        "Categories",
        "Source HIP",
        "Destination HIP",
        "Schedule",
        "Tags",
        "Action",
        "Disabled",
        "ICMP Unreachable",
        "Disable Inspect",
        "Profile Group",
        "URL Filtering",
        "Data Filtering",
        "File Blocking",
        "WildFire Analysis",
        "Antivirus",
        "Anti-Spyware",
        "Vulnerability Profile",
        "Log Setting",
        "Log Start",
        "Log End",
        "Group Tag",
        "Description",
        "Scope Type",
        "Scope Name",
        "Resolved Source References",
        "Resolved Destination References",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    "NAT Rules": (
        "Source Order",
        "Rulebase Position",
        "Effective Order",
        "Name",
        "From Zones",
        "To Zones",
        "Source Addresses",
        "Destination Addresses",
        "Service",
        "NAT Type",
        "To Interface",

        "Source Translation Type",
        "Source Translated Addresses",
        "Source Interface Address",
        "Source Interface",
        "Source Bi-Directional",

        "Destination Translation Type",
        "Destination Translated Address",
        "Destination Translated Port",
        "Destination DNS Rewrite",
        "DNS Rewrite Direction",

        "Dynamic Destination Address",
        "Dynamic Destination Port",
        "Dynamic Destination Distribution",

        "Derived Source Translation Mode",
        "Derived Destination Translation Mode",
        "Resolved Translation References",

        "Disabled",
        "Tags",
        "Description",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    # ------------------------------------------------------------------
    # Security profiles
    # ------------------------------------------------------------------

    "Vulnerability Profiles": (
        "Name",
        "Rule Count",
        "Exception Count",
        "Inline Models",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    "Vulnerability Rules": (
        "Profile",
        "Rule Name",
        "Threat Name",
        "Host",
        "Vendor IDs",
        "CVEs",
        "Severities",
        "Category",
        "Action",
        "Block IP Track By",
        "Block IP Duration",
        "Packet Capture",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "Vulnerability Exceptions": (
        "Profile",
        "Exception Name",
        "Action",
        "Block IP Track By",
        "Block IP Duration",
        "Packet Capture",
        "Time Interval",
        "Time Threshold",
        "Time Track By",
        "Exempt IP Configuration",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "Security Profile Groups": (
        "Name",
        "Antivirus",
        "Anti-Spyware",
        "Vulnerability",
        "URL Filtering",
        "File Blocking",
        "WildFire Analysis",
        "Data Filtering",
        "GTP",
        "SCTP",
        "AI Security",
        "Disable Override",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    # ------------------------------------------------------------------
    # Interfaces / zones
    # ------------------------------------------------------------------

    "Interfaces": (
        "Name",
        "Kind",
        "Parent Interface",
        "Aggregate Interface",
        "Topology Path",
        "Physical Interfaces",
        "Attached Tunnels",
        "Unit / Subinterface",
        "Layer",
        "IPv4 Addresses",
        "IPv6 Addresses",
        "Imported VSYS",
        "Zone",
        "Virtual Router",
        "Topology Issues",
        "Topology ID",
        "Topology Parent ID",
        "Topology Child Count",
        "Topology Depth",
        "Topology Relationships",
        "Description",
        "SD-WAN Enabled",
        "IPv6 SD-WAN Enabled",
        "SD-WAN Interface Profile",
        "Upstream NAT",
        "Device",
        "Device Serial",
        "Device Group",
        "Template Stack",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    "Topology Relationships": (
        "Relationship Type", "Status", "Source Kind", "Source Name", "Source ID", "Source Scope",
        "Source Path", "Source Field", "Target Kind", "Target Name", "Target ID", "Target Scope",
        "Target Path", "Reason",
    ),

    "Zones": (
        "Name",
        "Network Type",
        "Members",
        "Zone Protection Profile",
        "Packet Buffer Protection",
        "Network Inspection",
        "Pre-NAT User Identification",
        "Pre-NAT Device Identification",
        "Pre-NAT Source Policy Lookup",
        "Pre-NAT Source IP Downstream",
        "Log Setting",
        "User Identification",
        "Device Identification",
        "User ACL Include",
        "User ACL Exclude",
        "Device ACL Include",
        "Device ACL Exclude",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    # ------------------------------------------------------------------
    # Routing
    # ------------------------------------------------------------------

    "Virtual Router Routes": (
        "Virtual Router",
        "Route Name",
        "Address Family",
        "Destination",
        "Next Hop Type",
        "Next Hop",
        "Interface",
        "Admin Distance",
        "Metric",
        "Route Table",
        "BFD Profile",
        "Path Monitor Enabled",
        "Path Monitor Failure Condition",
        "Path Monitor Hold Time",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    "Logical Router Routes": (
        "Logical Router",
        "VRF",
        "Route Name",
        "Address Family",
        "Destination",
        "Next Hop Type",
        "Next Hop",
        "Interface",
        "Admin Distance",
        "Metric",
        "Route Table",
        "BFD Profile",
        "Path Monitor Enabled",
        "Path Monitor Failure Condition",
        "Path Monitor Hold Time",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    "Route Path Monitors": (
        "Router Type",
        "Router",
        "VRF",
        "Route Name",
        "Monitor Name",
        "Enabled",
        "Source",
        "Destination",
        "Destination FQDN",
        "Interval",
        "Count",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    # ------------------------------------------------------------------
    # DHCP
    # ------------------------------------------------------------------

    "DHCP Servers": (
        "Interface",
        "Mode",
        "Probe IP",
        "Lease Type",
        "Lease Timeout",
        "Inheritance Source",
        "Gateway",
        "Subnet Mask",
        "DNS Primary",
        "DNS Secondary",
        "WINS",
        "NTP",
        "POP3 Server",
        "SMTP Server",
        "DNS Suffix",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    "DHCP IP Pools": (
        "Interface",
        "Pool Entry",
        "Start IP",
        "End IP",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "DHCP Reservations": (
        "Interface",
        "Reservation Name",
        "IP Address",
        "MAC Address",
        "Description",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "DHCP Options": (
        "Interface",
        "Option Name",
        "Code",
        "Vendor Class Identifier",
        "Inherited",
        "Value Type",
        "IP Values",
        "ASCII Values",
        "Hex Values",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    # ------------------------------------------------------------------
    # SD-WAN
    # ------------------------------------------------------------------

    "SD-WAN Interface Profiles": (
        "Name",
        "Link Tag",
        "Link Type",
        "VPN Data Tunnel Support",
        "Maximum Download",
        "Maximum Upload",
        "Error Correction",
        "Path Monitoring",
        "VPN Failover Metric",
        "Probe Frequency",
        "Probe Idle Time",
        "Failback Hold Time",
        "Comment",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    "SD-WAN Interface Bindings": (
        "Interface",
        "Parent Interface",
        "SD-WAN Enabled",
        "IPv6 Enabled",
        "Interface Profile",
        "Upstream NAT",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "SD-WAN Path Quality": (
        "Name",
        "Latency Threshold",
        "Latency Sensitivity",
        "Packet Loss Threshold",
        "Packet Loss Sensitivity",
        "Jitter Threshold",
        "Jitter Sensitivity",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "SD-WAN Traffic Distribution": (
        "Name",
        "Distribution Mode",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "SD-WAN Distribution Links": (
        "Profile",
        "Link Tag",
        "Weight",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "SD-WAN SaaS Quality": (
        "Name",
        "Monitor Mode",
        "Probe Configuration",
        "Targets",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "SD-WAN Error Correction": (
        "Name",
        "Activation Threshold",
        "Mode",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "SD-WAN Rules": (
        "Rule Order",
        "Name",
        "From Zones",
        "To Zones",
        "Source Addresses",
        "Source Users",
        "Destination Addresses",
        "Applications",
        "Services",
        "Tags",
        "Source Negate",
        "Destination Negate",
        "Disabled",
        "Path Quality Profile",
        "SaaS Quality Profile",
        "Error Correction Profile",
        "Traffic Distribution Profile",
        "NAT Session Failover Action",
        "Group Tag",
        "Description",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    # ------------------------------------------------------------------
    # Users / identity
    # ------------------------------------------------------------------

    "Local Users": (
        "Name",
        "Disabled",
        "Password Configured",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "Local User Groups": (
        "Name",
        "Members",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "Group Mappings": (
        "Name",
        "Server Profile",
        "Disabled",
        "LDAP Serial Number Check",
        "Use Modify Timestamp",
        "Limited Group Search",
        "Nested Group Level",
        "Group Object Attributes",
        "Group Member Attributes",
        "Group Name Attributes",
        "User Object Attributes",
        "User Name Attributes",
        "User Email Attributes",
        "Group Email Attributes",
        "Alternate Username 1",
        "Alternate Username 2",
        "Alternate Username 3",
        "Container Object Attributes",
        "Last Modify Attribute",
        "Group Include List",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    # ------------------------------------------------------------------
    # Administration
    # ------------------------------------------------------------------

    "Administrators": (
        "Name",
        "Role Type",
        "Built-In Role",
        "Custom Admin Role",
        "Authentication Profile",
        "Password Configured",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    "Admin Roles": (
        "Name",
        "Role Scope",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "Admin Role Permissions": (
        "Role",
        "Role Scope",
        "Channel",
        "Permission Path",
        "Setting",
        "Value",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    # ------------------------------------------------------------------
    # IPsec VPN
    # ------------------------------------------------------------------

    "IKE Gateways": (
        "Name",
        "Local Interface",
        "Local IP",
        "Peer Address Type",
        "Peer Address",
        "IKE Version",
        "IKEv1 Exchange Mode",
        "IKEv1 Crypto Profile",
        "IKEv2 Crypto Profile",
        "Authentication Method",
        "Pre-Shared Key Configured",
        "Local ID",
        "Local ID Type",
        "Peer ID",
        "Peer ID Type",
        "IKEv1 DPD Enabled",
        "IKEv1 DPD Interval",
        "IKEv1 DPD Retry",
        "IKEv2 DPD Enabled",
        "IKEv2 DPD Interval",
        "NAT Traversal",
        "NAT Traversal Keepalive",
        "NAT Traversal UDP Checksum",
        "Passive Mode",
        "Fragmentation",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    "IKE Crypto Profiles": (
        "Name",
        "Encryption Algorithms",
        "Authentication Algorithms",
        "DH / AKE Groups",
        "Lifetime Value",
        "Lifetime Unit",
        "Authentication Multiple",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    "IPsec Crypto Profiles": (
        "Name",
        "Protocol",
        "ESP Encryption",
        "ESP Authentication",
        "AH Authentication",
        "DH Group",
        "Lifetime Value",
        "Lifetime Unit",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    "IPsec Tunnels": (
        "Name",
        "Disabled",
        "Tunnel Interface",
        "Key Type",
        "IKE Gateways",
        "Manual Key Interface",
        "Manual Key Local IP",
        "Manual Key Floating IP",
        "IPsec Crypto Profile",
        "Tunnel Monitor",
        "GlobalProtect Satellite",
        "Manual Key Configured",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    "IPsec Proxy IDs": (
        "Tunnel",
        "Name",
        "Address Family",
        "Local",
        "Remote",
        "Protocol",
        "Protocol Number",
        "Local Port",
        "Remote Port",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    # ------------------------------------------------------------------
    # GlobalProtect
    # ------------------------------------------------------------------

    "GlobalProtect Portals": (
        "Name",
        "Local Interface",
        "Local Address",
        "SSL/TLS Service Profile",
        "Certificate Profile",
        "Clientless VPN Enabled",
        "Client Authentication",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    "GP Portal Client Configs": (
        "Portal",
        "Config Name",
        "OS",
        "Source User",
        "Save User Credentials",
        "Portal 2FA",
        "Internal Gateway 2FA",
        "Manual Only Gateway 2FA",
        "Auto Discovery External Gateway 2FA",
        "MDM Enrollment Port",
        "Internal Host Detection IP",
        "Internal Host Detection Hostname",
        "Authentication Override",
        "Agent UI Settings",
        "HIP Collection Settings",
        "Agent Configuration",
        "GP App Configuration",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "GP Portal Gateway Entries": (
        "Portal",
        "Client Config",
        "Gateway Type",
        "Gateway",
        "Priority",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "GP Clientless VPN": (
        "Portal",
        "Hostname",
        "Security Zone",
        "Login Lifetime",
        "Inactivity Logout",
        "Maximum Users",
        "DNS Proxy",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "GlobalProtect Gateways": (
        "Name",
        "Tunnel Mode",
        "Local Interface",
        "Local Address",
        "IP Address Family",
        "SSL/TLS Service Profile",
        "Certificate Profile",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Source Explicit Fields",
        "Additional Settings",
    ),

    "GP Gateway Client Auth": (
        "Gateway",
        "Auth Name",
        "OS",
        "Authentication Profile",
        "Auto Retrieve Passcode",
        "Username Label",
        "Password Label",
        "Authentication Message",
        "User Credential Or Client Cert Required",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    "GP Remote User Tunnels": (
        "Gateway",
        "Config Name",
        "IP Pools",
        "Authentication Server IP Pools",
        "Split Tunneling",
        "Split Tunnel Include Domains",
        "No Direct Access To Local Network",
        "Retrieve Framed IP",
        "Scope Type",
        "Scope Name",
        "Analysis Status",
        "Review Reasons",
        "Additional Settings",
    ),

    # ------------------------------------------------------------------
    # Technical / source preservation
    # ------------------------------------------------------------------

    "Unresolved References": (
        "Source Scope Type",
        "Source Scope Name",
        "Source Object Type",
        "Source Object",
        "Field",
        "Reference",
        "Expected Type",
        "Status",
        "Resolved Scope",
        "Resolved Object",
        "Reason",
    ),

    "Unsupported": (
        "Source Path",
        "Status",
        "Reason",
    ),

    "PAN-OS Source Inventory": (
        "Scope Type",
        "Scope Name",
        "Device",
        "Serial",
        "Device Group",
        "Source Path",
        "Kind",
        "Object",
        "Rulebase Position",
        "Source Order",
        "Values",
        "Extraction Status",
    ),

    "PAN-OS Source Appendix": (
        "Scope Type", "Scope Name", "Source Path", "Kind", "Object", "Source Order",
        "Evidence Order", "Evidence Path", "Evidence Type", "Evidence Value",
    ),

    "Extraction Coverage": (
        "Source Domain",
        "Found",
        "Source Records",
        "Typed Objects",
        "Status",
        "Unknown Paths",
        "Notes",
    ),
}


SHEET_HEADERS["Interfaces"] += ("VLAN Tag", "MTU", "Management Profile", "Link State", "Speed", "Duplex", "NetFlow Profile", "NDP Proxy Enabled", "LLDP Enabled", "Upstream NAT Static IP", "IPv6 Router Advertisement Enabled", "LACP")
SHEET_HEADERS["IPsec Tunnels"] += ("Tunnel Monitor Destination IP", "Tunnel Monitor Profile", "Tunnel Monitor Proxy ID")

_PAN_META_COLS = (
    "Scope Type",
    "Scope Name",
    "Analysis Status",
    "Review Reasons",
    "Source Explicit Fields",
    "Additional Settings",
)

SHEET_HEADERS["Security Policies"] += ("Target Negate", "Target Devices", "Target Tags")
SHEET_HEADERS["Panorama Scopes"] = ("Name", "Kind", "Parent Device Group", "Devices", "Templates", "Reference Templates", "Description", "Software Version", "Authorization Code Configured", "Settings", "User Group Source", *_PAN_META_COLS)

SHEET_HEADERS.update({
    "QoS Rules": ("Name", "Rulebase Position", "Source Order", "From Zones", "To Zones", "Source Addresses", "Destination Addresses", "Services", "QoS Class", "Schedule", "Disabled", "Tags", "Description", *_PAN_META_COLS),
    "PBF Rules": ("Name", "Rulebase Position", "Source Order", "From Zones", "From Interfaces", "Source Addresses", "Destination Addresses", "Source User", "Applications", "Services", "Schedule", "Action", "Egress Interface", "Nexthop Type", "Nexthop", "Forwarding Monitor", "Enforce Symmetric Return", "Active-Active Device Binding", "Negate Source", "Negate Destination", "Disabled", "Tags", "Description", *_PAN_META_COLS),
    "Decryption Rules": ("Name", "Rulebase Position", "Source Order", "From Zones", "To Zones", "Source Addresses", "Destination Addresses", "Services", "Action", "Profile", "Log Setting", "Disabled", "Description", *_PAN_META_COLS),
    "Tunnel Inspect Rules": ("Name", "Rulebase Position", "Source Order", "From Zones", "To Zones", "Source Addresses", "Destination Addresses", "Tunnel Protocol", "Action", "Profile", "Disabled", "Description", *_PAN_META_COLS),
    "App Override Rules": ("Name", "Rulebase Position", "Source Order", "From Zones", "To Zones", "Source Addresses", "Destination Addresses", "Protocol", "Port", "Application", "Disabled", "Description", *_PAN_META_COLS),
    "Authentication Rules": ("Name", "Rulebase Position", "Source Order", "From Zones", "To Zones", "Source Addresses", "Destination Addresses", "Services", "Authentication Enforcement", "Action", "Timeout", "Disabled", "Description", *_PAN_META_COLS),
    "DoS Rules": ("Name", "Rulebase Position", "Source Order", "From Zones", "To Zones", "Source Addresses", "Destination Addresses", "Services", "Schedule", "Log Setting", "Disabled", "Description", *_PAN_META_COLS),
    "Application Groups": ("Name", "Members", "Disable Override", *_PAN_META_COLS),
    "Custom Applications": ("Name", "Category", "Subcategory", "Technology", "Risk", "Description", "Signature", "Default", "Tunnel Other Application", *_PAN_META_COLS),
    "Regions": ("Name", "Addresses", "Geo Location", *_PAN_META_COLS),
    "Dynamic User Groups": ("Name", "Filter", "Tags", "Description", *_PAN_META_COLS),
    "Device Objects": ("Name", "Source", "Tags", "Description", *_PAN_META_COLS),
    "HIP Objects": ("Name", "Host Info", "Network Info", "Patch Management", "Disk Encryption", "Mobile Device", "Certificate", "Description", *_PAN_META_COLS),
    "HIP Profiles": ("Name", "Match", "Description", *_PAN_META_COLS),
    "External Dynamic Lists": ("Name", "Type", "URL", "Certificate Profile", "Username", "Description", *_PAN_META_COLS),
    "Custom URL Categories": ("Name", "Type", "List Entries", "Description", *_PAN_META_COLS),
    "Data Patterns": ("Name", "Pattern Type", "Description", *_PAN_META_COLS),
    "Custom Threats": ("Name", "Threat Type", "Threat Name", "Severity", "Category", "Comment", *_PAN_META_COLS),
    "Antivirus Profiles": ("Name", "Packet Capture", "Decoders", "Applications", "Threat Exceptions", "Inline File Models", "WildFire Hold Mode", "Description", *_PAN_META_COLS),
    "Anti-Spyware Profiles": ("Name", "Cloud Inline Analysis", "Botnet Domains", "DNS Security Categories", "Advanced DNS Security Categories", "DNS Signature Lists", "DNS Allow List", "DNS Threat Exceptions", "DNS Sinkhole", "Inline Cloud Models", "Signature Exceptions", "Rules", "Threat Exceptions", "Description", *_PAN_META_COLS),
    "URL Filtering Profiles": ("Name", "Allow", "Alert", "Block", "Continue", "Override", "Local Inline Category", "Cloud Inline Category", "Safe Search Enforcement", "Description", *_PAN_META_COLS),
    "File Blocking Profiles": ("Name", "Rules", "Description", *_PAN_META_COLS),
    "WildFire Profiles": ("Name", "Rules", "Description", *_PAN_META_COLS),
    "Data Filtering Profiles": ("Name", "Data Capture", "Rules", "Description", *_PAN_META_COLS),
    "DoS Protection Profiles": ("Name", "Type", "Flood", "Resource", "Description", *_PAN_META_COLS),
    "Decryption Profiles": ("Name", "SSL Forward Proxy", "SSL Inbound Proxy", "SSL No Proxy", "SSL Protocol Settings", "SSH Proxy", *_PAN_META_COLS),
    "Log Forwarding Profiles": ("Name", "Enhanced Application Logging", "Match List", "Description", *_PAN_META_COLS),
    "Authentication Profiles": ("Name", "Method", "Allow List", "Username Modifier", "User Domain", "Lockout", *_PAN_META_COLS),
    "Authentication Sequences": ("Name", "Authentication Profiles", "Use Domain Find Profile", *_PAN_META_COLS),
    "Management Profiles": ("Name", "Protocols", "Permitted IPs", *_PAN_META_COLS),
    "Interface Imports": ("Name", "Interfaces", "Virtual Routers", *_PAN_META_COLS),
    "VLANs": ("Name", "Virtual Interface", "Interfaces", "MAC Entries", *_PAN_META_COLS),
    "Virtual Wires": ("Name", "Interface 1", "Interface 2", "Tag Allowed", "Link State Pass Through", *_PAN_META_COLS),
    "GRE Tunnels": ("Name", "Tunnel Interface", "Local Address", "Peer Address", "TTL", "Copy ToS", "Disabled", *_PAN_META_COLS),
    "DNS Proxies": ("Name", "Interfaces", "Default Primary", "Default Secondary", "Domain Servers", *_PAN_META_COLS),
    "QoS Interfaces": ("Name", "Regular Traffic", "Tunnel Traffic", *_PAN_META_COLS),
    "QoS Profiles": ("Name", "Class Bandwidth Type", *_PAN_META_COLS),
    "Zone Protection Profiles": ("Name", "Discard IP Spoof", "TCP Reject Non-SYN", "Asymmetric Path", "Flood", "Scan", "Network Inspection", "Non-IP Protocol", "Discard IP Fragments", "Strict IP Check", "Description", *_PAN_META_COLS),
    "Monitor Profiles": ("Name", "Interval", "Threshold", "Action", *_PAN_META_COLS),
    "LLDP Profiles": ("Name", "Mode", "SNMP Syslog Notification", "Option TLVs", *_PAN_META_COLS),
    "BFD Profiles": ("Name", "Mode", "Min Tx Interval", "Min Rx Interval", "Multiplier", "Detection Mode", "Hold Time", *_PAN_META_COLS),
    "Virtual Routers": ("Name", "Interfaces", "BGP", "OSPF", "OSPFv3", "RIP", "Redistribution Profiles", "ECMP", "Admin Distances", *_PAN_META_COLS),
    "Logical Routers": ("Name", "VRFs", *_PAN_META_COLS),
    "GP Clientless Apps": ("Name", "App URL", "Description", *_PAN_META_COLS),
    "GP Clientless App Groups": ("Name", "Members", "Description", *_PAN_META_COLS),
    "GP MDM Servers": ("Name", "Server", "Port", "Description", *_PAN_META_COLS),
    "System Settings": ("Name", "Hostname", "IP Address", "Netmask", "Default Gateway", "Timezone", "Domain", "Advanced Routing", "DNS Setting", "NTP Servers", "Service Routes", "SSH", "Update Schedule", *_PAN_META_COLS),
    "High Availability": ("Name", "Enabled", "Mode", "Group", "Interface", "Election Option", "State Synchronization", *_PAN_META_COLS),
    "Device Setup Settings": ("Name", "Config", "Management", "WildFire", "TCP", "Session", "Logging", "Alarm", "Rematch Sessions", "GTP Security", "SCTP Security", *_PAN_META_COLS),
    "RADIUS Server Profiles": ("Name", "Protocol", "Timeout", "Retries", "Servers", "Secret Configured", *_PAN_META_COLS),
    "LDAP Server Profiles": ("Name", "LDAP Type", "SSL", "Base", "Bind DN", "Bind Password Configured", "Servers", *_PAN_META_COLS),
    "TACACS+ Server Profiles": ("Name", "Protocol", "Timeout", "Servers", "Secret Configured", "Use Single Connection", *_PAN_META_COLS),
    "Kerberos Server Profiles": ("Name", "Servers", *_PAN_META_COLS),
    "SAML IdP Profiles": ("Name", "Entity ID", "SSO URL", "SLO URL", "SSO Binding", "Certificate", *_PAN_META_COLS),
    "MFA Server Profiles": ("Name", "MFA Vendor Type", "Secret Configured", *_PAN_META_COLS),
    "Certificates": ("Name", "Common Name", "Algorithm", "CA", "Not Valid Before", "Not Valid After", "Subject", "Issuer", "Private Key Configured", *_PAN_META_COLS),
    "SSL-TLS Service Profiles": ("Name", "Certificate", "Protocol Settings", *_PAN_META_COLS),
    "Syslog Server Profiles": ("Name", "Servers", *_PAN_META_COLS),
    "Email Server Profiles": ("Name", "Servers", *_PAN_META_COLS),
    "SNMP Trap Profiles": ("Name", "Version", *_PAN_META_COLS),
    "HTTP Server Profiles": ("Name", "Tag Registration", "Servers", *_PAN_META_COLS),
    "NetFlow Server Profiles": ("Name", "Active Timeout", "Export PAN Fields", "Export Enterprise Fields", "Template Refresh Rate", "Servers", *_PAN_META_COLS),
    "SCP Server Profiles": ("Name", "Hostname", "Port", "Username", "Password Configured", "Protocol", *_PAN_META_COLS),
    "SSH Server Profiles": ("Name", "Hostname", "Port", "Username", "Password Configured", "Protocol", *_PAN_META_COLS),
    "Password Complexity": ("Name", "Enabled", "Minimum Length", "Min Uppercase", "Min Lowercase", "Min Numeric", "Min Special", "Password History Count", *_PAN_META_COLS),
    "Password Profiles": ("Name", "Expiration Period", "Expiration Warning Period", "Post Expiration Grace Period", "Post Expiration Admin Login Count", *_PAN_META_COLS),
    "User-ID Agents": ("Name", "Host", "Port", "Disabled", "NTLM Auth", "LDAP Proxy", *_PAN_META_COLS),
    "User-ID Settings": ("Name", "Setting Type", "Settings", *_PAN_META_COLS),
    "Log Setting Categories": ("Name", "Category", "Match List", *_PAN_META_COLS),
})

# Every source-bearing sheet retains the same existing PAN ownership metadata.
OWNER_COLUMNS = ("Scope Identity", "Source Record", "Device", "Device Serial", "VSYS",
                  "Device Group", "Template", "Template Stack")
for _name, _headers in tuple(SHEET_HEADERS.items()):
    if _name not in {"Summary", "Extraction Coverage"}:
        SHEET_HEADERS[_name] = tuple(dict.fromkeys((*_headers, *OWNER_COLUMNS)))


DERIVED_COLUMNS_BY_SHEET: dict[str, tuple[str, ...]] = {
    # Keep this intentionally small.
    #
    # Add entries here only when the current relationship / transform layer
    # actually calculates the value. Do not expose inferred PAN-OS defaults
    # as derived fields.

    "Vulnerability Profiles": (
        "Rule Count",
        "Exception Count",
    ),
    "Security Policies": (
        "Effective Order",
        "Resolved Source References",
        "Resolved Destination References",
    ),
    "NAT Rules": (
        "Effective Order",
        "Derived Source Translation Mode",
        "Derived Destination Translation Mode",
        "Resolved Translation References",
    ),
    "Interfaces": (
        "Imported VSYS",
        "Zone",
        "Virtual Router",
        "Topology Issues",
    ),
}


# Engineer analysis sheets retain native worksheets and source evidence.
SHEET_ORDER = (*SHEET_ORDER[:2], "Review Summary", *ENGINEER_HEADERS, *SHEET_ORDER[2:])
SHEET_HEADERS.update(ENGINEER_HEADERS)
SHEET_HEADERS["Review Summary"] = ("Severity", "Category", "Scope", "Field", "Issue / Review Reason", "Occurrences", "First Detail")
# Keep legacy fields available while promoting engineer-facing columns.
def _promote_columns(name: str, leading: tuple[str, ...], additions: tuple[str, ...] = ()) -> None:
    headers = (*SHEET_HEADERS[name], *additions)
    SHEET_HEADERS[name] = tuple(dict.fromkeys((*leading, *headers)))


_promote_columns("Interfaces", (
    "Name", "Kind", "IPv4 Addresses", "IPv6 Addresses", "VLAN Tag", "Zone", "Virtual Router",
    "Management Access", "Management Profile", "Management Permitted IPs", "Parent Interface",
), ("Management Access", "Management Profile Resolution", "Management Permitted IPs"))
_promote_columns("Administrators", (
    "Name", "Access Profile", "Authentication", "MFA Configuration", "Authentication Profile",
    "Password Configured", "Account Status", "Account Type",
), ("Access Profile", "Authentication", "MFA Configuration", "Account Status", "Account Type", "Reference Evidence"))
_promote_columns("Local Users", ("Name", "Authentication", "Account Status", "Password Configured", "Account Type"),
                 ("Authentication", "Account Status", "Account Type"))
_promote_columns("Authentication Profiles", (
    "Name", "Authentication", "Authentication Server Profile", "MFA Configuration", "Allow List",
    "Reference Evidence",
), ("Authentication", "Authentication Server Profile", "MFA Configuration", "MFA Server Profile", "Reference Evidence", "Referenced By"))
_promote_columns("Security Policies", ("Rule Position", "Name", "Rulebase Position", "From Zones", "Source Addresses",
                                      "To Zones", "Destination Addresses", "Applications", "Services", "Action", "Disabled",
                                      "Source Order", "Effective Order", "Rule Origin"),
                 ("Rule Position", "Rule Origin", "Unresolved References", "Rule UUID", "HIP Profiles", "SaaS Users",
                  "SaaS Tenants", "Disable Server Response Inspection"))
_promote_columns("NAT Rules", ("Rule Position", "Name", "Rulebase Position", "From Zones", "Source Addresses",
                              "To Zones", "Destination Addresses", "Service", "Translation Summary", "Disabled", "Source Order", "Effective Order"),
                 ("Rule Position", "Translation Summary", "Unresolved References", "Rule UUID", "Active-Active Device Binding", "Group Tag"))
_promote_columns("Virtual Router Routes", ("Virtual Router", "Route Name", "Destination", "Next Hop Type", "Next Hop",
                                            "Interface", "Metric", "Admin Distance"), ("Reference Evidence",))
_promote_columns("Logical Router Routes", ("Logical Router", "VRF", "Route Name", "Destination", "Next Hop Type",
                                            "Next Hop", "Interface", "Metric", "Admin Distance"), ("Reference Evidence",))
_promote_columns("Certificates", ("Name", "Common Name", "Not Valid After", "CA", "Algorithm",
                                  "Private Key Configured", "Referenced By"), ("Referenced By",))
_promote_columns("SSL-TLS Service Profiles", ("Name", "Certificate", "Protocol Settings", "Reference Evidence",
                                              "Referenced By"), ("Reference Evidence", "Referenced By"))

_promote_columns("GlobalProtect Portals", ("Name", "Local Interface", "Local Address", "SSL/TLS Service Profile"), ("Reference Evidence",))
_promote_columns("GlobalProtect Gateways", ("Name", "Local Interface", "Local Address", "SSL/TLS Service Profile"), ("Reference Evidence",))

_PAN_SECONDARY = {
    "Security Policies": {"Rule UUID", "Source Order"},
    "NAT Rules": {"Rule UUID", "Source Order"},
    "Interfaces": {"Topology ID", "Topology Parent ID", "Topology Child Count", "Topology Depth",
                   "Topology Relationships", "Physical Interfaces", "Attached Tunnels", "Unit / Subinterface",
                   "NetFlow Profile", "NDP Proxy Enabled", "LLDP Enabled", "IPv6 Router Advertisement Enabled",
                   "Upstream NAT Static IP", "LACP", "Management Profile Resolution"},
    "Administrators": {"Role Type", "Built-In Role", "Custom Admin Role", "Reference Evidence"},
    "Authentication Profiles": {"Method"},
    "Virtual Router Routes": {"Path Monitor Failure Condition", "Path Monitor Hold Time"},
    "Logical Router Routes": {"Path Monitor Failure Condition", "Path Monitor Hold Time"},
}
HIDDEN_COLUMNS_BY_DEFAULT = {
    name: tuple(header for header in headers if header in hidden_engineer_columns(name) or header in _PAN_SECONDARY.get(name, ()))
    for name, headers in SHEET_HEADERS.items()
}

SHEET_ORDER = order_engineer_sheets(SHEET_ORDER)


# Preserve identity, essential selectors and decision columns even if missing
# in a sparse source. Ownership evidence is kept whenever it is reported.
REQUIRED_COLUMNS_BY_SHEET = {
    "Security Policies": ("Rule Position", "Name", "Source Order", "Rulebase Position", "Effective Order", "Rule Origin",
                          "From Zones", "Source Addresses", "To Zones", "Destination Addresses", "Applications", "Services",
                          "Action", "Disabled", "Unresolved References"),
    "NAT Rules": ("Rule Position", "Name", "Source Order", "Rulebase Position", "Effective Order",
                  "From Zones", "Source Addresses", "To Zones", "Destination Addresses", "Service", "Disabled",
                  "Translation Summary", "Unresolved References"),
    "Addresses": ("Name", "Type", "Value", "Address Kind"),
    "Address Groups": ("Name", "Group Type", "Static Members"),
    "Services": ("Name", "Protocol", "Destination Port", "Source Port"),
    "Service Groups": ("Name", "Members"),
    "Interfaces": ("Name", "Kind", "Management Access"),
    "Virtual Router Routes": ("Virtual Router", "Route Name", "Destination", "Next Hop Type", "Next Hop", "Interface"),
    "Logical Router Routes": ("Logical Router", "VRF", "Route Name", "Destination", "Next Hop Type", "Next Hop", "Interface"),
    "IKE Gateways": ("Name", "Local Interface", "Peer Address", "IKE Version"),
    "IPsec Tunnels": ("Name", "Tunnel Interface", "IKE Gateways", "Disabled"),
}
