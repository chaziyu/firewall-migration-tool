"""Presentation helpers for engineer-oriented vendor workbooks.

Consumes existing audit/relationship results; never derives vendor semantics.
"""
from openpyxl.styles import Alignment, PatternFill

from fwmigrate.analysis.objects.duplicates import find_potential_duplicates, static_interval
from openpyxl.utils import get_column_letter

from .fast_xlsx import FastCell, FastWorksheet

ENGINEER_HEADERS = {
    "VPN Overview": ("Name", "Scope", "Configuration Health", "VPN Mode", "Remote Gateway",
                     "IKE Version", "Tunnel Interface", "Underlying Interfaces", "Zones",
                     "Routing Instance", "IKE Crypto", "IPsec Crypto", "Selectors", "Related Routes",
                     "Related Policies", "NAT Observations", "Finding Count", "Findings"),
    "Security Findings": ("Severity", "Category", "Count", "Details"),
    "Object Hygiene": ("Category", "Scope", "Name", "Value", "Assessment"),
    "Policy Hygiene": ("Severity", "Finding", "Target", "Details"),
    "Address Analysis": ("Finding", "Scope", "Object", "Value", "Related Object", "Related Value", "Count", "Assessment"),
    "Public Exposure": ("Severity", "Category", "Scope", "Name", "Details"),
}

# Keep all native columns, with conservative default hiding of secondary detail.
ADVANCED = {
    "Interfaces": {"Display Name", "Topology Path", "Topology ID", "Relationship Type",
                   "FortiLink Split Interface", "FortiLink Neighbor Detect", "FortiLink Backup Link",
                   "Auto Auth Extension Device", "LACP Speed", "Minimum Links", "NetFlow Sampler",
                   "Speed", "Duplex", "MTU", "Source Check", "Remote IP", "IKE SAML Server",
                   "Secondary IP Enabled", "FortiIPAM Managed"},
    "Policies": {"Action Origin", "Status Origin", "Protocol Options", "Per-IP Shaper", "Match VIP",
                 "DLP Profile", "Match VIP Only", "Forward Shaper", "Reverse Shaper",
                 "ZTNA Status", "Timeout Send RST", "ASIC Offload", "NP Acceleration",
                 "Session TTL", "ZTNA EMS Tags", "CASB Profile", "ICAP Profile", "Virtual Patch Profile"},
    "Security Policies": {"Source HIP", "Destination HIP", "ICMP Unreachable", "Disable Inspect",
                          "Group Tag", "Resolved Source References", "Resolved Destination References"},
    "Addresses": {"Object ID", "Evidence IDs", "Type Origin", "Definition Status", "Object Tag",
                  "Object Type", "Tag Type", "Subtype", "Selector Interface", "Country", "MAC Addresses"},
    "VPN Phase 1": {"Topology Path", "Aggregate", "Peer Type", "Mode Config", "EAP", "EAP Identity",
                    "XAuth Type", "Authentication Group", "IPv4 Pool Start", "IPv4 Pool End",
                    "IPv4 Split Include", "IPv4 Split Exclude", "DNS Mode", "NPU Offload",
                    "Net Device", "IKE Transport"},
}

def hidden_engineer_columns(name):
    return ADVANCED.get(name, set()) | {"Source Explicit Fields", "Additional Settings",
                                      "Source Record", "Scope Identity", "Device Serial",
                                      "Template Stack", "Template"}

# Shared engineering worksheet groups follow frontend report navigation.
# Explicit names take precedence over narrow family defaults.
_SHEET_GROUPS = {
    "Overview & Findings": ("0F766E", (
        "Summary|Config Findings|Migration Review|Review Summary|Security Findings|Public Exposure|"
        "Object Hygiene|Policy Hygiene|Address Analysis"
    )),
    "Policies & NAT": ("7C3AED", (
        "Policies|Security Policies|Firewall Policies|ACL Rules|ACL Remarks|ACL Bindings|Access Control Rules|"
        "Access Control Policies|Access Control Rule Evidence|Access Rules|Policy Packages|Access Layers|"
        "Access Sections|Policy Traversal|NAT|NAT Rules|Source NAT|Central SNAT|Virtual IPs|IP Pools|"
        "VIP Groups|VIP Real Servers|NAT Pools|Source NAT Pools|Static NAT Mappings|NAT Sections|"
        "NAT Migration Views|DoS Policies|Shaping Policies|Authentication Rules|Authentication Schemes|"
        "Authentication Policies|Proxy Policies|Local-in Policies|SD-WAN Rules|QoS Policies|PBF Rules|"
        "Decryption Policies|Tunnel Inspection|Application Override|HTTPS Inspection Rules|Implied Rules|"
        "Mobile Access Rules|Policy Relationships|Policy Reference Relationships|NAT Usage|NAT Pool Usage"
    )),
    "Objects": ("64748B", (
        "Addresses|Address Groups|Address Sets|Address Books|Services|Service Groups|Service Categories|"
        "Derived Service Expansions|Wildcard FQDN|Schedules|Schedule Groups|One-Time Schedules|"
        "Recurring Schedules|Schedulers|Time Ranges|Applications|Application Groups|Application Sets|"
        "Application Settings|Custom Applications|Tags|Regions|External Dynamic Lists|Custom URL Categories|"
        "Data Patterns|Custom Threats|Device Objects|HIP Objects|HIP Profiles|Protocol Options|Traffic Shapers|"
        "Per-IP Shapers|Load Balance Monitors|Internet Service Names|Proxy Addresses|Session TTL Ports|"
        "External Resources|Multicast Addresses|Hosts|Networks|Address Ranges|DNS Domains|Wildcard Addresses|"
        "Dynamic Objects|Updatable Objects|Groups With Exclusion|Times|Time Groups|Security Zones|Name Aliases|"
        "Object Overrides"
    )),
    "Interfaces & Network": ("2563EB", (
        "Interfaces|Interface Details|Interface Addresses|Interface Secondary IPs|Topology Relationships|"
        "Gaia Interfaces|Gateways|Clusters|Interoperable Devices|Zones|VLANs|Virtual Wires|Interface Imports|"
        "Routes|Static Routes|Static Routes - VR|Static Routes - LR|Routing Instances|Virtual Routers|"
        "Logical Routers|Route Path Monitors|BGP|OSPF|OSPFv3|RIP|Prefix Lists|Route Maps|Policy Routing|"
        "Policy Routes|SLA Monitors|Tracks|SD-WAN|SD-WAN Zones|SD-WAN Members|SD-WAN Health Checks|"
        "SD-WAN SLA Targets|DHCP|DHCP Servers|DHCPv6 Servers|DHCP Global Settings|DHCP IP Ranges|"
        "DHCP Exclude Ranges|DHCP Reservations|DHCP Relays|DHCP Local Servers|DHCP Relay Groups|"
        "Address Assignment Pools|IPAM Pools|IPAM Rules|NetFlow Collectors|DNS Proxies|Management Profiles|"
        "QoS Interfaces|QoS Profiles|Zone Protection Profiles|Monitor Profiles|LLDP Profiles|BFD Profiles|"
        "Multicast Policies|Gaia DHCP Servers"
    )),
    "Security Profiles": ("B45309", (
        "Security Profiles|Security Profile Groups|Vulnerability Profiles|Vulnerability Rules|"
        "Vulnerability Exceptions|IPS Sensors|IPS Sensor Entries|IPS Exempt IPs|IPS Actions|Antivirus Profiles|"
        "Antivirus Settings|Anti-Spyware Profiles|Web Filter Profiles|Web Search Engines|DNS Filter Profiles|"
        "DNS Domain Filter Tables|DNS Domain Filter Entries|Application Lists|SSL-SSH Inspection|"
        "SSL-SSH Protocol Settings|SSL-SSH Exemptions|DLP Profiles|DLP Rules|DLP Dependencies|"
        "File Filter Profiles|Email Filter Profiles|VoIP Profiles|WAF Profiles|ICAP Profiles|"
        "Virtual Patch Profiles|URL Filtering Profiles|WildFire Profiles|Decryption Profiles|"
        "File Blocking Profiles|Data Filtering Profiles|DoS Protection Profiles|Inspection Policies|"
        "Threat Prevention Profiles|Threat Prevention Rules|Threat Prevention Exceptions|Threat Layers|"
        "Threat Sections|IDP Policies|IDP Rules|UTM Policies|UTM Profiles|Class Maps|Policy Maps|"
        "Service Policies"
    )),
    "VPN": ("0D9488", (
        "VPN Overview|VPN Community Inspector|VPN Phase 1|VPN Phase 2|VPN Tunnels|VPN|IPsec VPN|IPsec VPNs|"
        "Remote Access VPN|Remote Access|Secure Connect|VPN Communities|VPN Domains|VTIs|"
        "Virtual Tunnel Interfaces|Traffic Selectors|GRE Tunnels|Crypto Maps|Crypto Settings|Tunnel Groups|"
        "Group Policies|WebVPN|VPN Address Pools|VPN Address Assignment|RA VPN Connection Profiles|"
        "RA VPN Policies|RA Certificates|RA Certificate Maps|RA Secure Client|RA IPsec Settings|"
        "RA Address Assignment|VPN Relationships|Dynamic Access Policies"
    )),
    "Users & Auth": ("6366F1", (
        "Local Users|Guest Users|Users|User Groups|Local User Groups|Remote Group Matches|FSSO Groups|"
        "FSSO Servers|FSSO Polling|FortiTokens|Administrators|Admin Roles|Admin Profiles|"
        "Admin Profile Permissions|Permission Profiles|Access Roles|Access Profiles|Firewall Users|"
        "Login Classes|Password Policies|Password Profiles|Password Complexity|Dynamic User Groups|"
        "Group Mappings|Authentication Profiles|Authentication Sequences|Certificates|SSL-TLS Service Profiles|"
        "SSH Local CAs|SSH Local Keys|AAA Server Groups|AAA Server Hosts|AAA Authentication|AAA Authorization|"
        "AAA Accounting|Command Privileges|User-ID Agents|User-ID Settings|Gaia Users|Gaia RBA Roles|"
        "Gaia RBA Assignments"
    )),
    "WiFi & Switch": ("0891B2", (
        "SSIDs|Managed FortiAPs|FortiAP Profiles|WIDS Profiles|Managed FortiSwitches|Managed Switch Ports|"
        "Managed Switch Relationships|FortiLink Settings|Port Policies|Switch 8021X Policies|"
        "Switch Local Access|Switch LLDP Profiles|Switch QoS Policies|Switch VLAN Policies|Hardware Switches|"
        "NAC Policies"
    )),
    "System & Logs": ("475569", (
        "System Global|System Settings|VDOM Operating Settings|Device Setup|Device Settings|DNS|DNS Settings|"
        "NTP|NTP Settings|NTP Servers|Email Alerts|Replacement Messages|HA Configuration|Failover|Management Access|HTTP Server|"
        "SSH Proxy Settings|SNMP|SNMP Communities|SNMP Users|Syslog Settings|Logging|Log Forwarding Profiles|"
        "Log Setting Categories|FortiGuard|FortiClient EMS|Automation Stitches|Automation Triggers|"
        "Automation Actions|Automation Chain|Panorama Scopes|Contexts|Domains|Scope|Chassis Cluster|"
        "Redundancy Groups|Syslog Server Profiles|Email Server Profiles|SNMP Trap Profiles|"
        "HTTP Server Profiles|NetFlow Server Profiles|SCP Server Profiles|SSH Server Profiles"
    )),
    "Diagnostics & Coverage": ("94A3B8", (
        "Unresolved References|Resolved References|Source Inventory|Extraction Coverage|Unsupported Source|"
        "Collection Coverage|Derived Coverage|Collection Evidence|Source Evidence|CLI Source Evidence|"
        "Native Sources|Text Overflow|PAN-OS Source Appendix|Inheritance|Effective Objects|Additional Settings|"
        "External CA Metadata"
    )),
}
GROUP_ORDER = tuple(_SHEET_GROUPS)
_SHEET_CATEGORY = {
    name: (category, color)
    for category, (color, names) in _SHEET_GROUPS.items()
    for name in names.split("|")
}


def sheet_group(name):
    if name in _SHEET_CATEGORY:
        return _SHEET_CATEGORY[name]
    if name.startswith(("IKE", "IPsec", "Policy IPsec", "SSL VPN", "GlobalProtect", "GP ")):
        category = "VPN"
    elif name.startswith(("SD-WAN", "Route", "APBR")):
        category = "Interfaces & Network"
    elif name.endswith(("Server Profiles", "Servers")):
        category = "Users & Auth"
    elif "Profile" in name:
        category = "Security Profiles"
    else:
        category = "Diagnostics & Coverage"
    return category, _SHEET_GROUPS[category][0]


def order_engineer_sheets(names):
    return tuple(sorted(names, key=lambda name: (GROUP_ORDER.index(sheet_group(name)[0]),
                                                 0 if name == "Summary" else 1 if name == "Config Findings" else 2)))


def configure_engineer_sheet(sheet):
    _, color = sheet_group(sheet.title)
    sheet.sheet_properties.tabColor = color


def _display(value):
    if isinstance(value, dict):
        return "; ".join(f"{key}: {_display(val)}" for key, val in value.items() if val is not None)
    if isinstance(value, (list, tuple)):
        return "\n".join(str(_display(item)) for item in value if item is not None)
    return value

def audit_rows(audit, name):
    if name == "VPN Overview":
        for item in audit["vpn_health"]:
            phase1 = item.get("phase1") or {}
            phase2 = item.get("phase2") or []
            binding = item.get("binding") or {}
            gateways = phase1.get("ike_gateways") or []
            yield {
                "Name": item.get("name"), "Scope": item.get("scope") or item.get("vdom"),
                "Configuration Health": item.get("health"), "VPN Mode": item.get("vpn_mode"),
                "Remote Gateway": item.get("remote_gateway"), "IKE Version": item.get("ike_version"),
                "Tunnel Interface": item.get("tunnel_interface"),
                "Underlying Interfaces": _display(binding.get("underlying_interface") or [
                    {"gateway": g.get("name"), "interface": g.get("local_interface"),
                     "physical": (g.get("local_endpoint") or {}).get("physical_interfaces")} for g in gateways]),
                "Zones": _display(item.get("zones")), "Routing Instance": item.get("virtual_router"),
                "IKE Crypto": _display(phase1.get("proposal") or [
                    {"gateway": g.get("name"), "profile": g.get("ike_crypto_profile"),
                     "encryption": g.get("ike_crypto_encryption"), "authentication": g.get("ike_crypto_auth"),
                     "DH": g.get("ike_crypto_dh")} for g in gateways]),
                "IPsec Crypto": _display({"profile": phase1.get("ipsec_crypto_profile"),
                    "encryption": phase1.get("ipsec_esp_encryption"),
                    "authentication": phase1.get("ipsec_esp_authentication"),
                    "DH": phase1.get("ipsec_dh_group"),
                    "phase2": [{"name": p.get("name"), "proposal": p.get("proposal"),
                                "DH": p.get("dh_groups")} for p in phase2 if p.get("proposal")]}),
                "Selectors": _display([{"name": p.get("name"), "local": p.get("local_selector"),
                                        "remote": p.get("remote_selector")} for p in phase2]),
                "Related Routes": _display(item.get("routes")),
                "Related Policies": _display(item.get("policies")),
                "NAT Observations": _display(item.get("nat_exposures")),
                "Finding Count": item.get("finding_count"), "Findings": _display(item.get("findings")),
            }
    elif name == "Security Findings":
        for item in audit["quick_audit"].get("findings", ()):
            yield {"Severity": item.get("severity"), "Category": item.get("category"),
                   "Count": item.get("count"), "Details": _display(item.get("details"))}
        for item in audit.get("inbound_nat_risks", ()):
            yield {"Severity": item.get("severity"), "Category": "Inbound NAT Risk", "Count": 1,
                   "Details": _display({key: item.get(key) for key in ("name", "vdom", "interface", "ip", "mapped_ip", "mapping", "services", "policies", "note")})}
    elif name == "Object Hygiene":
        for item in audit["hygiene"].get("unused_objects", ()):
            yield {"Category": item.get("category"), "Scope": item.get("scope"), "Name": item.get("name"),
                   "Value": _display(item.get("value")), "Assessment": "Potentially unused; best-effort, not safe-deletion proof"}
    elif name == "Policy Hygiene":
        for item in audit["hygiene"].get("hygiene_issues", ()):
            yield {"Severity": item.get("severity"), "Finding": item.get("finding"),
                   "Target": item.get("target"), "Details": item.get("details")}
    elif name == "Public Exposure":
        for item in audit["exposure"]:
            yield {"Severity": item.get("severity"), "Category": "Firewall management",
                   "Scope": item.get("scope") or item.get("vdom"), "Name": item.get("name") or item.get("interface"),
                   "Details": _display({key: item.get(key) for key in ("ip", "protocols", "display_protocols", "note", "restricted", "targets")})}

def style_severity(sheet, values, headers):
    if "Severity" not in headers:
        return
    index = headers.index("Severity")
    value = values[index]
    severity = str(value or "").lower()
    color = {"critical": "FEE2E2", "error": "FEE2E2", "high": "FEE2E2",
             "warning": "FEF3C7", "warn": "FEF3C7", "medium": "FEF3C7",
             "info": "DBEAFE", "information": "DBEAFE"}.get(severity)
    if color and isinstance(sheet, FastWorksheet):
        values[index] = FastCell(value, fill=PatternFill("solid", fgColor=color),
                                 alignment=Alignment(vertical="top", wrap_text=True))

def _scope(row):
    # PAN scope identity contains the actual device/VSYS/template provenance.
    return row.get("Scope Identity") or row.get("VDOM")


def _review_link_key(target, row):
    if "Scope Identity" in row:
        # PAN native source record is stronger than a display name. Legacy
        # findings without an exact identity must not guess a target row.
        record = row.get("Source Record")
        return (target, "record", record) if row.get("__exact_source_record__") and record else None
    scope, name = _scope(row), row.get("Object")
    if scope is None or name is None or target == "Source Inventory":
        return None
    family = None
    category = row.get("Area") or row.get("Category")
    if target in {"Addresses", "Address Groups", "Virtual IPs", "IP Pools", "VIP Groups"}:
        family = "ipv6" if str(category or "").endswith("6") else "ipv4"
    return (target, "scoped", str(scope), str(name), family)


def remember_source_link(sheet, row_number, headers, row):
    if not isinstance(sheet, FastWorksheet):
        return
    workbook = sheet.parent
    if sheet.title == "Config Findings":
        pending = getattr(workbook, "_engineer_source_links", None)
        if pending is None:
            pending = workbook._engineer_source_links = []
            workbook._engineer_requested = set()
            workbook._engineer_matches = {}
        for header in ("Source Sheet", "Source Evidence"):
            target = row.get(header)
            if not target or target == "Not included in FAST" or header not in headers:
                continue
            key = _review_link_key(target, row)
            if key is not None:
                workbook._engineer_requested.add(key)
            pending.append((sheet, f"{get_column_letter(headers.index(header) + 1)}{row_number}", target, key))
        return
    requested = getattr(workbook, "_engineer_requested", ())
    if not requested:
        return
    keys = set()
    if record := row.get("Source Record"):
        keys.add((sheet.title, "record", record))
    scope = _scope(row)
    if scope is not None:
        family = row.get("Address Family") if sheet.title in {"Addresses", "Address Groups", "Virtual IPs", "IP Pools", "VIP Groups"} else None
        # Index only identities requested by validation, not all inventory rows.
        for name in {str(row[key]) for key in ("Name", "Policy Name", "Rule #", "Policy ID", "Route ID", "ID")
                     if isinstance(row.get(key), (str, int)) and row[key] != ""}:
            keys.add((sheet.title, "scoped", str(scope), name, family))
    matches = workbook._engineer_matches
    for key in keys & requested:
        matches[key] = row_number if key not in matches else None


def finish_source_links(workbook):
    for sheet, coordinate, target, key in getattr(workbook, "_engineer_source_links", ()):
        if target in workbook.sheetnames:
            match = workbook._engineer_matches.get(key)
            sheet._hyperlinks.append((coordinate, f"#'{target}'!A{match or 1}"))
    for attr in ("_engineer_source_links", "_engineer_requested", "_engineer_matches"):
        if hasattr(workbook, attr):
            getattr(workbook, attr).clear()


def address_analysis_rows(address_rows):
    """Report scoped duplicate candidates without configuration-wide overlap expansion."""
    rows = []
    for native in address_rows:
        row = {
            "object_id": native["Object ID"], "name": native.get("Name") or "",
            "scope_id": native.get("Scope Identity") or native.get("VDOM") or "<unscoped>",
            "source_section": "firewall address6" if native.get("Address Family") == "ipv6" else "address",
            "address_kind": native.get("Address Kind"), "normalized_value": native.get("Normalized Value"),
        }
        row["_interval"] = static_interval(row)
        rows.append(row)
    by_id = {row["object_id"]: row for row in rows}
    for group in find_potential_duplicates(rows):
        members = [by_id[oid] for oid in group["object_ids"] if oid in by_id]
        yield {"Finding": group["duplicate_kind"], "Scope": group["scope_id"],
               "Object": _display([item["name"] for item in members]),
               "Value": _display([item["normalized_value"] for item in members]),
               "Count": len(members), "Assessment": "Potential conflict or redundancy; review before changes"}
    analyzed = sum(row["_interval"] is not None for row in rows)
    yield {"Finding": "Coverage", "Count": analyzed,
           "Assessment": f"{analyzed} of {len(rows)} static address definitions evaluated; dynamic/unsupported kinds excluded"}


def write_findings_summary(workbook, rows):
    """Group the existing detail findings; never reinterpret their severity or source identity."""
    from .excel_style import append_report_row, _LINK_FONT
    from openpyxl.cell import WriteOnlyCell

    groups = {}
    for number, (severity, area, scope, finding) in enumerate(rows, start=4):
        key = (severity, area, scope, finding)
        count, first = groups.get(key, (0, number))
        groups[key] = count + 1, first
    sheet = workbook.create_sheet("Review Summary")
    append_report_row(sheet, ("Severity", "Area", "Scope", "Finding", "Occurrences", "First Detail"))
    for (severity, area, scope, finding), (count, first) in sorted(groups.items(), key=lambda item: tuple(str(value or "") for value in item[0])):
        link = WriteOnlyCell(sheet, "Open detail")
        link.hyperlink = f"#'Config Findings'!A{first}"
        link.font = _LINK_FONT
        append_report_row(sheet, (severity, area, scope, finding, count, link))
