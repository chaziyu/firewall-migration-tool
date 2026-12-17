"""Presentation helpers for engineer-oriented vendor workbooks.

Consumes existing audit/relationship results; never derives vendor semantics.
"""
from openpyxl.styles import Alignment, PatternFill
from openpyxl.utils import get_column_letter

from .fast_xlsx import FastCell, FastWorksheet

ENGINEER_HEADERS = {
    "VPN Overview": ("Name", "Scope", "Configuration Health", "VPN Mode", "Remote Gateway",
                     "IKE Version", "Tunnel Interface", "Underlying Interfaces", "Zones",
                     "Routing Instance", "IKE Crypto", "IPsec Crypto", "Selectors", "Related Routes",
                     "Related Policies", "NAT Observations", "Finding Count", "Findings"),
    "Security Findings": ("Severity", "Category", "Count", "Details"),
    "Object Hygiene": ("Category", "Scope", "Name", "Value", "Assessment"),
    "Public Exposure": ("Severity", "Category", "Scope", "Name", "Details"),
}

# Keep all native columns, with conservative default hiding of secondary detail.
ADVANCED = {
    "Interfaces": {"Display Name", "Topology Path", "Topology ID", "Relationship Type",
                   "FortiLink Split Interface", "FortiLink Neighbor Detect", "FortiLink Backup Link",
                   "Auto Auth Extension Device", "LACP Speed", "Minimum Links", "NetFlow Sampler",
                   "Speed", "Duplex", "MTU", "Source Check", "Remote IP", "IKE SAML Server",
                   "Secondary IP Enabled", "FortiIPAM Managed"},
    "Policies": {"Action Origin", "Source Name", "Protocol Options", "Per-IP Shaper", "Match VIP",
                 "DLP Profile", "Match VIP Only", "Forward Shaper", "Reverse Shaper",
                 "ZTNA Status", "Timeout Send RST", "ASIC Offload", "NP Acceleration",
                 "Session TTL", "ZTNA EMS Tags", "CASB Profile", "ICAP Profile", "Virtual Patch Profile"},
    "Security Policies": {"Source HIP", "Destination HIP", "ICMP Unreachable", "Disable Inspect",
                          "Group Tag", "Resolved Source References", "Resolved Destination References"},
    "Addresses": {"Object ID", "Evidence IDs", "Type Origin", "Definition Status", "Object Tag",
                  "Object Type", "Tag Type", "Subtype", "Selector Interface", "Country", "MAC Addresses"},
    "VPN Tunnels": {"Topology Path", "Aggregate", "Peer Type", "Mode Config", "EAP", "EAP Identity",
                    "XAuth Type", "Authentication Group", "IPv4 Pool Start", "IPv4 Pool End",
                    "IPv4 Split Include", "IPv4 Split Exclude", "DNS Mode", "NPU Offload",
                    "Net Device", "IKE Transport"},
}

def hidden_engineer_columns(name):
    return ADVANCED.get(name, set()) | {"Source Explicit Fields", "Additional Settings",
                                      "Source Record", "Scope Identity", "Device Serial",
                                      "Template Stack", "Template"}

def sheet_group(name):
    if name == "Summary" or name.startswith("Review") or name in {"Security Findings", "Public Exposure", "Object Hygiene", "Unresolved References"}:
        return "Findings", "0F766E"
    if "Source Inventory" in name or "Source Appendix" in name or name in {"Extraction Coverage", "Unsupported", "Text Overflow"}:
        return "Evidence", "64748B"
    if any(word in name for word in ("VPN", "IPsec", "IKE", "GlobalProtect")):
        return "VPN", "0D9488"
    if any(word in name for word in ("Route", "Router", "BGP", "OSPF", "SD-WAN")):
        return "Routing", "0891B2"
    if name in {"Policies", "Security Policies", "NAT Rules", "Central SNAT", "Virtual IPs", "IP Pools", "VIP Groups", "VIP Real Servers"}:
        return "Policy and NAT", "7C3AED"
    if any(word in name for word in ("Address", "Service", "Schedule", "Applications", "Tags")):
        return "Objects", "64748B"
    if any(word in name for word in ("Interface", "Zone", "DHCP", "Switch", "FortiLink", "Topology", "System", "DNS", "NTP", "Availability")):
        return "Network and system", "2563EB"
    return "Security and administration", "B45309"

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
    elif name == "Object Hygiene":
        for item in audit["hygiene"].get("unused_objects", ()):
            yield {"Category": item.get("category"), "Scope": item.get("scope"), "Name": item.get("name"),
                   "Value": _display(item.get("value")), "Assessment": "Potentially unused; best-effort, not safe-deletion proof"}
    elif name == "Public Exposure":
        for item in audit["exposure"]:
            yield {"Severity": item.get("severity"), "Category": item.get("category") or item.get("type"),
                   "Scope": item.get("scope") or item.get("vdom"), "Name": item.get("name") or item.get("interface"),
                   "Details": _display(item)}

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

def remember_source_link(sheet, row_number, headers, row):
    target = row.get("Source Sheet")
    if target and "Source Sheet" in headers and isinstance(sheet, FastWorksheet):
        pending = getattr(sheet.parent, "_engineer_source_links", None)
        if pending is None:
            pending = sheet.parent._engineer_source_links = []
        pending.append((sheet, f"{get_column_letter(headers.index('Source Sheet') + 1)}{row_number}", target))

def finish_source_links(workbook):
    for sheet, coordinate, target in getattr(workbook, "_engineer_source_links", ()):
        if target in workbook.sheetnames:
            sheet._hyperlinks.append((coordinate, f"#'{target}'!A1"))
    if hasattr(workbook, "_engineer_source_links"):
        workbook._engineer_source_links.clear()
