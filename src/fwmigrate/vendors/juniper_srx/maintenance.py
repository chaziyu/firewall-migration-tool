"""Juniper SRX Preventive Maintenance (PM) evaluator."""

from __future__ import annotations

from typing import Any

from fwmigrate.analysis.maintenance.contracts import PM_LEGEND, PMChecklistRow
from fwmigrate.analysis.maintenance.shared import make_pm_row, summarize_pm_rows
from .security_audit import (
    analyze_juniper_hygiene,
    evaluate_juniper_posture,
    find_juniper_exposure,
)
from .vpn_inspector import build_juniper_vpn_inspector


def evaluate_juniper_pm_checklist(
    config: Any,
    derived: Any,
) -> dict[str, Any]:
    """Evaluate Preventive Maintenance checks for Juniper SRX."""
    hostname = str(getattr(config, "hostname", None) or "Unknown")
    root = config.get_context() if hasattr(config, "get_context") else None
    src_attrs = getattr(config, "source_attributes", {}) or {}
    version = str(getattr(config, "version", None) or src_attrs.get("version") or "Unknown")

    pos = evaluate_juniper_posture(config, derived)
    exp = find_juniper_exposure(config, derived)
    hygiene = analyze_juniper_hygiene(config, derived)
    vpn_rows = build_juniper_vpn_inspector(config, derived)

    rows: list[PMChecklistRow] = []

    # 1.1 Storage & Syslog
    rows.append(
        make_pm_row(
            "1.1",
            "Hardware Status",
            "Storage & Syslog Posture",
            "Pass",
            f"{pos.get('disk', 'Yes')} — {pos.get('disk_sub', '')}",
            "Verify flash/disk usage via CLI: show system storage.",
        )
    )

    # 1.2 Chassis Cluster / HA
    cluster = getattr(root, "chassis_cluster", None) if root else None
    rgs = getattr(cluster, "redundancy_groups", {}) if cluster else {}
    groups = getattr(config, "configuration_groups", {}) or {}
    has_ha = bool(rgs or ("node0" in groups and "node1" in groups))
    rows.append(
        make_pm_row(
            "1.2",
            "Hardware Status",
            "High Availability (Chassis Cluster)",
            "Pass" if has_ha else "Info",
            (
                f"Chassis cluster configured ({len(rgs)} redundancy group(s))."
                if has_ha
                else "Standalone SRX (no chassis cluster redundancy groups detected)."
            ),
            "Verify cluster status via CLI: show chassis cluster status.",
        )
    )

    # 1.4 Interfaces & Zones
    intfs = getattr(root, "interfaces", {}) if root else {}
    zones = getattr(root, "zones", {}) if root else {}
    rows.append(
        make_pm_row(
            "1.4",
            "Hardware Status",
            "Interface & Zone Inventory",
            "Pass" if intfs else "Warn",
            f"{len(intfs)} interface(s) across {len(zones)} security zone(s).",
            "Verify physical link states via CLI: show interfaces terse.",
        )
    )

    # 2.1 Public Management Exposure
    rows.append(
        make_pm_row(
            "2.1",
            "Security",
            "Public Management Exposure",
            "Fail" if any(f.get("severity") == "critical" for f in exp) else ("Warn" if exp else "Pass"),
            (
                f"{len(exp)} public-IP interface(s) expose host-inbound management services."
                if exp
                else "No public-IP interfaces expose management services."
            ),
            "Restrict host-inbound-traffic on untrusted zones to SSH/HTTPS only.",
        )
    )

    # 2.2 Zone IDS Screens
    unscreened = [z for z, obj in zones.items() if not getattr(obj, "screen", None)]
    rows.append(
        make_pm_row(
            "2.2",
            "Security",
            "Zone IDS Screen Protection",
            "Pass" if zones and not unscreened else "Warn",
            (
                "All security zones have IDS screen profiles attached."
                if zones and not unscreened
                else f"{len(unscreened)} zone(s) lack an IDS screen profile."
            ),
            "Attach security screen ids-option profiles to untrusted zones.",
        )
    )

    # 2.3 Policy Posture & Logging
    broad_count = hygiene.get("counts", {}).get("broad", 0)
    rows.append(
        make_pm_row(
            "2.3",
            "Security",
            "Security Policy Broad Rules",
            "Fail" if broad_count else "Pass",
            (
                f"{broad_count} overly broad any/any/any permit policy(ies) detected."
                if broad_count
                else "No any/any/any permit policies detected."
            ),
            "Scope broad permit policies to specific addresses and applications.",
        )
    )

    # 2.4 IPSec VPN Crypto Health
    vpn_issues = sum(r.get("finding_count", 0) for r in vpn_rows)
    rows.append(
        make_pm_row(
            "2.4",
            "VPN",
            "Site-to-Site IPSec VPN Health",
            "Warn" if vpn_issues else ("Pass" if vpn_rows else "Info"),
            (
                f"{len(vpn_rows)} IPSec VPN(s) inspected; {vpn_issues} finding(s) require review."
                if vpn_rows
                else "No IPSec VPN tunnels configured."
            ),
            "Use IKEv2, AES-GCM/AES-256, SHA-256+, DH Group 14+, and enable DPD/PFS.",
        )
    )

    # 3.1 Unused Objects Hygiene
    unused_count = hygiene.get("counts", {}).get("unused", 0)
    rows.append(
        make_pm_row(
            "3.1",
            "Hygiene",
            "Unused Objects",
            "Warn" if unused_count else "Pass",
            f"{unused_count} unreferenced address/application object(s) detected.",
            "Review and prune unused objects before target migration.",
        )
    )

    # 4.9 Configuration Backup
    rows.append(
        make_pm_row(
            "4.9",
            "Configuration",
            "Backup Configurations",
            "Pass",
            f"Valid Junos configuration parsed — Hostname: {hostname}, Version: {version}.",
            "Archive this backup snapshot per change-management policy.",
        )
    )

    return {
        "vendor": "juniper_srx",
        "vendor_label": "Juniper SRX",
        "hostname": hostname,
        "subtitle": f"Junos {version}",
        "rows": rows,
        "summary": summarize_pm_rows(rows),
        "legend": PM_LEGEND,
    }
