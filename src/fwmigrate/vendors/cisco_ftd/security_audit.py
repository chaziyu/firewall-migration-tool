"""Evidence-based offline FMC/FTD management and policy assessment."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from typing import Any

from fwmigrate.analysis.security.certificates import certificate_validity, summarize_certificates
from fwmigrate.analysis.security.exposure import is_public_ip
from .model.source import CiscoFTDConfig
from .certificate_reporting import external_ca_rows, reported_certificate_date


def _access_rows(config: CiscoFTDConfig):
    """Only recognized LINA management grants; HTTP means HTTPS server access."""
    settings = config.management_settings
    http_states = {tuple(item.values) for item in settings if item.setting == "http server" and item.values}
    https_port = None
    if len(http_states) == 1:
        state = next(iter(http_states))
        if state[0] == "enabled":
            try:
                port = int(state[1]) if len(state) == 2 else 443
                if 1 <= port <= 65535:
                    https_port = port
            except ValueError:
                pass
    for item in settings:
        if item.setting not in {"ssh access", "http access"} or len(item.values) != 3:
            continue
        if item.setting == "http access" and https_port is None:
            continue
        address, mask, interface = item.values
        try:
            network = ip_network(f"{address}/{mask}", strict=False)
        except ValueError:
            continue
        yield interface, str(network), network.prefixlen == 0, (
            "SSH" if item.setting == "ssh access" else "HTTPS"
        ), 22 if item.setting == "ssh access" else https_port


def _interface_ips(config: CiscoFTDConfig):
    """Match explicit management grants to uniquely identified interface IPs."""
    from functools import partial
    from .derived.reconciliation import build_reconciled_interfaces
    from .web_report.shared import ref, scope, scope_details, source_name

    evidence = config.archived_device_evidence
    selected_device = evidence.device_uuid_candidate if evidence else None
    conflicts = [row for row in config.source_metadata.get("lina_interface_reconciliation", ())
                 if row.get("address_conflict")]
    conflicted_ids = {row["native_source_id"] for row in conflicts if row.get("native_source_id")}
    conflicted_lines = {row["source_line_number"] for row in conflicts if row.get("source_line_number") is not None}
    conflicted_names = {iface.nameif.casefold() for iface in config.interfaces
                        if iface.nameif and iface.source_attributes.get("source_line_number") in conflicted_lines}
    lina_names = {iface.nameif.casefold() for iface in config.interfaces if iface.nameif}
    rows = build_reconciled_interfaces(config, scope_fn=scope, scope_details_fn=scope_details,
                                      ref_fn=partial(ref, name_by_id={}), source_name_fn=source_name)
    candidates = defaultdict(list)
    for row in rows:
        name = row.get("nameif")
        if not isinstance(name, str) or not name:
            continue
        candidates[name.casefold()].append(row)
    result = {}
    for name, items in candidates.items():
        if len(items) != 1 or name in conflicted_names:
            continue
        row = items[0]
        if row.get("status") == "SHUTDOWN" or row.get("source_id") in conflicted_ids:
            continue
        # Native-only addresses must belong to the selected device; do not
        # assume an arbitrary archive interface represents this firewall.
        if config.source_plane == "fmc-backup" and name not in lina_names:
            if not selected_device or row.get("device_id") != selected_device:
                continue
        addresses = []
        for value in row.get("ip") or ():
            if not isinstance(value, str) or value.startswith("standby:"):
                continue
            try:
                ip = ip_address(value.split("/")[0].split()[0])
            except (ValueError, IndexError):
                continue
            # Current archived SSH/HTTP grant parser reports IPv4 operands.
            if ip.version == 4 and str(ip) not in addresses:
                addresses.append(str(ip))
        if len(addresses) == 1:
            result[name] = addresses[0]
    return result


def find_ftd_exposure(config: CiscoFTDConfig, *, ips=None) -> list[dict[str, Any]]:
    ips = _interface_ips(config) if ips is None else ips
    grouped = {}
    for interface, source, unrestricted, protocol, port in _access_rows(config):
        ip = ips.get(interface.casefold())
        if not ip or not is_public_ip(ip):
            continue
        row = grouped.setdefault(interface.casefold(), {
            "interface": interface, "scope": "FTD", "ip": ip, "protocols": [],
            "display_protocols": [], "restricted": True, "sources": [],
            "severity": "warn", "targets": [],
        })
        if protocol not in row["protocols"]:
            row["protocols"].append(protocol)
            row["display_protocols"].append(f"{protocol} ({port})")
        label = f"{protocol}: {source}"
        if label not in row["sources"]:
            row["sources"].append(label)
        if unrestricted:
            row["restricted"] = False
            row["severity"] = "critical"
    findings = []
    for row in grouped.values():
        row["note"] = "Configured allowed sources: " + ", ".join(row.pop("sources"))
        findings.append(row)
    return findings


def build_ftd_overview(config: CiscoFTDConfig) -> dict[str, Any]:
    ips = _interface_ips(config)
    grants = list(_access_rows(config))
    assessed = any(interface.casefold() in ips for interface, *_ in grants)
    exposure = find_ftd_exposure(config, ips=ips)
    public = any(is_public_ip(ip) for ip in ips.values())
    logging = {tuple(item.values) for item in config.management_settings
               if item.setting == "logging enabled" and item.values}
    hosts = [item.values[1] for item in config.management_settings
             if item.setting == "logging host" and len(item.values) >= 2]
    if logging == {("false",)}:
        disk, disk_sub = "Logging disabled", "Explicit archived logging setting"
    elif logging == {("true",)}:
        disk, disk_sub = "Logging enabled", ", ".join(dict.fromkeys(hosts)) or "No remote destination reported"
    else:
        disk, disk_sub = "Not reported", "Remote destinations configured" if hosts else ""
    return {
        "exposure": exposure,
        "exposure_coverage": "limited" if assessed else "unavailable",
        "posture": {
            "internet": "Public interface configured" if public else "Not reported",
            "internet_sub": "Configured address evidence; connectivity not tested" if public else "",
            "disk": disk, "disk_sub": disk_sub,
        },
    }


def _certificate_rows(config, now):
    rows = []
    for item in config.certificates:
        validity = item.validity or {}
        start = reported_certificate_date(validity.get("notBefore") or validity.get("validityStartDate"))
        end = reported_certificate_date(validity.get("notAfter") or validity.get("validityEndDate"))
        days, status = certificate_validity(start, end, now=now)
        rows.append({
            "name": item.name or item.source_id or "-",
            "store": item.source_collection or item.certificate_type or "FTD",
            "common_name": item.subject if isinstance(item.subject, str) else "-",
            "san": "-", "issuer": item.issuer if isinstance(item.issuer, str) else "-",
            "not_before": start.date().isoformat() if start else "-",
            "expires": end.date().isoformat() if end else "-",
            "days_left": str(days) if days is not None else "-",
            "status": "Valid" if status == "Within Validity Period" else status,
        })
    for item in external_ca_rows(config):
        start = reported_certificate_date(item["valid_start_date"])
        end = reported_certificate_date(item["valid_end_date"])
        days, status = certificate_validity(start, end, now=now)
        rows.append({
            "name": item["name"] or item["source_id"] or "-",
            "store": "External CA metadata", "common_name": "-", "san": "-", "issuer": "-",
            "not_before": start.date().isoformat() if start else "-",
            "expires": end.date().isoformat() if end else "-",
            "days_left": str(days) if days is not None else "-",
            "status": "Valid" if status == "Within Validity Period" else status,
        })
    return rows


def _explicit_any(refs):
    # A missing/empty selector can represent unavailable data. Require positive evidence.
    return bool(refs) and all(
        isinstance(ref.value, str) and ref.value.strip().casefold() in {"any", "0.0.0.0/0", "::/0"}
        for ref in refs
    )


def build_ftd_security_audit(config: CiscoFTDConfig, *, overview=None, now=None):
    overview = overview if overview is not None else build_ftd_overview(config)
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    certificates = _certificate_rows(config, now)
    groups = defaultdict(list)
    issues = []
    disabled = broad = unlogged = 0

    def add(severity, category, target, detail, *, hygiene=False):
        groups[(severity, category, detail)].append(target)
        if hygiene:
            issues.append({"finding": category, "target": target, "details": detail,
                           "severity": severity, "tone": {"High": "danger", "Medium": "warn"}.get(severity, "muted")})

    for policy in config.access_control_policies:
        for rule in policy.rules or ():
            target = f"{policy.name or policy.source_id or 'ACP'} / {rule.name or rule.source_id or rule.position or 'rule'}"
            if rule.enabled is False:
                disabled += 1
                add("Info", "Disabled ACP rules", target, "Rule explicitly disabled.", hygiene=True)
                continue
            if rule.enabled is not True:
                continue
            action = (rule.action or "").strip().upper()
            if action == "TRUST":
                add("High", "Trust rules bypass inspection", target, "Enabled ACP Trust action.")
            if action in {"ALLOW", "TRUST"}:
                if rule.log_begin is False and rule.log_end is False and (rule.logging or {}).get("files") is not True:
                    unlogged += 1
                    add("Medium", "Connection logging disabled", target, "Both beginning and end connection logging explicitly disabled.", hygiene=True)
                if "intrusion_policy" in rule.explicit_fields and rule.intrusion_policy is None and action == "ALLOW":
                    add("Medium", "Allow rule without assigned intrusion policy", target, "Explicitly empty intrusion policy reference; inherited or other inspection not evaluated.")
                restrictions = (rule.source_ports, rule.destination_ports, rule.source_dynamic_objects,
                                rule.destination_dynamic_objects, rule.vlan_tags, rule.source_security_group_tags,
                                rule.destination_security_group_tags, rule.realm, rule.realm_users, rule.users,
                                rule.user_groups, rule.applications, rule.application_filters,
                                rule.inline_application_filters, rule.urls, rule.url_categories, rule.time_range)
                if (config.source_plane != "fmc-backup" and not any(restrictions)
                        and all(_explicit_any(refs) for refs in (
                            rule.source_networks, rule.destination_networks, rule.source_zones, rule.destination_zones))
                        and rule.source_ports == [] and rule.destination_ports == []
                        and not rule.raw_extra.get("backup_unverified_condition_fields")):
                    broad += 1
                    add("High", "Broad ACP allow rules", target, "Explicit unrestricted networks and zones with empty port selectors; review match conditions.", hygiene=True)
    for default in config.access_control_default_actions:
        if (default.action or "").strip().upper() in {"ALLOW", "TRUST", "PERMIT"}:
            add("High", "Permissive ACP default action", default.name or default.policy_id or default.source_id or "ACP", "Explicit allow or trust default action.")
    for interface, source, unrestricted, protocol, _ in _access_rows(config):
        if unrestricted:
            add("Medium", "Unrestricted management access", f"{interface} / {protocol}", f"Configured source {source}.")
    if overview["posture"]["disk"] == "Logging disabled":
        add("Medium", "System logging disabled", "FTD", "Logging explicitly disabled in archived settings.")
    for cert in certificates:
        if cert["status"] in {"Expired", "Expiring Soon"}:
            add("High" if cert["status"] == "Expired" else "Medium", cert["status"] + " certificate", cert["name"], "Based on reported certificate validity dates.")
    findings = [
        {"severity": severity, "category": category, "count": len(targets), "summary": detail,
         "details": detail + " " + ", ".join(targets[:8]), "affected_items": targets}
        for (severity, category, detail), targets in groups.items()
    ]
    findings.sort(key=lambda row: {"High": 0, "Medium": 1, "Info": 2}[row["severity"]])
    return {
        "vendor": "cisco_ftd",
        "exposure": overview["exposure"], "exposure_coverage": overview["exposure_coverage"],
        "posture": overview["posture"],
        "certificates": certificates, "certificate_summary": summarize_certificates(certificates),
        "hygiene": {"unused_objects": [], "hygiene_issues": issues, "cleanup_cli": "",
                    "counts": {"unused": 0, "disabled": disabled, "broad": broad, "extra": unlogged}},
        "quick_audit": {"findings": findings, "high_count": sum(r["severity"] == "High" for r in findings),
                        "med_count": sum(r["severity"] == "Medium" for r in findings),
                        "info_count": sum(r["severity"] == "Info" for r in findings)},
    }
