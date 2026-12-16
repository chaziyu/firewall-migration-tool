"""Juniper SRX static security audit (certificates, exposure, posture, hygiene, quick audit)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fwmigrate.analysis.security.certificates import summarize_certificates
from fwmigrate.analysis.security.exposure import bare_ip, build_exposure_targets, is_public_ip

from .derived import JuniperDerivedViews
from .model import JuniperSRXConfig
from .vpn_inspector import build_juniper_vpn_inspector

_JUNOS_SERVICE_PORT_MAP: dict[str, tuple[str, int]] = {
    "ssh": ("SSH", 22),
    "telnet": ("Telnet", 23),
    "http": ("HTTP", 80),
    "https": ("HTTPS", 443),
    "snmp": ("SNMP", 161),
    "netconf": ("NETCONF", 830),
}


def _scope_label(context: Any) -> str:
    if getattr(context, "context_type", "root") == "root":
        return "root"
    return f"{context.context_type} {context.name}"


def _preview_names(names: list[str], limit: int = 8) -> str:
    if not names:
        return "-"
    shown = names[:limit]
    extra = len(names) - len(shown)
    return ", ".join(shown) + (f" (+{extra} more)" if extra > 0 else "")


def _is_any_set(values: list[str] | tuple[str, ...] | None) -> bool:
    cleaned = {str(v or "").strip().lower() for v in (values or ()) if str(v or "").strip()}
    return cleaned == {"any"} or cleaned == {"junos-any"}


def inspect_juniper_certificates(
    config: JuniperSRXConfig,
    *,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Inventory Juniper SRX PKI local certificates and CA profiles."""
    _ = now
    certs: list[dict[str, Any]] = []
    for context in config.iter_contexts():
        scope = _scope_label(context)
        pki = getattr(context, "pki", None)
        if pki is None:
            continue
        for name, item in (getattr(pki, "local_certificates", None) or {}).items():
            certs.append({
                "name": name,
                "scope": scope,
                "kind": "local-certificate",
                "status": "Unknown",
                "subject": getattr(item, "subject", None) or "-",
                "issuer": getattr(item, "ca_profile", None) or "-",
                "expires_at": None,
                "days_remaining": None,
            })
        for name, item in (getattr(pki, "ca_profiles", None) or {}).items():
            certs.append({
                "name": name,
                "scope": scope,
                "kind": "ca-profile",
                "status": "Unknown",
                "subject": getattr(item, "ca_identity", None) or "-",
                "issuer": name,
                "expires_at": None,
                "days_remaining": None,
            })
    return certs


def find_juniper_exposure(
    config: JuniperSRXConfig,
    derived: JuniperDerivedViews,
) -> list[dict[str, Any]]:
    """Find public-IP interfaces exposing management services via zone host-inbound-traffic."""
    _ = derived
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    port_map = {label: port for label, port in _JUNOS_SERVICE_PORT_MAP.values()}

    for context in config.iter_contexts():
        scope = _scope_label(context)
        zones_by_intf: dict[str, list[str]] = {}
        zone_services: dict[str, set[str]] = {}
        intf_services: dict[str, set[str]] = {}

        for z_name, zone in (context.zones or {}).items():
            svc_set = zone_services.setdefault(z_name, set())
            for svc in (getattr(zone, "host_inbound_system_services", ()) or ()):
                svc_set.add(str(svc).strip().lower())
            for intf_ref in (getattr(zone, "interfaces", ()) or ()):
                zones_by_intf.setdefault(intf_ref, []).append(z_name)
            for intf_name, cfg in (getattr(zone, "interface_host_inbound", None) or {}).items():
                iset = intf_services.setdefault(intf_name, set())
                for svc in (cfg.get("system_services", ()) if isinstance(cfg, dict) else ()):
                    iset.add(str(svc).strip().lower())

        for intf_name, intf in (context.interfaces or {}).items():
            for unit_id, unit in (getattr(intf, "units", None) or {}).items():
                full_name = f"{intf_name}.{unit_id}"
                ips = [
                    bare_ip(val)
                    for addr in (getattr(unit, "addresses", None) or ())
                    if (val := getattr(addr, "address", None) or getattr(addr, "cidr", None))
                    and is_public_ip(val)
                ]
                if not ips:
                    continue
                bound_zones = zones_by_intf.get(full_name) or zones_by_intf.get(intf_name) or []
                raw_svcs = set(intf_services.get(full_name, ())) | set(intf_services.get(intf_name, ()))
                for z_name in bound_zones:
                    raw_svcs |= zone_services.get(z_name, set())
                if "all" in raw_svcs:
                    raw_svcs = set(_JUNOS_SERVICE_PORT_MAP)
                protos = [_JUNOS_SERVICE_PORT_MAP[s][0] for s in sorted(raw_svcs) if s in _JUNOS_SERVICE_PORT_MAP]
                if not protos:
                    continue
                key = (scope, full_name)
                if key in seen:
                    continue
                seen.add(key)
                severity = "critical" if ("HTTP" in protos or "Telnet" in protos) else "warn"
                findings.append({
                    "interface": full_name,
                    "scope": scope,
                    "ip": ", ".join(ips),
                    "protocols": protos,
                    "display_protocols": [f"{p} ({port_map[p]})" for p in protos],
                    "note": f"Zone: {', '.join(bound_zones) or '-'} · host-inbound-traffic system-services",
                    "restricted": False,
                    "severity": severity,
                    "targets": build_exposure_targets(ips, protos, port_map),
                })
    return findings


def evaluate_juniper_posture(
    config: JuniperSRXConfig,
    derived: JuniperDerivedViews,
) -> dict[str, str]:
    """Infer Juniper SRX Internet connectivity and syslog posture."""
    _ = derived
    has_default = any(
        str(getattr(rt, "destination", "") or "").strip() in {"0.0.0.0/0", "::/0"}
        for ctx in config.iter_contexts()
        for rt in (ctx.routes or ())
    )
    has_public_intf = any(
        is_public_ip(val)
        for ctx in config.iter_contexts()
        for intf in (ctx.interfaces or {}).values()
        for unit in (getattr(intf, "units", None) or {}).values()
        for addr in (getattr(unit, "addresses", None) or ())
        if (val := getattr(addr, "address", None) or getattr(addr, "cidr", None))
    )
    has_public_vpn = any(
        is_public_ip(getattr(gw, "address", None))
        for ctx in config.iter_contexts()
        for gw in ((ctx.vpn.ike_gateways if ctx.vpn else {}) or {}).values()
    )
    has_outbound_nat = any(
        bool(ctx.nat and ctx.nat.source_rule_sets)
        for ctx in config.iter_contexts()
    )

    signals: list[str] = []
    if has_default:
        signals.append("0.0.0.0/0 route")
    if has_public_intf:
        signals.append("public interface IP")
    if has_outbound_nat:
        signals.append("source NAT")
    if has_public_vpn:
        signals.append("public IPSec peer")

    if has_default and has_public_intf:
        internet = "Connected (Direct Public IP)"
    elif has_default and (has_outbound_nat or has_public_vpn):
        internet = "Connected (Behind Upstream NAT)"
    elif has_public_intf or has_public_vpn:
        internet = "Likely Connected (Public Peers / IP)"
    else:
        internet = "Internal / Air-Gapped"

    internet_sub = ", ".join(signals[:4]) if signals else "No default route, public interface IP, or source NAT"
    syslog_hosts = [
        k for k in (getattr(config, "source_attributes", {}) or {})
        if str(k).startswith("syslog_host_")
    ]
    disk = "Yes (Junos Local Syslog / Flash)"
    disk_sub = (
        f"Local storage + {len(syslog_hosts)} syslog host setting(s)"
        if syslog_hosts
        else "Local log storage (no external syslog hosts detected)"
    )
    return {
        "internet": internet,
        "internet_sub": internet_sub,
        "disk": disk,
        "disk_sub": disk_sub,
    }


def analyze_juniper_hygiene(
    config: JuniperSRXConfig,
    derived: JuniperDerivedViews,
) -> dict[str, Any]:
    """Find unused Juniper objects and overly broad/inactive security policies."""
    referenced: set[tuple[str, str, str]] = set()
    for dep in getattr(derived, "dependencies", ()) or ():
        ctx = str(getattr(dep, "source_context", None) or "root")
        expected = str(getattr(dep, "expected_type", "") or "")
        ref = str(getattr(dep, "reference", "") or "")
        if ref:
            referenced.add((ctx, expected, ref))

    unused_objects: list[dict[str, str]] = []
    for ctx in config.iter_contexts():
        scope = _scope_label(ctx)
        for book_name, book in (ctx.address_books or {}).items():
            for addr_name, addr in (book.addresses or {}).items():
                if (scope, "address/address-set", addr_name) in referenced:
                    continue
                val = getattr(addr, "value", None) or getattr(addr, "fqdn", None) or "-"
                unused_objects.append({
                    "category": f"Address ({book_name})",
                    "name": addr_name,
                    "scope": scope,
                    "value": str(val),
                })
        for app_name, app in (ctx.applications or {}).items():
            if (scope, "application/application-set", app_name) in referenced:
                continue
            unused_objects.append({
                "category": "Application",
                "name": app_name,
                "scope": scope,
                "value": getattr(app, "protocol", None) or "-",
            })

    hygiene_issues: list[dict[str, str]] = []
    disabled_count = broad_count = 0
    for ctx in config.iter_contexts():
        scope = _scope_label(ctx)
        for pol in (*(ctx.policies or ()), *(ctx.global_policies or ())):
            rname = f"{pol.name} ({scope})"
            zones_detail = f"{', '.join(pol.from_zones)} -> {', '.join(pol.to_zones)}"
            if getattr(pol, "inactive", False):
                disabled_count += 1
                hygiene_issues.append({
                    "finding": "Inactive Security Policy",
                    "target": rname,
                    "details": zones_detail,
                    "severity": "Warning",
                    "tone": "warn",
                })
                continue
            if str(pol.action or "").lower() == "permit" and (
                _is_any_set(pol.source_addresses)
                and _is_any_set(pol.destination_addresses)
                and _is_any_set(pol.applications)
            ):
                broad_count += 1
                hygiene_issues.append({
                    "finding": "Overly Broad Permit Policy",
                    "target": rname,
                    "details": f"{zones_detail} permits any/any/any",
                    "severity": "Critical",
                    "tone": "danger",
                })

    return {
        "unused_objects": unused_objects,
        "hygiene_issues": hygiene_issues,
        "counts": {
            "unused": len(unused_objects),
            "disabled": disabled_count,
            "broad": broad_count,
            "extra": 0,
        },
        "cleanup_cli": "",
    }


def run_juniper_quick_audit(
    config: JuniperSRXConfig,
    derived: JuniperDerivedViews,
    *,
    hygiene: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Summarize high/medium/info security audit findings from JuniperSRXConfig."""
    hygiene_data = hygiene or analyze_juniper_hygiene(config, derived)
    findings: list[dict[str, Any]] = []

    broad_rules = [
        item["target"]
        for item in hygiene_data.get("hygiene_issues", ())
        if item.get("finding") == "Overly Broad Permit Policy"
    ]
    if broad_rules:
        findings.append({
            "severity": "High",
            "category": "Any/Any/Any Permit Policies",
            "count": len(broad_rules),
            "details": _preview_names(broad_rules),
        })

    unlogged_permits = [
        f"{pol.name} ({_scope_label(ctx)})"
        for ctx in config.iter_contexts()
        for pol in (*(ctx.policies or ()), *(ctx.global_policies or ()))
        if str(pol.action or "").lower() == "permit"
        and not pol.log_session_init
        and not pol.log_session_close
    ]
    if unlogged_permits:
        findings.append({
            "severity": "Medium",
            "category": "Permit Policies Without Session Logging",
            "count": len(unlogged_permits),
            "details": _preview_names(unlogged_permits),
        })

    unscreened_zones = [
        f"{z_name} ({_scope_label(ctx)})"
        for ctx in config.iter_contexts()
        for z_name, zone in (ctx.zones or {}).items()
        if not getattr(zone, "screen", None)
    ]
    if unscreened_zones:
        findings.append({
            "severity": "Medium",
            "category": "Security Zones Without IDS Screen",
            "count": len(unscreened_zones),
            "details": _preview_names(unscreened_zones),
        })

    unused = hygiene_data.get("unused_objects", ())
    if unused:
        findings.append({
            "severity": "Info",
            "category": "Unused Objects (Best-Effort)",
            "count": len(unused),
            "details": _preview_names([u["name"] for u in unused]),
        })

    return {
        "findings": findings,
        "high_count": sum(1 for f in findings if f["severity"] == "High"),
        "med_count": sum(1 for f in findings if f["severity"] == "Medium"),
        "info_count": sum(1 for f in findings if f["severity"] == "Info"),
    }


def build_juniper_security_audit(
    config: JuniperSRXConfig,
    derived: JuniperDerivedViews,
    *,
    overview: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build complete Phase 2 security audit payload for Juniper SRX."""
    certificates = inspect_juniper_certificates(config, now=now)
    exposure = overview["exposure"] if overview is not None else find_juniper_exposure(config, derived)
    posture = overview["posture"] if overview is not None else evaluate_juniper_posture(config, derived)
    hygiene = analyze_juniper_hygiene(config, derived)
    quick_audit = run_juniper_quick_audit(config, derived, hygiene=hygiene)
    vpn_health = build_juniper_vpn_inspector(config, derived)
    return {
        "vendor": "juniper_srx",
        "certificates": certificates,
        "certificate_summary": summarize_certificates(certificates),
        "exposure": exposure,
        "posture": posture,
        "hygiene": hygiene,
        "quick_audit": quick_audit,
        "vpn_health": vpn_health,
    }
