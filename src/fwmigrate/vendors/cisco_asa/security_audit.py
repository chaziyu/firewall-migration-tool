"""Cisco ASA security audit, exposure, posture, and hygiene analyzers."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any

from fwmigrate.analysis.security.certificates import summarize_certificates
from fwmigrate.analysis.security.exposure import (
    bare_ip,
    build_exposure_targets,
    is_public_ip,
)
from fwmigrate.analysis.objects.ip_match import weak_crypto_findings
from fwmigrate.source_reporting.object_relationships import cisco_asa_address_references
from .derived import ASADerivedViews
from .model.source import CiscoASAConfig

_ASA_PORT_MAP = {"TELNET": 23, "HTTP": 80, "HTTPS": 443, "SSH": 22}


def _ctx_label(ctx: str | None) -> str:
    return ctx or "global"


def _preview_names(names: list[str], limit: int = 8) -> str:
    if not names:
        return "None"
    shown = names[:limit]
    tail = f" (+{len(names) - limit} more)" if len(names) > limit else ""
    return ", ".join(shown) + tail


def _is_unrestricted_mgmt(source: str | None, mask: str | None) -> bool:
    src = str(source or "").strip().lower()
    msk = str(mask or "").strip().lower()
    if src in {"", "any", "any4", "any6", "0.0.0.0", "::"} and msk in {"", "0.0.0.0", "::/0", "0"}:
        return True
    return src in {"0.0.0.0/0", "::/0"}


def inspect_asa_certificates(config: CiscoASAConfig) -> list[dict[str, Any]]:
    """Project trustpoint metadata (without PEM expiry parsing, as ASA running-config omits PEMs)."""
    rows: list[dict[str, Any]] = []
    for tp in getattr(config, "trustpoint_records", ()) or ():
        rows.append({
            "name": tp.name or "-",
            "store": _ctx_label(tp.source_context),
            "common_name": tp.subject_name or tp.fqdn or "-",
            "san": tp.fqdn or "-",
            "issuer": tp.enrollment or "-",
            "not_before": "-",
            "expires": "-",
            "days_left": "-",
            "status": "Configured" if tp.certificate_present else "No PEM",
        })
    return rows


def find_asa_exposure(
    config: CiscoASAConfig,
    derived: ASADerivedViews,  # noqa: ARG001
) -> list[dict[str, Any]]:
    """Detect public management-plane exposure on Cisco ASA interfaces."""
    ifaces_by_key: dict[tuple[str | None, str], Any] = {}
    for iface in getattr(config, "interfaces", ()) or ():
        if getattr(iface, "shutdown", False):
            continue
        ifaces_by_key[(iface.source_context, iface.name.casefold())] = iface
        if getattr(iface, "nameif", None):
            ifaces_by_key[(iface.source_context, iface.nameif.casefold())] = iface

    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    http_port = config.http_server.port if config.http_server and config.http_server.port else 443

    for rule in getattr(config, "management_access_rules", ()) or ():
        if getattr(rule, "negated", False):
            continue
        proto_raw = str(rule.protocol or "").strip().lower()
        if proto_raw not in {"http", "https", "ssh", "telnet"}:
            continue
        iface_key = (rule.source_context, str(rule.interface or "").strip().casefold())
        iface = ifaces_by_key.get(iface_key)
        if iface is None:
            continue
        public_ips = [bare_ip(ip) for ip in ([iface.ip] if iface.ip else []) if is_public_ip(ip)]
        if not public_ips:
            continue

        proto_label = "HTTPS" if proto_raw == "http" and http_port == 443 else proto_raw.upper()
        port_num = http_port if proto_raw == "http" else _ASA_PORT_MAP.get(proto_label, 443)
        unrestricted = _is_unrestricted_mgmt(rule.source, rule.mask_or_prefix)
        bucket_key = (_ctx_label(rule.source_context), iface.nameif or iface.name)
        entry = grouped.setdefault(bucket_key, {
            "interface": iface.nameif or iface.name,
            "scope": _ctx_label(rule.source_context),
            "ip": ", ".join(public_ips),
            "public_ips": public_ips,
            "protocols": [],
            "display_protocols": [],
            "restricted": True,
            "sources": [],
            "targets": [],
        })
        if proto_label not in entry["protocols"]:
            entry["protocols"].append(proto_label)
            entry["display_protocols"].append(f"{proto_label} ({port_num})")
            for ip in public_ips:
                entry["targets"].append({"ip": ip, "port": int(port_num), "protocol": proto_label})
        if unrestricted:
            entry["restricted"] = False
        src_desc = f"{rule.source or 'any'} {rule.mask_or_prefix or ''}".strip()
        if src_desc not in entry["sources"]:
            entry["sources"].append(src_desc)

    findings: list[dict[str, Any]] = []
    for entry in grouped.values():
        protos = entry["protocols"]
        restricted = entry["restricted"]
        severity = "critical" if ("TELNET" in protos or "HTTP" in protos or not restricted) else "warn"
        findings.append({
            "interface": entry["interface"],
            "scope": entry["scope"],
            "ip": entry["ip"],
            "protocols": protos,
            "display_protocols": entry["display_protocols"],
            "note": f"Allowed sources: {', '.join(entry['sources'])}",
            "restricted": restricted,
            "severity": severity,
            "targets": entry["targets"] or build_exposure_targets(entry["public_ips"], protos, _ASA_PORT_MAP),
        })
    return findings


def evaluate_asa_posture(
    config: CiscoASAConfig,
    derived: ASADerivedViews,
) -> dict[str, str]:
    """Summarize internet connectivity and logging posture for Cisco ASA."""
    has_default = any(
        (r.normalized_destination or "") in {"0.0.0.0/0", "::/0"}
        for r in derived.routes.routes
    )
    has_bgp = bool(getattr(config, "bgp_processes", ()))
    has_public_intf = any(
        not getattr(iface, "shutdown", False) and is_public_ip(iface.ip)
        for iface in getattr(config, "interfaces", ()) or ()
    )
    has_outbound_nat = bool(derived.nat.source_nat_pools)
    has_public_vpn = any(
        is_public_ip(peer)
        for row in derived.vpn.ipsec_topologies
        for peer in row.peers
    )

    signals: list[str] = []
    if has_default:
        signals.append("0.0.0.0/0 route")
    elif has_bgp:
        signals.append("BGP enabled")
    if has_public_intf:
        signals.append("public interface IP")
    if has_outbound_nat:
        signals.append("source NAT")
    if has_public_vpn:
        signals.append("public IPsec peer")

    if (has_default or has_bgp) and has_public_intf:
        internet = "Connected (Direct Public IP)"
    elif (has_default or has_bgp) and (has_outbound_nat or has_public_vpn):
        internet = "Connected (Behind Upstream NAT)"
    elif has_public_intf or has_public_vpn:
        internet = "Likely Connected (Public Peers / IP)"
    else:
        internet = "Internal / Air-Gapped"

    internet_sub = ", ".join(signals[:4]) if signals else "No default route, public interface IP, or source NAT"

    syslog_hosts = [
        item for item in (getattr(config, "logging_settings", ()) or ())
        if item.setting_type == "host" and item.host
    ]
    logging_enabled = any(
        item.setting_type == "enable" and item.enabled is not False
        for item in (getattr(config, "logging_settings", ()) or ())
    )
    if syslog_hosts:
        disk = f"Logging Enabled ({len(syslog_hosts)} Syslog host(s))"
        disk_sub = ", ".join(h.host for h in syslog_hosts[:4] if h.host)
    elif logging_enabled:
        disk = "Local Buffer / Console Only"
        disk_sub = "Logging enabled with no remote Syslog host"
    else:
        disk = "Logging Not Explicitly Enabled"
        disk_sub = "No logging enable or Syslog host found"

    return {
        "internet": internet,
        "internet_sub": internet_sub,
        "disk": disk,
        "disk_sub": disk_sub,
    }


def analyze_asa_hygiene(
    config: CiscoASAConfig,
    derived: ASADerivedViews,
) -> dict[str, Any]:
    """Find unused ASA objects, inactive ACL rules, and overly broad permit rules."""
    incoming = cisco_asa_address_references(config, derived.references)
    unused_objects: list[dict[str, Any]] = []

    def _check_unused(items: list[Any], category: str, id_section: str) -> None:
        occurrences: dict[tuple[str | None, str], int] = defaultdict(int)
        for item in items:
            ctx = getattr(item, "source_context", None)
            occ = occurrences[(ctx, item.name)]
            occurrences[(ctx, item.name)] = occ + 1
            from .address_semantics import asa_object_id

            obj_id = asa_object_id(id_section, ctx, item.name, occ)
            if not incoming.get(obj_id):
                unused_objects.append({
                    "category": category,
                    "name": item.name,
                    "scope": _ctx_label(ctx),
                    "detail": getattr(item, "value", None) or "-",
                })

    _check_unused(config.network_objects, "Address (Network Object)", "network_objects")
    _check_unused(config.network_groups, "Address Group (Network Group)", "network_groups")
    _check_unused(config.service_objects, "Service Object", "service_objects")
    _check_unused(config.service_groups, "Service Group", "service_groups")

    hygiene_issues: list[dict[str, Any]] = []
    disabled_count = 0
    broad_count = 0

    for rule in getattr(config, "access_rules", ()) or ():
        rname = f"{rule.acl_name} #{rule.source_order}"
        if getattr(rule, "inactive", False):
            disabled_count += 1
            hygiene_issues.append({
                "finding": "Inactive ACL Rule",
                "target": rname,
                "details": rule.raw_line[:120] if rule.raw_line else rule.acl_name,
                "severity": "Info",
                "tone": "muted",
            })
            continue
        if str(rule.action or "").strip().lower() == "permit":
            src = (rule.source_endpoint.value or "").strip().lower() if rule.source_endpoint else ""
            dst = (rule.destination_endpoint.value or "").strip().lower() if rule.destination_endpoint else ""
            proto = str(rule.protocol or "").strip().lower()
            if src in {"any", "any4", "any6"} and dst in {"any", "any4", "any6"} and proto in {"ip", "any", ""}:
                broad_count += 1
                hygiene_issues.append({
                    "finding": "Overly Broad Permit Rule",
                    "target": rname,
                    "details": f"{rule.acl_name}: permit {proto or 'ip'} {src} {dst}",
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
    }


def run_asa_quick_audit(
    config: CiscoASAConfig,
    derived: ASADerivedViews,
    *,
    hygiene: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate prioritized quick-audit findings for Cisco ASA."""
    any_any: list[str] = []
    inactive_rules: list[str] = []
    for rule in getattr(config, "access_rules", ()) or ():
        rname = f"{rule.acl_name}#{rule.source_order}"
        if getattr(rule, "inactive", False):
            inactive_rules.append(rname)
            continue
        if str(rule.action or "").strip().lower() == "permit":
            src = (rule.source_endpoint.value or "").strip().lower() if rule.source_endpoint else ""
            dst = (rule.destination_endpoint.value or "").strip().lower() if rule.destination_endpoint else ""
            proto = str(rule.protocol or "").strip().lower()
            if src in {"any", "any4", "any6"} and dst in {"any", "any4", "any6"} and proto in {"ip", "any", ""}:
                any_any.append(rname)

    weak_vpn_high: list[str] = []
    weak_vpn_med: list[str] = []
    for pol in getattr(config, "ike_policies", ()) or ():
        if str(getattr(pol, "version", "1") or "1") == "1":
            weak_vpn_med.append(f"IKEv1 policy {pol.number or pol.name or '-'}")
        encs = list(getattr(pol, "encryption_algorithms", ()) or ()) or ([pol.encryption] if pol.encryption else [])
        hashes = list(getattr(pol, "hash_algorithms", ()) or ()) or ([pol.hash_algorithm] if pol.hash_algorithm else [])
        integs = list(getattr(pol, "integrity_algorithms", ()) or ()) or ([pol.integrity] if pol.integrity else [])
        weak_alg = weak_crypto_findings([*encs, *hashes, *integs])
        if weak_alg:
            weak_vpn_high.append(f"IKE policy {pol.number or pol.name or '-'} ({', '.join(weak_alg)})")
        dhs = list(getattr(pol, "dh_groups", ()) or ()) or ([pol.dh_group] if pol.dh_group else [])
        weak_dh = weak_crypto_findings((), dhs)
        if weak_dh:
            weak_vpn_med.append(f"IKE policy {pol.number or pol.name or '-'} ({', '.join(weak_dh)})")

    for prop in getattr(config, "ikev2_proposals", ()) or ():
        weak_alg = weak_crypto_findings([
            *(getattr(prop, "encryption_algorithms", ()) or ()),
            *(getattr(prop, "integrity_algorithms", ()) or ()),
            *(getattr(prop, "prf_algorithms", ()) or ()),
        ])
        if weak_alg:
            weak_vpn_high.append(f"IKEv2 proposal {prop.name or '-'} ({', '.join(weak_alg)})")
        weak_dh = weak_crypto_findings((), getattr(prop, "dh_groups", ()) or ())
        if weak_dh:
            weak_vpn_med.append(f"IKEv2 proposal {prop.name or '-'} ({', '.join(weak_dh)})")

    for tset in getattr(config, "ipsec_transform_sets", ()) or ():
        weak_alg = weak_crypto_findings([
            tset.encryption or "",
            tset.authentication or "",
        ])
        if weak_alg:
            weak_vpn_high.append(f"Transform-set {tset.name or '-'} ({', '.join(weak_alg)})")

    telnet_rules = [
        f"{r.interface or 'any'}: {r.source or 'any'}"
        for r in (getattr(config, "management_access_rules", ()) or ())
        if not r.negated and str(r.protocol or "").strip().lower() == "telnet"
    ]
    unrestricted_http = [
        f"{r.interface or 'any'} ({r.protocol})"
        for r in (getattr(config, "management_access_rules", ()) or ())
        if not r.negated
        and str(r.protocol or "").strip().lower() in {"http", "https"}
        and _is_unrestricted_mgmt(r.source, r.mask_or_prefix)
    ]
    ssh_v1 = any(
        "version 1" in str(m.raw_line or (m.source_attributes or {}).get("raw_command") or "").lower()
        for m in (getattr(config, "management_settings", ()) or ())
        if (m.setting or "").lower() == "ssh"
    )
    snmp_legacy = [
        s.host or s.interface or "snmp-server"
        for s in (getattr(config, "snmp_settings", ()) or ())
        if s.community_present and str(s.version or "").lower() not in {"3", "v3"}
    ]
    public_vips = [
        f"{v.mapped_address} -> {v.real_address}"
        for v in derived.nat.vips
        if is_public_ip(v.mapped_address)
    ]
    unused_addrs = [
        obj["name"]
        for obj in (hygiene or {}).get("unused_objects", ())
        if str(obj.get("category", "")).startswith("Address (")
    ]

    findings: list[dict[str, Any]] = []
    if any_any:
        findings.append({"severity": "High", "category": "Overly Permissive ANY-ANY Permit Rules", "count": len(any_any), "details": _preview_names(any_any)})
    if weak_vpn_high:
        findings.append({"severity": "High", "category": "Weak VPN Encryption / Hash (DES/3DES/MD5/SHA1)", "count": len(weak_vpn_high), "details": _preview_names(weak_vpn_high)})
    if telnet_rules:
        findings.append({"severity": "High", "category": "Cleartext Telnet Management Enabled", "count": len(telnet_rules), "details": _preview_names(telnet_rules)})
    if ssh_v1:
        findings.append({"severity": "High", "category": "Legacy SSHv1 Enabled", "count": 1, "details": "ssh version 1 configured in management settings."})
    if unrestricted_http:
        findings.append({"severity": "Medium", "category": "Unrestricted HTTP/ASDM Management Access", "count": len(unrestricted_http), "details": _preview_names(unrestricted_http)})
    if snmp_legacy:
        findings.append({"severity": "Medium", "category": "SNMPv1/v2c Community Configured", "count": len(snmp_legacy), "details": _preview_names(snmp_legacy)})
    if weak_vpn_med:
        findings.append({"severity": "Medium", "category": "Legacy VPN IKEv1 or Weak DH Group (1/2/5)", "count": len(weak_vpn_med), "details": _preview_names(weak_vpn_med)})
    if public_vips:
        findings.append({"severity": "Info", "category": "Public NAT VIPs / Port-Forwards", "count": len(public_vips), "details": _preview_names(public_vips)})
    if inactive_rules:
        findings.append({"severity": "Info", "category": "Inactive ACL Rules", "count": len(inactive_rules), "details": _preview_names(inactive_rules)})
    if unused_addrs:
        findings.append({"severity": "Info", "category": "Unused Network Objects (Best-Effort)", "count": len(unused_addrs), "details": _preview_names(unused_addrs)})

    return {
        "findings": findings,
        "high_count": sum(1 for f in findings if f["severity"] == "High"),
        "med_count": sum(1 for f in findings if f["severity"] == "Medium"),
        "info_count": sum(1 for f in findings if f["severity"] == "Info"),
    }


def build_cisco_asa_security_audit(
    config: CiscoASAConfig,
    derived: ASADerivedViews,
    *,
    overview: dict[str, Any] | None = None,
    now: datetime | None = None,  # noqa: ARG001
) -> dict[str, Any]:
    """Build complete security audit payload for Cisco ASA."""
    certificates = inspect_asa_certificates(config)
    exposure = overview["exposure"] if overview is not None else find_asa_exposure(config, derived)
    posture = overview["posture"] if overview is not None else evaluate_asa_posture(config, derived)
    hygiene = analyze_asa_hygiene(config, derived)
    quick_audit = run_asa_quick_audit(config, derived, hygiene=hygiene)
    return {
        "vendor": "cisco_asa",
        "certificates": certificates,
        "certificate_summary": summarize_certificates(certificates),
        "exposure": exposure,
        "posture": posture,
        "hygiene": hygiene,
        "quick_audit": quick_audit,
    }
