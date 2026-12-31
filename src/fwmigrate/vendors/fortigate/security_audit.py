"""FortiGate security audit, certificate expiry, exposure, posture, and hygiene analyzers."""

from __future__ import annotations

from datetime import datetime, timezone
from re import search as re_search
from typing import Any

from fwmigrate.vendors.fortigate.model.address_families import (
    ipv4_ip_pools,
    ipv4_vip_groups,
    ipv4_vips,
)
from fwmigrate.analysis.security.certificates import parse_pem_certificate, summarize_certificates
from fwmigrate.analysis.security.exposure import (
    build_exposure_targets,
    clean_interface_name,
    is_public_ip,
)
from fwmigrate.analysis.objects.ip_match import weak_crypto_findings
from .derived import DerivedViews
from .exposure_context import ExposureContext, all_addresses, enabled, ip_token, port_bounds
from .extraction.source_metadata import FortiGateSourceMetadata
from .model.config import FortiGateConfig
from .relationships.references.scope import owned_vdom
from .relationships.references import ReferenceIndex, collect_broken_references
from .fortios.predefined_services import is_predefined_service_reference
from .vpn_inspector import build_fortigate_vpn_inspector

_MGMT_PROTOCOLS = ("HTTP", "HTTPS", "SSH", "TELNET")


def _is_disabled(status: Any) -> bool:
    return str(status or "").strip().lower() in {"disable", "disabled", "down"}


_INSPECTION_FIELDS = (
    "av_profile", "ips_sensor", "application_list", "webfilter_profile",
    "dnsfilter_profile", "dlp_profile", "file_filter_profile", "emailfilter_profile",
    "waf_profile", "casb_profile", "icap_profile", "virtual_patch_profile", "spamfilter_profile",
)


def _policy_has_profile(pol: Any, config: FortiGateConfig) -> bool:
    # UTM enable alone, stale profile fields and certificate inspection alone
    # do not establish active threat inspection.
    if not enabled(pol.utm_status):
        return False
    if str(pol.profile_type or "").lower() == "group":
        groups = [g for g in config.security.profile_groups
                  if owned_vdom(pol) is not None and owned_vdom(g) == owned_vdom(pol) and g.name == pol.profile_group]
        return len(groups) == 1 and any(bool(getattr(groups[0], field, None)) for field in _INSPECTION_FIELDS)
    return any(bool(getattr(pol, field, None)) for field in _INSPECTION_FIELDS)


def _direction(pol: Any, context: ExposureContext) -> str:
    vdom = owned_vdom(pol)
    if vdom is None:
        return "unknown"
    def roles(names):
        names = set(names or ())
        if not names or "any" in names:
            return {"unknown"}
        result = set()
        for name in names:
            members = [iface for iface in context.config.network.interfaces
                       if owned_vdom(iface) == vdom and name in context.names(iface)
                       and context.active(iface)]
            if not members:
                result.add("unknown")
            else:
                result.update("vpn" if str(iface.type or "").lower() == "tunnel"
                              else context.role(iface) for iface in members)
        return result
    src, dst = roles(pol.srcintf), roles(pol.dstintf)
    if src == {"internal"} and dst == {"wan"}:
        return "outbound"
    if src == {"wan"} and dst == {"internal"}:
        return "inbound"
    if src == {"internal"} and dst == {"internal"}:
        return "internal"
    if "vpn" in src or "vpn" in dst:
        return "vpn"
    return "unknown"


def _match_restrictions(pol: Any) -> bool:
    return bool(
        any(enabled(getattr(pol, field, None)) for field in (
            "srcaddr_negate", "dstaddr_negate", "service_negate",
            "internet_service", "internet_service_src", "ztna_status", "match_vip_only", "fsso",
        ))
        or pol.users or pol.groups or pol.fsso_groups or pol.ztna_ems_tag
        or pol.srcaddr6 or pol.dstaddr6 or pol.vpntunnel
    )


def _broad_allow(pol: Any) -> bool:
    return (
        not _is_disabled(pol.status) and str(pol.action or "").lower() == "accept"
        and all_addresses(pol.srcaddr) and all_addresses(pol.dstaddr)
        and all_addresses(pol.service) and not _match_restrictions(pol)
    )


def _broad_severity(pol: Any, context: ExposureContext) -> str:
    return "Medium" if _direction(pol, context) in {"outbound", "internal", "vpn"} else "High"


def _potential_shadowing(config: FortiGateConfig, *, fortios_version: str | None = None) -> list[dict[str, str]]:
    # Only evaluate a preceding unrestricted, always-on allow with the same
    # explicit interface sets. This is a review candidate, not proof of shadowing
    # (VIP precedence, runtime match conditions and unsupported fields matter).
    earlier = {}
    findings = []
    for pol in config.firewall.firewall_policies:
        if _is_disabled(pol.status) or not pol.srcintf or not pol.dstintf:
            continue
        if owned_vdom(pol) is None:
            continue
        key = (owned_vdom(pol), frozenset(pol.srcintf), frozenset(pol.dstintf))
        previous = earlier.get(key)
        action = str(pol.action or ("deny" if str(fortios_version or "").startswith("7.2.") else "")).lower()
        if (previous is not None and action == "deny"
                and not _match_restrictions(pol) and not enabled(pol.match_vip)
                and not (set(pol.raw_extra) - {"uuid"}) and not all_addresses(pol.dstaddr)
                and pol.srcaddr and pol.dstaddr and pol.service):
            findings.append({
                "finding": "Potentially Shadowed Deny Policy",
                "target": f"#{pol.policy_id} {pol.name or '-'} ({owned_vdom(pol) or 'unknown'})",
                "details": f"Earlier broad allow #{previous.policy_id} {previous.name or '-'} has the same interface pair; verify effective match order.",
                "severity": "High", "tone": "danger",
            })
        if _broad_allow(pol) and pol.schedule == "always" and not (set(pol.raw_extra) - {"uuid"}):
            earlier.setdefault(key, pol)
    return findings


_SYSTEM_ADDRESS_NAMES = frozenset({
    "all", "any", "none", "firewall_auth_portal_address", "fabric_device",
    "fctems_all_forticloud_servers", "ssl_vpn_tunnel_addr1", "ssl_vpn_tunnel_ipv6_addr1",
})


def _protected_address(addr: Any) -> bool:
    name = addr.name.lower()
    return (name in _SYSTEM_ADDRESS_NAMES or name.startswith(("fctems_", "fabric_"))
            or str(addr.type or "").lower() in {"dynamic", "interface-subnet", "mac"}
            or bool(addr.associated_interface and str(addr.type or "").lower() == "interface-subnet"))


def _preview_names(names: list[str], limit: int = 8) -> str:
    if not names:
        return "None"
    shown = names[:limit]
    tail = f" (+{len(names) - limit} more)" if len(names) > limit else ""
    return ", ".join(shown) + tail


def inspect_fortigate_certificates(
    config: FortiGateConfig,
    *,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Inspect public X.509 PEM certificates across local, CA, and remote FortiGate stores."""
    now_dt = now or datetime.now(timezone.utc)
    store_labels = {"local": "Local", "ca": "CA", "remote": "Remote"}
    rows: list[dict[str, Any]] = []
    for cert in config.certificates.certificates:
        store_label = store_labels.get(cert.store, cert.store)
        parsed = parse_pem_certificate(cert.certificate, now=now_dt) if cert.certificate else None
        if parsed is not None:
            rows.append(
                {
                    "name": cert.name,
                    "store": store_label,
                    "vdom": owned_vdom(cert) or "unknown",
                    "common_name": parsed["common_name"],
                    "san": parsed["san"],
                    "issuer": parsed["issuer"],
                    "not_before": parsed["not_before"],
                    "expires": parsed["expires"],
                    "days_left": str(parsed["days_left"]),
                    "status": parsed["status"],
                }
            )
            continue
        rows.append(
            {
                "name": cert.name,
                "store": store_label,
                "vdom": owned_vdom(cert) or "unknown",
                "common_name": "-",
                "san": "-",
                "issuer": "-",
                "not_before": "-",
                "expires": "-",
                "days_left": "-",
                "status": "No PEM",
            }
        )
    return rows


def find_fortigate_exposure(config: FortiGateConfig) -> list[dict[str, Any]]:
    """Report configured firewall management risk, not confirmed Internet exposure."""
    global_cfg = config.system.global_settings[0] if config.system.global_settings else None
    port_map = {
        "HTTP": int(global_cfg.admin_port if global_cfg and global_cfg.admin_port else 80),
        "HTTPS": int(global_cfg.admin_sport if global_cfg and global_cfg.admin_sport else 443),
        "SSH": int(global_cfg.admin_ssh_port if global_cfg and global_cfg.admin_ssh_port else 22),
        "TELNET": int(global_cfg.admin_telnet_port if global_cfg and global_cfg.admin_telnet_port else 23),
    }
    context = ExposureContext(config)
    findings: list[dict[str, Any]] = []
    for iface in config.network.interfaces:
        if iface.type == "zone" or not context.active(iface):
            continue
        role = context.role(iface)
        if role == "internal":
            continue
        for raw_ip, access in context.endpoints(iface):
            ip = ip_token(raw_ip)
            protocols = [p for p in _MGMT_PROTOCOLS if p.lower() in access]
            if not ip or not protocols:
                continue
            public = is_public_ip(ip)
            if not public and role != "wan":
                continue
            blocked = [p for p in protocols if context.local_block(iface, ip, port_map[p])]
            remaining = [p for p in protocols if p not in blocked]
            trusted = context.trusthost_restricted(ip)
            restricted = not remaining or trusted
            notes = []
            if role == "wan" and public:
                notes.append("Public-address WAN (configuration)")
            elif role == "wan":
                notes.append("WAN Behind NAT (possible upstream NAT; forwarding unverified)")
            else:
                notes.append("Public-format IP; WAN role unresolved")
            if blocked:
                notes.append("Local-in blanket deny: " + ", ".join(blocked))
            if trusted:
                notes.append("Configured administrator trusted hosts")
            elif remaining:
                notes.append("No complete management source restriction established")
            notes.append("Internet reachability unverified")
            findings.append({
                "interface": clean_interface_name(iface.name), "vdom": owned_vdom(iface) or "unknown",
                "ip": ip, "protocols": protocols,
                "display_protocols": [f"{p} ({port_map[p]})" for p in protocols],
                "note": " · ".join(notes), "restricted": restricted,
                "severity": "critical" if role == "wan" and public and remaining and
                            (bool({"HTTP", "TELNET"}.intersection(remaining)) or not trusted) else "warn",
                "targets": build_exposure_targets([ip], remaining, port_map) if role == "wan" and public else [],
            })
    return findings


def find_fortigate_inbound_nat_risks(config: FortiGateConfig) -> list[dict[str, Any]]:
    """One configuration review row per public VIP, never a listener inventory."""
    context = ExposureContext(config)
    findings = []
    inbound_by_vdom = {}
    for vip in ipv4_vips(config):
        ext_ip = ip_token(vip.extip)
        if _is_disabled(vip.status) or not is_public_ip(ext_ip) or not vip.name:
            continue
        vdom = owned_vdom(vip)
        if vdom is None:
            continue
        if vdom not in inbound_by_vdom:
            inbound_by_vdom[vdom] = context.inbound_names(vdom)
        inbound = inbound_by_vdom[vdom]
        extintf = vip.extintf or "any"
        bound = context.interfaces.get((vdom, extintf))
        if bound is not None and (not context.active(bound) or context.role(bound) == "internal"):
            continue
        bound_names = context.names(bound) if bound is not None else {extintf}
        policies = [p for p in config.firewall.firewall_policies
                    if owned_vdom(p) == vdom and not _is_disabled(p.status)
                    and str(p.action or "").lower() == "accept" and not enabled(p.dstaddr_negate)
                    and context.vip_matches(vdom, vip.name, p.dstaddr)
                    and (extintf == "any" or not p.srcintf or "any" in p.srcintf or bound_names.intersection(p.srcintf))
                    and (not p.srcintf or "any" in p.srcintf or inbound.intersection(p.srcintf))]
        if not policies:
            continue
        forwarding = enabled(vip.portforward)
        protocol = str(vip.protocol or "tcp").upper()
        if forwarding:
            if port_bounds(vip.extport) is None:
                external = f"{protocol} ports unresolved"
            else:
                external = f"{protocol} {vip.extport}"
        elif vip.service:
            external = "VIP service: " + ", ".join(vip.service)
        elif vip.type not in (None, "static-nat"):
            external = f"{vip.type}: service mapping requires review"
        else:
            external = "Full-address DNAT"
        services = sorted({name for p in policies for name in p.service or ()})
        broad = not forwarding and not vip.service and vip.type in (None, "static-nat") and any(
            all_addresses(p.srcaddr) and all_addresses(p.service)
            and not any(enabled(flag) for flag in (p.srcaddr_negate, p.service_negate, p.internet_service_src, p.internet_service))
            and not p.users and not p.groups and p.schedule == "always"
            and (inbound.intersection(p.srcintf or ()) or ("any" in (p.srcintf or ()) and inbound))
            for p in policies
        ) and not vip.raw_extra.get("src-filter") and not vip.raw_extra.get("src_filter")
        sources = []
        for p in policies:
            if enabled(p.internet_service_src) or enabled(p.srcaddr_negate):
                sources.append("source match requires review")
            elif not p.srcaddr:
                sources.append("source unresolved")
            elif all_addresses(p.srcaddr):
                sources.append("any source")
            else:
                sources.append(", ".join(p.srcaddr))
        source_note = "; ".join(dict.fromkeys(sources))
        ids = ", ".join(f"#{p.policy_id if p.policy_id is not None else '?'}" for p in policies)
        findings.append({
            "severity": "High" if broad else "Medium", "name": vip.name, "vdom": vdom,
            "interface": extintf, "ip": ext_ip, "mapped_ip": ", ".join(vip.mappedip) or vip.mapped_addr or "-",
            "mapping": external, "services": ", ".join(services) or "Unresolved",
            "policies": ids, "note": ("Broad inbound NAT candidate" if broad else "Review inbound NAT constraints")
                + f" · Policy sources: {source_note}"
                + " · NAT mapping is not the effective permitted port set; rule order, downstream listeners and reachability unverified",
        })
    return findings


def evaluate_fortigate_posture(
    config: FortiGateConfig,
    *,
    metadata: FortiGateSourceMetadata | None = None,
) -> dict[str, str]:
    """Infer Internet connectivity and local disk / log storage posture from explicit FortiGateConfig."""
    has_default = False
    is_sdwan_default = False
    for rt in config.routing.static_routes:
        if _is_disabled(rt.status):
            continue
        dst = str(rt.dst or "").strip()
        is_zero = dst in {"0.0.0.0 0.0.0.0", "0.0.0.0/0"} or (not dst and not rt.dstaddr and bool(rt.sdwan_zone))
        if is_zero:
            has_default = True
            dev_low = str(rt.device or "").strip().lower()
            if rt.sdwan_zone or dev_low in {"virtual-wan-link", "sdwan"}:
                is_sdwan_default = True

    context = ExposureContext(config)
    has_dhcp_pppoe = any(
        context.active(iface) and context.role(iface) == "wan" and str(iface.mode or "").strip().lower() in {"dhcp", "pppoe"}
        for iface in config.network.interfaces
    )

    has_public_wan = any(
        str(iface.type or "").strip().lower() != "zone"
        and context.active(iface)
        and context.role(iface) == "wan"
        and any(is_public_ip(ip) for ip, _ in context.endpoints(iface))
        for iface in config.network.interfaces
    )

    has_outbound_nat = any(
        not _is_disabled(pol.status)
        and str(pol.action or "").strip().upper() == "ACCEPT"
        and str(pol.nat or "").strip().lower() == "enable"
        for pol in config.firewall.firewall_policies
    )

    has_public_vip = any(
        not _is_disabled(vip.status) and is_public_ip(vip.extip)
        for vip in ipv4_vips(config)
    )

    has_public_vpn = any(
        is_public_ip(p1.remote_gw)
        for p1 in config.vpn.ipsec_phase1
    )

    has_public_dns = any(
        is_public_ip(dns.primary) or is_public_ip(dns.secondary)
        for dns in config.system.dns_settings
    )

    signals: list[str] = []
    if has_default:
        signals.append("SD-WAN default route" if is_sdwan_default else "0.0.0.0/0 route")
    if has_public_wan:
        signals.append("public WAN IP")
    elif has_dhcp_pppoe:
        signals.append("DHCP/PPPoE WAN")
    if has_outbound_nat:
        signals.append("outbound NAT")
    if has_public_vip:
        signals.append("public VIPs")
    if has_public_vpn:
        signals.append("public IPSec peer")
    if has_public_dns:
        signals.append("public DNS")

    if has_public_wan and (has_default or has_dhcp_pppoe):
        internet = "Connected (Direct Public IP)"
    elif has_dhcp_pppoe:
        internet = "Likely Connected (Dynamic WAN IP Unverified)"
    elif has_default and (has_outbound_nat or has_public_vip or has_public_vpn or has_public_dns):
        internet = "Connected (Behind Upstream NAT)"
    elif has_public_wan or has_public_vip or has_public_vpn:
        internet = "Likely Connected (Public Peers / VIPs)"
    else:
        internet = "Internal / Air-Gapped"

    internet_sub = ", ".join(signals[:4]) if signals else "No default route, public WAN IP, or outbound NAT"

    model = str((metadata.hardware_model if metadata else None) or "Unknown")
    disk_present = bool(config.logging.log_disk_settings)
    disk_enabled = any(not _is_disabled(d.status) for d in config.logging.log_disk_settings)
    has_sys_storage = bool(config.system.system_storage_entries)

    remote_log_targets: list[str] = []
    if any(not _is_disabled(s.status) and s.status is not None for s in config.logging.syslog_settings):
        remote_log_targets.append("Syslog")
    if any(not _is_disabled(f.status) and f.status is not None for f in config.logging.fortianalyzer_settings):
        remote_log_targets.append("FortiAnalyzer")
    if any(not _is_disabled(g.status) and g.status is not None for g in config.logging.log_fortiguard_settings):
        remote_log_targets.append("FortiCloud")

    m_num = re_search(r"(\d+)(?:[A-Z]|$)", model.upper())
    last_digit = m_num.group(1)[-1] if m_num else ""

    if "VM" in model.upper():
        disk = "Yes (Virtual Disk)"
        disk_sub = "Disk logging enabled" if (disk_present and disk_enabled) else "Virtual appliance storage"
    elif last_digit == "1":
        disk = "Yes (Onboard SSD)"
        if disk_present and disk_enabled:
            disk_sub = "Disk logging enabled"
        elif disk_present:
            disk_sub = "Disk logging disabled"
        else:
            disk_sub = "Hardware SSD model (*1 series)"
    elif disk_present or has_sys_storage:
        disk = "Yes (Log Disk Configured)"
        disk_sub = "Disk logging enabled" if disk_enabled else "Disk logging disabled"
    elif last_digit == "0":
        disk = "No (Diskless Model)"
        disk_sub = f"Remote logging: {', '.join(remote_log_targets)}" if remote_log_targets else "Memory-only logs (no Syslog/FAZ)"
    else:
        disk = "Unknown"
        disk_sub = f"Remote logging: {', '.join(remote_log_targets)}" if remote_log_targets else "No disk config block"

    return {
        "internet": internet,
        "internet_sub": internet_sub,
        "disk": disk,
        "disk_sub": disk_sub,
    }


def _parse_fg_onetime_end(end_str: str | None) -> datetime | None:
    raw = str(end_str or "").strip()
    if not raw:
        return None
    for fmt in ("%H:%M %Y/%m/%d", "%Y/%m/%d %H:%M", "%Y/%m/%d"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def analyze_fortigate_hygiene(
    config: FortiGateConfig,
    *,
    now: datetime | None = None,
    references: ReferenceIndex,
    relationship_context,
    fortios_version: str | None = None,
) -> dict[str, Any]:
    """Find offline cleanup candidates and rule hygiene issues; never generate destructive commands."""
    now_dt = now or datetime.now(timezone.utc)
    referenced: set[tuple[str, str]] = set()
    used_schedules: set[tuple[str, str]] = set()

    def _ref(vdom: str | None, name: str | None) -> None:
        cleaned = str(name or "").strip()
        if cleaned and vdom is not None:
            referenced.add((vdom, cleaned))

    # Reuse the complete typed dependency traversal, including disabled rules.
    # Treat unresolved/ambiguous names conservatively as referenced as well.
    collect_broken_references(config, index=references, context=relationship_context, on_reference=_ref)

    for pol in config.firewall.firewall_policies:
        vdom = owned_vdom(pol)
        for tok in (*(pol.srcaddr or ()), *(pol.dstaddr or ()), *(pol.srcaddr6 or ()), *(pol.dstaddr6 or ()), *(pol.service or ()), *(pol.poolname or ()), *(pol.poolname6 or ())):
            _ref(vdom, tok)
        if pol.schedule:
            _ref(vdom, pol.schedule)
            if vdom is not None:
                used_schedules.add((vdom, pol.schedule.strip()))

    for pp in config.firewall.proxy_policies:
        vdom = owned_vdom(pp)
        for tok in (*(pp.srcaddr or ()), *(pp.dstaddr or ()), *(pp.srcaddr6 or ()), *(pp.dstaddr6 or ()), *(pp.service or ()), *(pp.poolname or ())):
            _ref(vdom, tok)
        if pp.schedule:
            _ref(vdom, pp.schedule)

    for snat in config.nat.central_snat_rules:
        vdom = owned_vdom(snat)
        for tok in (*(snat.orig_addr or ()), *(snat.orig_addr6 or ()), *(snat.dst_addr or ()), *(snat.dst_addr6 or ()), *(snat.nat_ippool or ()), *(snat.nat_ippool6 or ())):
            _ref(vdom, tok)

    for lip in config.firewall.local_in_policies:
        vdom = owned_vdom(lip)
        for tok in (*(lip.srcaddr or ()), *(lip.dstaddr or ()), *(lip.service or ())):
            _ref(vdom, tok)
        if lip.schedule:
            _ref(vdom, lip.schedule)

    for grp in config.objects.address_groups:
        for member in (*(grp.members or ()), *(grp.exclude_members or ())):
            _ref(owned_vdom(grp), member)

    for sgrp in config.objects.service_groups:
        for member in sgrp.members or ():
            _ref(owned_vdom(sgrp), member)

    for vgrp in ipv4_vip_groups(config):
        for member in vgrp.members or ():
            _ref(owned_vdom(vgrp), member)

    for p2 in (*config.vpn.ipsec_phase2, *config.vpn.ipsec_policy_phase2):
        _ref(owned_vdom(p2), p2.src_name)
        _ref(owned_vdom(p2), p2.dst_name)
        _ref(owned_vdom(p2), p2.src_name6)
        _ref(owned_vdom(p2), p2.dst_name6)

    for phase1 in config.vpn.ipsec_phase1:
        _ref(owned_vdom(phase1), phase1.ipv4_split_include)
        _ref(owned_vdom(phase1), phase1.ipv4_split_exclude)

    for rule in config.identity.authentication_rules:
        for name in (*(rule.srcaddr or ()), *(rule.dstaddr or ())):
            _ref(owned_vdom(rule), name)

    for sdwan in config.network.sdwan_settings:
        for service in sdwan.services:
            for name in (*service.src, *service.dst):
                _ref(owned_vdom(sdwan), name)

    for policy in (*config.network.shaping_policies, *config.firewall.dos_policies):
        for name in (*policy.srcaddr, *policy.dstaddr, *policy.service):
            _ref(owned_vdom(policy), name)

    for portal in config.vpn.ssl_vpn_portals:
        for tok in (*(portal.ip_pools or ()), *(portal.split_tunneling_routing_address or ())):
            _ref(owned_vdom(portal), tok)

    for ssl_s in config.vpn.ssl_vpn_settings:
        for tok in (*(ssl_s.tunnel_ip_pools or ()), *(ssl_s.source_address or ())):
            _ref(owned_vdom(ssl_s), tok)

    unused_objects: list[dict[str, str]] = []

    for addr in config.objects.addresses:
        if addr.address_family != "ipv4":
            continue
        if _protected_address(addr):
            continue
        if owned_vdom(addr) is not None and (owned_vdom(addr), addr.name) not in referenced:
            detail = addr.subnet or addr.fqdn or (f"{addr.start_ip}-{addr.end_ip}" if addr.start_ip and addr.end_ip else "-")
            unused_objects.append({"category": f"Address ({addr.type or 'ipmask'})", "name": addr.name, "scope": owned_vdom(addr), "value": detail})

    for grp in config.objects.address_groups:
        if grp.address_family != "ipv4":
            continue
        if owned_vdom(grp) is not None and (owned_vdom(grp), grp.name) not in referenced:
            unused_objects.append({"category": "Address Group", "name": grp.name, "scope": owned_vdom(grp), "value": ", ".join(grp.members or ()) or "-"})

    for svc in config.objects.services:
        if is_predefined_service_reference(svc.name):
            continue
        if owned_vdom(svc) is not None and (owned_vdom(svc), svc.name) not in referenced:
            detail = svc.tcp_portrange or svc.udp_portrange or svc.protocol or "-"
            unused_objects.append({"category": "Service", "name": svc.name, "scope": owned_vdom(svc), "value": detail})

    for sgrp in config.objects.service_groups:
        if is_predefined_service_reference(sgrp.name):
            continue
        if owned_vdom(sgrp) is not None and (owned_vdom(sgrp), sgrp.name) not in referenced:
            unused_objects.append({"category": "Service Group", "name": sgrp.name, "scope": owned_vdom(sgrp), "value": ", ".join(sgrp.members or ()) or "-"})

    for vip in ipv4_vips(config):
        if owned_vdom(vip) is not None and (owned_vdom(vip), vip.name) not in referenced:
            unused_objects.append({"category": "Virtual IP (VIP)", "name": vip.name, "scope": owned_vdom(vip), "value": f"{vip.extip or '-'} → {', '.join(vip.mappedip or ()) or '-'}"})

    for pool in ipv4_ip_pools(config):
        if owned_vdom(pool) is not None and (owned_vdom(pool), pool.name) not in referenced:
            unused_objects.append({"category": "IP Pool", "name": pool.name, "scope": owned_vdom(pool), "value": f"{pool.startip or '-'}-{pool.endip or '-'}"})

    hygiene_issues: list[dict[str, str]] = []
    disabled_count = broad_count = extra_count = 0
    context = ExposureContext(config)

    for pol in config.firewall.firewall_policies:
        pid = pol.policy_id if pol.policy_id is not None else "?"
        label = f"#{pid} {pol.name or '-'} ({owned_vdom(pol) or 'unknown'})"
        if _is_disabled(pol.status):
            disabled_count += 1
            hygiene_issues.append(
                {
                    "finding": "Disabled Policy",
                    "target": label,
                    "details": f"{', '.join(pol.srcintf or ())} → {', '.join(pol.dstintf or ())}",
                    "severity": "Info",
                    "tone": "info",
                }
            )
            continue

        if str(pol.action or "").strip().upper() == "ACCEPT":
            if _broad_allow(pol):
                broad_count += 1
                severity = _broad_severity(pol, context)
                hygiene_issues.append({
                    "finding": "Broad Allow Policy",
                    "target": label,
                    "details": f"{', '.join(pol.srcintf or ())} → {', '.join(pol.dstintf or ())} · {_direction(pol, context)} · all addresses/services",
                    "severity": severity, "tone": "danger" if severity == "High" else "warn",
                })
            log_low = str(pol.logtraffic or "").strip().lower()
            if log_low in {"disable", "none"}:
                extra_count += 1
                hygiene_issues.append(
                    {
                        "finding": "Allow Policy Without Logging",
                        "target": label,
                        "details": f"logtraffic={pol.logtraffic or 'not explicitly configured'}",
                        "severity": "Warning",
                        "tone": "warn",
                    }
                )

    for sched in config.objects.one_time_schedules:
        end_dt = _parse_fg_onetime_end(sched.end or sched.end_utc)
        if end_dt is not None and end_dt < now_dt:
            extra_count += 1
            in_pol = " (referenced by policy)" if (owned_vdom(sched), sched.name) in used_schedules else " (unreferenced)"
            hygiene_issues.append(
                {
                    "finding": "Expired One-Time Schedule",
                    "target": f"{sched.name} ({sched.vdom or 'root'})",
                    "details": f"Ended {end_dt.strftime('%Y-%m-%d %H:%M')} UTC{in_pol}",
                    "severity": "Warning",
                    "tone": "warn",
                }
            )

    shadowing = _potential_shadowing(config, fortios_version=fortios_version)
    hygiene_issues.extend(shadowing)
    extra_count += len(shadowing)

    return {
        "unused_objects": unused_objects,
        "hygiene_issues": hygiene_issues,
        "counts": {
            "unused": len(unused_objects),
            "disabled": disabled_count,
            "broad": broad_count,
            "extra": extra_count,
        },
        # A configuration export cannot prove an object is safe to delete.
        "cleanup_cli": "",
    }


def run_fortigate_quick_audit(
    config: FortiGateConfig,
    hygiene: dict[str, Any] | None = None,
    *, fortios_version: str | None = None,
) -> dict[str, Any]:
    """Summarize high/medium/info security audit findings from FortiGateConfig."""
    broad_high: list[str] = []
    broad_medium: list[str] = []
    no_profile: list[str] = []
    no_profile_vpn: list[str] = []
    context = ExposureContext(config)
    verified_72 = str(fortios_version or '').startswith('7.2.')
    unlogged: list[str] = []
    disabled_pols: list[str] = []

    for pol in config.firewall.firewall_policies:
        pid = pol.policy_id if pol.policy_id is not None else "?"
        label = f"#{pid} {pol.name or '-'}"
        if _is_disabled(pol.status):
            disabled_pols.append(label)
            continue
        if str(pol.action or "").strip().upper() != "ACCEPT":
            continue
        if _broad_allow(pol):
            (broad_high if _broad_severity(pol, context) == "High" else broad_medium).append(label)
        if not _policy_has_profile(pol, config):
            (no_profile_vpn if _direction(pol, context) == "vpn" else no_profile).append(label)
        if str(pol.logtraffic or "").strip().lower() in {"disable", "none"}:
            unlogged.append(label)

    weak_vpn_high: list[str] = []
    ikev1: list[str] = []
    weak_phase1: list[str] = []
    weak_phase2: list[str] = []
    inactive_parents = set()
    for mode, phase1_rows in (("route", config.vpn.ipsec_phase1), ("policy", config.vpn.ipsec_policy_phase1)):
        for p1 in phase1_rows:
            vdom = owned_vdom(p1)
            tunnel = context.interfaces.get((vdom, p1.name)) if mode == "route" else None
            parent = context.interfaces.get((vdom, p1.interface))
            if (tunnel is not None and not context.active(tunnel)) or (parent is not None and not context.active(parent)):
                inactive_parents.add((mode, vdom, p1.name))
                continue
            label = f"{p1.name} ({vdom})"
            weak_algos = weak_crypto_findings(p1.proposal)
            if weak_algos:
                weak_vpn_high.append(f"P1 {label} ({', '.join(weak_algos)})")
            ike = str(p1.ike_version or "").strip()
            if ike == "1" or (not ike and verified_72):
                ikev1.append(label + (" [default]" if not ike else ""))
            weak_dh = weak_crypto_findings((), p1.dhgrp or ())
            if weak_dh:
                weak_phase1.append(f"{label} ({', '.join(weak_dh)})")
    for mode, phase2_rows in (("route", config.vpn.ipsec_phase2), ("policy", config.vpn.ipsec_policy_phase2)):
        for p2 in phase2_rows:
            vdom = owned_vdom(p2)
            if (mode, vdom, p2.phase1name) in inactive_parents:
                continue
            label = f"{p2.name} ({vdom})"
            weak_algos = weak_crypto_findings(p2.proposal)
            if weak_algos:
                weak_vpn_high.append(f"P2 {label} ({', '.join(weak_algos)})")
            if enabled(p2.pfs) or (not p2.pfs and verified_72):
                weak_dh = weak_crypto_findings((), p2.dhgrp or ())
                if weak_dh:
                    weak_phase2.append(f"{label} ({', '.join(weak_dh)})")

    unused_addrs = [
        obj["name"]
        for obj in (hygiene or {}).get("unused_objects", ())
        if str(obj.get("category", "")).startswith("Address (")
    ]

    no_trusthost: list[str] = []
    super_no_2fa: list[str] = []
    for admin in config.system.administrators:
        valid_th = [
            th
            for th in (admin.trusthosts or ())
            if th.strip() and th.strip() not in {"0.0.0.0 0.0.0.0", "0.0.0.0/0", "::/0"}
        ]
        if not valid_th:
            no_trusthost.append(admin.name)
        if str(admin.accprofile or "").strip() == "super_admin" and not enabled(admin.remote_auth) and not enabled(admin.peer_auth):
            tf = str(admin.two_factor or "").strip().lower()
            tfa = str(admin.two_factor_authentication or "").strip().lower()
            if tf in {"", "disable", "disabled"} and tfa in {"", "disable", "disabled"}:
                super_no_2fa.append(admin.name)

    local_admins = [admin for admin in config.system.administrators
                    if not enabled(admin.remote_auth) and not enabled(admin.peer_auth)]
    password_policy = config.identity.system_password_policies
    pp_on = any(enabled(p.status) and (not p.apply_to or "admin-password" in p.apply_to)
                for p in password_policy)
    password_default_disabled = verified_72 or str(fortios_version or "").startswith("7.4.")
    pp_disabled = (bool(password_policy) and all(str(p.status or ("disable" if password_default_disabled else "")).lower() == "disable" for p in password_policy)
                   or not password_policy and password_default_disabled)
    lock_thresh = next(
        (g.admin_lockout_threshold for g in config.system.global_settings if g.admin_lockout_threshold is not None),
        None,
    )
    lock_dur = next(
        (g.admin_lockout_duration for g in config.system.global_settings if g.admin_lockout_duration is not None),
        None,
    )
    eff_thresh = 3 if lock_thresh is None else lock_thresh
    eff_dur = 60 if lock_dur is None else lock_dur
    lockout_weak = bool(config.system.global_settings) and (eff_thresh == 0 or eff_thresh > 10 or eff_dur == 0)

    context = ExposureContext(config)
    internal_public_mgmt = [
        f"{iface.name} ({iface.vdom or 'root'})"
        for iface in config.network.interfaces if context.active(iface) and context.role(iface) == "internal"
        and any(is_public_ip(ip) and set(access).intersection({"http", "https", "ssh", "telnet"})
                for ip, access in context.endpoints(iface))
    ]
    findings: list[dict[str, Any]] = []

    def add(severity: str, category: str, items: list[str], summary: str, *, details: str | None = None) -> None:
        if items:
            findings.append({
                "severity": severity,
                "category": category,
                "count": len(items),
                "details": details if details is not None else _preview_names(items),
                "summary": summary,
                "affected_items": items,
            })

    add("Medium", "Internal Management on Public-Format IP", internal_public_mgmt,
        "Management enabled on internal public-format addresses.")
    add("High", "Overly Permissive ANY-ANY Allow Rules", broad_high,
        "Unrestricted addresses and services; review ingress exposure.")
    add("Medium", "Broad Outbound / Internal / VPN Allow Rules", broad_medium,
        "All addresses and services allowed.")
    add("High", "Weak VPN Encryption / Hash (DES/3DES/MD5/SHA1)", weak_vpn_high,
        "Legacy encryption or hash configured.")
    add("Medium", "Allow Policies Missing Security Profiles", no_profile,
        "No active threat inspection identified.")
    add("Info", "VPN Allow Policies Without Threat Inspection", no_profile_vpn,
        "Review inspection requirements for VPN traffic.")
    add("Medium", "Legacy IKEv1", ikev1, "IKEv1 configured or firmware default.")
    add("Medium", "Weak VPN Phase 1 DH Group", weak_phase1, "Weak Diffie-Hellman group configured.")
    add("Medium", "Weak VPN Phase 2 DH Group", weak_phase2, "Weak PFS Diffie-Hellman group configured.")
    shadowed = [row["target"] for row in (hygiene or {}).get("hygiene_issues", ())
                if row["finding"] == "Potentially Shadowed Deny Policy"]
    add("High", "Potentially Shadowed Deny Policies", shadowed,
        "Earlier broad allow rule may take precedence.")
    add("Medium", "Admin Accounts Without Trusted Hosts", no_trusthost,
        "No configured trusted-host restriction.")
    add("Medium", "Super-Admin Accounts Without 2FA", super_no_2fa,
        "Local super-admin MFA not configured.")
    if local_admins and pp_disabled and not pp_on:
        add("Medium", "Admin Password Policy Disabled", [admin.name for admin in local_admins],
            "Local password policy disabled; external authentication not assessed.",
            details="Local administrator password policy is disabled; external authentication is not assessed.")
    if lockout_weak:
        add("Medium", "Admin Login Lockout Disabled or Weak",
            ["System administrator settings"], "Login lockout settings require review.",
            details=f"admin-lockout-threshold={eff_thresh}, admin-lockout-duration={eff_dur}s")
        findings[-1]["summary"] = f"Threshold: {eff_thresh}; duration: {eff_dur}s."
    add("Info", "Unlogged Allow Policies", unlogged, "Traffic logging explicitly disabled.")
    add("Info", "Disabled Firewall Policies", disabled_pols, "Administratively disabled.")
    add("Info", "Unused Address Objects (Best-Effort)", unused_addrs,
        "No known configuration references; verify before removal.")

    return {
        "findings": findings,
        "high_count": sum(1 for f in findings if f["severity"] == "High"),
        "med_count": sum(1 for f in findings if f["severity"] == "Medium"),
        "info_count": sum(1 for f in findings if f["severity"] == "Info"),
    }


def build_fortigate_security_audit(
    config: FortiGateConfig,
    derived: DerivedViews,
    *,
    metadata: FortiGateSourceMetadata | None = None,
    overview: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build complete Phase 2 security audit payload for FortiGate."""
    certificates = inspect_fortigate_certificates(config, now=now)
    exposure = overview["exposure"] if overview is not None else find_fortigate_exposure(config)
    posture = overview["posture"] if overview is not None else evaluate_fortigate_posture(config, metadata=metadata)
    version = (metadata.fortios_version if metadata else None) or derived.topology.fortios_version
    hygiene = analyze_fortigate_hygiene(config, now=now, references=derived.references,
                                        relationship_context=derived.relationship_context, fortios_version=version)
    quick_audit = run_fortigate_quick_audit(config, hygiene=hygiene, fortios_version=version)
    vpn_health = build_fortigate_vpn_inspector(config, derived)
    return {
        "vendor": "fortigate",
        "certificates": certificates,
        "certificate_summary": summarize_certificates(certificates),
        "exposure": exposure,
        "inbound_nat_risks": find_fortigate_inbound_nat_risks(config),
        "posture": posture,
        "hygiene": hygiene,
        "quick_audit": quick_audit,
        "vpn_health": vpn_health,
    }
