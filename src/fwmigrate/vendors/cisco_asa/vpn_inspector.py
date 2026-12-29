"""Cisco ASA Site-to-Site VPN 4-layer inspector and misconfiguration checker."""

from __future__ import annotations

from typing import Any

from fwmigrate.analysis.objects.ip_match import weak_crypto_findings
from .derived import ASADerivedViews
from .model.source import CiscoASAConfig


def _ctx_of(item: Any) -> str | None:
    return getattr(item, "source_context", None)


def _name(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return getattr(value, "nameif", None) or getattr(value, "name", None) or str(value)


def _ike_policy_proposals(policies: list[Any]) -> tuple[list[str], list[str]]:
    proposals: list[str] = []
    dh_groups: list[str] = []
    for pol in policies:
        encs = list(getattr(pol, "encryption_algorithms", ()) or ()) or (
            [pol.encryption] if getattr(pol, "encryption", None) else []
        )
        hashes = list(getattr(pol, "hash_algorithms", ()) or ()) or (
            [pol.hash_algorithm] if getattr(pol, "hash_algorithm", None) else []
        )
        integs = list(getattr(pol, "integrity_algorithms", ()) or ()) or (
            [pol.integrity] if getattr(pol, "integrity", None) else []
        )
        tokens = [t for t in (*encs, *hashes, *integs) if t]
        if tokens:
            proposals.append("-".join(tokens))
        dhs = list(getattr(pol, "dh_groups", ()) or ()) or (
            [pol.dh_group] if getattr(pol, "dh_group", None) else []
        )
        for dh in dhs:
            if dh and dh not in dh_groups:
                dh_groups.append(str(dh))
    return list(dict.fromkeys(proposals)), dh_groups


def _transform_set_tokens(tset: Any) -> list[str]:
    if isinstance(tset, str):
        return [tset]
    tokens = [
        getattr(tset, "encryption", None),
        getattr(tset, "authentication", None),
        getattr(tset, "mode", None),
    ]
    return [str(t) for t in tokens if t]


def _ikev2_proposal_tokens(prop: Any) -> tuple[list[str], list[str]]:
    if isinstance(prop, str):
        return [prop], []
    encs = list(getattr(prop, "encryption_algorithms", ()) or ())
    integs = list(getattr(prop, "integrity_algorithms", ()) or ())
    prfs = list(getattr(prop, "prf_algorithms", ()) or ())
    dhs = [str(d) for d in (getattr(prop, "dh_groups", ()) or ()) if d]
    tokens = [str(t) for t in (*encs, *integs, *prfs) if t]
    return tokens, dhs


def _inspect_asa_tunnel(
    entry: Any,
    *,
    config: CiscoASAConfig,
    derived: ASADerivedViews,
    ike_policies_by_ctx: dict[str | None, list[Any]],
    ikev2_proposals_by_key: dict[tuple[str | None, str], Any],
    tsets_by_key: dict[tuple[str | None, str], Any],
    profiles_by_key: dict[tuple[str | None, str], Any],
    crypto_settings_by_ctx: dict[str | None, list[Any]],
    interfaces_by_key: dict[tuple[str | None, str], Any],
    zones_by_iface: dict[tuple[str | None, str], list[str]],
    acl_rules_by_key: dict[tuple[str | None, str], list[Any]],
) -> dict[str, Any]:
    ctx = entry.source_context
    vpn_mode = "route-based" if entry.topology_type == "vti" else "policy-based"
    src = entry.source_identity
    name = (
        f"{entry.crypto_map} #{entry.crypto_map_sequence}"
        if entry.crypto_map and entry.crypto_map_sequence is not None
        else (_name(src) or entry.tunnel_interface or "ipsec-tunnel")
    )

    iface_obj = entry.interface
    iface_name = _name(iface_obj) or entry.tunnel_interface
    if iface_obj is None and iface_name:
        iface_obj = interfaces_by_key.get((ctx, iface_name))

    zones = sorted(zones_by_iface.get((ctx, getattr(iface_obj, "name", "") or iface_name or ""), ()))

    # Phase 1 IKEv1 / IKEv2 parameters
    ikev1_pols = [p for p in ike_policies_by_ctx.get(ctx, ()) if str(getattr(p, "version", "1") or "1") == "1"]
    ikev2_pols = [p for p in ike_policies_by_ctx.get(ctx, ()) if str(getattr(p, "version", "") or "") == "2"]
    v1_props, v1_dhs = _ike_policy_proposals(ikev1_pols)

    v2_props: list[str] = []
    v2_dhs: list[str] = []
    for prop in entry.ikev2_proposals:
        prop_obj = ikev2_proposals_by_key.get((ctx, _name(prop) or "")) if isinstance(prop, str) else prop
        tokens, dhs = _ikev2_proposal_tokens(prop_obj or prop)
        if tokens:
            v2_props.append("-".join(tokens))
        v2_dhs.extend(dhs)
    if not v2_props and ikev2_pols:
        v2_props, extra_dhs = _ike_policy_proposals(ikev2_pols)
        v2_dhs.extend(extra_dhs)

    has_v2 = bool(entry.ikev2_proposals or v2_props)
    has_v1 = bool(entry.transform_sets or ikev1_pols)
    ike_version = "1/2" if (has_v1 and has_v2) else "2" if has_v2 else "1" if has_v1 else None

    p1_proposals = list(dict.fromkeys([*v1_props, *v2_props]))
    p1_dh_groups = list(dict.fromkeys([*v1_dhs, *v2_dhs]))
    remote_gw = ", ".join(str(p) for p in entry.peers) if entry.peers else entry.tunnel_destination

    settings = crypto_settings_by_ctx.get(ctx, ())
    natt_setting = next((s for s in reversed(settings) if getattr(s, "setting_type", "") == "nat-traversal"), None)
    natt_enabled = getattr(natt_setting, "enabled", None)

    phase1 = {
        "name": name,
        "vpn_mode": vpn_mode,
        "ike_version": ike_version,
        "interface": iface_name,
        "remote_gateway": remote_gw,
        "proposal": p1_proposals,
        "dh_groups": p1_dh_groups,
        "dpd": None,
        "nattraversal": "disable" if getattr(src, "nat_traversal_disabled", None) is True or natt_enabled is False
        else "enable" if natt_enabled is True else None,
    }

    # Phase 2 / Crypto ACL & Transform Sets
    crypto_acl_name = _name(entry.crypto_acl) or _name(entry.selector_acl)
    acl_rules = acl_rules_by_key.get((ctx, crypto_acl_name), []) if crypto_acl_name else []
    local_sels = list(dict.fromkeys(
        r.source_endpoint.value for r in acl_rules if r.source_endpoint and r.source_endpoint.value
    ))
    remote_sels = list(dict.fromkeys(
        r.destination_endpoint.value for r in acl_rules if r.destination_endpoint and r.destination_endpoint.value
    ))

    pfs_group = getattr(src, "pfs_group", None)
    pfs_enabled = getattr(src, "pfs_enabled", None)
    if pfs_enabled is None and not pfs_group and entry.ipsec_profile:
        prof = profiles_by_key.get((ctx, entry.ipsec_profile))
        pfs_group = getattr(prof, "pfs", None) if prof else None
    pfs_display = pfs_group or ("enable" if pfs_enabled is True else "disable" if pfs_enabled is False else None)

    phase2_rows: list[dict[str, Any]] = []
    tset_items = list(entry.transform_sets) + list(entry.ikev2_proposals)
    for tset in tset_items:
        tname = _name(tset) or "transform"
        resolved_tset = tsets_by_key.get((ctx, tname)) if isinstance(tset, str) else tset
        tokens = _transform_set_tokens(resolved_tset or tset)
        phase2_rows.append({
            "name": tname,
            "local_selector": ", ".join(local_sels) or crypto_acl_name,
            "remote_selector": ", ".join(remote_sels) or remote_gw,
            "proposal": tokens,
            "pfs": pfs_display,
            "dh_groups": [pfs_group] if pfs_group else [],
        })
    if not phase2_rows and crypto_acl_name:
        phase2_rows.append({
            "name": crypto_acl_name,
            "local_selector": ", ".join(local_sels) or None,
            "remote_selector": ", ".join(remote_sels) or None,
            "proposal": [],
            "pfs": pfs_display,
            "dh_groups": [pfs_group] if pfs_group else [],
        })

    # Layer 2: Binding
    iface_ip = getattr(iface_obj, "ip", None) if iface_obj is not None else None
    iface_status = (
        "disabled" if getattr(iface_obj, "shutdown", False) else "up"
    ) if iface_obj is not None else None
    binding = {
        "tunnel_interface": entry.tunnel_interface or iface_name,
        "tunnel_ip": iface_ip,
        "zones": zones,
        "virtual_router": f"Context {ctx}" if ctx else "global",
        "underlying_interface": entry.tunnel_source or iface_name,
        "interface_status": iface_status,
    }

    # Layer 3: Routes targeting the tunnel interface or remote selectors
    route_rows: list[dict[str, Any]] = []
    match_ifaces = {v for v in (entry.tunnel_interface, iface_name) if v}
    for idx, route in enumerate(derived.routes.routes, 1):
        if route.source_context != ctx:
            continue
        if route.interface in match_ifaces:
            route_rows.append({
                "route_id": getattr(route.source_route, "name", None) or idx,
                "destination": route.normalized_destination or route.configured_destination,
                "gateway": route.gateway,
                "device": route.interface,
                "distance": route.configured_administrative_distance,
            })

    # Layer 4: ACL / Crypto ACL Rules
    policy_rows: list[dict[str, Any]] = []
    for rule in acl_rules:
        policy_rows.append({
            "policy_id": rule.source_order,
            "name": rule.acl_name,
            "srcintf": [iface_name] if iface_name else [],
            "dstintf": [entry.tunnel_interface or iface_name] if (entry.tunnel_interface or iface_name) else [],
            "srcaddr": [rule.source_endpoint.value] if rule.source_endpoint and rule.source_endpoint.value else [],
            "dstaddr": [rule.destination_endpoint.value] if rule.destination_endpoint and rule.destination_endpoint.value else [],
            "action": rule.action,
            "nat": "Disabled",
            "status": "Disabled" if rule.inactive else "Enabled",
        })

    # Automated Misconfiguration Checks
    findings: list[dict[str, str]] = []
    tunnel_disabled = bool(iface_obj is not None and getattr(iface_obj, "shutdown", False))
    if tunnel_disabled:
        findings.append({
            "severity": "critical",
            "code": "TUNNEL_DISABLED",
            "message": "Tunnel or underlying interface is administratively shut down.",
        })

    if not phase2_rows:
        findings.append({
            "severity": "critical",
            "code": "MISSING_PHASE2",
            "message": "No IPsec transform sets, IKEv2 proposals, or crypto ACL selectors are bound.",
        })

    if not iface_name:
        findings.append({
            "severity": "warning",
            "code": "MISSING_TUNNEL_BINDING",
            "message": "VPN entry has no bound interface.",
        })

    for issue_msg in entry.issues:
        findings.append({
            "severity": "warning",
            "code": "UNRESOLVED_REFERENCE",
            "message": issue_msg,
        })

    if ike_version == "1":
        findings.append({
            "severity": "warning",
            "code": "LEGACY_IKEV1",
            "message": "Tunnel uses legacy IKEv1; prefer IKEv2 where supported.",
        })

    weak_p1 = weak_crypto_findings(p1_proposals, p1_dh_groups)
    if weak_p1:
        findings.append({
            "severity": "warning",
            "code": "WEAK_CRYPTO",
            "message": f"Weak Phase 1 cipher/DH algorithms detected: {', '.join(weak_p1)}.",
        })

    weak_p2: list[str] = []
    for p2 in phase2_rows:
        weak_p2.extend(weak_crypto_findings(p2.get("proposal") or (), p2.get("dh_groups") or ()))
    weak_p2_unique = list(dict.fromkeys(weak_p2))
    if weak_p2_unique:
        findings.append({
            "severity": "warning",
            "code": "WEAK_CRYPTO",
            "message": f"Weak Phase 2 cipher/DH algorithms detected: {', '.join(weak_p2_unique)}.",
        })

    if tunnel_disabled:
        health = "disabled"
    elif any(f["severity"] == "critical" for f in findings):
        health = "critical"
    elif any(f["severity"] == "warning" for f in findings):
        health = "warning"
    else:
        health = "healthy"

    return {
        "health": health,
        "name": name,
        "scope": ctx,
        "vdom": ctx,
        "vpn_mode": vpn_mode,
        "remote_gateway": remote_gw,
        "ike_version": ike_version,
        "tunnel_interface": entry.tunnel_interface or iface_name,
        "zones": zones,
        "virtual_router": binding["virtual_router"],
        "phase2_count": len(phase2_rows),
        "route_count": len(route_rows),
        "policy_count": len(policy_rows),
        "finding_count": len(findings),
        "phase1": phase1,
        "phase2": phase2_rows,
        "binding": binding,
        "routes": route_rows,
        "policies": policy_rows,
        "nat_exposures": [],
        "findings": findings,
    }


def build_cisco_asa_vpn_inspector(
    config: CiscoASAConfig,
    derived: ASADerivedViews,
) -> list[dict[str, Any]]:
    """Build stitched 4-layer VPN inspector rows for Cisco ASA IPsec tunnels."""
    ipsec_entries = derived.vpn.ipsec_topologies
    if not ipsec_entries:
        return []

    ike_policies_by_ctx: dict[str | None, list[Any]] = {}
    for pol in getattr(config, "ike_policies", ()) or ():
        ike_policies_by_ctx.setdefault(_ctx_of(pol), []).append(pol)

    ikev2_proposals_by_key = {
        (_ctx_of(prop), prop.name): prop
        for prop in (getattr(config, "ikev2_proposals", ()) or ())
        if getattr(prop, "name", None)
    }
    tsets_by_key = {
        (_ctx_of(tset), tset.name): tset
        for tset in (getattr(config, "ipsec_transform_sets", ()) or ())
        if getattr(tset, "name", None)
    }
    profiles_by_key = {
        (_ctx_of(prof), prof.name): prof
        for prof in (getattr(config, "ipsec_profiles", ()) or ())
        if getattr(prof, "name", None)
    }
    crypto_settings_by_ctx: dict[str | None, list[Any]] = {}
    for setting in getattr(config, "crypto_settings", ()) or ():
        crypto_settings_by_ctx.setdefault(_ctx_of(setting), []).append(setting)

    interfaces_by_key: dict[tuple[str | None, str], Any] = {}
    for iface in getattr(config, "interfaces", ()) or ():
        ctx = _ctx_of(iface)
        interfaces_by_key[(ctx, iface.name)] = iface
        if getattr(iface, "nameif", None):
            interfaces_by_key[(ctx, iface.nameif)] = iface

    zones_by_iface: dict[tuple[str | None, str], list[str]] = {}
    for item in derived.interface_topology.interfaces:
        znames = [_name(z) for z in item.zones if _name(z)]
        if znames:
            zones_by_iface[(item.source_context, item.name)] = znames
            if item.nameif:
                zones_by_iface[(item.source_context, item.nameif)] = znames

    acl_rules_by_key: dict[tuple[str | None, str], list[Any]] = {}
    for rule in getattr(config, "access_rules", ()) or ():
        acl_rules_by_key.setdefault((_ctx_of(rule), rule.acl_name), []).append(rule)

    return [
        _inspect_asa_tunnel(
            entry,
            config=config,
            derived=derived,
            ike_policies_by_ctx=ike_policies_by_ctx,
            ikev2_proposals_by_key=ikev2_proposals_by_key,
            tsets_by_key=tsets_by_key,
            profiles_by_key=profiles_by_key,
            crypto_settings_by_ctx=crypto_settings_by_ctx,
            interfaces_by_key=interfaces_by_key,
            zones_by_iface=zones_by_iface,
            acl_rules_by_key=acl_rules_by_key,
        )
        for entry in ipsec_entries
    ]
