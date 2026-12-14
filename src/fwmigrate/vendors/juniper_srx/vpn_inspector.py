"""Juniper SRX Site-to-Site IPSec VPN inspector."""

from __future__ import annotations

from typing import Any

from fwmigrate.source_reporting.ip_match import weak_crypto_findings

from .derived import JuniperDerivedViews
from .model import JuniperSRXConfig


def _context_label(context: Any) -> str:
    if getattr(context, "context_type", "root") == "root":
        return "root"
    return f"{context.context_type} {context.name}"


def _route_targets_interface(route: Any, intf_name: str) -> bool:
    for nh in getattr(route, "next_hops", ()) or ():
        if str(getattr(nh, "value", "") or "") == intf_name:
            return True
    return False


def build_juniper_vpn_inspector(
    config: JuniperSRXConfig,
    derived: JuniperDerivedViews | None = None,
) -> list[dict[str, Any]]:
    """Build stitched 4-layer IPSec inspector rows for all Juniper SRX IPSec VPNs."""
    rows: list[dict[str, Any]] = []
    for context in config.iter_contexts():
        scope = _context_label(context)
        vpn_cfg = context.vpn
        if vpn_cfg is None:
            continue

        zones_by_intf: dict[str, list[str]] = {}
        for z_name, zone in (context.zones or {}).items():
            for intf in getattr(zone, "interfaces", ()) or ():
                zones_by_intf.setdefault(intf, []).append(z_name)

        all_policies = [*(context.policies or ()), *(context.global_policies or ())]

        for vpn in (vpn_cfg.ipsec_vpns or {}).values():
            bind_intf = vpn.bind_interface
            vpn_mode = "route-based" if bind_intf else "policy-based"
            findings: list[dict[str, Any]] = []

            gw = vpn_cfg.ike_gateways.get(vpn.ike_gateway) if vpn.ike_gateway else None
            ike_policy = vpn_cfg.ike_policies.get(gw.ike_policy) if gw and gw.ike_policy else None
            ike_props = [
                vpn_cfg.ike_proposals[p]
                for p in (ike_policy.proposals if ike_policy else ())
                if p in vpn_cfg.ike_proposals
            ]

            ipsec_policy = vpn_cfg.ipsec_policies.get(vpn.ipsec_policy) if vpn.ipsec_policy else None
            ipsec_props = [
                vpn_cfg.ipsec_proposals[p]
                for p in (ipsec_policy.proposals if ipsec_policy else ())
                if p in vpn_cfg.ipsec_proposals
            ]

            if vpn.ike_gateway and gw is None:
                findings.append({
                    "severity": "High",
                    "category": "Unresolved IKE Gateway",
                    "message": f"IKE gateway '{vpn.ike_gateway}' not found.",
                })
            if gw is not None and not gw.dpd:
                findings.append({
                    "severity": "Medium",
                    "category": "DPD Not Configured",
                    "message": f"IKE gateway '{gw.name}' does not have dead-peer-detection configured.",
                })
            if vpn.ipsec_policy and ipsec_policy is None:
                findings.append({
                    "severity": "High",
                    "category": "Unresolved IPSec Policy",
                    "message": f"IPSec policy '{vpn.ipsec_policy}' not found.",
                })
            if ipsec_policy is not None and not ipsec_policy.pfs_group and not ipsec_policy.proposal_set:
                findings.append({
                    "severity": "Medium",
                    "category": "PFS Disabled or Unset",
                    "message": f"IPSec policy '{ipsec_policy.name}' has no perfect-forward-secrecy group configured.",
                })

            for prop in ike_props:
                enc = getattr(prop, "encryption_algorithm", None)
                auth = getattr(prop, "authentication_algorithm", None)
                dh = getattr(prop, "dh_group", None)
                for msg in weak_crypto_findings(
                    [x for x in (enc, auth) if x],
                    [dh] if dh else (),
                ):
                    findings.append({"severity": "High", "category": "Weak IKE Crypto", "message": f"IKE proposal {prop.name}: {msg}"})

            for prop in ipsec_props:
                enc = getattr(prop, "encryption_algorithm", None)
                auth = getattr(prop, "authentication_algorithm", None)
                for msg in weak_crypto_findings(
                    [x for x in (enc, auth) if x],
                    (),
                ):
                    findings.append({"severity": "High", "category": "Weak IPSec Crypto", "message": f"IPSec proposal {prop.name}: {msg}"})

            if ipsec_policy and ipsec_policy.pfs_group:
                for msg in weak_crypto_findings(
                    (),
                    [ipsec_policy.pfs_group],
                ):
                    findings.append({"severity": "Medium", "category": "Weak PFS Group", "message": f"IPSec policy {ipsec_policy.name} PFS: {msg}"})

            bound_zones = sorted(set(zones_by_intf.get(bind_intf, ()))) if bind_intf else []
            if bind_intf and not bound_zones:
                findings.append({
                    "severity": "Medium",
                    "category": "Unbound Tunnel Interface",
                    "message": f"Tunnel interface '{bind_intf}' is not assigned to any security zone.",
                })

            p2_rows: list[dict[str, Any]] = []
            for ts in (vpn.traffic_selectors or {}).values():
                if ts.terms:
                    for term in ts.terms.values():
                        p2_rows.append({
                            "name": f"{ts.name}/{term.name}",
                            "local": ", ".join(term.local_ip) or "any",
                            "remote": ", ".join(term.remote_ip) or "any",
                            "protocol": term.protocol or "any",
                        })
                else:
                    p2_rows.append({
                        "name": ts.name,
                        "local": ", ".join(ts.local_ip) or "any",
                        "remote": ", ".join(ts.remote_ip) or "any",
                        "protocol": ts.protocol or "any",
                    })

            route_rows = [
                {
                    "destination": route.destination,
                    "gateway": bind_intf,
                    "routing_instance": route.routing_instance or "default",
                    "scope": scope,
                }
                for route in (context.routes or ())
                if bind_intf and _route_targets_interface(route, bind_intf)
            ]

            zone_set = set(bound_zones)
            policy_rows = [
                {
                    "name": pol.name,
                    "from_zones": list(pol.from_zones),
                    "to_zones": list(pol.to_zones),
                    "action": pol.action,
                    "scope": scope,
                }
                for pol in all_policies
                if getattr(pol, "vpn_reference", None) == vpn.name
                or (zone_set and (zone_set.intersection(pol.from_zones) or zone_set.intersection(pol.to_zones)))
            ]

            health = "Attention" if findings else "Healthy"
            rows.append({
                "health": health,
                "name": vpn.name,
                "scope": scope,
                "vpn_mode": vpn_mode,
                "remote_gateway": gw.address if gw else None,
                "ike_version": (gw.version or "v1") if gw else None,
                "tunnel_interface": bind_intf,
                "zones": bound_zones,
                "routing_instance": "default",
                "phase2_count": len(p2_rows),
                "route_count": len(route_rows),
                "policy_count": len(policy_rows),
                "finding_count": len(findings),
                "phase1": {
                    "ike_gateway": vpn.ike_gateway,
                    "external_interface": gw.external_interface if gw else None,
                    "ike_policy": gw.ike_policy if gw else None,
                    "proposal_set": ike_policy.proposal_set if ike_policy else None,
                    "ike_proposals": [p.name for p in ike_props],
                    "nat_traversal": gw.nat_traversal if gw else None,
                    "dpd": dict(gw.dpd) if gw and gw.dpd else {},
                    "ipsec_policy": vpn.ipsec_policy,
                    "ipsec_proposal_set": ipsec_policy.proposal_set if ipsec_policy else None,
                    "pfs_group": ipsec_policy.pfs_group if ipsec_policy else None,
                    "ipsec_proposals": [p.name for p in ipsec_props],
                    "vpn_monitor": vpn.vpn_monitor.model_dump() if vpn.vpn_monitor else None,
                },
                "phase2": p2_rows,
                "binding": {
                    "tunnel_interface": bind_intf,
                    "zones": bound_zones,
                    "establish_tunnels": vpn.establish_tunnels,
                },
                "routes": route_rows,
                "policies": policy_rows,
                "findings": findings,
            })

    return rows
