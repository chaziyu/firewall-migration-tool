"""End-to-End Packet Flow Simulator ('Trace Packet') for FortiGate and Palo Alto."""

from __future__ import annotations

from ipaddress import IPv4Address
from typing import Any

from fwmigrate.analysis.traffic.policy_lookup import (
    _ip_matches_literal,
    evaluate_cisco_asa_policy_lookup,
    evaluate_fortigate_policy_lookup,
    evaluate_paloalto_policy_lookup,
)
from fwmigrate.analysis.traffic.route_lookup import (
    lookup_cisco_asa_route,
    lookup_fortigate_route,
    lookup_paloalto_route,
)
from fwmigrate.vendors.cisco_asa.derived import ASADerivedViews
from fwmigrate.vendors.cisco_asa.model.source import CiscoASAConfig
from fwmigrate.vendors.fortigate.model.source import FGConfig
from fwmigrate.vendors.fortigate.exposure_context import ExposureContext
from fwmigrate.vendors.palo_alto.model.source import PANOSConfig


def _validate_ipv4(ip_str: str, label: str) -> tuple[str | None, str | None]:
    s = str(ip_str or "").strip()
    if not s:
        return None, f"Please enter a {label} IPv4 address."
    try:
        return str(IPv4Address(s)), None
    except ValueError:
        return None, f"Invalid {label} IPv4 address: '{s}'."


def _bare_ip(val: str | None) -> str:
    s = str(val or "").strip()
    if not s or s == "-":
        return ""
    if " " in s and "/" not in s:
        s = s.split(" ", 1)[0]
    if "/" in s:
        s = s.split("/", 1)[0]
    if ":" in s and not s.startswith("["):
        s = s.split(":", 1)[0]
    return s.strip()


def _fg_interface_aliases(config: FGConfig, vdom: str | None) -> dict[str, list[str]]:
    aliases: dict[str, list[str]] = {}
    for zone in config.zones:
        if vdom and vdom.lower() != "all" and (zone.vdom or "root").lower() != vdom.lower():
            continue
        for member in zone.members:
            bucket = aliases.setdefault(member, [member])
            if zone.name and zone.name not in bucket:
                bucket.append(zone.name)

    for sdwan in config.sdwans:
        if vdom and vdom.lower() != "all" and (sdwan.vdom or "root").lower() != vdom.lower():
            continue
        if sdwan.status == "disable":
            continue
        for member in sdwan.members:
            if not member.interface or member.status == "disable":
                continue
            bucket = aliases.setdefault(member.interface, [member.interface])
            m_zone = member.zone or "virtual-wan-link"
            if m_zone not in bucket:
                bucket.append(m_zone)
    return aliases


def _build_return_path_step(
    vendor: str,
    s_ip: str,
    post_dst_ip: str,
    src_iface: str,
    dst_iface: str,
    ing_winner: dict[str, Any] | None,
    eg_winner: dict[str, Any] | None,
    *,
    src_zone: str | None = None,
    dst_zone: str | None = None,
    active_policy_routes: int = 0,
    step_num: str = "6",
) -> tuple[str, dict[str, Any], str | None]:
    if src_iface == "-" or ing_winner is None:
        summary = "No Return Route (RPF / Drop Risk)"
        warn = (
            f"Return path check ({post_dst_ip} → {s_ip}): no connected or static route back to source {s_ip}; "
            "reply traffic will be blackholed or dropped by Strict RPF."
        )
        step = {
            "step": step_num,
            "stage": "Return Path & Symmetry Check",
            "outcome": summary,
            "details": f"Reverse LPM lookup for {s_ip} found no active route. Reply packets from {post_dst_ip} cannot return.",
            "tone": "danger",
        }
        return summary, step, warn

    ing_vr = str(ing_winner.get("virtual_router") or "").strip()
    eg_vr = str(eg_winner.get("virtual_router") or "").strip() if eg_winner else ""
    if vendor == "palo_alto" and ing_vr and eg_vr and ing_vr != eg_vr:
        summary = f"Cross-VR Asymmetry ({eg_vr} ≠ {ing_vr})"
        warn = (
            f"Return path check ({post_dst_ip} → {s_ip}): forward egress is in VR '{eg_vr}' via {dst_iface}, "
            f"while reverse route to {s_ip} is in VR '{ing_vr}' via {src_iface}."
        )
        step = {
            "step": step_num,
            "stage": "Return Path & Symmetry Check",
            "outcome": summary,
            "details": f"Return prefix {ing_winner.get('destination', '-')} resolves in VR '{ing_vr}' ({src_iface}), different from egress VR '{eg_vr}'.",
            "tone": "warn",
        }
        return summary, step, warn

    if src_iface == dst_iface:
        summary = f"Asymmetric / Hairpin ({dst_iface})"
        warn = (
            f"Return path check ({post_dst_ip} → {s_ip}): forward egress and reverse route both use '{dst_iface}'. "
            "Verify hosts do not bypass the firewall on the return leg (hairpin / asymmetric routing)."
        )
        step = {
            "step": step_num,
            "stage": "Return Path & Symmetry Check",
            "outcome": summary,
            "details": f"Return lookup for {s_ip} resolves back out {src_iface} ({ing_winner.get('destination', '-')}).",
            "tone": "warn",
        }
        return summary, step, warn

    ret_gw = ing_winner.get("gateway") or ing_winner.get("next_hop") or "Directly Connected"
    flow_label = f"{dst_iface} ({dst_zone}) → {src_iface} ({src_zone})" if dst_zone and src_zone else f"{dst_iface} → {src_iface}"
    summary = f"Symmetric ({flow_label})"
    extra = f" Note: {active_policy_routes} active policy route(s) may override static return LPM." if active_policy_routes > 0 else ""
    step = {
        "step": step_num,
        "stage": "Return Path & Symmetry Check",
        "outcome": summary,
        "details": (
            f"Reverse LPM for {s_ip} matches {ing_winner.get('destination', '-')} via {src_iface} "
            f"(Next Hop: {ret_gw}, {ing_winner.get('type', 'Route')}).{extra}"
        ),
        "tone": "success",
    }
    return summary, step, None


def trace_fortigate_packet(
    config: FGConfig,
    *,
    src_ip: str,
    dst_ip: str,
    dst_port: str = "443",
    protocol: str = "tcp",
    vdom: str | None = None,
    check_return: bool = True,
    ingress_interface: str | None = None,
) -> dict[str, Any]:
    """Simulate end-to-end packet flow through a FortiGate configuration."""
    s_ip, err = _validate_ipv4(src_ip, "Source")
    if err or s_ip is None:
        return {"valid": False, "vendor": "fortigate", "error": err}
    d_ip, err = _validate_ipv4(dst_ip, "Destination")
    if err or d_ip is None:
        return {"valid": False, "vendor": "fortigate", "error": err}

    proto_clean = str(protocol or "tcp").strip().lower()
    port_clean = str(dst_port or "").strip()
    if proto_clean in ("icmp", "any"):
        svc_query = proto_clean
    elif port_clean:
        svc_query = f"{proto_clean}/{port_clean}"
    else:
        svc_query = proto_clean

    steps: list[dict[str, Any]] = []
    warnings: list[str] = []

    # Validate manual selection against the same rules used by the preview.
    context = ExposureContext(config)
    if ingress_interface:
        selected, rejection = context.ingress_selection(str(ingress_interface).strip(), vdom)
        if rejection:
            return {"valid": False, "vendor": "fortigate", "error": rejection}
        # A concrete interface anchors the trace to its actual VDOM.
        if not vdom or vdom.lower() == "all":
            vdom = selected[0].vdom or "root"

    # Step 1: Ingress & RPF
    ing_res = lookup_fortigate_route(config, s_ip, vdom=vdom)
    ing_winner = ing_res.get("winner")
    reverse_iface = str(ing_winner.get("interface", "-")) if ing_winner else "-"
    reverse_paths = ing_res["candidate_interfaces"]
    ambiguous = ing_res["ambiguous"]
    src_iface = str(ingress_interface or "").strip() or (reverse_iface if not ambiguous and reverse_iface != "blackhole" else "-")
    aliases = _fg_interface_aliases(config, vdom)
    selected, rejection = context.ingress_selection(src_iface, vdom) if src_iface != "-" else ([], None)
    if rejection:
        if ingress_interface:
            return {"valid": False, "vendor": "fortigate", "error": rejection}
        warnings.append(rejection)
        src_iface = "-"
        selected = []
    ingress_evidence = {"ingress_candidates": reverse_paths, "trace_vdom": vdom}
    if ing_res["dynamic_routing"]:
        warnings.append("Dynamic routing is configured; learned routes are not available in this backup.")
    warnings.extend(ing_res["unresolved_routes"])
    if not ing_winner:
        warnings.append(f"No configured connected/static route matched {s_ip}; live reverse-path status is unknown.")
    elif ambiguous:
        warnings.append("Reverse route has SD-WAN/ECMP or unresolved egress; select the actual ingress interface.")
    if ingress_interface and src_iface not in reverse_paths:
        warnings.append(f"Selected ingress {src_iface} differs from reverse LPM {', '.join(reverse_paths) or reverse_iface}; verify live RPF/SD-WAN routing.")
    # Feasible-path accepts another installed route through ingress; strict
    # checks the best route. A backup cannot prove either route is installed.
    settings = [x for x in config.system_settings if not vdom or (x.vdom or "root") == vdom]
    raw_modes = {str(getattr(x, "strict_src_check", None) or x.raw_extra.get("strict-src-check") or "").lower()
                 for x in settings}
    rpf_mode = "strict" if raw_modes == {"enable"} else "feasible-path" if raw_modes == {"disable"} else "default/unspecified"
    feasible = {c["interface"] for c in ing_res["candidates"] if c["type"] != "Blackhole"}
    bypass = bool(selected and selected[0].src_check == "disable")
    if bypass:
        rpf_note = "Source checking disabled on selected interface"
    elif src_iface != "-" and src_iface in reverse_paths:
        rpf_note = "Configured best-path candidate"
    elif src_iface != "-" and src_iface in feasible and rpf_mode != "strict":
        rpf_note = "Configured feasible-path candidate"
    else:
        rpf_note = "RPF unverified"
    steps.append({"step": "1", "stage": "Ingress & RPF Check",
                  "outcome": src_iface if src_iface != "-" else "Ingress undetermined",
                  "details": f"Reverse candidates: {', '.join(reverse_paths) or 'none'}; {rpf_note} ({rpf_mode}). Live route installation unverified.",
                  "tone": "warn" if src_iface == "-" or rpf_note == "RPF unverified" else "info"})

    # Step 2: Pre-NAT / DNAT (VIP)
    vip_name: str | None = None
    post_dst_ip = d_ip
    post_dst_port = port_clean
    for vip in config.vips:
        if vdom and vdom.lower() != "all" and (vip.vdom or "root").lower() != vdom.lower():
            continue
        if (vip.status or "enable").lower() == "disable":
            continue
        if _bare_ip(vip.extip) != d_ip:
            continue
        # extintf binds policy context; use the selected/inferred ingress and its zones.
        if (vip.extintf or "any").lower() != "any" and vip.extintf not in aliases.get(src_iface, [src_iface]):
            continue
        if (vip.portforward or "").lower() == "enable":
            if proto_clean != (vip.protocol or "tcp").lower():
                continue
            # For the supported static one-to-one port mappings, map offset
            # within the external range to the same offset in the mapped range.
            try:
                ext_lo, _, ext_hi = str(vip.extport or "").partition("-")
                map_lo, _, map_hi = str(vip.mappedport or "").partition("-")
                start, end = int(ext_lo), int(ext_hi or ext_lo)
                mapped_start, mapped_end = int(map_lo), int(map_hi or map_lo)
                incoming = int(port_clean)
            except ValueError:
                continue
            if not (1 <= start <= incoming <= end <= 65535):
                continue
            if not (1 <= mapped_start <= mapped_end <= 65535 and end - start == mapped_end - mapped_start):
                warnings.append(f"VIP {vip.name}: unsupported port mapping; trace cannot establish a verdict.")
                return {"valid": True, "vendor": "fortigate", **ingress_evidence, "verdict": "INDETERMINATE",
                        "src": s_ip, "dst": f"{d_ip}:{port_clean}", "ingress": src_iface,
                        "policy": "Unsupported VIP port mapping", "steps": steps, "warnings": warnings}
            post_dst_port = str(mapped_start + incoming - start)
        vip_name = vip.name
        if vip.mappedip:
            post_dst_ip = _bare_ip(vip.mappedip[0]) or d_ip
        break

    if vip_name:
        steps.append({
            "step": "2",
            "stage": "Pre-NAT / DNAT (VIP)",
            "outcome": f"DNAT via {vip_name}",
            "details": f"{d_ip}:{port_clean or '*'} → {post_dst_ip}:{post_dst_port or '*'}",
            "tone": "info",
        })
    else:
        steps.append({
            "step": "2",
            "stage": "Pre-NAT / DNAT (VIP)",
            "outcome": "No DNAT",
            "details": f"Destination remains {d_ip}",
            "tone": "info",
        })

    # Local-In: destination ownership is independent of the ingress decision.
    if not vip_name:
        own = []
        for iface in config.interfaces:
            if (vdom and vdom.lower() != "all" and (iface.vdom or "root").lower() != vdom.lower()) or iface.type == "zone" or not context.active(iface):
                continue
            for raw, access in context.endpoints(iface):
                if _bare_ip(raw) == post_dst_ip:
                    own.append((iface, access))
        if own:
            own_iface, access = own[0]
            global_cfg = config.system_global[0] if config.system_global else None
            ports = {"http": getattr(global_cfg, "admin_port", None) or 80,
                     "https": getattr(global_cfg, "admin_sport", None) or 443,
                     "ssh": getattr(global_cfg, "admin_ssh_port", None) or 22}
            service = next((name for name, port in ports.items() if proto_clean == "tcp" and port_clean == str(port)), None)
            if proto_clean == "icmp":
                service = "ping"
            verdict = "LOCAL-IN"
            decision = "Local-In — access unverified"
            detail = f"Destination belongs to {own_iface.name}; configured access: {', '.join(access) or 'none'}."
            if len(own) != 1 or src_iface == "-" or len(selected) != 1:
                verdict = "INDETERMINATE"
                detail += " Actual ingress or destination scope is unresolved."
            elif service and proto_clean == "tcp" and context.local_block(selected[0], post_dst_ip, int(port_clean)):
                verdict, decision = "DENY", "Local-In — configured blanket deny"
                detail += " Matching unconditional local-in deny for requested TCP port."
            elif service and service not in access:
                decision = "Local-In — management service not enabled"
                verdict = "INDETERMINATE"
                detail += f" {service.upper()} is not enabled on the destination address; other local services not evaluated."
            elif service:
                decision = f"Local-In — {service.upper()} configured; access unverified"
                if context.local_in[(own_iface.vdom or "root", "ipv4")]:
                    detail += " Source-specific local-in rules require further evaluation."
                if context.trusthost_restricted(post_dst_ip):
                    detail += " Administrator trusted hosts are configured."
            else:
                detail += " Requested port is not a recognized management listener; other local services are not evaluated."
                verdict = "INDETERMINATE"
            if not bypass and rpf_note == "RPF unverified" and verdict != "DENY":
                verdict = "INDETERMINATE"
            steps.append({"step": "3", "stage": "Local-In (To Firewall)", "outcome": decision,
                          "details": detail, "tone": "danger" if verdict == "DENY" else "warn" if verdict == "INDETERMINATE" else "info"})
            ret = None
            if check_return:
                ret = f"Configured reverse candidates: {', '.join(reverse_paths) or 'none'} (unverified)"
                steps.append({"step": "4", "stage": "Return Path", "outcome": ret,
                              "details": "Local-out reply routing depends on installed routes, SD-WAN health and session state.", "tone": "info"})
            return {"valid": True, "vendor": "fortigate", **ingress_evidence, "verdict": verdict, "src": s_ip,
                    "dst": f"{d_ip}:{port_clean or proto_clean}", "ingress": src_iface,
                    "egress": f"{own_iface.name} (Local-In)", "policy": decision, "nat": "None",
                    "steps": steps, "warnings": warnings, "return_path": ret}

    # Step 3: Egress Route (LPM)
    eg_res = lookup_fortigate_route(config, post_dst_ip, vdom=vdom)
    eg_winner = eg_res.get("winner")
    dst_iface = str(eg_winner.get("interface", "-")) if eg_winner else "-"
    active_pr = int(eg_res.get("active_policy_routes") or 0)
    if active_pr > 0:
        warnings.append(f"{active_pr} active Policy Route(s) exist and are evaluated before static/connected routes.")

    if src_iface == "-" or eg_res["ambiguous"] or eg_res["dynamic_routing"] or eg_res["unresolved_routes"] or active_pr:
        paths = ", ".join(eg_res["candidate_interfaces"]) or "none"
        steps.append({"step": "3", "stage": "Egress Route (LPM)", "outcome": "Path unverified",
                      "details": f"Configured egress candidates: {paths}; actual path requires additional routing evidence.", "tone": "warn"})
        return {"valid": True, "vendor": "fortigate", **ingress_evidence, "verdict": "INDETERMINATE", "src": s_ip,
                "dst": f"{d_ip}:{port_clean or proto_clean}", "ingress": src_iface, "egress": paths,
                "policy": "Not evaluated (path unresolved)", "nat": "Unverified", "steps": steps, "warnings": warnings}
    if dst_iface == "blackhole":
        steps.append({"step": "3", "stage": "Egress Route (LPM)", "outcome": "Configured blackhole",
                      "details": "Best configured route discards traffic.", "tone": "danger"})
        return {"valid": True, "vendor": "fortigate", **ingress_evidence, "verdict": "DROP", "src": s_ip,
                "dst": f"{d_ip}:{port_clean or proto_clean}", "ingress": src_iface, "egress": dst_iface,
                "policy": "Not evaluated (blackhole)", "nat": "None", "steps": steps, "warnings": warnings}
    if dst_iface == "-":
        warnings.append(f"No configured route to destination {post_dst_ip}; live forwarding is unverified.")
        steps.append({
            "step": "3",
            "stage": "Egress Route (LPM)",
            "outcome": "No Route (Drop)",
            "details": f"No active connected or static route matched {post_dst_ip}.",
            "tone": "danger",
        })
        return {
            "valid": True,
            "vendor": "fortigate", **ingress_evidence,
            "verdict": "DROP",
            "src": s_ip,
            "dst": f"{d_ip}:{port_clean or proto_clean}",
            "ingress": src_iface,
            "egress": "No Route",
            "policy": "Not evaluated (no route)",
            "nat": "None",
            "steps": steps,
            "warnings": warnings,
        }

    gw = eg_winner.get("gateway") or "-"
    steps.append({
        "step": "3",
        "stage": "Egress Route (LPM)",
        "outcome": dst_iface,
        "details": f"Matched {eg_winner.get('destination', '-')} via {dst_iface} (GW: {gw}, {eg_winner.get('type', '-')}).",
        "tone": "info",
    })

    if src_iface != "-" and src_iface == dst_iface:
        warnings.append(f"Ingress and egress both resolve to '{src_iface}' (hairpin / potential asymmetric path).")

    # Step 4: Firewall Policy
    src_candidates = aliases.get(src_iface, [src_iface]) if src_iface != "-" else ["any"]
    dst_candidates = aliases.get(dst_iface, [dst_iface])
    if vip_name and proto_clean not in ("icmp", "any") and post_dst_port:
        svc_query = f"{proto_clean}/{post_dst_port}"
    # Carry the selected VIP identity separately from the packet address.
    # No DNAT means no VIP-only destination can match this packet.
    res = evaluate_fortigate_policy_lookup(
        config,
        vdom=vdom,
        src_iface=src_candidates[0],
        dst_iface=dst_candidates[0],
        src_iface_aliases=tuple(src_candidates[1:]),
        dst_iface_aliases=tuple(dst_candidates[1:]),
        src_addr=s_ip,
        dst_addr=post_dst_ip,
        protocol=svc_query,
        trace_vips=(vip_name,) if vip_name else (),
    )
    best_match = res.get("match")
    best_shadowed = res.get("shadowed") or []

    if best_match is None:
        same_connected = (
            ing_winner is not None
            and eg_winner is not None
            and ing_winner.get("type") == "Connected"
            and eg_winner.get("type") == "Connected"
            and src_iface != "-"
            and src_iface == dst_iface
            and ing_winner.get("destination") == eg_winner.get("destination")
        )
        if same_connected and not vip_name and src_iface == reverse_iface:
            steps.append({
                "step": "4",
                "stage": "Firewall Policy",
                "outcome": "L2 Direct (Bypasses L3 Policy)",
                "details": f"Both {s_ip} and {post_dst_ip} belong to directly connected subnet {eg_winner.get('destination')} on {dst_iface}; hosts communicate at L2 unless hairpinned.",
                "tone": "info",
            })
            return {
                "valid": True,
                "vendor": "fortigate", **ingress_evidence,
                "verdict": "L2 DIRECT",
                "src": s_ip,
                "dst": f"{d_ip}:{port_clean or proto_clean}",
                "ingress": src_iface,
                "egress": dst_iface,
                "policy": "N/A — L2 Switched (Same Connected Subnet)",
                "nat": "None",
                "steps": steps,
                "warnings": warnings,
            }

        steps.append({
            "step": "4",
            "stage": "Firewall Policy",
            "outcome": "Implicit DENY",
            "details": f"No policy matched ({', '.join(src_candidates)} → {', '.join(dst_candidates)}).",
            "tone": "danger",
        })
        return {
            "valid": True,
            "vendor": "fortigate", **ingress_evidence,
            "verdict": "DENY",
            "src": s_ip,
            "dst": f"{d_ip}:{port_clean or proto_clean}",
            "ingress": src_iface,
            "egress": dst_iface,
            "policy": "Implicit DENY",
            "nat": "None",
            "steps": steps,
            "warnings": warnings,
        }

    pol_id = best_match.get("id", "?")
    pol_name = best_match.get("name", "-")
    action = str(best_match.get("action", "DENY")).upper()
    is_allow = action in ("ACCEPT", "ALLOW", "IPSEC")
    if best_shadowed:
        warnings.append(f"{len(best_shadowed)} subsequent shadowed policy(s) also match after #{pol_id}.")

    steps.append({
        "step": "4",
        "stage": "Firewall Policy",
        "outcome": f"#{pol_id} {pol_name} ({action})",
        "details": f"{best_match.get('src_interface', '-')} → {best_match.get('dst_interface', '-')} | Service: {best_match.get('service', '-')}",
        "tone": "success" if is_allow else "danger",
    })

    # Step 5: Outbound SNAT
    nat_flag = str(best_match.get("nat", "disable")).lower()
    if is_allow and nat_flag == "enable":
        nat_summary = f"SNAT Enabled (Masquerade / Pool on {dst_iface})"
        steps.append({
            "step": "5",
            "stage": "Outbound SNAT",
            "outcome": "SNAT Applied",
            "details": f"Source {s_ip} translated via egress interface {dst_iface} / policy IP Pool.",
            "tone": "info",
        })
    elif is_allow and config.central_snat:
        nat_summary = "Central SNAT Table Configured (check Central SNAT rules)"
        steps.append({
            "step": "5",
            "stage": "Outbound SNAT",
            "outcome": "Central SNAT Mode",
            "details": f"{len(config.central_snat)} Central SNAT rule(s) present in config.",
            "tone": "info",
        })
    else:
        nat_summary = "No SNAT"
        steps.append({
            "step": "5",
            "stage": "Outbound SNAT",
            "outcome": "No SNAT",
            "details": "Source IP is preserved (policy NAT disabled).",
            "tone": "info",
        })

    ret_summary: str | None = None
    if check_return and ingress_interface and (reverse_iface != src_iface or ambiguous or ing_res["dynamic_routing"]):
        ret_summary = f"Unverified / asymmetric (reverse LPM: {reverse_iface})"
        steps.append({"step": "6", "stage": "Return Path & Symmetry Check", "outcome": ret_summary,
                      "details": "Selected ingress differs from configured reverse route; live routing and session state are required.", "tone": "warn"})
    elif check_return:
        ret_summary, ret_step, ret_warn = _build_return_path_step(
            "fortigate",
            s_ip,
            post_dst_ip,
            src_iface,
            dst_iface,
            ing_winner,
            eg_winner,
            active_policy_routes=active_pr,
            step_num="6",
        )
        steps.append(ret_step)
        if ret_warn and not (src_iface == dst_iface and any("hairpin" in w for w in warnings)):
            warnings.append(ret_warn)

    result: dict[str, Any] = {
        "valid": True,
        "vendor": "fortigate", **ingress_evidence,
        "verdict": "INDETERMINATE" if is_allow and (rpf_note == "RPF unverified" or ing_res["dynamic_routing"] or ing_res["unresolved_routes"]) else "ALLOW" if is_allow else "DENY",
        "src": s_ip,
        "dst": f"{d_ip}:{port_clean or proto_clean}",
        "ingress": src_iface,
        "egress": dst_iface,
        "policy": f"#{pol_id} — {pol_name} ({action})",
        "nat": nat_summary if not vip_name else f"DNAT ({vip_name}) + {nat_summary}",
        "steps": steps,
        "warnings": warnings,
    }
    if ret_summary is not None:
        result["return_path"] = ret_summary
    return result


def trace_paloalto_packet(
    config: PANOSConfig,
    *,
    src_ip: str,
    dst_ip: str,
    dst_port: str = "443",
    protocol: str = "tcp",
    virtual_router: str = "all",
    scope: str | None = None,
    check_return: bool = True,
) -> dict[str, Any]:
    """Simulate end-to-end packet flow through a Palo Alto PAN-OS configuration."""
    s_ip, err = _validate_ipv4(src_ip, "Source")
    if err or s_ip is None:
        return {"valid": False, "vendor": "palo_alto", "error": err}
    d_ip, err = _validate_ipv4(dst_ip, "Destination")
    if err or d_ip is None:
        return {"valid": False, "vendor": "palo_alto", "error": err}

    zone_map: dict[str, str] = {}
    for zone in config.zones:
        if zone.name:
            for member in zone.members or []:
                zone_map[member.strip()] = zone.name

    proto_clean = str(protocol or "tcp").strip().lower()
    port_clean = str(dst_port or "443").strip()

    steps: list[dict[str, Any]] = []
    warnings: list[str] = []

    # Step 1: Ingress & RPF
    ing_res = lookup_paloalto_route(config, s_ip, virtual_router=virtual_router)
    ing_w = ing_res.get("winner")
    src_iface = str(ing_w.get("interface", "-")) if ing_w else "-"
    src_zone = zone_map.get(src_iface, "any") if src_iface != "-" else "any"
    if src_iface == "-":
        warnings.append(f"No reverse route to {s_ip} — check asymmetric routing or Strict RPF.")
        steps.append({
            "step": "1",
            "stage": "Ingress & RPF Check",
            "outcome": "Unknown (No Reverse Route)",
            "details": f"No route matched {s_ip}; Security policy will evaluate with zone 'any'.",
            "tone": "warn",
        })
    else:
        steps.append({
            "step": "1",
            "stage": "Ingress & RPF Check",
            "outcome": f"{src_iface} (Zone: {src_zone})",
            "details": f"Matched {ing_w.get('destination', '-')} via {src_iface}.",
            "tone": "info",
        })

    # Local-In check
    pa_own_ips: dict[str, tuple[str, str]] = {}
    for iface in config.interfaces:
        if (iface.link_state or "").lower() == "down" or not iface.name:
            continue
        mprof = iface.management_profile or "-"
        for raw_ip in iface.ipv4_addresses or []:
            b = _bare_ip(raw_ip)
            if b:
                pa_own_ips[b] = (iface.name, mprof)
    for unit in config.interface_units:
        if not unit.name:
            continue
        mprof = unit.management_profile or "-"
        for raw_ip in unit.ipv4_addresses or []:
            b = _bare_ip(raw_ip)
            if b:
                pa_own_ips[b] = (unit.name, mprof)
    for sys_set in config.system_settings:
        mgt = _bare_ip(sys_set.ip_address)
        if mgt:
            pa_own_ips[mgt] = ("Management (MGT)", "MGT Services")

    if d_ip in pa_own_ips:
        own_iface, own_prof = pa_own_ips[d_ip]
        steps.append({
            "step": "2",
            "stage": "Local-In (To Firewall)",
            "outcome": f"Firewall Interface ({own_iface})",
            "details": f"Destination {d_ip} is the firewall's own interface IP. Governed by Interface Mgmt Profile ({own_prof}).",
            "tone": "info",
        })
        return {
            "valid": True,
            "vendor": "palo_alto",
            "verdict": "LOCAL-IN",
            "src": s_ip,
            "dst": f"{d_ip}:{port_clean}",
            "ingress": f"{src_iface} ({src_zone})",
            "egress": f"{own_iface} (Local-In)",
            "policy": f"Local-In ({own_prof})",
            "nat": "None",
            "steps": steps,
            "warnings": warnings,
        }

    # Step 2: Egress Route (LPM)
    eg_res = lookup_paloalto_route(config, d_ip, virtual_router=virtual_router)
    eg_w = eg_res.get("winner")
    dst_iface = str(eg_w.get("interface", "-")) if eg_w else "-"
    dst_zone = zone_map.get(dst_iface, "any") if dst_iface != "-" else "any"
    if dst_iface == "-":
        warnings.append(f"No route matched destination {d_ip} — packet dropped at routing lookup.")
        steps.append({
            "step": "2",
            "stage": "Egress Route (LPM)",
            "outcome": "No Route (Drop)",
            "details": f"No active connected or static route matched {d_ip}.",
            "tone": "danger",
        })
        return {
            "valid": True,
            "vendor": "palo_alto",
            "verdict": "DROP",
            "src": s_ip,
            "dst": f"{d_ip}:{port_clean}",
            "ingress": f"{src_iface} ({src_zone})",
            "egress": "No Route",
            "policy": "Not evaluated (no route)",
            "nat": "None",
            "steps": steps,
            "warnings": warnings,
        }

    nh = eg_w.get("next_hop") or "-"
    steps.append({
        "step": "2",
        "stage": "Egress Route (LPM)",
        "outcome": f"{dst_iface} (Zone: {dst_zone})",
        "details": f"Matched {eg_w.get('destination', '-')} via {dst_iface} (Next Hop: {nh}).",
        "tone": "info",
    })

    # Step 3: NAT Policy Match
    nat_res = evaluate_paloalto_policy_lookup(
        config,
        scope=scope,
        policy_type="nat",
        src_zone=src_zone,
        dst_zone=dst_zone,
        src_addr=s_ip,
        dst_addr=d_ip,
        dst_port=port_clean,
        protocol=proto_clean,
    )
    nat_match = nat_res.get("match")
    if nat_match:
        nat_name = nat_match["name"]
        src_t = nat_match.get("src_translation", "None")
        dst_t = nat_match.get("dst_translation", "None")
        nat_summary = f"{nat_name}: Src={src_t} | Dst={dst_t}"
        steps.append({
            "step": "3",
            "stage": "NAT Rule Evaluation",
            "outcome": f"Matched: {nat_name}",
            "details": f"Src Translation: {src_t} · Dst Translation: {dst_t}",
            "tone": "info",
        })
    else:
        nat_summary = "No NAT Rule Matched"
        steps.append({
            "step": "3",
            "stage": "NAT Rule Evaluation",
            "outcome": "No NAT",
            "details": "No NAT rule matched this 5-tuple and zone pair.",
            "tone": "info",
        })

    # Step 4: Security Policy Match
    sec_res = evaluate_paloalto_policy_lookup(
        config,
        scope=scope,
        policy_type="security",
        src_zone=src_zone,
        dst_zone=dst_zone,
        src_addr=s_ip,
        dst_addr=d_ip,
        dst_port=port_clean,
        protocol=proto_clean,
    )
    sec_match = sec_res.get("match")
    if sec_match:
        action = str(sec_match.get("action") or "ALLOW").upper()
        is_allow = action == "ALLOW"
        verdict = "ALLOW" if is_allow else "DENY"
        pol_summary = f"{sec_match['name']} ({action})"
        shadowed = sec_res.get("shadowed") or []
        if shadowed:
            warnings.append(f"{len(shadowed)} subsequent shadowed rule(s) also match after '{sec_match['name']}'.")
        steps.append({
            "step": "4",
            "stage": "Security Policy",
            "outcome": pol_summary,
            "details": f"Zones: {sec_match.get('src_zone', src_zone)} → {sec_match.get('dst_zone', dst_zone)} | App: {sec_match.get('application', '-')}",
            "tone": "success" if is_allow else "danger",
        })
    else:
        same_connected = (
            ing_w is not None
            and eg_w is not None
            and ing_w.get("type") == "Connected"
            and eg_w.get("type") == "Connected"
            and src_iface != "-"
            and src_iface == dst_iface
            and ing_w.get("destination") == eg_w.get("destination")
        )
        if same_connected:
            verdict = "L2 DIRECT"
            pol_summary = "N/A — L2 Switched (Same Connected Subnet)"
            steps.append({
                "step": "4",
                "stage": "Security Policy",
                "outcome": "L2 Direct (Bypasses L3 Policy)",
                "details": f"Both {s_ip} and {d_ip} belong to directly connected subnet {eg_w.get('destination')} on {dst_iface}; hosts communicate at L2.",
                "tone": "info",
            })
        elif src_zone != "any" and src_zone == dst_zone and str(sec_res.get("action", "")).upper() == "ALLOW":
            verdict = "ALLOW"
            pol_summary = "intrazone-default (ALLOW)"
            steps.append({
                "step": "4",
                "stage": "Security Policy",
                "outcome": pol_summary,
                "details": f"No explicit rule matched, so traffic within same zone '{src_zone}' hits PAN-OS default intrazone-default (allow).",
                "tone": "success",
            })
        else:
            verdict = "DENY"
            pol_summary = "Implicit Deny / interzone-default"
            steps.append({
                "step": "4",
                "stage": "Security Policy",
                "outcome": "No Rule Matched (Deny)",
                "details": str(sec_res.get("reason", "No matching security rule.")),
                "tone": "danger",
            })

    ret_summary: str | None = None
    if check_return and verdict != "L2 DIRECT":
        ret_summary, ret_step, ret_warn = _build_return_path_step(
            "palo_alto",
            s_ip,
            d_ip,
            src_iface,
            dst_iface,
            ing_w,
            eg_w,
            src_zone=src_zone,
            dst_zone=dst_zone,
            step_num="5",
        )
        steps.append(ret_step)
        if ret_warn:
            warnings.append(ret_warn)

    result: dict[str, Any] = {
        "valid": True,
        "vendor": "palo_alto",
        "verdict": verdict,
        "src": s_ip,
        "dst": f"{d_ip}:{port_clean}",
        "ingress": f"{src_iface} ({src_zone})",
        "egress": f"{dst_iface} ({dst_zone})",
        "policy": pol_summary,
        "nat": nat_summary,
        "steps": steps,
        "warnings": warnings,
    }
    if ret_summary is not None:
        result["return_path"] = ret_summary
    return result


def _asa_iface_sec_map(config: CiscoASAConfig, context: str | None) -> dict[str, int | None]:
    ctx_f = (context or "").strip().lower()
    out: dict[str, int | None] = {}
    for iface in getattr(config, "interfaces", ()) or ():
        ck = (iface.source_context or "global").strip().lower()
        if ctx_f and ctx_f != "all" and ck != ctx_f:
            continue
        if iface.nameif:
            out[iface.nameif.lower()] = iface.security_level
        if iface.name:
            out[iface.name.lower()] = iface.security_level
    return out


def _asa_iface_name(ref: Any) -> str:
    if ref is None:
        return "any"
    if isinstance(ref, str):
        return ref
    return getattr(ref, "nameif", None) or getattr(ref, "name", None) or "any"


def trace_cisco_asa_packet(
    config: CiscoASAConfig,
    *,
    derived: ASADerivedViews | None = None,
    src_ip: str,
    dst_ip: str,
    dst_port: str = "443",
    protocol: str = "tcp",
    context: str | None = None,
    check_return: bool = True,
) -> dict[str, Any]:
    """Simulate end-to-end Cisco ASA packet flow: ingress -> un-NAT -> route -> security-level/ACL -> SNAT -> return."""
    s_ip, err = _validate_ipv4(src_ip, "Source")
    if err:
        return {"valid": False, "vendor": "cisco_asa", "error": err}
    d_ip, err = _validate_ipv4(dst_ip, "Destination")
    if err:
        return {"valid": False, "vendor": "cisco_asa", "error": err}

    proto_clean = (protocol or "tcp").strip().lower() or "tcp"
    port_clean = (dst_port or "").strip()
    if proto_clean in ("icmp", "any"):
        port_clean = ""

    sec_map = _asa_iface_sec_map(config, context)
    steps: list[dict[str, Any]] = []
    warnings: list[str] = []

    # Step 1: Ingress interface lookup
    ing_res = lookup_cisco_asa_route(config, s_ip, derived=derived, context=context)
    ing_w = ing_res.get("winner")
    src_iface = ing_w["interface"] if ing_w else "-"
    src_sec = sec_map.get(src_iface.lower()) if src_iface != "-" else None
    steps.append({
        "step": "1",
        "stage": "Ingress Interface",
        "outcome": f"{src_iface} (sec {src_sec})" if src_sec is not None else src_iface,
        "details": (
            f"Reverse LPM for {s_ip} matched {ing_w['type']} {ing_w['destination']} on {src_iface}."
            if ing_w
            else f"No route to source {s_ip} (ingress interface unknown; RPF risk)."
        ),
        "tone": "info" if ing_w else "warn",
    })
    if not ing_w:
        warnings.append(f"No route to source {s_ip}; ingress interface cannot be determined.")

    # Step 2: Un-NAT / Destination NAT (VIP)
    post_dst_ip = d_ip
    post_dst_port = port_clean
    nat_summary = "No NAT"
    vips = list(derived.nat.vips) if derived is not None else []
    matched_vip = None
    for vip in vips:
        if vip.inactive:
            continue
        if context and context.lower() != "all" and (vip.source_context or "global").lower() != context.lower():
            continue
        if vip.mapped_address and _ip_matches_literal(d_ip, vip.mapped_address):
            dst_nat_if = _asa_iface_name(vip.destination_nat_interface)
            if src_iface != "-" and dst_nat_if != "any" and dst_nat_if.lower() != src_iface.lower():
                continue
            matched_vip = vip
            break

    if matched_vip is not None:
        real_ip = _bare_ip(matched_vip.real_address)
        if real_ip:
            post_dst_ip = real_ip
        if matched_vip.real_service and str(matched_vip.real_service).isdigit():
            post_dst_port = str(matched_vip.real_service)
        nat_summary = f"DNAT/VIP → {post_dst_ip}" + (f":{post_dst_port}" if post_dst_port else "")
        steps.append({
            "step": "2",
            "stage": "Un-NAT / Destination NAT",
            "outcome": nat_summary,
            "details": f"Matched ASA static NAT ({matched_vip.translation_type or 'static'}): {d_ip} → {post_dst_ip}.",
            "tone": "info",
        })
    else:
        steps.append({
            "step": "2",
            "stage": "Un-NAT / Destination NAT",
            "outcome": "No DNAT / VIP Match",
            "details": f"Destination {d_ip} is not translated by an active static VIP.",
            "tone": "info",
        })

    # Step 3: Egress route lookup
    eg_res = lookup_cisco_asa_route(config, post_dst_ip, derived=derived, context=context)
    eg_w = eg_res.get("winner")
    dst_iface = eg_w["interface"] if eg_w else "-"
    dst_sec = sec_map.get(dst_iface.lower()) if dst_iface != "-" else None
    if eg_w:
        steps.append({
            "step": "3",
            "stage": "Egress Route Lookup",
            "outcome": f"{dst_iface} via {eg_w['gateway']}",
            "details": f"LPM for {post_dst_ip} matched {eg_w['type']} {eg_w['destination']} (AD {eg_w['ad']}).",
            "tone": "info",
        })
    else:
        steps.append({
            "step": "3",
            "stage": "Egress Route Lookup",
            "outcome": "No Route (Drop)",
            "details": f"No connected or static route for {post_dst_ip}.",
            "tone": "danger",
        })
        return {
            "valid": True,
            "vendor": "cisco_asa",
            "verdict": "DROP",
            "src": s_ip,
            "dst": f"{d_ip}:{port_clean}" if port_clean else d_ip,
            "ingress": f"{src_iface} (sec {src_sec})" if src_sec is not None else src_iface,
            "egress": "-",
            "policy": "N/A (No Route)",
            "nat": nat_summary,
            "steps": steps,
            "warnings": [*warnings, f"Packet dropped: no route to {post_dst_ip}."],
        }

    # Step 4: Ingress ACL & Security-Level Evaluation
    same_connected = (
        ing_w is not None
        and eg_w is not None
        and ing_w.get("type") == "Connected"
        and eg_w.get("type") == "Connected"
        and src_iface != "-"
        and src_iface == dst_iface
        and ing_w.get("destination") == eg_w.get("destination")
    )
    in_res = evaluate_cisco_asa_policy_lookup(
        config,
        context=context,
        src_iface=src_iface if src_iface != "-" else "any",
        dst_iface=dst_iface if dst_iface != "-" else "any",
        src_addr=s_ip,
        dst_addr=post_dst_ip,
        dst_port=post_dst_port,
        protocol=proto_clean,
        direction="in",
    )
    in_match = in_res.get("match")
    out_res = evaluate_cisco_asa_policy_lookup(
        config,
        context=context,
        src_iface=src_iface if src_iface != "-" else "any",
        dst_iface=dst_iface if dst_iface != "-" else "any",
        src_addr=s_ip,
        dst_addr=post_dst_ip,
        dst_port=post_dst_port,
        protocol=proto_clean,
        direction="out",
    )
    out_match = out_res.get("match")

    if in_match:
        action = str(in_match.get("action") or "ALLOW").upper()
        verdict = "ALLOW" if action == "ALLOW" else "DENY"
        pol_summary = f"{in_match['name']} ({action})"
        if out_match and out_match.get("action") == "DENY" and verdict == "ALLOW":
            verdict = "DENY"
            pol_summary = f"{out_match['name']} (Egress DENY)"
        steps.append({
            "step": "4",
            "stage": "ACL & Security Level",
            "outcome": pol_summary,
            "details": str(in_res.get("reason", "")),
            "tone": "success" if verdict == "ALLOW" else "danger",
        })
    elif same_connected:
        verdict = "L2 DIRECT"
        pol_summary = "N/A — L2 Switched (Same Connected Subnet)"
        steps.append({
            "step": "4",
            "stage": "ACL & Security Level",
            "outcome": "L2 Direct (Same Subnet)",
            "details": f"Both {s_ip} and {post_dst_ip} belong to {eg_w.get('destination')} on {dst_iface}.",
            "tone": "info",
        })
    else:
        action = str(in_res.get("action") or "DENY").upper()
        verdict = "ALLOW" if action == "ALLOW" else "DENY"
        pol_summary = f"Security-Level ({action})" if verdict == "ALLOW" else "Implicit / Security-Level Deny"
        steps.append({
            "step": "4",
            "stage": "ACL & Security Level",
            "outcome": pol_summary,
            "details": str(in_res.get("reason", "")),
            "tone": "success" if verdict == "ALLOW" else "danger",
        })

    # Step 5: Source NAT check
    snat_pools = list(derived.nat.source_nat_pools) if derived is not None else []
    snat_hit = None
    for pool in snat_pools:
        if context and context.lower() != "all" and (pool.source_context or "global").lower() != context.lower():
            continue
        s_if = _asa_iface_name(pool.source_interface)
        d_if = _asa_iface_name(pool.destination_interface)
        if src_iface != "-" and s_if != "any" and s_if.lower() != src_iface.lower():
            continue
        if dst_iface != "-" and d_if != "any" and d_if.lower() != dst_iface.lower():
            continue
        snat_hit = pool
        break

    if snat_hit is not None:
        snat_desc = f"SNAT ({snat_hit.translation_semantics or snat_hit.pool_type}): {snat_hit.mapped_source or 'interface'}"
        nat_summary = snat_desc if nat_summary == "No NAT" else f"{nat_summary} + {snat_desc}"
        steps.append({
            "step": "5",
            "stage": "Source NAT",
            "outcome": snat_desc,
            "details": f"Matched ASA source NAT pool ({snat_hit.pool_type}) for {src_iface} → {dst_iface}.",
            "tone": "info",
        })
    else:
        steps.append({
            "step": "5",
            "stage": "Source NAT",
            "outcome": "No Source NAT",
            "details": f"No source NAT rule matched {src_iface} → {dst_iface}.",
            "tone": "info",
        })

    ret_summary: str | None = None
    if check_return and verdict != "L2 DIRECT":
        ret_summary, ret_step, ret_warn = _build_return_path_step(
            "cisco_asa",
            s_ip,
            post_dst_ip,
            src_iface,
            dst_iface,
            ing_w,
            eg_w,
            step_num="6",
        )
        steps.append(ret_step)
        if ret_warn:
            warnings.append(ret_warn)

    result: dict[str, Any] = {
        "valid": True,
        "vendor": "cisco_asa",
        "verdict": verdict,
        "src": s_ip,
        "dst": f"{d_ip}:{port_clean}" if port_clean else d_ip,
        "ingress": f"{src_iface} (sec {src_sec})" if src_sec is not None else src_iface,
        "egress": f"{dst_iface} (sec {dst_sec})" if dst_sec is not None else dst_iface,
        "policy": pol_summary,
        "nat": nat_summary,
        "steps": steps,
        "warnings": warnings,
    }
    if ret_summary is not None:
        result["return_path"] = ret_summary
    return result
