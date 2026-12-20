"""Site-to-Site IPsec VPN (IKE Gateway + IPsec Tunnel + Proxy IDs) to FortiOS phase1/phase2-interface."""

from dataclasses import replace
from ipaddress import IPv4Address, IPv4Interface, IPv4Network

from ..models import FGPlannedItem, digest
from .context import unsupported_fields
from .source_scope import identity, in_scope


_IKE_ENC_MAP = {
    "aes-128-cbc": "aes128",
    "aes-192-cbc": "aes192",
    "aes-256-cbc": "aes256",
    "aes-128-gcm": "aes128gcm",
    "aes-256-gcm": "aes256gcm",
    "3des": "3des",
}

_AUTH_MAP = {
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
    "sha384": "sha384",
    "sha512": "sha512",
}

_DH_MAP = {
    "group1": "1",
    "group2": "2",
    "group5": "5",
    "group14": "14",
    "group15": "15",
    "group16": "16",
    "group17": "17",
    "group18": "18",
    "group19": "19",
    "group20": "20",
    "group21": "21",
}


def _in_device_scope(obj, scope):
    if obj.scope is None:
        return False
    return in_scope(obj, scope) or obj.scope.device_name == scope.device_name


def _map_proposals(encs, auths, reasons, label):
    mapped = []
    if not encs:
        reasons.append(f"{label} requires at least one explicit encryption algorithm.")
        return ()
    for enc in encs:
        fg_enc = _IKE_ENC_MAP.get(str(enc).lower())
        if not fg_enc:
            reasons.append(f"Unsupported {label} encryption algorithm: {enc}.")
            continue
        if fg_enc.endswith("gcm"):
            mapped.append(f"{fg_enc}-prfsha256" if label == "IKE" else fg_enc)
        else:
            if not auths:
                reasons.append(f"{label} CBC/3DES proposal requires explicit authentication algorithms.")
                continue
            for auth in auths:
                fg_auth = _AUTH_MAP.get(str(auth).lower())
                if not fg_auth:
                    reasons.append(f"Unsupported {label} authentication algorithm: {auth}.")
                    continue
                mapped.append(f"{fg_enc}-{fg_auth}")
    return tuple(dict.fromkeys(mapped))


def _lifetime_seconds(profile, reasons, label):
    value, unit = profile.lifetime_value, profile.lifetime_unit
    try:
        multiplier = {"seconds": 1, "minutes": 60, "hours": 3600, "days": 86400}[unit]
        if not str(value).isdigit():
            raise ValueError
        seconds = int(value) * multiplier
        if not 120 <= seconds <= 172800:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        reasons.append(f"{label} requires an explicit lifetime representable in FortiOS 7.4.6 (120–172800 seconds).")
        return None
    return seconds


def _map_dh_groups(groups, reasons, label):
    mapped = []
    for grp in groups or ():
        fg_dh = _DH_MAP.get(str(grp).lower())
        if not fg_dh:
            reasons.append(f"Unsupported {label} DH group: {grp}.")
        else:
            mapped.append(fg_dh)
    return tuple(dict.fromkeys(mapped))


def _vpn_name(raw: str, unique_seed: str) -> str:
    cleaned = "".join(ch if (ch.isalnum() or ch in "_-") else "_" for ch in str(raw or "")).strip("_-") or "vpn"
    if len(cleaned) <= 15:
        return cleaned
    return f"{cleaned[:10]}_{digest(unique_seed)[:4]}"


def _unsupported_gateway_fields(gw) -> list[str]:
    reasons: list[str] = []
    known_containers = {"protocol", "protocol-common", "local-address", "authentication", "@attributes"}
    extra_settings = {
        k: v
        for k, v in (getattr(gw, "raw_extra", {}) or {}).items()
        if k not in known_containers
    }
    if extra_settings:
        reasons.append("Unsupported source settings require manual implementation.")
    allowed = {
        "local_interface", "local_ip", "peer_address_type", "peer_address", "ike_version",
        "ikev1_exchange_mode", "ikev1_crypto_profile", "ikev2_crypto_profile",
        "authentication_method", "pre_shared_key_configured", "local_id", "peer_id",
        "ikev1_dpd_enabled", "ikev2_dpd_enabled", "nat_traversal", "passive_mode",
        "description", "tags", "name",
    }
    extra = set(getattr(gw, "explicit_fields", ()) or ()) - allowed
    if extra:
        reasons.append("Unsupported explicit fields: " + ", ".join(sorted(extra)) + ".")
    return reasons


def _ike_prof_auths(prof) -> list[str]:
    if getattr(prof, "authentication_algorithms", None):
        return list(prof.authentication_algorithms)
    raw_hash = (getattr(prof, "raw_extra", {}) or {}).get("hash")
    if isinstance(raw_hash, dict):
        members = raw_hash.get("member")
        if isinstance(members, list):
            return [str(m) for m in members]
        if isinstance(members, str):
            return [members]
    if isinstance(raw_hash, list):
        return [str(m) for m in raw_hash]
    return []


def plan_vpn(ctx, interfaces):
    """Plan FortiOS phase1-interface and phase2-interface items from PAN-OS IPsec tunnels."""
    items: list[FGPlannedItem] = []
    tunnel_to_phase1: dict[str, tuple[str, str]] = {}
    consumed_sources: set[tuple[str, str]] = set()

    ike_profiles = {p.name: p for p in getattr(ctx.source, "ike_crypto_profiles", ()) if _in_device_scope(p, ctx.scope)}
    ipsec_profiles = {p.name: p for p in getattr(ctx.source, "ipsec_crypto_profiles", ()) if _in_device_scope(p, ctx.scope)}
    gateways = {g.name: g for g in getattr(ctx.source, "ike_gateways", ()) if _in_device_scope(g, ctx.scope)}
    iface_by_source = {i.source_name: i for i in interfaces}
    tunnels = [t for t in getattr(ctx.source, "ipsec_tunnels", ()) if _in_device_scope(t, ctx.scope)]

    used_p1_names: set[str] = set()
    for t_idx, tunnel in enumerate(tunnels):
        reasons = unsupported_fields(
            tunnel,
            {"tunnel_interface", "key_type", "ike_gateways", "ipsec_crypto_profile", "proxy_ids",
             "auto-key", "tunnel_monitor", "tunnel_monitor_destination_ip", "tunnel_monitor_profile", "tunnel_monitor_proxy_id"},
        )
        p1_deps: list[str] = []
        p1_settings: dict[str, object] = {}

        if getattr(tunnel, "disabled", None) == "yes":
            reasons.append("Disabled source IPsec tunnel must not be activated.")
        if getattr(tunnel, "tunnel_monitor", None) not in {None, "no"}:
            reasons.append("Active or unknown tunnel monitoring requires manual translation.")
        if getattr(tunnel, "manual_key_configured", False) or getattr(tunnel, "key_type", None) == "manual-key":
            reasons.append("Manual-key IPsec tunnels are unsupported; use IKE auto-key.")
        if getattr(tunnel, "globalprotect_satellite", None):
            reasons.append("GlobalProtect satellite tunnels remain manual.")
        if not getattr(tunnel, "tunnel_interface", None):
            reasons.append("IPsec tunnel requires an explicit tunnel interface.")

        gw_names = list(getattr(tunnel, "ike_gateways", ()) or ())
        if len(gw_names) != 1 or gw_names[0] not in gateways:
            reasons.append("IPsec tunnel requires one explicit IKE gateway in device scope.")
            gw = None
        else:
            gw = gateways[gw_names[0]]
            consumed_sources.add((gw.source_path, gw.name or ""))
            reasons.extend(_unsupported_gateway_fields(gw))
            if gw.authentication_method not in {None, "pre-shared-key"}:
                reasons.append("Only pre-shared-key IKE authentication is supported (PSKs must be configured manually).")
            if gw.peer_address_type not in {None, "ip"} or not gw.peer_address:
                reasons.append("IKE gateway requires a static IPv4 peer address.")
            else:
                try:
                    IPv4Address(gw.peer_address)
                    p1_settings["remote-gw"] = gw.peer_address
                except ValueError:
                    reasons.append("IKE gateway peer_address must be a valid IPv4 address.")

            local_if = iface_by_source.get(gw.local_interface) if gw.local_interface else None
            if local_if is None:
                reasons.append("IKE gateway local_interface must be mapped to a target FortiGate interface.")
            else:
                p1_settings["interface"] = local_if.target_name
                p1_deps.append(local_if.key)

            if gw.local_ip:
                try:
                    p1_settings["local-gw"] = str(IPv4Interface(gw.local_ip).ip)
                except ValueError:
                    reasons.append("IKE local IP must be a literal IPv4 interface address.")
            if gw.local_id or gw.peer_id:
                reasons.append("Explicit IKE local/peer identity requires manual translation.")
            if gw.passive_mode in {"yes", "no"}:
                p1_settings["passive-mode"] = "enable" if gw.passive_mode == "yes" else "disable"
            elif gw.passive_mode is not None:
                reasons.append("Unknown IKE passive-mode value.")
            if getattr(gw, "disabled", None) == "yes":
                reasons.append("Disabled IKE gateway must not be activated.")
            ike_ver = (gw.ike_version or "ikev1").lower()
            if ike_ver == "ikev2":
                p1_settings["ike-version"] = "2"
                prof_name = gw.ikev2_crypto_profile
                dpd = gw.ikev2_dpd_enabled
            elif ike_ver == "ikev1":
                p1_settings["ike-version"] = "1"
                if gw.ikev1_exchange_mode in {"main", "aggressive"}:
                    p1_settings["mode"] = gw.ikev1_exchange_mode
                elif gw.ikev1_exchange_mode is not None:
                    reasons.append("IKEv1 exchange mode requires manual selection.")
                prof_name = gw.ikev1_crypto_profile
                dpd = gw.ikev1_dpd_enabled
            else:
                reasons.append(f"Unsupported IKE version: {gw.ike_version}.")
                prof_name = None
                dpd = None

            if not prof_name or prof_name not in ike_profiles:
                reasons.append("IKE gateway requires an explicit IKE crypto profile.")
            else:
                prof = ike_profiles[prof_name]
                consumed_sources.add((prof.source_path, prof.name or ""))
                lifetime = _lifetime_seconds(prof, reasons, "IKE")
                if lifetime is not None:
                    p1_settings["keylife"] = lifetime
                if getattr(prof, "authentication_multiple", None) not in {None, "0"}:
                    reasons.append("IKEv2 authentication multiple requires manual translation.")
                proposals = _map_proposals(prof.encryption_algorithms, _ike_prof_auths(prof), reasons, "IKE")
                if proposals:
                    p1_settings["proposal"] = proposals
                dh = _map_dh_groups(prof.dh_groups, reasons, "IKE")
                if dh:
                    p1_settings["dhgrp"] = dh
                elif not reasons:
                    reasons.append("IKE crypto profile requires at least one supported DH group.")

            p1_settings["peertype"] = "any"
            p1_settings["net-device"] = "disable"
            p1_settings["authmethod"] = "psk"
            if gw.nat_traversal in {"yes", "no"}:
                p1_settings["nattraversal"] = "enable" if gw.nat_traversal == "yes" else "disable"
            if dpd in {"yes", "no"}:
                p1_settings["dpd"] = "on-idle" if dpd == "yes" else "disable"

        p1_target = _vpn_name(tunnel.name or f"vpn_{t_idx + 1}", identity(tunnel, "vpn"))
        while p1_target in used_p1_names:
            p1_target = _vpn_name(f"{p1_target[:9]}_{t_idx}", identity(tunnel, "vpn") + str(t_idx))
        used_p1_names.add(p1_target)

        p1_item = ctx.item(
            tunnel,
            "vpn",
            "vpn ipsec phase1-interface",
            p1_settings,
            p1_deps,
            reasons,
            target_name=p1_target,
        )
        items.append(p1_item)
        if getattr(tunnel, "tunnel_interface", None) and not reasons:
            tunnel_to_phase1[tunnel.tunnel_interface] = (p1_item.key, p1_target)

        # Phase 2 selectors
        p2_reasons = list(reasons)
        p2_base: dict[str, object] = {"phase1name": p1_target}
        ipsec_prof_name = getattr(tunnel, "ipsec_crypto_profile", None)
        if not ipsec_prof_name or ipsec_prof_name not in ipsec_profiles:
            p2_reasons.append("IPsec tunnel requires an explicit IPsec crypto profile.")
        else:
            ip_prof = ipsec_profiles[ipsec_prof_name]
            consumed_sources.add((ip_prof.source_path, ip_prof.name or ""))
            if ip_prof.protocol not in {None, "esp"} or ip_prof.ah_authentication:
                p2_reasons.append("Only ESP IPsec crypto profiles are supported.")
            lifetime = _lifetime_seconds(ip_prof, p2_reasons, "IPsec")
            if lifetime is not None:
                p2_base["keylife-type"] = "seconds"
                p2_base["keylifeseconds"] = lifetime
            p2_props = _map_proposals(ip_prof.esp_encryption, ip_prof.esp_authentication, p2_reasons, "IPsec")
            if p2_props:
                p2_base["proposal"] = p2_props
            if ip_prof.dh_group == "no-pfs":
                p2_base["pfs"] = "disable"
            elif ip_prof.dh_group:
                dh2 = _map_dh_groups([ip_prof.dh_group], p2_reasons, "IPsec")
                if dh2:
                    p2_base["pfs"] = "enable"
                    p2_base["dhgrp"] = dh2

        proxy_ids = list(getattr(tunnel, "proxy_ids", ()) or ())
        if not proxy_ids:
            p2_key = identity(tunnel, "vpn") + ":p2:default"
            p2_name = _vpn_name(f"{p1_target}_p2", p2_key)
            p2_item = FGPlannedItem(
                p2_key,
                "vpn",
                p1_item.source_scope,
                f"{tunnel.name}:default",
                tunnel.source_path,
                p2_name,
                ctx.options.vdom,
                "vpn ipsec phase2-interface",
                tuple((k, tuple(str(x) for x in (v if isinstance(v, (list, tuple)) else (v,)))) for k, v in p2_base.items()),
                (p1_item.key,),
                tuple(dict.fromkeys(p2_reasons)),
            )
            items.append(p2_item)
        else:
            for pid_idx, pid in enumerate(proxy_ids):
                pid_reasons = list(p2_reasons)
                pid_settings = dict(p2_base)
                if getattr(pid, "address_family", None) not in {None, "ip", "ipv4"}:
                    pid_reasons.append("Only IPv4 proxy IDs are supported.")
                if (getattr(pid, "protocol", None) not in {None, "any"} or getattr(pid, "protocol_number", None)
                        or getattr(pid, "local_port", None) or getattr(pid, "remote_port", None) or pid.raw_extra):
                    pid_reasons.append("Protocol/port-specific or unmodeled IPsec proxy IDs require manual verification.")
                for src_field, fg_field in (("local", "src-subnet"), ("remote", "dst-subnet")):
                    val = getattr(pid, src_field, None)
                    if val:
                        try:
                            net = IPv4Network(val, strict=False)
                            pid_settings[fg_field] = (str(net.network_address), str(net.netmask))
                        except ValueError:
                            pid_reasons.append(f"Proxy ID {src_field} must be a valid IPv4 CIDR.")
                    else:
                        pid_reasons.append(f"Proxy ID {src_field} is missing; wildcard substitution is unsafe.")
                pid_key = identity(tunnel, "vpn") + f":p2:{pid_idx}"
                pid_name = _vpn_name(f"{p1_target}_{pid.name or pid_idx}", pid_key)
                items.append(
                    FGPlannedItem(
                        pid_key,
                        "vpn",
                        p1_item.source_scope,
                        f"{tunnel.name}:{pid.name or pid_idx}",
                        tunnel.source_path,
                        pid_name,
                        ctx.options.vdom,
                        "vpn ipsec phase2-interface",
                        tuple((k, tuple(str(x) for x in (v if isinstance(v, (list, tuple)) else (v,)))) for k, v in pid_settings.items()),
                        (p1_item.key,),
                        tuple(dict.fromkeys(pid_reasons)),
                    )
                )

    # A partial selector set is not a complete tunnel.
    blocked_phase1 = {item.dependencies[0] for item in items
                      if item.section == "vpn ipsec phase2-interface" and item.reasons and item.dependencies}
    if blocked_phase1:
        items = [replace(item, reasons=tuple(dict.fromkeys((*item.reasons, "At least one dependent IPsec phase 2 selector or crypto profile is blocked."))))
                 if item.key in blocked_phase1 else item for item in items]
        tunnel_to_phase1 = {name: value for name, value in tunnel_to_phase1.items() if value[0] not in blocked_phase1}
    return items, tunnel_to_phase1, consumed_sources
