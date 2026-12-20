"""Cisco ASA Site-to-Site IPsec VPN -> PAN-OS 11.1 IKE/IPsec/Tunnel/VR/Proxy-IDs."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..options import ASAPAMigrationOptions
from ..semantics.address_space import AddressSpace, TriState
from ..target.capabilities import (
    PANOS_DH_GROUPS,
    PANOS_IKE_ENCRYPTION,
    PANOS_IKE_HASH,
    PANOS_IPSEC_AUTH,
    PANOS_IPSEC_ENCRYPTION,
)
from .naming import DeterministicNamingRegistry
from .objects import ObjectPlanResult, resolve_endpoint_to_pan
from .routes import RoutePlanResult
from .source_scope import ScopedASAConfig
from .topology import TopologyPlanResult


@dataclass
class VPNPlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    vpn_spaces: list[tuple[str, str, AddressSpace, str]] = field(default_factory=list)  # (zone, tunnel_iface, remote_space, label)
    vpn_item_ids_by_space: list[tuple[str, AddressSpace]] = field(default_factory=list)
    sysopt_permit_vpn: bool = True
    vpn_selector_intents: list[dict[str, Any]] = field(default_factory=list)


def _sysopt_permit_vpn_enabled(scoped: ScopedASAConfig) -> bool:
    enabled = True
    for m in scoped.management_settings:
        if (getattr(m, "setting", None) or "").lower() == "sysopt connection permit-vpn":
            val = getattr(m, "enabled", None)
            if val is not None:
                enabled = bool(val)
    return enabled


def _tunnel_has_vpn_filter(scoped: ScopedASAConfig, entry: Any, peer_ip: str) -> bool:
    gp_names: set[str] = set()
    for tg in (*(getattr(entry, "tunnel_groups", ()) or ()), *scoped.tunnel_groups):
        if tg is entry or getattr(tg, "name", None) == peer_ip or tg in (getattr(entry, "tunnel_groups", ()) or ()):
            dgp = getattr(tg, "default_group_policy", None)
            gp_names.add(dgp or "DfltGrpPolicy")
    if getattr(entry, "group_policy", None):
        gp_obj = entry.group_policy
        if getattr(gp_obj, "vpn_filter_acl", None):
            return True
        if getattr(gp_obj, "name", None):
            gp_names.add(gp_obj.name)
    for gp in scoped.group_policies:
        if getattr(gp, "name", None) in gp_names and getattr(gp, "vpn_filter_acl", None):
            return True
    return False


def _crypto_acl_blocker(aces):
    """Only active, unrestricted IPv4 permit selectors map to address-only proxy IDs."""
    active = [ace for ace in aces if not getattr(ace, "inactive", False)]
    if not active:
        return "Crypto ACL has no active selectors."
    for ace in active:
        if getattr(ace, "action", None) != "permit" or getattr(ace, "protocol", None) != "ip":
            return "Ordered crypto ACL exclusions or protocol-specific selectors require manual translation."
        if getattr(ace, "requires_manual_review", False) or any(getattr(ace, field, None) for field in (
            "protocol_object", "source_port", "destination_port", "time_range", "user", "user_group",
            "security_group", "source_security_group_value", "destination_security_group_value",
        )):
            return "Crypto ACL has additional match constraints requiring manual translation."
    return None


def _ike_ver(raw: Any) -> str:
    return "2" if "2" in str(raw or "1").lower() else "1"


def plan_vpn(
    scoped: ScopedASAConfig,
    derived: Any,
    naming: DeterministicNamingRegistry,
    objects: ObjectPlanResult,
    topology: TopologyPlanResult,
    routes: RoutePlanResult,
    options: ASAPAMigrationOptions,
) -> VPNPlanResult:
    result = VPNPlanResult(sysopt_permit_vpn=_sysopt_permit_vpn_enabled(scoped))
    ctx = scoped.scope.selected_context
    vpn_derived = getattr(derived, "vpn", None)

    for ra in getattr(vpn_derived, "remote_access", ()) or ():
        if ra.source_context != ctx:
            continue
        tg_name = getattr(ra.tunnel_group, "name", "remote_access")
        iid = stable_id("pan_ra", ctx, tg_name)
        reason = f"Remote Access / GlobalProtect equivalent for '{tg_name}' requires manual PAN-OS configuration."
        result.items.append(
            PlannedItem(
                item_id=iid, family="vpn", section="ipsec-tunnel", source_references=(tg_name,),
                source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_SOURCE_FEATURE",), reasons=(reason,),
            )
        )
        result.decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "pan-ra", iid), code="UNSUPPORTED_SOURCE_FEATURE",
                severity="blocker", source_context=ctx, source_reference=tg_name, affected_items=(iid,),
                reason=reason, required_action="Configure GlobalProtect manually on PAN-OS.",
            )
        )

    tun_counter = 1
    seen_remote: list[tuple[str, AddressSpace]] = []
    topologies = [t for t in (getattr(vpn_derived, "topologies", ()) or ()) if t.source_context == ctx and t.topology_type == "policy-based"]

    for entry in sorted(topologies, key=lambda t: (t.crypto_map or "", t.crypto_map_sequence or 0)):
        cm_name = entry.crypto_map or "cmap"
        cm_seq = entry.crypto_map_sequence or 0
        vlabel = f"{cm_name}_{cm_seq}"
        gw_id = stable_id("pan_gw", ctx, vlabel)

        src_if_name = getattr(entry.interface, "nameif", None) or getattr(entry.interface, "name", None)
        underlay = topology.bindings_by_nameif.get(src_if_name or "") or topology.bindings_by_hw.get(src_if_name or "")
        def manual(reason, code="UNSUPPORTED_SOURCE_FEATURE"):
            result.items.append(PlannedItem(
                item_id=gw_id, family="vpn", section="ike-gateway", source_references=(vlabel,),
                source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED, decision_codes=(code,), reasons=(reason,),
            ))
            result.decisions.append(MigrationDecision(
                decision_id=stable_id("dec", "pan-vpn-manual", gw_id), code=code,
                severity="blocker", source_context=ctx, source_reference=vlabel, affected_items=(gw_id,),
                reason=reason, required_action="Review the source VPN and configure equivalent target semantics manually.",
            ))

        if underlay is None:
            manual(f"Crypto map '{vlabel}' has no mapped underlay interface.", "MISSING_INTERFACE_MAPPING")
            continue
        peers = tuple(entry.peers or ())
        if len(peers) != 1:
            manual(f"Crypto map '{vlabel}' requires one static peer; failover/dynamic peers remain manual.")
            continue
        peer_ip = str(peers[0])
        try:
            IPv4Address(peer_ip)
        except ValueError:
            manual(f"Crypto map '{vlabel}' requires a static IPv4 peer.")
            continue
        if entry.ikev2_proposals and entry.transform_sets:
            manual(f"Crypto map '{vlabel}' mixes IKEv1 and IKEv2 proposals.")
            continue
        crypto_acl_name = entry.crypto_acl if isinstance(entry.crypto_acl, str) else getattr(entry.source_identity, "acl_name", None)
        crypto_aces = sorted([r for r in scoped.access_rules if r.acl_name == crypto_acl_name], key=lambda r: (r.source_order or 10**9, r.id))
        selector_blocker = _crypto_acl_blocker(crypto_aces)
        if selector_blocker:
            manual(selector_blocker)
            continue
        crypto_aces = [ace for ace in crypto_aces if not getattr(ace, "inactive", False)]

        ike_ver = "2" if entry.ikev2_proposals else "1"
        ike_pols = [p for p in scoped.ike_policies if _ike_ver(getattr(p, "version", "1")) == ike_ver]
        if not ike_pols:
            result.items.append(
                PlannedItem(
                    item_id=gw_id, family="vpn", section="ike-gateway", source_references=(vlabel,),
                    source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                    planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                    reasons=(f"No ASA IKEv{ike_ver} policy found for '{vlabel}'.",),
                )
            )
            continue

        if len(ike_pols) != 1 or len(entry.ikev2_proposals or ()) > 1 or len(entry.transform_sets or ()) > 1:
            manual(f"Crypto map '{vlabel}' has multiple negotiation alternatives requiring peer-specific review.")
            continue
        pol = ike_pols[0]
        if any(len(getattr(pol, field, ()) or ()) > 1 for field in ("encryption_algorithms", "integrity_algorithms", "hash_algorithms", "dh_groups")):
            manual(f"Crypto map '{vlabel}' has multiple IKE algorithms requiring peer-specific review.")
            continue
        enc = PANOS_IKE_ENCRYPTION.get((getattr(pol, "encryption", None) or (getattr(pol, "encryption_algorithms", ()) or [""])[0] or "").lower())
        hsh = PANOS_IKE_HASH.get((getattr(pol, "hash_algorithm", None) or getattr(pol, "integrity", None) or (getattr(pol, "hash_algorithms", ()) or [""])[0] or "").lower())
        dh = PANOS_DH_GROUPS.get(str(getattr(pol, "dh_group", None) or (getattr(pol, "dh_groups", ()) or [""])[0] or "").lower())
        if not enc or not hsh or not dh:
            manual(f"Crypto map '{vlabel}' has unsupported IKE encryption, hash or DH parameters.")
            continue

        # IPsec crypto
        if ike_ver == "1" and entry.transform_sets:
            ts = entry.transform_sets[0]
            ipsec_enc = PANOS_IPSEC_ENCRYPTION.get((getattr(ts, "encryption", None) or "").lower())
            ipsec_auth = PANOS_IPSEC_AUTH.get((getattr(ts, "authentication", None) or "").lower())
        elif ike_ver == "2" and entry.ikev2_proposals:
            pr = entry.ikev2_proposals[0]
            if len(pr.encryption_algorithms or ()) != 1 or len(pr.integrity_algorithms or ()) != 1:
                manual(f"Crypto map '{vlabel}' has multiple IPsec algorithms requiring peer-specific review.")
                continue
            ipsec_enc = next((PANOS_IPSEC_ENCRYPTION.get(e.lower()) for e in (pr.encryption_algorithms or ()) if e.lower() in PANOS_IPSEC_ENCRYPTION), None)
            ipsec_auth = next((PANOS_IPSEC_AUTH.get(a.lower()) for a in (pr.integrity_algorithms or ()) if a.lower() in PANOS_IPSEC_AUTH), None)
        else:
            ipsec_enc = ipsec_auth = None
        if not ipsec_enc or not ipsec_auth:
            manual(f"Crypto map '{vlabel}' has unsupported IPsec encryption or authentication parameters.")
            continue

        ike_prof = naming.allocate(source_context=ctx, source_kind="ike_crypto", raw_name=f"ike_{vlabel}", object_type="ike_crypto").target_name
        ipsec_prof = naming.allocate(source_context=ctx, source_kind="ipsec_crypto", raw_name=f"ipsec_{vlabel}", object_type="ipsec_crypto").target_name
        gw_name = naming.allocate(source_context=ctx, source_kind="ike_gateway", raw_name=f"gw_{vlabel}", object_type="ike_gateway").target_name
        tun_name = naming.allocate(source_context=ctx, source_kind="ipsec_tunnel", raw_name=f"tun_{vlabel}", object_type="ipsec_tunnel").target_name
        tun_if = f"tunnel.{tun_counter}"
        tun_counter += 1
        tun_zone = f"vpn_{tun_name}"[:31]

        ike_prof_id = stable_id("pan_ikep", ctx, ike_prof)
        ipsec_prof_id = stable_id("pan_ipsecc", ctx, ipsec_prof)
        tun_if_id = stable_id("pan_tunif", ctx, tun_if)
        tun_zone_id = stable_id("pan_tunz", ctx, tun_zone)
        tun_id = stable_id("pan_tun", ctx, tun_name)

        result.items.extend(
            (
                PlannedItem(
                    item_id=ike_prof_id, family="vpn", section="ike-crypto-profile", source_references=(vlabel,),
                    source_context=ctx, target_name=ike_prof, target_vsys=options.target_vsys,
                    set_paths=(
                        ("network", "ike", "crypto-profiles", "ike-crypto-profiles", ike_prof, "encryption", enc),
                        ("network", "ike", "crypto-profiles", "ike-crypto-profiles", ike_prof, "hash", hsh),
                        ("network", "ike", "crypto-profiles", "ike-crypto-profiles", ike_prof, "dh-group", dh),
                    ),
                    planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE, validation_status=ValidationStatus.VERIFIED,
                ),
                PlannedItem(
                    item_id=ipsec_prof_id, family="vpn", section="ipsec-crypto-profile", source_references=(vlabel,),
                    source_context=ctx, target_name=ipsec_prof, target_vsys=options.target_vsys,
                    set_paths=(
                        ("network", "ike", "crypto-profiles", "ipsec-crypto-profiles", ipsec_prof, "esp", "encryption", ipsec_enc),
                        ("network", "ike", "crypto-profiles", "ipsec-crypto-profiles", ipsec_prof, "esp", "authentication", ipsec_auth),
                    ),
                    planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE, validation_status=ValidationStatus.VERIFIED,
                ),
                PlannedItem(
                    item_id=tun_if_id, family="interface", section="interface", source_references=(vlabel,),
                    source_context=ctx, target_name=tun_if, target_vsys=options.target_vsys,
                    set_paths=(
                        ("network", "interface", "tunnel", "units", tun_if, "comment", vlabel),
                        ("import", "network", "interface", tun_if),
                        ("network", "virtual-router", options.virtual_router, "interface", tun_if),
                    ),
                    planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE, validation_status=ValidationStatus.VERIFIED,
                ),
                PlannedItem(
                    item_id=tun_zone_id, family="zone", section="zone", source_references=(vlabel,),
                    source_context=ctx, target_name=tun_zone, target_vsys=options.target_vsys,
                    set_paths=(("zone", tun_zone, "network", "layer3", tun_if),),
                    planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE, validation_status=ValidationStatus.VERIFIED,
                    dependencies=(tun_if_id,),
                ),
            )
        )

        psk_msg = f"PSK for PAN-OS IKE Gateway '{gw_name}' (peer {peer_ip}) is redacted/missing; raw secrets are never written to `.set`."
        result.decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "pan-psk", gw_id), code="MANUAL_PSK_REQUIRED",
                severity="blocker", source_context=ctx, source_reference=vlabel, affected_items=(gw_id,),
                reason=psk_msg, required_action="Inject pre-shared key via secure secret store before deployment.",
            )
        )
        result.items.append(
            PlannedItem(
                item_id=gw_id, family="vpn", section="ike-gateway", source_references=(vlabel,),
                source_context=ctx, target_name=gw_name, target_vsys=options.target_vsys,
                set_paths=(
                    ("network", "ike", "gateway", gw_name, "protocol", f"ikev{ike_ver}", "ike-crypto-profile", ike_prof),
                    ("network", "ike", "gateway", gw_name, "local-address", "interface", underlay.target_interface),
                    ("network", "ike", "gateway", gw_name, "peer-address", "ip", peer_ip),
                    ("network", "ike", "gateway", gw_name, "authentication", "pre-shared-key", "key", "<MANUAL_PSK_REQUIRED>"),
                ),
                planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE,
                validation_status=ValidationStatus.BLOCKED, dependencies=(underlay.item_id, ike_prof_id),
                decision_codes=("MANUAL_PSK_REQUIRED",), reasons=(psk_msg,),
                metadata=(("missing_secret", True),),
            )
        )

        tun_paths: list[tuple[str, ...]] = [
            ("network", "tunnel", "ipsec", tun_name, "auto-key", "ike-gateway", gw_name),
            ("network", "tunnel", "ipsec", tun_name, "auto-key", "ipsec-crypto-profile", ipsec_prof),
            ("network", "tunnel", "ipsec", tun_name, "tunnel-interface", tun_if),
        ]
        tun_deps = [gw_id, ipsec_prof_id, tun_if_id]
        local_cidrs_all: list[str] = []
        remote_cidrs_all: list[str] = []
        loc_space_acc: AddressSpace | None = None
        rem_space_acc: AddressSpace | None = None

        selector_errors = []
        route_destinations = set()
        for pidx, ace in enumerate(crypto_aces, start=1):
            if (getattr(ace, "action", "") or "").lower() != "permit":
                continue
            _, _, loc_sp, _, lerr = resolve_endpoint_to_pan(getattr(ace, "source_endpoint", None), objects, naming, ctx=ctx, target_vsys=options.target_vsys)
            _, _, rem_sp, _, rerr = resolve_endpoint_to_pan(getattr(ace, "destination_endpoint", None), objects, naming, ctx=ctx, target_vsys=options.target_vsys)
            if lerr or rerr or loc_sp.is_unknown or rem_sp.is_unknown:
                selector_errors.append(f"Unresolved crypto ACL selector: {ace.id}")
                continue
            loc_space_acc = loc_sp if loc_space_acc is None else loc_space_acc.union(loc_sp)
            rem_space_acc = rem_sp if rem_space_acc is None else rem_space_acc.union(rem_sp)
            for local_idx, lcidr in enumerate(loc_sp.to_cidrs(), 1):
                local_cidrs_all.append(lcidr)
                for remote_idx, rcidr in enumerate(rem_sp.to_cidrs(), 1):
                    pname = f"proxy_{pidx}_{local_idx}_{remote_idx}"
                    tun_paths.append(("network", "tunnel", "ipsec", tun_name, "auto-key", "proxy-id", pname, "local", lcidr))
                    tun_paths.append(("network", "tunnel", "ipsec", tun_name, "auto-key", "proxy-id", pname, "remote", rcidr))
            for rcidr in rem_sp.to_cidrs():
                remote_cidrs_all.append(rcidr)
                if rcidr in route_destinations:
                    continue
                route_destinations.add(rcidr)
                route_suffix = stable_id("pan_vrt_name", ctx, tun_name, rcidr)[-8:]
                rt_name = f"vpn_{tun_name[:18]}_{route_suffix}"[:31]
                rt_id = stable_id("pan_vrt", ctx, rt_name, rcidr)
                vr_p = ("network", "virtual-router", options.virtual_router, "routing-table", "ip", "static-route", rt_name)
                result.items.append(
                    PlannedItem(
                        item_id=rt_id, family="static_route", section="static-route", source_references=(f"vpn:{tun_name}:{rcidr}",),
                        source_context=ctx, target_name=rt_name, target_vsys=options.target_vsys,
                        set_paths=((*vr_p, "destination", rcidr), (*vr_p, "interface", tun_if)),
                        planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE,
                        validation_status=ValidationStatus.VERIFIED, dependencies=(tun_id,),
                    )
                )
            if any(ptun != tun_name and psp.overlaps(rem_sp) is not TriState.FALSE for ptun, psp in seen_remote):
                result.decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "pan-vpn-ov", tun_id, pidx), code="VPN_ROUTE_LEAKAGE_RISK",
                        severity="blocker", source_context=ctx, source_reference=vlabel, affected_items=(tun_id,),
                        reason=f"Remote VPN selector {rem_sp.to_cidrs()} overlaps another tunnel.",
                        required_action="Disambiguate remote VPN selectors.",
                    )
                )
            seen_remote.append((tun_name, rem_sp))
            result.vpn_spaces.append((tun_zone, tun_if, rem_sp, vlabel))
            result.vpn_item_ids_by_space.append((tun_id, rem_sp))

        result.items.append(
            PlannedItem(
                item_id=tun_id, family="vpn", section="ipsec-tunnel", source_references=(vlabel,),
                source_context=ctx, target_name=tun_name, target_vsys=options.target_vsys,
                set_paths=tuple(tun_paths) if not selector_errors else (),
                planning_status=PlanningStatus.MANUAL_REQUIRED if selector_errors else PlanningStatus.SUPPORTED,
                target_action=TargetAction.NONE if selector_errors else TargetAction.CREATE,
                validation_status=ValidationStatus.BLOCKED if selector_errors else ValidationStatus.VERIFIED,
                dependencies=tuple(dict.fromkeys(tun_deps)),
                decision_codes=("UNRESOLVED_REFERENCE",) if selector_errors else (),
                reasons=tuple(selector_errors),
            )
        )
        if selector_errors:
            result.decisions.append(MigrationDecision(
                decision_id=stable_id("dec", "pan-vpn-selectors", tun_id), code="UNRESOLVED_REFERENCE",
                severity="blocker", source_context=ctx, source_reference=vlabel, affected_items=(tun_id,),
                reason="; ".join(selector_errors), required_action="Resolve all crypto ACL selectors before activating the tunnel.",
            ))
            continue
        result.vpn_selector_intents.append(
            {
                "tun_id": tun_id,
                "tun_name": tun_name,
                "tun_zone": tun_zone,
                "tun_zone_id": tun_zone_id,
                "vlabel": vlabel,
                "local_space": loc_space_acc,
                "remote_space": rem_space_acc,
                "local_cidrs": tuple(dict.fromkeys(local_cidrs_all)),
                "remote_cidrs": tuple(dict.fromkeys(remote_cidrs_all)),
                "has_vpn_filter": _tunnel_has_vpn_filter(scoped, entry, peer_ip),
            }
        )

    if result.sysopt_permit_vpn and result.vpn_selector_intents:
        result.decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "pan-sysopt-vpn", ctx),
                code="SYSOPT_PERMIT_VPN_ACTIVE",
                severity="warning",
                source_context=ctx,
                source_reference="sysopt connection permit-vpn",
                reason=(
                    "ASA 'sysopt connection permit-vpn' is active (default), bypassing interface ACLs for decrypted IPsec traffic; "
                    "explicit PAN-OS tunnel security policies are generated in candidate output."
                ),
                required_action="Verify generated tunnel zone security rules match intended IPsec traffic permissions.",
            )
        )

    return result
